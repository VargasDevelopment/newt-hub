//! A local maintenance fence. Hold a shared directory lock through each
//! operation so an acknowledged command has drained work under the old mode.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use newt_hub_protocol::hub::{
    Hash, Hub, Id, PurgeError, RetireError, purge_collection as purge, valid_origin,
};

use crate::{
    SystemEntropy,
    pg::{self, Limits, OpenError, PgStorage},
};

const RESTORED_CLOSED: &str = "restored-closed";
const PAIRING_PAUSED: &str = "pairing-paused";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Closed,
    SyncOnly,
    Open,
}

pub(crate) enum Access {
    Sync,
    Enroll,
    Pair,
}

fn is_latched(directory: &Path, name: &str) -> bool {
    match fs::symlink_metadata(directory.join(name)) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        // Fail closed if the latch path cannot be inspected.
        Err(_) => true,
    }
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::SyncOnly => "sync-only",
            Self::Open => "open",
        }
    }

    fn read(directory: &Path) -> Self {
        if is_latched(directory, RESTORED_CLOSED) {
            return Self::Closed;
        }
        let mut bytes = Vec::new();
        if File::open(directory.join("mode"))
            .and_then(|file| file.take(16).read_to_end(&mut bytes))
            .is_err()
        {
            return Self::Closed;
        }
        match bytes.as_slice() {
            b"open\n" => Self::Open,
            b"sync-only\n" => Self::SyncOnly,
            _ => Self::Closed,
        }
    }
}

pub(crate) fn guarded<T>(
    directory: Option<&Path>,
    access: Access,
    run: impl FnOnce() -> T,
) -> Option<T> {
    let Some(directory) = directory else {
        return Some(run());
    };
    let lock = File::open(directory).ok()?;
    lock.try_lock_shared().ok()?;
    let mode = Mode::read(directory);
    let allowed = match access {
        Access::Sync => mode >= Mode::SyncOnly,
        Access::Enroll => mode == Mode::Open,
        Access::Pair => mode >= Mode::SyncOnly && !is_latched(directory, PAIRING_PAUSED),
    };
    allowed.then(run)
}

fn open_directory(directory: &Path) -> io::Result<File> {
    let lock = File::open(directory)?;
    if !lock.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "control path is not a directory",
        ));
    }
    Ok(lock)
}

fn write_atomic(directory: &Path, lock: &File, name: &str, content: &str) -> io::Result<()> {
    let temporary = directory.join(format!("{name}.next"));
    // A crashed command may leave its temporary file. The lock excludes
    // another writer and readers use only the published file.
    match fs::remove_file(&temporary) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    writeln!(file, "{content}")?;
    file.sync_all()?;
    fs::rename(&temporary, directory.join(name))?;
    lock.sync_all()?;
    Ok(())
}

/// Read the mode and the independent pairing latch under one lock.
pub fn control_status(directory: &Path) -> io::Result<(&'static str, bool)> {
    let lock = open_directory(directory)?;
    lock.lock_shared()?;
    Ok((
        Mode::read(directory).label(),
        is_latched(directory, PAIRING_PAUSED),
    ))
}

/// The directory must already exist on durable local storage. Replacing
/// a control file leaves the directory's lock inode stable across commands.
pub fn control(directory: &Path, command: &str) -> io::Result<&'static str> {
    if command == "status" {
        return control_status(directory).map(|(mode, _)| mode);
    }
    let lock = open_directory(directory)?;
    lock.lock()?;
    let result = control_locked(directory, &lock, command);
    let unlock = lock.unlock();
    let status = result?;
    unlock?;
    Ok(status)
}

fn control_locked(directory: &Path, lock: &File, command: &str) -> io::Result<&'static str> {
    if command == "mark-restored-closed" {
        // Persist the latch first so a crash before mode update still fails closed.
        write_atomic(directory, lock, RESTORED_CLOSED, RESTORED_CLOSED)?;
        write_atomic(directory, lock, "mode", Mode::Closed.label())?;
        return Ok(Mode::Closed.label());
    }
    let latched = is_latched(directory, RESTORED_CLOSED);
    let current = Mode::read(directory);
    let next = match command {
        "pause-pairing" => {
            write_atomic(directory, lock, PAIRING_PAUSED, PAIRING_PAUSED)?;
            return Ok("paused");
        }
        "resume-pairing" => {
            match fs::remove_file(directory.join(PAIRING_PAUSED)) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            lock.sync_all()?;
            return Ok("enabled");
        }
        "suspend-sync" => Mode::Closed,
        "pause-enrollment" if current == Mode::Closed => Mode::Closed,
        "pause-enrollment" => Mode::SyncOnly,
        "resume-sync" | "open" if latched => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "restored live snapshot is latched closed; refusing to reopen without suppression evidence",
            ));
        }
        "resume-sync" => Mode::SyncOnly,
        "open" => Mode::Open,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown control command",
            ));
        }
    };
    write_atomic(directory, lock, "mode", next.label())?;
    Ok(next.label())
}

/// Retire one device of one collection inside the exclusive control fence,
/// without changing the control mode or starting a cutover fence.
pub fn retire(
    directory: &Path,
    database: &postgres::Config,
    collection: &str,
    device: &str,
    expected_origin: Option<&str>,
) -> io::Result<&'static str> {
    let collection = parse_hex::<32>(collection, "collection")?;
    let device = parse_hex::<16>(device, "device")?;
    retire_target(
        directory,
        database,
        collection,
        Some(device),
        expected_origin,
    )
}

/// Retire an entire collection (authority and all member devices) inside the
/// exclusive control fence, leaving the control mode and unrelated collections
/// untouched.
pub fn retire_collection(
    directory: &Path,
    database: &postgres::Config,
    collection: &str,
    expected_origin: Option<&str>,
) -> io::Result<&'static str> {
    let collection = parse_hex::<32>(collection, "collection")?;
    retire_target(directory, database, collection, None, expected_origin)
}

fn retire_target(
    directory: &Path,
    database: &postgres::Config,
    collection: Hash,
    device: Option<Id>,
    expected_origin: Option<&str>,
) -> io::Result<&'static str> {
    if expected_origin.is_some_and(|origin| !valid_origin(origin)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--expected-origin needs a canonical HTTPS origin",
        ));
    }
    let lock = open_directory(directory)?;
    lock.lock()?;
    let (store, origin) = PgStorage::open_existing(database, Limits::default())
        .map_err(|error| io::Error::other(format!("database: {error}")))?;
    if expected_origin.is_some_and(|expected| expected != origin) {
        return Err(io::Error::other(format!(
            "database: {}",
            OpenError::Origin(origin)
        )));
    }
    let mut hub = Hub::new(&origin, store, SystemEntropy)
        .map_err(|_| io::Error::other("database origin is invalid"))?;
    let result = match device {
        Some(device) => hub.retire_device(collection, device),
        None => hub.retire_collection(collection),
    };
    match result {
        Ok(_) => Ok("retired"),
        Err(RetireError::UnknownCollection) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown collection",
        )),
        Err(RetireError::UnknownDevice) => {
            Err(io::Error::new(io::ErrorKind::NotFound, "unknown device"))
        }
        Err(RetireError::Authority) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to retire the collection authority",
        )),
        Err(RetireError::Storage) => Err(io::Error::other("storage error")),
    }
}

/// Delete a collection that `retire-collection` retired, keeping only the
/// purge markers that refuse its IDs. The exclusive control fence drains
/// requests, and one `READ COMMITTED` transaction under the write lock holds
/// the startup checks (schema, origin, restore latch, durability), the
/// retirement checks and every delete, so nothing changes between them. The
/// result names no ID.
pub fn purge_collection(
    directory: &Path,
    database: &postgres::Config,
    collection: &str,
    confirm: &str,
    expected_origin: &str,
) -> io::Result<&'static str> {
    let collection = parse_hex::<32>(collection, "collection")?;
    if parse_hex::<32>(confirm, "--confirm-collection")? != collection {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--confirm-collection does not match the collection",
        ));
    }
    if !valid_origin(expected_origin) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--expected-origin needs a canonical HTTPS origin",
        ));
    }
    let lock = open_directory(directory)?;
    lock.lock()?;
    if is_latched(directory, RESTORED_CLOSED) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the control directory is latched closed by a restore",
        ));
    }
    let database_error = |error: OpenError| io::Error::other(format!("database: {error}"));
    let mut client =
        pg::connect_tool(database, Limits::default(), false).map_err(database_error)?;
    let mut tx = client
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::ReadCommitted)
        .start()
        .map_err(|error| database_error(error.into()))?;
    pg::check_existing(&mut tx, Some(expected_origin)).map_err(database_error)?;
    let outcome = pg::within(&mut tx, |storage| Ok(purge(storage, &collection)))
        .map_err(|_| io::Error::other("storage error"))?;
    match outcome {
        Ok(_) => {}
        Err(PurgeError::UnknownCollection) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown collection",
            ));
        }
        Err(PurgeError::NotRetired) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the collection is not wholly retired; run retire-collection first",
            ));
        }
        Err(PurgeError::Inconsistent) => {
            return Err(io::Error::other(
                "the collection's stored state is inconsistent; nothing was deleted",
            ));
        }
        Err(PurgeError::Storage) => return Err(io::Error::other("storage error")),
    }
    // A lost reply leaves the outcome unknown. A purge that committed
    // succeeds again, so the same command reconciles it.
    tx.commit().map_err(|_| {
        io::Error::other("commit unconfirmed; run the same command again to confirm")
    })?;
    Ok("purged")
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex<const N: usize>(value: &str, label: &str) -> io::Result<[u8; N]> {
    let bytes = value.as_bytes();
    if bytes.len() != N * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be {} hex characters", N * 2),
        ));
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let (Some(hi), Some(lo)) = (nibble(pair[0]), nibble(pair[1])) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} must be {} hex characters", N * 2),
            ));
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    /// A database the retire commands cannot reach: these tests show only
    /// that retiring waits for active work, so it fails after the wait.
    /// tests/retire_collection.rs retires against a real database.
    fn unreachable() -> postgres::Config {
        "host=/nonexistent/newt-hub user=hub dbname=hub"
            .parse()
            .unwrap()
    }

    #[test]
    fn suspend_waits_for_the_active_operation() {
        let path = std::env::temp_dir().join(format!("newt-hub-fence-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        control(&path, "open").unwrap();
        let (entered, active) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let (completed, suspended) = mpsc::channel();
        thread::scope(|workers| {
            let directory = &path;
            let work = workers.spawn(move || {
                guarded(Some(directory), Access::Sync, || {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                })
            });
            active.recv().unwrap();
            let blocked = File::open(directory).unwrap().try_lock().is_err();
            let operator = workers.spawn(move || {
                completed
                    .send(control(directory, "suspend-sync").unwrap())
                    .unwrap();
            });
            let early = suspended.recv_timeout(Duration::from_millis(50));
            release.send(()).unwrap();
            assert_eq!(work.join().unwrap(), Some(()));
            operator.join().unwrap();
            assert!(blocked, "the active request must hold the shared lock");
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            assert_eq!(suspended.recv().unwrap(), "closed");
        });
        assert_eq!(guarded(Some(&path), Access::Sync, || ()), None);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn retire_waits_for_the_active_operation() {
        let path =
            std::env::temp_dir().join(format!("newt-hub-retire-fence-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        let db = unreachable();
        control(&path, "open").unwrap();
        let (entered, active) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let (completed, finished) = mpsc::channel();
        thread::scope(|workers| {
            let directory = &path;
            let database = &db;
            let work = workers.spawn(move || {
                guarded(Some(directory), Access::Sync, || {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                })
            });
            active.recv().unwrap();
            let operator = workers.spawn(move || {
                let err = retire(
                    directory,
                    database,
                    &"11".repeat(32),
                    &"22".repeat(16),
                    None,
                )
                .unwrap_err();
                completed.send(err.to_string()).unwrap();
            });
            let early = finished.recv_timeout(Duration::from_millis(50));
            release.send(()).unwrap();
            assert_eq!(work.join().unwrap(), Some(()));
            operator.join().unwrap();
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            let error = finished.recv().unwrap();
            assert!(error.starts_with("database: "), "{error}");
        });
        assert_eq!(control(&path, "status").unwrap(), "open");
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn parse_hex_accepts_case_and_rejects_malformed_input() {
        assert_eq!(parse_hex::<2>("0aFF", "id").unwrap(), [0x0a, 0xff]);
        assert!(parse_hex::<2>("+100", "id").is_err());
        assert!(parse_hex::<2>("0aff00", "id").is_err());
        assert!(parse_hex::<2>("0afg", "id").is_err());
    }

    #[test]
    fn mark_restored_closed_drains_active_work_and_blocks_reopen() {
        let path =
            std::env::temp_dir().join(format!("newt-hub-restored-latch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        control(&path, "open").unwrap();
        let (entered, active) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let (completed, latched) = mpsc::channel();
        thread::scope(|workers| {
            let directory = &path;
            let work = workers.spawn(move || {
                guarded(Some(directory), Access::Sync, || {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                })
            });
            active.recv().unwrap();
            let operator = workers.spawn(move || {
                completed
                    .send(control(directory, "mark-restored-closed").unwrap())
                    .unwrap();
            });
            let early = latched.recv_timeout(Duration::from_millis(50));
            release.send(()).unwrap();
            assert_eq!(work.join().unwrap(), Some(()));
            operator.join().unwrap();
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            assert_eq!(latched.recv().unwrap(), "closed");
        });
        assert!(path.join(RESTORED_CLOSED).is_file());
        assert_eq!(control(&path, "status").unwrap(), "closed");
        assert_eq!(control(&path, "mark-restored-closed").unwrap(), "closed");
        assert_eq!(control(&path, "suspend-sync").unwrap(), "closed");
        assert_eq!(control(&path, "pause-enrollment").unwrap(), "closed");
        assert_eq!(
            control(&path, "resume-sync").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            control(&path, "open").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // Even if the mode file is overwritten directly, the latch keeps the fence closed.
        fs::write(path.join("mode"), b"open\n").unwrap();
        assert_eq!(control(&path, "status").unwrap(), "closed");
        assert_eq!(guarded(Some(&path), Access::Sync, || ()), None);
        assert_eq!(
            control(&path, "resume-sync").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn retire_collection_waits_for_the_active_operation() {
        let path = std::env::temp_dir().join(format!(
            "newt-hub-retire-collection-fence-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        let db = unreachable();
        control(&path, "open").unwrap();
        let (entered, active) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let (completed, finished) = mpsc::channel();
        thread::scope(|workers| {
            let directory = &path;
            let database = &db;
            let work = workers.spawn(move || {
                guarded(Some(directory), Access::Sync, || {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                })
            });
            active.recv().unwrap();
            let operator = workers.spawn(move || {
                let err =
                    retire_collection(directory, database, &"11".repeat(32), None).unwrap_err();
                completed.send(err.to_string()).unwrap();
            });
            let early = finished.recv_timeout(Duration::from_millis(50));
            release.send(()).unwrap();
            assert_eq!(work.join().unwrap(), Some(()));
            operator.join().unwrap();
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            let error = finished.recv().unwrap();
            assert!(error.starts_with("database: "), "{error}");
        });
        assert_eq!(control(&path, "status").unwrap(), "open");
        fs::remove_dir_all(path).unwrap();
    }
}
