//! A local maintenance fence. Hold a shared directory lock through each
//! operation so an acknowledged command has drained work under the old mode.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use newt_hub_protocol::hub::{Hash, Hub, Id, RetireError};

use crate::{SystemEntropy, sqlite::SqliteStorage};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mode {
    Closed,
    SyncOnly,
    Open,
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
    required: Mode,
    run: impl FnOnce() -> T,
) -> Option<T> {
    let Some(directory) = directory else {
        return Some(run());
    };
    let lock = File::open(directory).ok()?;
    lock.try_lock_shared().ok()?;
    (Mode::read(directory) >= required).then(run)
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

/// The directory must already exist on durable local storage. Replacing
/// the mode file leaves the directory's lock inode stable across commands.
pub fn control(directory: &Path, command: &str) -> io::Result<&'static str> {
    let lock = open_directory(directory)?;
    if command == "status" {
        return Ok(Mode::read(directory).label());
    }
    lock.lock()?;
    let current = Mode::read(directory);
    let next = match command {
        "suspend-sync" => Mode::Closed,
        "pause-enrollment" if current == Mode::Closed => Mode::Closed,
        "pause-enrollment" | "resume-sync" => Mode::SyncOnly,
        "open" => Mode::Open,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown control command",
            ));
        }
    };
    let temporary = directory.join("mode.next");
    // A crashed command may leave its temporary file. The lock excludes
    // another writer and readers use only the published mode.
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
    writeln!(file, "{}", next.label())?;
    file.sync_all()?;
    fs::rename(&temporary, directory.join("mode"))?;
    lock.sync_all()?;
    lock.unlock()?;
    Ok(next.label())
}

/// Retire one device of one collection inside the exclusive control fence,
/// without changing the control mode or starting a cutover fence.
pub fn retire(
    directory: &Path,
    database: &Path,
    collection: &str,
    device: &str,
) -> io::Result<&'static str> {
    let collection = parse_hex::<32>(collection, "collection")?;
    let device = parse_hex::<16>(device, "device")?;
    let lock = open_directory(directory)?;
    lock.lock()?;
    let result = retire_locked(database, collection, device);
    let unlock = lock.unlock();
    let status = result?;
    unlock?;
    Ok(status)
}

fn retire_locked(database: &Path, collection: Hash, device: Id) -> io::Result<&'static str> {
    let (store, origin) = SqliteStorage::open_existing(database)
        .map_err(|error| io::Error::other(format!("database: {error}")))?;
    let mut hub = Hub::new(&origin, store, SystemEntropy)
        .map_err(|_| io::Error::other("database origin is invalid"))?;
    match hub.retire_device(collection, device) {
        Ok(_) => Ok("retired"),
        Err(RetireError::UnknownCollection) => {
            Err(io::Error::new(io::ErrorKind::NotFound, "unknown collection"))
        }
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
                guarded(Some(directory), Mode::SyncOnly, || {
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
        assert_eq!(guarded(Some(&path), Mode::SyncOnly, || ()), None);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn retire_waits_for_the_active_operation() {
        let path = std::env::temp_dir().join(format!(
            "newt-hub-retire-fence-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        let db = path.join("hub.sqlite");
        drop(SqliteStorage::open(&db, "https://hub.example.com").unwrap());
        control(&path, "open").unwrap();
        let (entered, active) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let (completed, finished) = mpsc::channel();
        thread::scope(|workers| {
            let directory = &path;
            let database = &db;
            let work = workers.spawn(move || {
                guarded(Some(directory), Mode::SyncOnly, || {
                    entered.send(()).unwrap();
                    hold.recv().unwrap();
                })
            });
            active.recv().unwrap();
            let operator = workers.spawn(move || {
                let err = retire(directory, database, &"11".repeat(32), &"22".repeat(16))
                    .unwrap_err();
                completed.send(err.kind()).unwrap();
            });
            let early = finished.recv_timeout(Duration::from_millis(50));
            release.send(()).unwrap();
            assert_eq!(work.join().unwrap(), Some(()));
            operator.join().unwrap();
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            assert_eq!(finished.recv().unwrap(), io::ErrorKind::NotFound);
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
}
