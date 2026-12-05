//! A local maintenance fence. Hold a shared directory lock through each
//! operation so an acknowledged command has drained work under the old mode.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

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

/// The directory must already exist on durable local storage. Replacing
/// the mode file leaves the directory's lock inode stable across commands.
pub fn control(directory: &Path, command: &str) -> io::Result<&'static str> {
    let lock = File::open(directory)?;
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
}
