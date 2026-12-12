//! Output files appear whole or not at all, and never replace anything.

use std::{
    ffi::OsString,
    fs,
    io::{self, ErrorKind, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use crate::Error;

/// The files SQLite keeps beside a database. A stale one beside a new file
/// would be read as part of it.
const SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Whether anything exists at `path`, as any kind of file or link, dangling
/// or not.
pub fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse a path, or a SQLite sidecar of it, that exists.
fn vacant(path: &Path) -> Result<(), Error> {
    for path in [path.to_owned()]
        .into_iter()
        .chain(SIDECARS.map(|suffix| suffixed(path, suffix)))
    {
        if exists(&path).map_err(|error| Error::Io("the output path", error))? {
            return Err(Error::Exists(path));
        }
    }
    Ok(())
}

/// A new file, mode 0600, in a private directory beside its target. The
/// directory is created, never reused, so removing it unless published
/// removes only this invocation's files, SQLite sidecars included.
pub struct Staging {
    directory: PathBuf,
    file: fs::File,
    path: PathBuf,
    target: PathBuf,
}

impl Staging {
    pub fn new(target: &Path) -> Result<Self, Error> {
        let io = |error| Error::Io("the output path", error);
        // Absolute, so SQLite never reads the name as a `file:` URI.
        let target = std::path::absolute(target).map_err(io)?;
        vacant(&target)?;
        let name = target
            .file_name()
            .ok_or_else(|| Error::NotFile(target.clone()))?
            .to_owned();
        let mut staged = OsString::from(".");
        staged.push(&name);
        staged.push(format!(".{}.partial", std::process::id()));
        let directory = target.with_file_name(staged);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|error| match error.kind() {
                ErrorKind::AlreadyExists => Error::Exists(directory.clone()),
                _ => io(error),
            })?;
        let path = directory.join(name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        let file = match file {
            Ok(file) => file,
            Err(error) => {
                let _ = fs::remove_dir(&directory);
                return Err(io(error));
            }
        };
        Ok(Self {
            directory,
            file,
            path,
            target,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.file
            .write_all(bytes)
            .map_err(|error| Error::Io("the output", error))
    }

    /// Make the staged file durable and give it the target's name, once
    /// `last` passes. Everything that can block runs before `last`, and the
    /// hard link right after it; a link fails if the name exists, so nothing
    /// is ever replaced.
    pub fn publish(self, last: impl FnOnce() -> Result<(), Error>) -> Result<(), Error> {
        let io = |error| Error::Io("publishing the output", error);
        vacant(&self.target)?;
        self.file.sync_all().map_err(io)?;
        // The target is absolute, so it has a parent.
        let directory =
            fs::File::open(self.target.parent().unwrap_or(Path::new("/"))).map_err(io)?;
        last()?;
        fs::hard_link(&self.path, &self.target).map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => Error::Exists(self.target.clone()),
            _ => io(error),
        })?;
        directory
            .sync_all()
            .map_err(|error| Error::Io("the output is published, but syncing its directory", error))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second staging of the same target, as from an invocation with the
    /// same process ID, neither takes nor removes the first one's files. A
    /// stale sidecar refuses the target. Nothing is left behind.
    #[test]
    fn staging_owns_only_the_file_it_created() {
        let dir =
            std::env::temp_dir().join(format!("newt-hub-migrate-staging-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("out");
        let mut first = Staging::new(&target).unwrap();
        first.write(b"first").unwrap();
        assert!(matches!(Staging::new(&target), Err(Error::Exists(_))));
        assert_eq!(fs::read(first.path()).unwrap(), b"first");
        first.publish(|| Ok(())).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");

        let stale = dir.join("stale");
        fs::write(suffixed(&stale, "-wal"), "old").unwrap();
        assert!(matches!(Staging::new(&stale), Err(Error::Exists(_))));
        fs::remove_file(suffixed(&stale, "-wal")).unwrap();
        // Only the published file remains.
        fs::remove_file(&target).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
