//! What a browser and its host pass one another as files: what a page gives, and what its agent
//! gives a page.
//!
//! The browser may write all of the folder, and a page that broke out of it could too, so nothing
//! in it is reached but from the folder's own handle, through no link and never out of it.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{Mode, OFlags, ResolveFlags};

use crate::sandbox::BROWSER_FILES_TARGET;
use crate::sandbox::shared::Folder;

/// Where in it what pages give is put, each file by the browser's own name for it.
const DOWNLOADS: &str = "downloads";

/// The folder one browser and its host pass files by. It goes with this.
#[derive(Debug)]
pub struct Files {
    folder: Folder,
    root: OwnedFd,
    given: AtomicU64,
}

impl Files {
    /// The one at `path`, made if it is not there.
    ///
    /// # Errors
    ///
    /// Why it could not be made and held.
    pub fn at(path: impl Into<PathBuf>) -> io::Result<Self> {
        let folder = Folder::at(path)?;
        let root = rustix::fs::open(
            folder.path(),
            OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let files = Self {
            folder,
            root,
            given: AtomicU64::new(0),
        };
        files.make(DOWNLOADS)?;
        Ok(files)
    }

    /// Where it is on the host, for the sandbox to be shown it.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.folder.path()
    }

    /// Where the browser puts what pages give, inside its sandbox.
    #[must_use]
    pub fn downloads() -> String {
        format!("{BROWSER_FILES_TARGET}/{DOWNLOADS}")
    }

    /// Give the browser `bytes` as a file called `name`, and say where it finds it.
    ///
    /// # Errors
    ///
    /// Why it could not be written.
    pub fn give(&self, name: &str, bytes: &[u8]) -> io::Result<String> {
        let folder = self.next()?;
        self.write(&format!("{folder}/{name}"), bytes)
    }

    /// Give it a folder of `files`, each by its path there, and say where it finds it.
    ///
    /// # Errors
    ///
    /// Why one could not be written, one whose path leaves the folder among the reasons.
    pub fn give_folder<'a>(
        &self,
        files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> io::Result<String> {
        let folder = self.next()?;
        for (path, bytes) in files {
            let mut above = PathBuf::from(&folder);
            for part in Path::new(path).parent().unwrap_or(Path::new("")) {
                above.push(part);
                match self.make(&above.to_string_lossy()) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    made => made?,
                }
            }
            self.write(&format!("{folder}/{path}"), bytes)?;
        }
        Ok(format!("{BROWSER_FILES_TARGET}/{folder}"))
    }

    /// Put `bytes` at `name`, in place of what is there: a file the browser was told the place of
    /// as it began.
    ///
    /// # Errors
    ///
    /// Why it could not be.
    pub fn place(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let beside = format!("{name}.new");
        let _ = rustix::fs::unlinkat(&self.root, &beside, rustix::fs::AtFlags::empty());
        self.write(&beside, bytes)?;
        rustix::fs::renameat(&self.root, &beside, &self.root, plain(name)?)?;
        Ok(())
    }

    /// What a page gave that the browser calls `id`, where it is at most `most` bytes.
    ///
    /// # Errors
    ///
    /// Why it cannot be had: it is not there, is no plain file, or is larger.
    pub fn given(&self, id: &str, most: u64) -> io::Result<Vec<u8>> {
        let file = self.open(
            &format!("{DOWNLOADS}/{id}"),
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("it is no plain file"));
        }
        if meta.len() > most {
            return Err(io::Error::other(format!(
                "it is {} bytes, and at most {most} are taken",
                meta.len()
            )));
        }
        let mut bytes = Vec::new();
        file.take(most).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// A new folder for one thing given.
    fn next(&self) -> io::Result<String> {
        let folder = format!("given-{}", self.given.fetch_add(1, Ordering::Relaxed) + 1);
        self.make(&folder)?;
        Ok(folder)
    }

    fn make(&self, path: &str) -> io::Result<()> {
        let path = plain(path)?;
        let above = path.parent().filter(|above| *above != Path::new(""));
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("it has no name"))?;
        let made = match above {
            Some(above) => {
                let above = self.handle(above, OFlags::DIRECTORY | OFlags::RDONLY)?;
                rustix::fs::mkdirat(&above, name, Mode::from(0o700))
            }
            None => rustix::fs::mkdirat(&self.root, name, Mode::from(0o700)),
        };
        Ok(made?)
    }

    fn write(&self, path: &str, bytes: &[u8]) -> io::Result<String> {
        let mut file = self.open(path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        file.write_all(bytes)?;
        Ok(format!("{BROWSER_FILES_TARGET}/{path}"))
    }

    fn open(&self, path: &str, flags: OFlags) -> io::Result<File> {
        self.handle(plain(path)?, flags).map(File::from)
    }

    fn handle(&self, path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
        let mode = if flags.contains(OFlags::CREATE) {
            Mode::from(0o600)
        } else {
            Mode::empty()
        };
        Ok(rustix::fs::openat2(
            &self.root,
            path,
            flags | OFlags::CLOEXEC,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?)
    }
}

/// `path`, where it is of plain names alone.
fn plain(path: &str) -> io::Result<&Path> {
    let path = Path::new(path);
    if path
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
        && path != Path::new("")
    {
        Ok(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it leaves the folder",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is given is where the browser is told it is, and what a page gave is read back, each
    // through no link the browser could have put there and never out of the folder.
    #[test]
    fn files_pass_both_ways_and_no_link_leads_out() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("secret");
        std::fs::write(&outside, "theirs").unwrap();
        let files = Files::at(dir.path().join("files")).unwrap();
        let here = |inside: &str| {
            files
                .path()
                .join(inside.strip_prefix("/run/oath/files/").unwrap())
        };
        let given = files.give("a photo.png", b"png").unwrap();
        assert_eq!(std::fs::read(here(&given)).unwrap(), b"png");
        let folder = files
            .give_folder([
                ("manifest.json", b"{}".as_slice()),
                ("js/a/b.js", b"1"),
                ("js/a/c.js", b"2"),
            ])
            .unwrap();
        assert_eq!(
            std::fs::read(here(&folder).join("js/a/c.js")).unwrap(),
            b"2"
        );
        assert!(files.give("../out", b"x").is_err());
        assert!(files.give_folder([("/etc/x", b"x".as_slice())]).is_err());

        files.place("camera.y4m", b"one").unwrap();
        files.place("camera.y4m", b"two").unwrap();
        assert_eq!(
            std::fs::read(files.path().join("camera.y4m")).unwrap(),
            b"two"
        );

        let downloads = files.path().join(DOWNLOADS);
        std::fs::write(downloads.join("report"), "words").unwrap();
        assert_eq!(files.given("report", 10).unwrap(), b"words");
        assert!(files.given("report", 4).is_err(), "too large");
        std::os::unix::fs::symlink(&outside, downloads.join("led")).unwrap();
        assert!(files.given("led", 100).is_err());
        assert!(files.given("../../secret", 100).is_err());
        // Nor by a folder made a link to one.
        std::fs::remove_file(downloads.join("led")).unwrap();
        std::fs::remove_file(downloads.join("report")).unwrap();
        std::fs::remove_dir(&downloads).unwrap();
        std::os::unix::fs::symlink(dir.path(), &downloads).unwrap();
        assert!(files.given("secret", 100).is_err());
        let path = files.path().to_owned();
        drop(files);
        assert!(!path.exists(), "it goes with its browser");
        assert!(outside.exists());
    }
}
