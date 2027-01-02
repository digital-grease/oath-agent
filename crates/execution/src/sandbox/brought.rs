//! What a person's toolchain folders hold of what the build cache is for, brought over to it.
//!
//! A build cache of its own begins empty, so a first build would fetch again what its person's own
//! tools fetched before, and with no network would only try to. Each crate and module that lies in a
//! folder a sandbox is shown anyway is copied to where the sandbox's tool looks for it.
//!
//! # Into a folder any sandbox may write
//!
//! The cache is every sandbox's to write, and this is written by the host. So nothing of it is
//! reached by a path: each directory is opened from the one it lies in, by its name, and never
//! through a link, and a file is written under a name of this host's own and then put in its place.
//! What a sandbox planted, a link above all, keeps its part of the cache as it is and leads nowhere.
//! Nothing a sandbox put there is trusted for having been brought: a tool checks what it takes from
//! its cache against the project's lock file, as it checks what it fetches.
//!
//! What is brought is what a tool fetched and unpacks by itself. No credential lies there.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use rustix::fs::{AtFlags, Mode, OFlags};

/// Each variable a cache's directory is named by, the folder of a toolchain folder that holds what it
/// is for, and the folder of the cache's directory it is looked for in.
const HELD: &[(&str, &str, &str)] = &[
    // The index first, so that no crate is there that cargo would not find.
    ("CARGO_HOME", "registry/index", "registry/index"),
    ("CARGO_HOME", "registry/cache", "registry/cache"),
    ("GOMODCACHE", "pkg/mod/cache/download", "cache/download"),
];

/// How deep a folder is looked through: an index's entries lie at the fourth level, a module's
/// versions deeper for each part of its name.
///
/// **Provisional.**
const DEEPEST: usize = 16;

/// The most files brought at once. **Provisional**: many times what one person's projects hold.
const MOST_FILES: usize = 200_000;

/// The room left on the cache's disk: nothing more is brought where less would be.
///
/// **Provisional**: what the builds to come are likely to want.
const LEFT_FREE: u64 = 5 * 1024 * 1024 * 1024;

/// What was brought from a folder, and as it was then.
#[derive(Debug, Default)]
pub(super) struct Brought(Mutex<HashMap<PathBuf, Seen>>);

/// What says that a folder holds something new: when each of its own folders last changed.
type Seen = Vec<(PathBuf, Option<SystemTime>)>;

impl Brought {
    /// Bring over to the cache at `cache`, whose `variables` name its directories, what `folder`, one
    /// shown to sandboxes, holds of what they are for. Where nothing changed since, nothing is looked
    /// through. What cannot be brought is left, and the host's log says why.
    pub(super) fn bring(
        &self,
        folder: &Path,
        cache: &Path,
        directory: impl Fn(&str) -> Option<PathBuf>,
    ) {
        for (variable, held, looked_for) in HELD {
            let Some(directory) = directory(variable) else {
                continue;
            };
            let (from, to) = (folder.join(held), directory.join(looked_for));
            let seen = seen(&from, &cache.join(&to));
            if seen.is_empty() || self.lock().get(&from) == Some(&seen) {
                continue;
            }
            match bring_folder(&from, cache, &to) {
                Ok(files) => {
                    if files > 0 {
                        tracing::info!(from = %from.display(), files, "brought over to the build cache");
                    }
                    self.lock().insert(from, seen);
                }
                Err(error) => {
                    tracing::warn!(from = %from.display(), %error,
                        "what your toolchain holds is not brought over to the build cache");
                }
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, Seen>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// When `from` and each folder in it last changed, and whether `to` is there: nothing where `from`
/// is no folder.
fn seen(from: &Path, to: &Path) -> Seen {
    let changed = |path: &Path| {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        metadata.is_dir().then(|| metadata.modified().ok())
    };
    let Some(at) = changed(from) else {
        return Vec::new();
    };
    let mut seen = vec![
        (from.to_owned(), at),
        // One that was emptied is filled again.
        (to.to_owned(), changed(to).map(|_| SystemTime::UNIX_EPOCH)),
    ];
    for entry in std::fs::read_dir(from).into_iter().flatten().flatten() {
        if let Some(at) = changed(&entry.path()) {
            seen.push((entry.path(), at));
        }
    }
    seen.sort();
    seen
}

/// Copy each regular file beneath `from` that `to`, a path beneath `cache`, does not hold, or holds
/// older: how many there were.
fn bring_folder(from: &Path, cache: &Path, to: &Path) -> io::Result<usize> {
    let mut into = open_directory(rustix::fs::CWD, cache)?;
    for part in to.components() {
        into = enter(into.as_fd(), Path::new(part.as_os_str()))?;
    }
    let mut files = 0;
    bring_entries(from, &into, 0, &mut files)?;
    Ok(files)
}

fn bring_entries(from: &Path, into: &OwnedFd, depth: usize, files: &mut usize) -> io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (name, kind) = (entry.file_name(), entry.file_type()?);
        let name = Path::new(&name);
        if kind.is_dir() && depth < DEEPEST {
            match enter(into.as_fd(), name) {
                Ok(beneath) => bring_entries(&entry.path(), &beneath, depth + 1, files)?,
                // Something a sandbox put in its way: that part stays as it is.
                Err(error) => tracing::debug!(at = %entry.path().display(), %error, "left"),
            }
        } else if kind.is_file() {
            if *files >= MOST_FILES {
                return Err(io::Error::other("it holds more files than are brought"));
            }
            match bring_file(&entry.path(), into.as_fd(), name) {
                Ok(brought) => *files += usize::from(brought),
                Err(error) if error.kind() == io::ErrorKind::StorageFull => return Err(error),
                Err(error) => tracing::debug!(at = %entry.path().display(), %error, "left"),
            }
        }
    }
    Ok(())
}

/// Copy the file at `from` to `name` in `into`, where that is not there or is older: whether it was.
fn bring_file(from: &Path, into: BorrowedFd<'_>, name: &Path) -> io::Result<bool> {
    let source = rustix::fs::open(
        from,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut source = std::fs::File::from(source);
    let metadata = source.metadata()?;
    if !metadata.is_file() {
        return Ok(false);
    }
    let changed = metadata.modified()?;
    if let Ok(there) = rustix::fs::statat(into, name, AtFlags::SYMLINK_NOFOLLOW) {
        let at = SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(u64::try_from(there.st_mtime).unwrap_or(0));
        // To the second, which is what every file system keeps.
        if at + std::time::Duration::from_secs(1) > changed {
            return Ok(false);
        }
    }
    let room = rustix::fs::fstatvfs(into)?;
    if room.f_bavail.saturating_mul(room.f_frsize) < LEFT_FREE.saturating_add(metadata.len()) {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "too little room is left on the cache's disk",
        ));
    }
    static NTH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nth = NTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let own = format!(".oath-brings-{}-{nth}", std::process::id());
    let written = rustix::fs::openat(
        into,
        own.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    let mut written = std::fs::File::from(written);
    // Shared with the source where the file system can, so it takes no room of its own.
    let put = io::copy(&mut source, &mut written)
        .and_then(|_| written.set_modified(changed))
        .and_then(|()| Ok(rustix::fs::renameat(into, own.as_str(), into, name)?));
    if put.is_err() {
        let _ = rustix::fs::unlinkat(into, own.as_str(), AtFlags::empty());
    }
    put.map(|()| true)
}

/// The directory `name` in `parent`, made where it is not there, and never one a link leads to.
fn enter(parent: BorrowedFd<'_>, name: &Path) -> io::Result<OwnedFd> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    open_directory(parent, name)
}

fn open_directory(parent: BorrowedFd<'_>, name: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    struct Lab {
        _dir: tempfile::TempDir,
        home: PathBuf,
        cache: PathBuf,
        brought: Brought,
    }

    impl Lab {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (home, cache) = (dir.path().join("home/.cargo"), dir.path().join("cache"));
            std::fs::create_dir_all(&home).unwrap();
            std::fs::create_dir_all(&cache).unwrap();
            let lab = Self {
                _dir: dir,
                home,
                cache,
                brought: Brought::default(),
            };
            lab.holds("registry/index/crates.io-1/.cache/cf/g-/cfg-if", "cfg-if 1");
            lab.holds("registry/cache/crates.io-1/cfg-if-1.0.0.crate", "the crate");
            lab.holds("credentials.toml", "a token");
            lab.holds("registry/src/crates.io-1/cfg-if-1.0.0/lib.rs", "unpacked");
            lab
        }

        fn holds(&self, path: &str, text: &str) {
            let at = self.home.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }

        fn bring(&self) {
            self.brought.bring(&self.home, &self.cache, |variable| {
                (variable == "CARGO_HOME").then(|| PathBuf::from("cargo"))
            });
        }

        fn has(&self, path: &str) -> Option<String> {
            std::fs::read_to_string(self.cache.join("cargo").join(path)).ok()
        }
    }

    const CRATE: &str = "registry/cache/crates.io-1/cfg-if-1.0.0.crate";
    const ENTRY: &str = "registry/index/crates.io-1/.cache/cf/g-/cfg-if";

    // What a tool fetched is brought, and nothing else of the folder: no credential, and nothing it
    // unpacks itself. What is new since is brought at the next launch, what is newer takes the place
    // of what is there, and what was emptied is filled again.
    #[test]
    fn what_a_tool_fetched_is_brought_over_and_kept_as_new_as_it_is_there() {
        let lab = Lab::new();
        lab.bring();
        assert_eq!(lab.has(CRATE).as_deref(), Some("the crate"));
        assert_eq!(lab.has(ENTRY).as_deref(), Some("cfg-if 1"));
        assert!(lab.has("credentials.toml").is_none());
        assert!(!lab.cache.join("cargo/registry/src").exists());

        // What the sandbox's own tool fetched later stays.
        let own = lab.cache.join("cargo").join(ENTRY);
        std::fs::write(&own, "cfg-if 1, 2").unwrap();
        lab.holds("registry/cache/crates.io-1/libc-0.2.0.crate", "another");
        lab.bring();
        assert!(
            lab.has("registry/cache/crates.io-1/libc-0.2.0.crate")
                .is_some()
        );
        assert_eq!(lab.has(ENTRY).as_deref(), Some("cfg-if 1, 2"));

        lab.holds(ENTRY, "cfg-if 1, 2, 3");
        let newer = SystemTime::now() + std::time::Duration::from_secs(60);
        let file = std::fs::File::open(lab.home.join(ENTRY)).unwrap();
        file.set_modified(newer).unwrap();
        lab.holds("registry/index/crates.io-1/config.json", "{}");
        lab.bring();
        assert_eq!(lab.has(ENTRY).as_deref(), Some("cfg-if 1, 2, 3"));

        std::fs::remove_dir_all(lab.cache.join("cargo")).unwrap();
        lab.bring();
        assert!(lab.has(CRATE).is_some());
        for entry in std::fs::read_dir(lab.cache.join("cargo/registry/cache/crates.io-1")).unwrap()
        {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().starts_with(".oath"), "{name:?}");
        }
    }

    // A sandbox may put anything in the cache. A link in the place of any folder on the way, or of a
    // file, leads the host nowhere: what it points at is neither written nor read, and the rest is
    // brought all the same where it can be.
    #[test]
    fn nothing_is_written_through_a_link_a_sandbox_planted() {
        for planted in [
            "cargo",
            "cargo/registry",
            "cargo/registry/cache",
            "cargo/registry/cache/crates.io-1",
        ] {
            let lab = Lab::new();
            let outside = lab.home.parent().unwrap().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let at = lab.cache.join(planted);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            symlink(&outside, &at).unwrap();
            lab.bring();
            let inside = std::fs::read_dir(&outside).unwrap().count();
            assert_eq!(inside, 0, "{planted}");
        }
        let lab = Lab::new();
        let outside = lab.home.parent().unwrap().join("theirs");
        std::fs::write(&outside, "theirs").unwrap();
        let at = lab.cache.join("cargo").join(CRATE);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(&outside, &at).unwrap();
        // As old as can be, so that what is there would be replaced.
        let old = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
        };
        rustix::fs::utimensat(rustix::fs::CWD, &at, &old, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        lab.bring();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "theirs");
        assert_eq!(lab.has(CRATE).as_deref(), Some("the crate"));

        // Nor is a link in the person's own folder followed, or anything but a file brought.
        let lab = Lab::new();
        symlink(
            "/etc/passwd",
            lab.home.join("registry/cache/crates.io-1/x.crate"),
        )
        .unwrap();
        let pipe = lab.home.join("registry/cache/crates.io-1/pipe");
        rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, Mode::from_raw_mode(0o600)).unwrap();
        lab.bring();
        assert!(lab.has("registry/cache/crates.io-1/x.crate").is_none());
        assert!(
            !lab.cache
                .join("cargo/registry/cache/crates.io-1/pipe")
                .exists()
        );
        assert!(lab.has(CRATE).is_some());
    }
}
