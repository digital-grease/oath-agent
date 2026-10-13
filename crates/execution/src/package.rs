//! An extension's package, read through directory handles.
//!
//! A skill's directory, or an executable skill's package, is read whole to
//! digest it and to parse what it declares. Every directory in it is opened
//! with `O_NOFOLLOW` from the handle of the one holding it, and every file is
//! read from its directory's handle, so a link anywhere in the package is
//! refused, never followed: a package's paths stay within its root by
//! construction, not by a check of a path string that could change between
//! the check and the read. Anything that is neither a directory nor a
//! regular file refuses the package too.
//!
//! The root is opened by its path, as a workspace's is: where it is was
//! decided by the directory it was found in. Whether that path may be
//! reached through a link is the caller's to decide; a project's must not.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

/// How a directory in a package is opened: as a directory, never through a
/// link.
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// What a read of a package may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageLimits {
    /// The most files.
    pub max_files: usize,
    /// The most bytes, all files together.
    pub max_bytes: u64,
    /// The deepest directory, the root at depth 0.
    pub max_depth: usize,
}

impl Default for PackageLimits {
    /// **Provisional.** A skill is a page of instructions and a few files
    /// beside it; an executable skill adds its sources and schemas. A
    /// thousand files and 16 MiB is far beyond either, and stops a package
    /// from making a host read without end.
    fn default() -> Self {
        Self {
            max_files: 1024,
            max_bytes: 16 * 1024 * 1024,
            max_depth: 16,
        }
    }
}

/// One regular file of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFile {
    /// Its content.
    pub bytes: Vec<u8>,
    /// Its permission bits.
    pub mode: u32,
}

/// A package's regular files, keyed by their path relative to its root,
/// `/`-separated, in byte order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Package {
    /// The files.
    pub files: BTreeMap<String, PackageFile>,
}

impl Package {
    /// The file at `relative`, if the package has one.
    #[must_use]
    pub fn get(&self, relative: &str) -> Option<&PackageFile> {
        self.files.get(relative)
    }

    /// Every byte of every file, together.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files
            .values()
            .map(|file| u64::try_from(file.bytes.len()).unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add)
    }
}

/// Why a package could not be read.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    /// A link, a device, a socket or a pipe stands in the package.
    #[error("{0} is not a regular file or a directory; a package holds only those")]
    NotPlain(String),
    /// A name that is not UTF-8, or that holds a separator.
    #[error("a name in {0} is not a plain UTF-8 name")]
    BadName(String),
    /// The package is larger than its limits allow.
    #[error("the package exceeds its bound of {0}")]
    TooLarge(&'static str),
    /// The filesystem failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Read the package at `dir` whole, refusing a link or anything else that
/// is not a regular file or a directory anywhere inside it.
///
/// # Errors
///
/// Returns [`PackageError`] for a package that holds something other than
/// directories and regular files, exceeds `limits`, or cannot be read.
pub fn read_package(dir: &Path, limits: PackageLimits) -> Result<Package, PackageError> {
    read_from(dir, OFlags::empty(), limits)
}

/// As [`read_package`], and the package's own directory must not be a link
/// either: a project's package, whose every directory is a repository's.
///
/// # Errors
///
/// As [`read_package`], and [`PackageError::NotPlain`] for a root that is a
/// link.
pub fn read_package_no_link(dir: &Path, limits: PackageLimits) -> Result<Package, PackageError> {
    read_from(dir, OFlags::NOFOLLOW, limits)
}

fn read_from(dir: &Path, extra: OFlags, limits: PackageLimits) -> Result<Package, PackageError> {
    let root = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | extra,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            PackageError::NotPlain("the package's root".to_owned())
        }
        other => PackageError::Io(other.into()),
    })?;
    let mut package = Package::default();
    let mut bytes = 0_u64;
    walk(&root, "", 0, limits, &mut package, &mut bytes)?;
    Ok(package)
}

fn walk(
    dir: &OwnedFd,
    prefix: &str,
    depth: usize,
    limits: PackageLimits,
    package: &mut Package,
    bytes: &mut u64,
) -> Result<(), PackageError> {
    if depth > limits.max_depth {
        return Err(PackageError::TooLarge("depth"));
    }
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let Ok(name) = std::str::from_utf8(raw) else {
            return Err(PackageError::BadName(display(prefix)));
        };
        if name.contains('/') || name.contains('\\') {
            return Err(PackageError::BadName(display(prefix)));
        }
        names.push(name.to_owned());
    }
    names.sort();
    for name in names {
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let stat = rustix::fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(std::io::Error::from)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let inner = rustix::fs::openat(dir, name.as_str(), DIRECTORY, Mode::empty())
                    .map_err(|errno| match errno {
                        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
                            PackageError::NotPlain(relative.clone())
                        }
                        other => PackageError::Io(other.into()),
                    })?;
                walk(&inner, &relative, depth + 1, limits, package, bytes)?;
            }
            FileType::RegularFile => {
                if package.files.len() >= limits.max_files {
                    return Err(PackageError::TooLarge("files"));
                }
                let file = rustix::fs::openat(
                    dir,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|errno| match errno {
                    rustix::io::Errno::LOOP => PackageError::NotPlain(relative.clone()),
                    other => PackageError::Io(other.into()),
                })?;
                // Looked at again through the handle: what was a file when
                // it was listed may have been swapped since.
                let opened = rustix::fs::fstat(&file).map_err(std::io::Error::from)?;
                if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile {
                    return Err(PackageError::NotPlain(relative));
                }
                let room = limits.max_bytes.saturating_sub(*bytes);
                let mut content = Vec::new();
                std::fs::File::from(file)
                    .take(room.saturating_add(1))
                    .read_to_end(&mut content)?;
                let read = u64::try_from(content.len()).unwrap_or(u64::MAX);
                if read > room {
                    return Err(PackageError::TooLarge("bytes"));
                }
                *bytes += read;
                package.files.insert(
                    relative,
                    PackageFile {
                        bytes: content,
                        mode: opened.st_mode & 0o7777,
                    },
                );
            }
            _ => return Err(PackageError::NotPlain(relative)),
        }
    }
    Ok(())
}

/// A directory named in an error: the package's own relative path, never a
/// host path.
fn display(prefix: &str) -> String {
    if prefix.is_empty() {
        "the package's root".to_owned()
    } else {
        prefix.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, relative: &str, content: &str) {
        let path = dir.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    // A package's files are read whole, by relative path, in order, and nothing
    // outside its root is reached.
    #[test]
    fn a_package_is_read_whole_and_in_order() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "SKILL.md", "body");
        write(dir.path(), "references/b.md", "b");
        write(dir.path(), "references/a.md", "a");
        let package = read_package(dir.path(), PackageLimits::default()).unwrap();
        let paths: Vec<&str> = package.files.keys().map(String::as_str).collect();
        assert_eq!(paths, ["SKILL.md", "references/a.md", "references/b.md"]);
        assert_eq!(package.get("references/a.md").unwrap().bytes, b"a");
        assert_eq!(package.total_bytes(), 6);
    }

    // A link anywhere in a package refuses it, to a file or to a directory, so
    // nothing outside the package is ever read through one.
    #[test]
    fn a_link_anywhere_in_a_package_refuses_it() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret", "s");
        for (link, target) in [
            ("references/key", outside.path().join("secret")),
            ("references", outside.path().to_path_buf()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "SKILL.md", "body");
            if link.contains('/') {
                std::fs::create_dir_all(dir.path().join("references")).unwrap();
            }
            std::os::unix::fs::symlink(&target, dir.path().join(link)).unwrap();
            let refused = read_package(dir.path(), PackageLimits::default());
            assert!(
                matches!(refused, Err(PackageError::NotPlain(ref p)) if p == link),
                "{link}: {refused:?}"
            );
        }
    }

    // A package is bounded in files, bytes and depth.
    #[test]
    fn a_package_past_its_bounds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a", "12345");
        write(dir.path(), "b", "67890");
        let tight = |files, bytes, depth| PackageLimits {
            max_files: files,
            max_bytes: bytes,
            max_depth: depth,
        };
        assert!(matches!(
            read_package(dir.path(), tight(1, 100, 4)),
            Err(PackageError::TooLarge("files"))
        ));
        assert!(matches!(
            read_package(dir.path(), tight(10, 9, 4)),
            Err(PackageError::TooLarge("bytes"))
        ));
        assert!(read_package(dir.path(), tight(10, 10, 4)).is_ok());
        write(dir.path(), "x/y/z", "1");
        assert!(matches!(
            read_package(dir.path(), tight(10, 100, 1)),
            Err(PackageError::TooLarge("depth"))
        ));
    }

    // A project's package may not be reached through a link at its root.
    #[test]
    fn a_link_at_a_projects_package_root_is_refused() {
        let real = tempfile::tempdir().unwrap();
        write(real.path(), "SKILL.md", "body");
        let holder = tempfile::tempdir().unwrap();
        let link = holder.path().join("skill");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        assert!(read_package(&link, PackageLimits::default()).is_ok());
        assert!(matches!(
            read_package_no_link(&link, PackageLimits::default()),
            Err(PackageError::NotPlain(_))
        ));
        assert!(read_package_no_link(real.path(), PackageLimits::default()).is_ok());
    }

    // A pipe is not a file a package may hold; reading one could block.
    #[test]
    fn a_fifo_in_a_package_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "SKILL.md", "body");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            dir.path().join("pipe"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(matches!(
            read_package(dir.path(), PackageLimits::default()),
            Err(PackageError::NotPlain(ref p)) if p == "pipe"
        ));
    }
}
