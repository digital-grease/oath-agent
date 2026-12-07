//! Where the runtime keeps its state on disk.
//!
//! The design places the database at `~/.local/share/<project>/state.db`, with
//! "exact platform paths follow OS conventions". The design puts Linux first
//! and requires platform-specific behaviour to stay behind a shared
//! abstraction, which is what this module is.

use std::path::{Path, PathBuf};

use crate::error::{StoreError, StoreResult};

/// The directory holding durable state: the database and the artifact store.
///
/// Resolution order:
///
/// * an explicit override, for tests and for running several instances,
///   made absolute against the current directory when relative;
/// * `XDG_DATA_HOME` on unix, `LOCALAPPDATA` on Windows;
/// * `$HOME/.local/share` on unix.
#[must_use]
pub fn data_dir(override_path: Option<PathBuf>) -> Option<PathBuf> {
    // A relative override names a directory under the folder the command
    // was started in, and is made absolute there, once: a host's own
    // directories are reserved by where they lie, and a relative path
    // reserves nothing (`oath_execution::reserved`), so a session's folder,
    // or an evaluation's toolchain folder, could otherwise be or hold it.
    if let Some(path) = override_path {
        return Some(std::path::absolute(&path).unwrap_or(path));
    }
    platform_data_root().map(|root| root.join(APP_DIR))
}

/// The directory name used under the platform data root.
///
/// Derived from the tool name settled.
const APP_DIR: &str = "oath";

/// The database file name.
pub const DATABASE_FILE: &str = "state.db";

/// The artifact store directory name.
pub const ARTIFACT_DIR: &str = "artifacts";

/// The restore store's directory name: undo's copy of each folder's
/// content, outside the artifact record model.
pub const RESTORE_DIR: &str = "restore";

/// The client socket file name.
pub const SOCKET_FILE: &str = "oath.sock";

/// The directory holding transient runtime state: the client socket.
///
/// "daemon socket lives in user runtime directory". That is a different
/// directory from [`data_dir`] on purpose. A socket is not durable state; it is
/// invalid the moment the process that bound it exits, and `XDG_RUNTIME_DIR` is
/// the directory the platform clears on logout for exactly that reason.
///
/// Resolution order:
///
/// * an explicit override, for tests and for running several instances;
/// * `XDG_RUNTIME_DIR` on unix;
/// * the data directory, which always exists where a runtime directory may not.
#[must_use]
pub fn runtime_dir(override_path: Option<PathBuf>, data_dir: &Path) -> PathBuf {
    if let Some(path) = override_path {
        return path;
    }
    #[cfg(unix)]
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join(APP_DIR);
    }
    data_dir.to_path_buf()
}

/// The client socket path within a runtime directory.
#[must_use]
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(SOCKET_FILE)
}

#[cfg(unix)]
fn platform_data_root() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local").join("share"))
}

#[cfg(windows)]
fn platform_data_root() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(unix, windows)))]
fn platform_data_root() -> Option<PathBuf> {
    None
}

/// The database path within a data directory.
#[must_use]
pub fn database_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DATABASE_FILE)
}

/// The artifact store root within a data directory.
#[must_use]
pub fn artifact_root(data_dir: &Path) -> PathBuf {
    data_dir.join(ARTIFACT_DIR)
}

/// The restore store's root within a data directory, beside the artifact
/// store's: moved, and backed up, with the database.
#[must_use]
pub fn restore_root(data_dir: &Path) -> PathBuf {
    data_dir.join(RESTORE_DIR)
}

/// The mode a root of the host's own directories has: its user's alone.
pub const ROOT_MODE: u32 = 0o700;

/// What [`secure_root`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSecured {
    /// It was not there, and was made, [`ROOT_MODE`].
    Made,
    /// It was there, this user's, and open to no one else.
    Private,
    /// It was this user's and open to others, its mode `mode`; it is now
    /// [`ROOT_MODE`].
    Tightened {
        /// Its mode as it was found, the permission bits alone.
        mode: u32,
    },
}

/// Make `dir`, a root of the host's data, state or runtime directories or
/// a store's own directory, this user's alone: made [`ROOT_MODE`] where it is
/// not there, its parents with the person's own umask; refused where it is a
/// link, not a directory, or another user's; and tightened to [`ROOT_MODE`]
/// where it is this user's and open to anyone else, which the caller says in
/// the host's log.
///
/// Everything below a root of that mode is unreachable by any other user
/// whatever its own mode, so nothing sets a umask: the person's own stays
/// theirs for the files the tools and sandboxed processes create in their
/// folders. The root is judged and changed through one descriptor opened
/// without following a link, so no link swapped in between is changed.
///
/// # Errors
///
/// Returns [`StoreError::UnsafeDirectory`] for a link, a file or another
/// user's directory, and [`StoreError::Io`] when it cannot be made, read
/// or tightened.
pub fn secure_root(dir: &Path) -> StoreResult<RootSecured> {
    use std::os::unix::fs::DirBuilderExt as _;
    let made = match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent.display(), e))?;
            }
            match std::fs::DirBuilder::new().mode(ROOT_MODE).create(dir) {
                Ok(()) => true,
                // Made by another at the same moment: judged as found.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(error) => return Err(StoreError::io(dir.display(), error)),
            }
        }
        Err(error) => return Err(StoreError::io(dir.display(), error)),
        Ok(_) => false,
    };
    let (handle, mode) = open_root(dir)?;
    if made {
        // Exactly the root's mode, whatever the person's umask took away.
        rustix::fs::fchmod(&handle, rustix::fs::Mode::from_raw_mode(ROOT_MODE))
            .map_err(|e| StoreError::io(dir.display(), e.into()))?;
        return Ok(RootSecured::Made);
    }
    if mode & 0o077 == 0 {
        return Ok(RootSecured::Private);
    }
    rustix::fs::fchmod(&handle, rustix::fs::Mode::from_raw_mode(ROOT_MODE))
        .map_err(|e| StoreError::io(dir.display(), e.into()))?;
    Ok(RootSecured::Tightened { mode })
}

/// `dir` made as [`secure_root`] makes a root that is not there, and
/// refused as it refuses one, but one there and open to others left as it
/// is: for the host lock, taken before the store that opens in the same
/// directory tightens it and says so ([`crate::Database::notices`]).
///
/// # Errors
///
/// As [`secure_root`].
pub fn make_root(dir: &Path) -> StoreResult<RootSecured> {
    match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => secure_root(dir),
        Err(error) => Err(StoreError::io(dir.display(), error)),
        Ok(_) => open_root(dir).map(|_| RootSecured::Private),
    }
}

/// `dir` as it is found, a root a reader that changes nothing must still
/// not go through: refused where it is a link, not a directory, or another
/// user's, and left as it is otherwise, open to others or not, which
/// `oath doctor` reports ([`root_exposure`]).
///
/// # Errors
///
/// As [`secure_root`], and [`StoreError::Io`] when it is not there.
pub fn check_root(dir: &Path) -> StoreResult<()> {
    open_root(dir).map(|_| ())
}

/// What is wrong with `dir`, a root of the host's directories, for
/// `oath doctor`'s `data_directory_exposed`: `None` when it is not there or is
/// this user's alone; otherwise why another user could reach what it holds, or
/// why a host refuses it. Changes nothing.
#[must_use]
pub fn root_exposure(dir: &Path) -> Option<String> {
    match open_root(dir) {
        Ok((_, mode)) if mode & 0o077 == 0 => None,
        Ok((_, mode)) => Some(format!(
            "it is open to other users, mode {mode:04o}; a host's start makes it {ROOT_MODE:04o}"
        )),
        Err(StoreError::UnsafeDirectory { reason, .. }) => {
            Some(format!("{reason}, which a host refuses to start in"))
        }
        Err(StoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => None,
        Err(other) => Some(format!("it cannot be read: {other}")),
    }
}

/// `dir` opened without following a link, judged this user's directory,
/// with its permission bits.
fn open_root(dir: &Path) -> StoreResult<(std::os::fd::OwnedFd, u32)> {
    use rustix::fs::{Mode, OFlags};
    let refused = |reason: &'static str| StoreError::UnsafeDirectory {
        path: dir.display().to_string(),
        reason,
    };
    let handle = match rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(handle) => handle,
        // A link is refused with `ELOOP`, or, with `O_DIRECTORY` beside
        // `O_NOFOLLOW`, `ENOTDIR`, which a file gives too: told apart by
        // what the name is.
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            let link = std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink());
            return Err(refused(if link {
                "it is a link"
            } else {
                "it is not a directory"
            }));
        }
        Err(error) => return Err(StoreError::io(dir.display(), error.into())),
    };
    let stat = rustix::fs::fstat(&handle).map_err(|e| StoreError::io(dir.display(), e.into()))?;
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(refused("it is another user's"));
    }
    Ok((handle, stat.st_mode & 0o7777))
}

/// The floor of free space on the filesystem holding the store, below which
/// the host refuses a new turn and ends a running one at its next iteration,
/// and `oath doctor` says `disk_space_low`.
///
/// **Provisional**: room for the ledger to record why work stopped, a
/// checkpoint and a process's end, on a laptop's disk. Bounding a
/// workspace's own growth is outside it.
pub const DISK_FLOOR_BYTES: u64 = 1 << 30;

/// The bytes an unprivileged writer may still use on the filesystem holding
/// `dir` (`statvfs`'s `f_bavail` blocks of `f_frsize`).
///
/// # Errors
///
/// Returns the failure to read it.
pub fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    let found = rustix::fs::statvfs(dir)?;
    Ok(found.f_bavail.saturating_mul(found.f_frsize))
}

/// The filesystems a store refuses to open on: those whose shared memory SQLite
/// documents as unsafe for its write-ahead log, a network's and a virtual
/// machine's shared folders, by the type the kernel's mount table names.
///
/// **Provisional**, the list: NFS, SMB in each of its names, 9p and
/// virtiofs, the filesystems. A filesystem not named is taken to be local.
pub const REFUSED_FILESYSTEMS: &[&str] = &[
    "nfs", "nfs4", "cifs", "smb", "smb3", "smbfs", "9p", "virtiofs",
];

/// What a store may do on a filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesystemVerdict {
    /// Local: it opens.
    Local,
    /// FUSE, named: it opens and warns, since an encrypted home is often
    /// FUSE and local, and a FUSE filesystem may as well be a network's.
    Fuse(String),
    /// Among [`REFUSED_FILESYSTEMS`], named: it is refused.
    Refused(String),
}

/// What a store may do on the filesystem whose type the mount table names
/// `kind`.
#[must_use]
pub fn judge_filesystem(kind: &str) -> FilesystemVerdict {
    let base = kind.split('.').next().unwrap_or(kind);
    if REFUSED_FILESYSTEMS.contains(&kind) || REFUSED_FILESYSTEMS.contains(&base) {
        FilesystemVerdict::Refused(kind.to_owned())
    } else if base == "fuse" || base == "fuseblk" {
        FilesystemVerdict::Fuse(kind.to_owned())
    } else {
        FilesystemVerdict::Local
    }
}

/// The type of the filesystem holding `dir`, as the kernel's mount table
/// names it (`/proc/self/mountinfo`, by the mount `statx` reports `dir` on,
/// so `virtiofs` is told from another FUSE filesystem); where that cannot
/// be read, the type `statfs` gives, by its magic number, for the
/// filesystems [`judge_filesystem`] tells apart.
///
/// # Errors
///
/// Returns the failure to read either.
pub fn filesystem_type(dir: &Path) -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    if let Some(kind) = mounted_type(dir) {
        return Ok(kind);
    }
    let found = rustix::fs::statfs(dir)?;
    #[allow(
        clippy::unnecessary_cast,
        reason = "f_type is a C word, signed on some targets"
    )]
    let magic = found.f_type as u64 & 0xffff_ffff;
    Ok(match magic {
        0x6969 => "nfs".to_owned(),
        0x517b => "smbfs".to_owned(),
        0xff53_4d42 => "cifs".to_owned(),
        0xfe53_4d42 => "smb3".to_owned(),
        0x0102_1997 => "9p".to_owned(),
        0x6573_5546 => "fuse".to_owned(),
        other => format!("0x{other:x}"),
    })
}

/// The type `/proc/self/mountinfo` names for the mount `dir` is on.
#[cfg(target_os = "linux")]
fn mounted_type(dir: &Path) -> Option<String> {
    let found = rustix::fs::statx(
        rustix::fs::CWD,
        dir,
        rustix::fs::AtFlags::empty(),
        rustix::fs::StatxFlags::MNT_ID,
    )
    .ok()?;
    if found.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() == 0 {
        return None;
    }
    let table = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mount_type_in(&table, found.stx_mnt_id)
}

/// The filesystem type of the mount `id` in a `mountinfo` table: the field
/// after the ` - ` separator of the line whose first field is `id`.
#[cfg(target_os = "linux")]
fn mount_type_in(table: &str, id: u64) -> Option<String> {
    table.lines().find_map(|line| {
        let (head, tail) = line.split_once(" - ")?;
        let first: u64 = head.split_whitespace().next()?.parse().ok()?;
        (first == id).then(|| tail.split_whitespace().next().map(str::to_owned))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The type is the field after the separator of the line whose first field
    // is the mount's identity, whatever its optional fields; a mount the table
    // does not hold has none.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mounts_type_is_read_from_its_own_line_of_the_table() {
        let table = "22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n\
                     36 22 0:32 / /srv/share rw shared:7 master:1 - nfs4 host:/x rw,vers=4.2\n\
                     40 22 0:40 / /home/me/vault rw - fuse.gocryptfs vault rw\n";
        assert_eq!(mount_type_in(table, 22).as_deref(), Some("proc"));
        assert_eq!(mount_type_in(table, 36).as_deref(), Some("nfs4"));
        assert_eq!(mount_type_in(table, 40).as_deref(), Some("fuse.gocryptfs"));
        assert_eq!(mount_type_in(table, 2), None);
        assert_eq!(mount_type_in("garbled\n", 2), None);
    }

    #[test]
    fn an_override_wins() {
        let explicit = PathBuf::from("/tmp/somewhere");
        assert_eq!(data_dir(Some(explicit.clone())), Some(explicit));
    }

    // A relative override is the directory under the folder the command was
    // started in, made absolute there, since a host reserves its own
    // directories by where they lie and a relative path reserves nothing.
    #[test]
    fn a_relative_override_is_made_absolute_where_the_command_started() {
        let here = std::env::current_dir().unwrap();
        assert_eq!(
            data_dir(Some(PathBuf::from("data"))),
            Some(here.join("data"))
        );
    }

    #[test]
    fn a_socket_is_not_durable_state() {
        // The socket must not land in the data directory when the platform has
        // somewhere better: a stale socket beside the database outlives the
        // process that bound it and confuses the next start.
        let data = PathBuf::from("/data/oath");
        let runtime = runtime_dir(Some(PathBuf::from("/run/user/1000/oath")), &data);
        assert_eq!(
            socket_path(&runtime),
            PathBuf::from("/run/user/1000/oath/oath.sock")
        );
        assert_ne!(runtime, data);
    }

    #[test]
    fn a_platform_without_a_runtime_directory_falls_back_to_the_data_directory() {
        let data = PathBuf::from("/data/oath");
        // Whatever the environment holds, the fallback is a usable directory
        // rather than nothing: a daemon with nowhere to put its socket cannot
        // start at all.
        let resolved = runtime_dir(None, &data);
        assert!(resolved.is_absolute() || resolved == data);
    }

    #[test]
    fn state_lives_beside_its_artifacts() {
        let dir = PathBuf::from("/data/oath");
        assert_eq!(database_path(&dir), PathBuf::from("/data/oath/state.db"));
        assert_eq!(artifact_root(&dir), PathBuf::from("/data/oath/artifacts"));
        assert_eq!(restore_root(&dir), PathBuf::from("/data/oath/restore"));
    }
}
