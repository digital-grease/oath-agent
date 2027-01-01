//! Putting one text in the place of another in a file that its owner may be saving too.
//!
//! What a file says is read, a change of it worked out, and the change written: between the
//! first and the last its owner may have saved it, and a write over that loses what they wrote.
//! [`swap_in`] exchanges the two files with one step, reads what came out, and where that is not
//! what the change was made from puts it back. A link is followed and what it leads to
//! written, so that a file kept elsewhere stays where it is kept.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use rustix::fs::{CWD, RenameFlags, renameat_with};

/// What came of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Swapped {
    /// The file says the new text.
    Done,
    /// It said something else than it was thought to, and is as it was.
    ChangedMeanwhile,
}

/// Have the file at `path` say `text` where it says `was`, or, with `was` none, where there is none:
/// its mode kept, a new one its owner's alone. With `text` none, have there be none.
///
/// # Errors
///
/// The system's, that it could not be: the file is then as it was.
pub fn swap_in(path: &Path, was: Option<&str>, text: Option<&str>) -> std::io::Result<Swapped> {
    let target = match std::fs::canonicalize(path) {
        Ok(target) => target,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => path.to_owned(),
        Err(e) => return Err(e),
    };
    let dir = target
        .parent()
        .ok_or_else(|| std::io::Error::other("it has no folder"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let beside = dir.join(format!(".{name}.{}.partial", std::process::id()));
    let _ = std::fs::remove_file(&beside);
    let done = (|| {
        let mode = match std::fs::metadata(&target) {
            Ok(there) => there.permissions().mode() & 0o777,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0o600,
            Err(e) => return Err(e),
        };
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&beside)?;
        file.write_all(text.unwrap_or_default().as_bytes())?;
        file.sync_all()?;
        let Some(was) = was else {
            return Ok(
                match renameat_with(CWD, &beside, CWD, &target, RenameFlags::NOREPLACE) {
                    Ok(()) => Swapped::Done,
                    Err(rustix::io::Errno::EXIST) => Swapped::ChangedMeanwhile,
                    Err(errno) => return Err(errno.into()),
                },
            );
        };
        let swap = || renameat_with(CWD, &beside, CWD, &target, RenameFlags::EXCHANGE);
        match swap() {
            Ok(()) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(Swapped::ChangedMeanwhile),
            Err(errno) => return Err(errno.into()),
        }
        let came_out = std::fs::read(&beside)?;
        if came_out != was.as_bytes() {
            swap()?;
            return Ok(Swapped::ChangedMeanwhile);
        }
        if text.is_none() {
            // The empty one stands where it was, and goes only if it is still that.
            if std::fs::read(&target)?.is_empty() {
                std::fs::remove_file(&target)?;
            }
        }
        Ok(Swapped::Done)
    })();
    let _ = std::fs::remove_file(&beside);
    if done.is_ok() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_swapped_in_and_a_save_made_meanwhile_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("dotfiles/c.toml");
        std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
        let path = dir.path().join("c.toml");
        std::os::unix::fs::symlink(&kept, &path).unwrap();
        let says = || std::fs::read_to_string(&kept).ok();
        let mode = || std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777;

        std::fs::write(&kept, "a").unwrap();
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(swap_in(&path, Some("a"), Some("b")).unwrap(), Swapped::Done);
        assert_eq!((says().as_deref(), mode()), (Some("b"), 0o640));
        assert!(path.is_symlink());

        // Saved by its owner since it was read.
        std::fs::write(&kept, "theirs").unwrap();
        assert_eq!(
            swap_in(&path, Some("b"), Some("c")).unwrap(),
            Swapped::ChangedMeanwhile
        );
        assert_eq!(says().as_deref(), Some("theirs"));
        assert_eq!(
            swap_in(&path, None, Some("c")).unwrap(),
            Swapped::ChangedMeanwhile
        );
        assert_eq!(
            swap_in(&path, Some("b"), None).unwrap(),
            Swapped::ChangedMeanwhile
        );
        assert_eq!(says().as_deref(), Some("theirs"));

        assert_eq!(swap_in(&path, Some("theirs"), None).unwrap(), Swapped::Done);
        assert_eq!(says(), None);
        // One that is not there, for one that was thought to be, and for one that was not.
        assert_eq!(
            swap_in(&kept, Some("theirs"), Some("d")).unwrap(),
            Swapped::ChangedMeanwhile
        );
        assert_eq!(swap_in(&kept, None, Some("d")).unwrap(), Swapped::Done);
        assert_eq!((says().as_deref(), mode()), (Some("d"), 0o600));
        assert_eq!(
            std::fs::read_dir(kept.parent().unwrap()).unwrap().count(),
            1,
            "nothing is left beside it"
        );
    }
}
