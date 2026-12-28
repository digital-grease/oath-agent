//! Where a program's conversation is kept, so that its task can be taken up
//! again.
//!
//! A folder for each task and those that continue it, the person's alone, bound
//! writable at the one place the program keeps its conversations and nowhere
//! else. The program writes there as it works, so a host that stops part way
//! loses nothing of it.
//!
//! What was written there was written by a program that a model drove, so
//! before it is shown to another run it is held to what it should be: plain
//! files with the names of conversations, each the person's own, and all of
//! them within a bound. Anything else is removed, so nothing that would start,
//! instruct or configure anything is carried from one run to the next. Only the
//! conversation goes on, and only for its own task.

use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::known::KnownProgram;
use crate::sandbox::ExtensionMount;

/// The most a task's conversations may hold when they are taken up.
/// **Provisional**: a long one seen is a megabyte, and a picture in one a few
/// more.
pub const MAX_KEPT_BYTES: u64 = 512 * 1024 * 1024;

/// A task's folder of conversations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptConversation {
    folder: PathBuf,
}

/// Why a conversation cannot be taken up.
#[derive(Debug, thiserror::Error)]
pub enum NotKept {
    /// Its folder, or its file, is not there.
    #[error("the conversation is no longer kept")]
    Gone,
    /// It is past [`MAX_KEPT_BYTES`].
    #[error("the conversation is too large to take up")]
    TooLarge,
    /// The folder is not the person's alone.
    #[error("the folder the conversation is kept in is not its person's alone")]
    NotPrivate,
    /// It could not be read or written.
    #[error("the conversation could not be read: {0}")]
    Io(#[from] io::Error),
}

/// Whether `name` is a conversation's file, or one the database it is keeps
/// beside it.
fn conversations(name: &str, ending: &str) -> bool {
    let name = name
        .strip_suffix("-wal")
        .or_else(|| name.strip_suffix("-shm"))
        .or_else(|| name.strip_suffix("-journal"))
        .unwrap_or(name);
    name.strip_suffix(ending).is_some_and(|identity| {
        !identity.is_empty()
            && identity
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Whether the folder at `path` is this process's user's and nobody else's,
/// and no link.
fn private(path: &Path) -> io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok(meta.is_dir()
        && meta.uid() == rustix::process::getuid().as_raw()
        && meta.permissions().mode() & 0o077 == 0)
}

impl KeptConversation {
    /// The folder `folder`, made if it is not there.
    ///
    /// # Errors
    ///
    /// Returns [`NotKept::NotPrivate`] for one that is a link or another's, and
    /// [`NotKept::Io`] for one that cannot be made.
    pub fn at(folder: impl Into<PathBuf>) -> Result<Self, NotKept> {
        let folder = folder.into();
        match std::fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(&folder)
        {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        if !private(&folder)? {
            return Err(NotKept::NotPrivate);
        }
        Ok(Self { folder })
    }

    /// Hold what is there to what it should be, before another run is shown
    /// it: everything but conversations' own plain files is removed.
    ///
    /// # Errors
    ///
    /// Returns [`NotKept::Gone`] when `known` keeps no conversation
    /// `identity` there, and [`NotKept::TooLarge`] past the bound.
    pub fn ready(&self, known: &KnownProgram, identity: &str) -> Result<(), NotKept> {
        let (_, ending) = known.conversations;
        let wanted = known
            .conversation_file(identity)
            .and_then(|path| Some(path.rsplit_once('/')?.1.to_owned()))
            .ok_or(NotKept::Gone)?;
        let own = rustix::process::getuid().as_raw();
        let (mut total, mut found) = (0u64, false);
        let entries = match std::fs::read_dir(&self.folder) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(NotKept::Gone),
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            // Never through a link, and never one name for another's file.
            let meta = std::fs::symlink_metadata(entry.path())?;
            let name = entry.file_name();
            let plain = meta.is_file()
                && meta.uid() == own
                && meta.nlink() == 1
                && name.to_str().is_some_and(|n| conversations(n, ending));
            if !plain {
                if meta.is_dir() {
                    std::fs::remove_dir_all(entry.path())?;
                } else {
                    std::fs::remove_file(entry.path())?;
                }
                continue;
            }
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600))?;
            total = total.saturating_add(meta.len());
            found |= name.to_str() == Some(wanted.as_str());
        }
        if !found {
            return Err(NotKept::Gone);
        }
        if total > MAX_KEPT_BYTES {
            return Err(NotKept::TooLarge);
        }
        Ok(())
    }

    /// The mount that shows it to a run of `known`, writable.
    #[must_use]
    pub fn mount(&self, known: &KnownProgram) -> ExtensionMount {
        ExtensionMount::program_conversation(
            format!("{}/{}", crate::sandbox::HOME_TARGET, known.conversations.0),
            &self.folder,
        )
    }

    /// Remove it: its task and all that could continue it are over.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it. One already gone is removed.
    pub fn remove(self) -> io::Result<()> {
        match std::fs::remove_dir_all(&self.folder) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::known::ANTIGRAVITY;
    use super::*;

    const ID: &str = "75b96c25-c5b9-41ab-b617-0fbd2b5814c9";

    fn kept() -> (tempfile::TempDir, KeptConversation) {
        let place = tempfile::tempdir().unwrap();
        let kept = KeptConversation::at(place.path().join("task")).unwrap();
        (place, kept)
    }

    #[test]
    fn only_conversations_go_on_to_the_next_run() {
        use std::os::unix::fs::symlink;
        let (place, kept) = kept();
        let at = |name: &str| place.path().join("task").join(name);
        std::fs::write(at(&format!("{ID}.db")), "talk").unwrap();
        std::fs::write(at(&format!("{ID}.db-wal")), "more").unwrap();
        std::fs::write(at("410fa593.db"), "a helper's").unwrap();
        std::fs::write(at("hooks.json"), "{}").unwrap();
        std::fs::write(at("run.db.sh"), "#!/bin/sh").unwrap();
        std::fs::create_dir(at("plugins")).unwrap();
        std::fs::write(at("plugins/x"), "x").unwrap();
        std::fs::write(place.path().join("theirs"), "a secret").unwrap();
        symlink(place.path().join("theirs"), at("aaaa.db")).unwrap();
        std::fs::hard_link(place.path().join("theirs"), at("bbbb.db")).unwrap();
        kept.ready(&ANTIGRAVITY, ID).unwrap();
        let mut left: Vec<String> = std::fs::read_dir(place.path().join("task"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "410fa593.db".to_owned(),
                format!("{ID}.db"),
                format!("{ID}.db-wal")
            ]
        );
        assert_eq!(
            std::fs::read_to_string(place.path().join("theirs")).unwrap(),
            "a secret",
            "what a link names is never touched"
        );
    }

    #[test]
    fn a_conversation_not_there_is_gone_and_no_other_is_taken_for_it() {
        let (place, kept) = kept();
        assert!(matches!(kept.ready(&ANTIGRAVITY, ID), Err(NotKept::Gone)));
        std::fs::write(place.path().join("task/410fa593.db"), "another").unwrap();
        assert!(matches!(kept.ready(&ANTIGRAVITY, ID), Err(NotKept::Gone)));
        assert!(matches!(
            kept.ready(&ANTIGRAVITY, "../410fa593"),
            Err(NotKept::Gone)
        ));
        kept.clone().remove().unwrap();
        assert!(matches!(kept.ready(&ANTIGRAVITY, ID), Err(NotKept::Gone)));
        kept.remove().unwrap();
    }

    #[test]
    fn a_folder_that_is_a_link_or_open_to_others_keeps_nothing() {
        let place = tempfile::tempdir().unwrap();
        std::fs::create_dir(place.path().join("open")).unwrap();
        std::fs::set_permissions(
            place.path().join("open"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink(place.path(), place.path().join("link")).unwrap();
        for name in ["open", "link"] {
            assert!(
                matches!(
                    KeptConversation::at(place.path().join(name)),
                    Err(NotKept::NotPrivate)
                ),
                "{name}"
            );
        }
    }
}
