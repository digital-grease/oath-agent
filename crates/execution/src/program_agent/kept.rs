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

use super::known::{Conversations, KnownProgram};
use crate::sandbox::ExtensionMount;

/// The most a task's conversations may hold when they are taken up.
/// **Provisional**: a long one seen is a megabyte, and a picture in one a few
/// more.
pub const MAX_KEPT_BYTES: u64 = 512 * 1024 * 1024;

/// The most files and folders of a program's own naming one may hold.
/// **Provisional**: a program that keeps each message in a file of its own
/// writes thousands.
const MAX_KEPT_ENTRIES: usize = 20_000;

/// How deep they may go. **Provisional**: a year, a month and a day below a
/// project are four.
const MAX_KEPT_DEPTH: usize = 12;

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
    name.strip_suffix(ending).is_some_and(names_one)
}

/// Whether `identity` can name a file: a program's own word for its
/// conversation, read before it is made part of a path.
fn names_one(identity: &str) -> bool {
    !identity.is_empty()
        && identity
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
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
    /// Returns [`NotKept::Gone`] when a program that keeps them as `how` keeps
    /// no conversation `identity` there, and [`NotKept::TooLarge`] past the
    /// bound.
    pub fn ready(&self, how: &Conversations, identity: &str) -> Result<(), NotKept> {
        let Some(ending) = how.ending else {
            return self.ready_as_named_by_it();
        };
        if !names_one(identity) {
            return Err(NotKept::Gone);
        }
        let wanted = format!("{identity}{ending}");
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

    /// The same, for a program whose files this host does not know the names
    /// of: folders and plain files, none of them one a system would run, and
    /// at least one of them, since which holds a conversation only the program
    /// can say.
    fn ready_as_named_by_it(&self) -> Result<(), NotKept> {
        let own = rustix::process::getuid().as_raw();
        let (mut total, mut files, mut seen) = (0u64, 0usize, 0usize);
        let mut open = vec![(self.folder.clone(), 0usize)];
        while let Some((folder, depth)) = open.pop() {
            let entries = match std::fs::read_dir(&folder) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(NotKept::Gone),
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let path = entry?.path();
                seen += 1;
                if seen > MAX_KEPT_ENTRIES {
                    return Err(NotKept::TooLarge);
                }
                let meta = std::fs::symlink_metadata(&path)?;
                if meta.is_dir() && meta.uid() == own && depth < MAX_KEPT_DEPTH {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
                    open.push((path, depth + 1));
                } else if meta.is_file() && meta.uid() == own && meta.nlink() == 1 {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                    total = total.saturating_add(meta.len());
                    files += 1;
                } else if meta.is_dir() {
                    std::fs::remove_dir_all(&path)?;
                } else {
                    std::fs::remove_file(&path)?;
                }
            }
        }
        if files == 0 {
            return Err(NotKept::Gone);
        }
        if total > MAX_KEPT_BYTES {
            return Err(NotKept::TooLarge);
        }
        Ok(())
    }

    /// The mount that shows it to a run of a program that keeps them as `how`,
    /// writable.
    #[must_use]
    pub fn mount(&self, how: &Conversations) -> ExtensionMount {
        ExtensionMount::program_conversation(
            format!("{}/{}", crate::sandbox::HOME_TARGET, how.folder),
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

/// The most files taken of what a program made for its person.
/// **Provisional**: a plan, a report and a few pictures.
pub const MAX_MADE_FILES: usize = 32;

/// The most bytes of one of them. **Provisional**: a picture, not a video.
pub const MAX_MADE_BYTES: u64 = 16 * 1024 * 1024;

/// A folder a run's program puts the files it makes for its person in, bound
/// writable where it looks for it, new for each run and removed when it is let
/// go: what is worth keeping is read out of it, once the run has ended.
#[derive(Debug)]
pub struct MadeFolder(tempfile::TempDir);

impl MadeFolder {
    /// A new one below `within`, a folder of the host's own.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it being made.
    pub fn new(within: &Path) -> io::Result<Self> {
        tempfile::Builder::new()
            .prefix("made-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(within)
            .map(Self)
    }

    /// The mount that shows it to a run of `known`, writable.
    #[must_use]
    pub fn mount(&self, known: &KnownProgram) -> ExtensionMount {
        ExtensionMount::program_conversation(
            format!("{}/{}", crate::sandbox::HOME_TARGET, known.made.0),
            self.0.path(),
        )
    }

    /// The files the conversation `identity` left for its person, each by its
    /// path below its own folder, and how many were passed over: read as a
    /// stranger's are, plain files alone, through no link and within bounds.
    /// What `known` keeps there for itself is no part of them.
    #[must_use]
    pub fn take(&self, known: &KnownProgram, identity: &str) -> (Vec<(String, Vec<u8>)>, usize) {
        use crate::isolation::{Bounded, ProjectDirectory, list_project_dir, read_project_file};
        let mut out = Vec::new();
        let mut passed_over = 0;
        if known.conversation_file(identity).is_none() {
            return (out, passed_over);
        }
        let mut open = vec![(identity.to_owned(), 0)];
        while let Some((folder, depth)) = open.pop() {
            let Ok(ProjectDirectory::Entries(mut names)) = list_project_dir(self.0.path(), &folder)
            else {
                continue;
            };
            names.sort_unstable_by(|a, b| b.cmp(a));
            for name in names {
                let Some(name) = name.to_str().filter(|name| *name != known.made.1) else {
                    continue;
                };
                let path = format!("{folder}/{name}");
                match read_project_file(self.0.path(), &path, MAX_MADE_BYTES) {
                    Ok(Bounded::File {
                        content: Some(content),
                        ..
                    }) if out.len() < MAX_MADE_FILES => {
                        let below = path[identity.len() + 1..].to_owned();
                        if !content.is_empty() {
                            out.push((below, content));
                        }
                    }
                    Ok(Bounded::Other) if depth < 4 && open.len() < 64 => {
                        open.push((path, depth + 1));
                    }
                    Ok(Bounded::Absent) => {}
                    _ => passed_over += 1,
                }
            }
        }
        (out, passed_over)
    }
}

#[cfg(test)]
mod tests {
    use super::super::known::ANTIGRAVITY;
    use super::*;

    const ID: &str = "75b96c25-c5b9-41ab-b617-0fbd2b5814c9";

    fn antigravity() -> Conversations {
        Conversations {
            folder: ANTIGRAVITY.conversations.0.to_owned(),
            ending: Some(ANTIGRAVITY.conversations.1),
        }
    }

    // One whose files only the program knows the names of keeps folders and
    // plain files, and nothing that would run or lead elsewhere; and with none
    // left there is no conversation to go on in.
    #[test]
    fn what_a_program_names_itself_is_kept_as_plain_files_alone() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let (place, kept) = kept();
        let how = Conversations {
            folder: ".agent/sessions".into(),
            ending: None,
        };
        assert!(matches!(kept.ready(&how, "any"), Err(NotKept::Gone)));
        let at = |name: &str| place.path().join("task").join(name);
        std::fs::create_dir_all(at("2026/12")).unwrap();
        std::fs::write(at("2026/12/talk.jsonl"), "talk").unwrap();
        std::fs::write(at("run.sh"), "#!/bin/sh").unwrap();
        std::fs::set_permissions(at("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("/etc/passwd", at("2026/link")).unwrap();
        std::fs::hard_link(at("2026/12/talk.jsonl"), place.path().join("another")).unwrap();
        std::fs::write(at("index"), "talks").unwrap();
        kept.ready(&how, "any").unwrap();
        let mode = |name: &str| std::fs::metadata(at(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("run.sh"), mode("2026")), (0o600, 0o700));
        assert!(std::fs::symlink_metadata(at("2026/link")).is_err());
        assert!(
            !at("2026/12/talk.jsonl").exists(),
            "another name for a file elsewhere"
        );
        assert!(at("index").exists());
    }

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
        kept.ready(&antigravity(), ID).unwrap();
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
        assert!(matches!(kept.ready(&antigravity(), ID), Err(NotKept::Gone)));
        std::fs::write(place.path().join("task/410fa593.db"), "another").unwrap();
        assert!(matches!(kept.ready(&antigravity(), ID), Err(NotKept::Gone)));
        assert!(matches!(
            kept.ready(&antigravity(), "../410fa593"),
            Err(NotKept::Gone)
        ));
        kept.clone().remove().unwrap();
        assert!(matches!(kept.ready(&antigravity(), ID), Err(NotKept::Gone)));
        kept.remove().unwrap();
    }

    // What a program made for its person is read as a stranger's files are, and
    // what it keeps there for itself is left.
    #[test]
    fn what_a_program_made_is_read_through_no_link_and_nothing_of_its_own() {
        let place = tempfile::tempdir().unwrap();
        std::fs::write(place.path().join("theirs"), "a secret").unwrap();
        let made = MadeFolder::new(place.path()).unwrap();
        let own = made.0.path().join(ID);
        std::fs::create_dir_all(own.join(".system_generated/logs")).unwrap();
        std::fs::create_dir_all(own.join("media")).unwrap();
        std::fs::create_dir_all(made.0.path().join("another")).unwrap();
        for (file, content) in [
            (".system_generated/logs/transcript.jsonl", "{}"),
            ("plan.md", "First, the tests."),
            ("media/shot.png", "png"),
            ("empty.md", ""),
            ("../another/theirs.md", "another conversation's"),
        ] {
            std::fs::write(own.join(file), content).unwrap();
        }
        std::os::unix::fs::symlink(place.path().join("theirs"), own.join("notes.md")).unwrap();
        std::os::unix::fs::symlink(place.path(), own.join("folder")).unwrap();
        let (taken, _) = made.take(&ANTIGRAVITY, ID);
        let names: Vec<&str> = taken.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["plan.md", "media/shot.png"]);
        assert!(made.take(&ANTIGRAVITY, "../another").0.is_empty());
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
