//! What a paused sandbox's processes hold of a path taken in the moment before it was covered
//! again: a cover over the path stops the next that asks, and not one that has it open already.
//!
//! What is held is seen through each thread's own files in `/proc`: a process whose first thread
//! has ended still runs, and a thread may have descriptors of its own. It is known by the path it
//! has inside, by which file it is, whatever that is called by now, and by whether it is the cover
//! itself.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, StatVfsMountFlags};

use super::Reached;
use super::reins::Reins;

/// What counts as holding a path past its cover.
pub(super) enum Past<'a> {
    /// Reaching it where it can be written. One that is open for reading alone is as good, since a
    /// process can open it again through its descriptor.
    ToWrite,
    /// Reaching anything there but one of `covers`, what covers are made of; or one of `files`,
    /// wherever it is now.
    ToRead {
        covers: &'a [Reached],
        files: &'a [Reached],
    },
}

/// What is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Held {
    /// Nothing of it.
    Nothing,
    /// This, in words.
    This(String),
    /// Perhaps something of it, which cannot be told: why, in words.
    Perhaps(String),
}

/// The device a file system is on, as the kernel's tables of mounts and of memory have it, which
/// on some file systems is another than its files say.
pub(super) type Device = (u32, u32);

/// A file that is held by a name it has no longer, while it still has another: opened by one made
/// for it and taken away again, it says nothing of what it is but which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Nameless {
    /// Open.
    File(Reached),
    /// In a process's memory: its file system's device, and its number there.
    Mapped(Device, u64),
}

/// What the kernel writes after a name that is there no longer.
const TAKEN_AWAY: &str = " (deleted)";

/// What the threads of a sandbox still reach of `paths`, each inside it, past their covers; into
/// `nameless`, what else they hold that may be of them, by no name it has.
///
/// # Errors
///
/// Why they cannot be listed.
pub(super) fn reached_past(
    reins: &Reins,
    paths: &[String],
    past: &Past<'_>,
    nameless: &mut BTreeSet<Nameless>,
) -> Result<Held, String> {
    let threads = reins
        .threads()
        .map_err(|e| format!("its processes cannot be listed: {e}"))?;
    let mut perhaps = Held::Nothing;
    for thread in threads {
        let at = PathBuf::from(format!("/proc/{thread}"));
        match held_by(&at, paths, past, nameless) {
            Ok(Held::Nothing) => {}
            Ok(this @ Held::This(_)) => return Ok(this),
            Ok(other) => perhaps = other,
            Err(_) if gone(&at) => {}
            // One that keeps what it holds to itself, as what holds keys for its person does.
            Err(_) => {
                perhaps = Held::Perhaps(
                    "a program in it lets nobody see what it has open, which may be it".to_owned(),
                );
            }
        }
    }
    Ok(perhaps)
}

/// Whether the thread at `thread` has ended, taken away or not, or is ending, after which it runs
/// nothing more of its own: it holds nothing it could use. One that cannot be asked has not.
pub(super) fn gone(thread: &Path) -> bool {
    /// What the kernel marks one with that is ending.
    const ENDING: u32 = 0x4;
    let stat = match std::fs::read(thread.join("stat")) {
        Ok(stat) => stat,
        Err(e) => {
            return e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error());
        }
    };
    // Past its name, which may hold anything: `state ppid pgrp session tty tpgid flags`.
    let Some(past) = stat.iter().rposition(|byte| *byte == b')') else {
        return false;
    };
    let rest = String::from_utf8_lossy(&stat[past + 1..]);
    let mut fields = rest.split_whitespace();
    let ended = fields
        .next()
        .is_some_and(|state| state.starts_with(['Z', 'X']));
    let flags = fields.nth(5).and_then(|flags| flags.parse::<u32>().ok());
    ended || flags.is_some_and(|flags| flags & ENDING != 0)
}

fn held_by(
    thread: &Path,
    paths: &[String],
    past: &Past<'_>,
    nameless: &mut BTreeSet<Nameless>,
) -> std::io::Result<Held> {
    for link in ["cwd", "root"] {
        if let Some(path) = through(&thread.join(link), paths, past, nameless)? {
            return Ok(Held::This(format!(
                "a program in it was working in `{path}`"
            )));
        }
    }
    let mut perhaps = Held::Nothing;
    for descriptor in std::fs::read_dir(thread.join("fd"))? {
        let descriptor = descriptor?;
        let at = descriptor.path();
        if let Some(path) = through(&at, paths, past, nameless)? {
            return Ok(Held::This(format!("a program in it had `{path}` open")));
        }
        let socket = std::fs::read_link(&at)?
            .to_string_lossy()
            .starts_with("socket:");
        if socket && in_flight(&thread.join("fdinfo").join(descriptor.file_name()))? {
            perhaps = Held::Perhaps(
                "a program in it was handing another an open file, which may be it".to_owned(),
            );
        }
    }
    Ok(
        mapped(thread, paths, past, nameless)?.map_or(perhaps, |path| {
            Held::This(format!("a program in it had `{path}` in its memory"))
        }),
    )
}

/// What `link`, a thread's own to what it holds, reaches of `paths` past its cover, by its name.
fn through(
    link: &Path,
    paths: &[String],
    past: &Past<'_>,
    nameless: &mut BTreeSet<Nameless>,
) -> std::io::Result<Option<String>> {
    let named = std::fs::read_link(link)?;
    let named = named.to_string_lossy();
    let at = at_one_of(&named, paths);
    let is_one = || match past {
        Past::ToWrite => Ok(false),
        // Asked of whatever it reaches, a pipe or a device too, none of which is one.
        Past::ToRead { files, .. } => {
            super::reached_through(link).map(|reached| files.contains(&reached))
        }
    };
    let known = at || is_one()?;
    if !known && !named.ends_with(TAKEN_AWAY) {
        return Ok(None);
    }
    let held = rustix::fs::open(link, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
    // One removed since holds nothing of what is there now.
    if rustix::fs::fstat(&held)?.st_nlink == 0 {
        return Ok(None);
    }
    let reached = match past {
        Past::ToWrite => !rustix::fs::fstatvfs(&held)?
            .f_flag
            .contains(StatVfsMountFlags::RDONLY),
        Past::ToRead { covers, .. } => !covers.contains(&super::reached(&held)?),
    };
    if reached && !known {
        nameless.insert(Nameless::File(super::reached(&held)?));
    }
    Ok((reached && known).then(|| super::told::place(&named)))
}

/// Whether `held` is one of `paths` or lies within one.
fn at_one_of(held: &str, paths: &[String]) -> bool {
    paths.iter().any(|path| {
        held.strip_prefix(path.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Whether descriptors are on their way through the socket `about` tells of.
fn in_flight(about: &Path) -> std::io::Result<bool> {
    Ok(std::fs::read_to_string(about)?
        .lines()
        .filter_map(|line| line.strip_prefix("scm_fds:"))
        .any(|count| count.trim() != "0"))
}

/// The file that a line of the kernel's table of a process's memory has by a name it has no longer:
/// one that it shares, or, where it is `any`, one that it only reads too.
fn nameless_in(line: &str, any: bool) -> Option<Nameless> {
    // `from-to flags offset device inode path`
    let mut fields = line.splitn(6, ' ');
    let shared = fields.nth(1)?.ends_with('s');
    let (major, minor) = fields.nth(1)?.split_once(':')?;
    let number = |hex: &str| u32::from_str_radix(hex, 16).ok();
    let device = (number(major)?, number(minor)?);
    let inode: u64 = fields.next()?.parse().ok()?;
    let named = fields.next()?.ends_with(TAKEN_AWAY);
    (named && inode != 0 && (shared || any)).then_some(Nameless::Mapped(device, inode))
}

/// The one of `paths` the thread's process has in its memory: so that it may write it there, or, to
/// be read, at all.
fn mapped(
    thread: &Path,
    paths: &[String],
    past: &Past<'_>,
    nameless: &mut BTreeSet<Nameless>,
) -> std::io::Result<Option<String>> {
    // `from-to flags offset device inode path`
    let of = |line: &str| -> Option<String> {
        let mut fields = line.splitn(6, ' ');
        let shared = fields.nth(1)?.ends_with('s');
        let inode: u64 = fields.nth(2)?.parse().ok()?;
        let path = fields.next()?.trim_start();
        // The device is another number here than where files are asked of, on some file systems.
        let is = |files: &[Reached]| files.iter().any(|(_, file)| *file == inode);
        let counts = match past {
            Past::ToWrite => shared && at_one_of(path, paths),
            Past::ToRead { covers, files } => {
                inode != 0 && (is(files) || at_one_of(path, paths) && !is(covers))
            }
        };
        counts.then(|| super::told::place(path))
    };
    let read = |name: &str| -> std::io::Result<String> {
        Ok(String::from_utf8_lossy(&std::fs::read(thread.join(name))?).into_owned())
    };
    let maps = read("maps")?;
    nameless.extend(
        maps.lines()
            .filter_map(|line| nameless_in(line, matches!(past, Past::ToRead { .. }))),
    );
    let Some(first) = maps.lines().find_map(of) else {
        return Ok(None);
    };
    if matches!(past, Past::ToRead { .. }) {
        return Ok(Some(first));
    }
    // Which of them may be written, whatever it is now, is said in the longer table alone.
    let mut held: Option<String> = None;
    for line in read("smaps")?.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some(path) = held.take()
                && flags.split(' ').any(|flag| flag == "mw")
            {
                return Ok(Some(path));
            }
        } else if line
            .split(' ')
            .nth(1)
            .is_some_and(|flags| flags.len() == 4 && flags.ends_with(['s', 'p']))
        {
            held = of(line);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_in_memory_by_a_name_that_is_gone_is_known_by_its_number() {
        let line = |flags: &str, rest: &str| {
            nameless_in(&format!("7f0-7f1 {flags} 00000000 {rest}"), false)
        };
        let gone = "fe:0a 4242                       /workspace/a b (deleted)";
        assert_eq!(
            line("rw-s", gone),
            Some(Nameless::Mapped((0xfe, 0x0a), 4242))
        );
        assert_eq!(line("r--p", gone), None);
        assert_eq!(
            nameless_in(&format!("7f0-7f1 r--p 00000000 {gone}"), true),
            Some(Nameless::Mapped((0xfe, 0x0a), 4242))
        );
        assert_eq!(line("rw-s", "fe:0a 4242 /workspace/a b"), None);
        assert_eq!(line("rw-s", "00:00 0 "), None);
        assert_eq!(line("rw-s", "00:00 0"), None);
    }

    // One whose name is no text, or holds what a table's reader looks for, is no less there; one
    // that cannot be asked is not taken for gone.
    #[test]
    fn a_thread_is_gone_only_where_it_is_known_to_be() {
        let dir = tempfile::tempdir().unwrap();
        for (stat, is_gone) in [
            (&b"7 (sh) S 1 7 7 0 -1 4194560 1 2"[..], false),
            (b"7 (\xff\xfe) S 1 7 7 0 -1 4194560 1 2", false),
            (b"7 (x) Z 1) S 1 7 7 0 -1 4194560 1 2", false),
            (b"7 (sh) Z 1 7 7 0 -1 4194564 1 2", true),
            (b"7 (sh) R 1 7 7 0 -1 4194564 1 2", true),
            (b"", false),
        ] {
            std::fs::write(dir.path().join("stat"), stat).unwrap();
            assert_eq!(gone(dir.path()), is_gone, "{}", stat.escape_ascii());
        }
        std::fs::remove_file(dir.path().join("stat")).unwrap();
        assert!(gone(dir.path()));
        std::fs::create_dir(dir.path().join("stat")).unwrap();
        assert!(!gone(dir.path()));
        assert!(!gone(Path::new("/proc/self")));
    }
}
