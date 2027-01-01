//! What is put, made and taken away in folders, heard by one listener for the whole host.
//!
//! A system bounds how many listeners each of its users may have, commonly at 128, which every
//! program of theirs shares, so a host has one however many sandboxes it watches. A thread of its
//! own reads it and hands each sandbox's watch the names it asked for, dropping every other at once:
//! a build may make a hundred thousand of them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::event::EventfdFlags;
use rustix::fs::inotify::{self, ReadFlags, WatchFlags};

/// How many names wait at most for one sandbox's watch to look at them. **Provisional.**
const MOST_HEARD: usize = 10_000;

/// One name that something happened to, in a folder by what the kernel calls its watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Heard {
    /// This name, in this folder: whether something came there, and whether that is a folder.
    Name {
        folder: i32,
        name: OsString,
        came: bool,
        is_folder: bool,
    },
    /// More happened than the kernel kept: anything may have.
    Everything,
    /// More came, where only what comes is asked for, than is worth keeping.
    Much,
    /// Nothing more will be heard: the kernel answers the host no longer.
    Nothing,
}

/// The host's listener.
static HOST: Mutex<Option<Arc<Host>>> = Mutex::new(None);

struct Host {
    listener: OwnedFd,
    asked: Mutex<Asked>,
}

#[derive(Default)]
struct Asked {
    next: u64,
    ears: HashMap<u64, Arc<Ear>>,
    /// What of each folder is asked for, and by whom.
    folders: HashMap<i32, BTreeMap<u64, Wanted>>,
}

/// What one sandbox's watch asked for of one folder.
#[derive(Default)]
struct Wanted {
    /// These names, whatever happens to them.
    names: BTreeSet<OsString>,
    /// And any that comes and is worth asking of, and every folder that does.
    any: Option<Worth>,
    /// Whether what is heard of it is kept apart from what a sandbox can make any number of.
    apart: bool,
}

/// Whether a name that came is worth asking of.
pub(super) type Worth = Arc<dyn Fn(&OsStr) -> bool + Send + Sync>;

/// One sandbox's watch, as the host's listener reaches it.
struct Ear {
    /// Readable once something was heard.
    rung: OwnedFd,
    /// What concerns a cover or lies where the sandbox cannot write, and what else came.
    heard: Mutex<[Vec<Heard>; 2]>,
}

/// The names one sandbox's watch asked for, until it is dropped.
pub(super) struct Listening {
    host: Arc<Host>,
    me: u64,
    ear: Arc<Ear>,
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a refusal of the kernel's means here, where it is one of its two bounds.
fn bounded(errno: rustix::io::Errno) -> std::io::Error {
    let bound = match errno {
        rustix::io::Errno::MFILE => "fs.inotify.max_user_instances",
        rustix::io::Errno::NOSPC => "fs.inotify.max_user_watches",
        _ => return errno.into(),
    };
    std::io::Error::new(
        std::io::Error::from(errno).kind(),
        format!("this system lets no more folders be watched ({bound} is reached)"),
    )
}

impl Host {
    /// The host's, begun at the first call, and at the next where one failed.
    fn listening() -> std::io::Result<Arc<Self>> {
        let mut host = lock(&HOST);
        if let Some(host) = &*host {
            return Ok(Arc::clone(host));
        }
        let new = Arc::new(Self {
            listener: inotify::init(inotify::CreateFlags::CLOEXEC).map_err(bounded)?,
            asked: Mutex::new(Asked::default()),
        });
        let reading = Arc::clone(&new);
        std::thread::Builder::new()
            .name("oath-covers-names".to_owned())
            .spawn(move || reading.read())?;
        *host = Some(Arc::clone(&new));
        Ok(new)
    }

    /// Read what the kernel says for as long as the host runs.
    fn read(&self) {
        let mut buffer = [std::mem::MaybeUninit::uninit(); 16 * 1024];
        let mut events = inotify::Reader::new(&self.listener, &mut buffer);
        loop {
            let event = match events.next() {
                Ok(event) => event,
                Err(rustix::io::Errno::INTR) => continue,
                Err(errno) => {
                    let error = std::io::Error::from(errno);
                    tracing::error!(%error, "the folders shown to sandboxes are no longer watched");
                    // The next to ask begins another listener.
                    *lock(&HOST) = None;
                    for ear in lock(&self.asked).ears.values() {
                        ear.hear(Heard::Nothing, true);
                    }
                    return;
                }
            };
            let asked = &mut *lock(&self.asked);
            if event.events().contains(ReadFlags::QUEUE_OVERFLOW) {
                for ear in asked.ears.values() {
                    ear.hear(Heard::Everything, true);
                }
                continue;
            }
            // Its folder is gone, and its number with it.
            if event.events().contains(ReadFlags::IGNORED) {
                asked.folders.remove(&event.wd());
                continue;
            }
            let Some(name) = event.file_name() else {
                continue;
            };
            let name = OsStr::from_bytes(name.to_bytes());
            let events = event.events();
            let came =
                events.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO | ReadFlags::MODIFY);
            let is_folder = came && events.contains(ReadFlags::ISDIR);
            for (who, wanted) in asked.folders.get(&event.wd()).into_iter().flatten() {
                let any = |worth: &Worth| came && (is_folder || worth(name));
                let asked_for = wanted.names.contains(name);
                if (asked_for || wanted.any.as_ref().is_some_and(any))
                    && let Some(ear) = asked.ears.get(who)
                {
                    let heard = Heard::Name {
                        folder: event.wd(),
                        name: name.to_owned(),
                        came,
                        is_folder,
                    };
                    ear.hear(heard, asked_for || wanted.apart);
                }
            }
        }
    }
}

impl Ear {
    fn hear(&self, one: Heard, apart: bool) {
        let mut heard = lock(&self.heard);
        let heard = &mut heard[usize::from(!apart)];
        // What happens to one name again and again is one thing to look at.
        if heard.last() != Some(&one) {
            heard.push(one);
        }
        // And past some number it is only known that much did.
        if heard.len() > MOST_HEARD && !heard.contains(&Heard::Nothing) {
            *heard = vec![if apart {
                Heard::Everything
            } else {
                Heard::Much
            }];
        }
        let _ = rustix::io::write(&self.rung, &1u64.to_ne_bytes());
    }
}

impl Listening {
    /// Nothing asked for yet.
    pub(super) fn new() -> std::io::Result<Self> {
        let host = Host::listening()?;
        let ear = Arc::new(Ear {
            rung: rustix::event::eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?,
            heard: Mutex::new([Vec::new(), Vec::new()]),
        });
        let me = {
            let asked = &mut *lock(&host.asked);
            asked.next += 1;
            asked.ears.insert(asked.next, Arc::clone(&ear));
            asked.next
        };
        Ok(Self { host, me, ear })
    }

    /// Hear of `names` in `folder` too, and, where `any` says what is worth it, of what comes in it,
    /// and, where `written`, of what is written there in place: what the kernel calls the folder's
    /// watch.
    pub(super) fn also(
        &self,
        folder: impl AsFd,
        names: impl IntoIterator<Item = OsString>,
        any: Option<Worth>,
        written: bool,
    ) -> std::io::Result<i32> {
        // Through the descriptor, which names this folder whatever it is called by then.
        let through = format!("/proc/self/fd/{}", folder.as_fd().as_raw_fd());
        // Held meanwhile, so that nothing said of it is dropped before it is known whose it is.
        let asked = &mut *lock(&self.host.asked);
        let watch = inotify::add_watch(
            &self.host.listener,
            through.as_str(),
            WatchFlags::CREATE
                | WatchFlags::MOVED_TO
                | WatchFlags::MOVED_FROM
                | WatchFlags::DELETE
                | WatchFlags::ONLYDIR
                // Another sandbox may have asked for more of it.
                | WatchFlags::MASK_ADD
                | if written {
                    WatchFlags::MODIFY
                } else {
                    WatchFlags::empty()
                },
        )
        .map_err(bounded)?;
        let wanted = asked.folders.entry(watch).or_default();
        let wanted = wanted.entry(self.me).or_default();
        wanted.names.extend(names);
        if any.is_some() {
            wanted.any = any;
        }
        wanted.apart |= written;
        Ok(watch)
    }

    /// What was heard since this was last asked.
    pub(super) fn heard(&self) -> Vec<Heard> {
        let mut heard = lock(&self.ear.heard);
        let _ = rustix::io::read(&self.ear.rung, &mut [0u8; 8]);
        let [mut first, mut then] = std::mem::take(&mut *heard);
        first.append(&mut then);
        first
    }

    /// Hear no more of what comes in `folders`, but of the names asked for in them.
    pub(super) fn no_longer(&self, folders: impl IntoIterator<Item = i32>) {
        let asked = &mut *lock(&self.host.asked);
        for watch in folders {
            let Some(by) = asked.folders.get_mut(&watch) else {
                continue;
            };
            if let Some(wanted) = by.get_mut(&self.me) {
                wanted.any = None;
                if wanted.names.is_empty() {
                    by.remove(&self.me);
                }
            }
            if by.is_empty() {
                let _ = inotify::remove_watch(&self.host.listener, watch);
                asked.folders.remove(&watch);
            }
        }
    }
}

impl AsFd for Listening {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.ear.rung.as_fd()
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        let asked = &mut *lock(&self.host.asked);
        asked.ears.remove(&self.me);
        asked.folders.retain(|watch, by| {
            by.remove(&self.me);
            if by.is_empty() {
                let _ = inotify::remove_watch(&self.host.listener, *watch);
            }
            !by.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// `name` that came in `folder`.
    fn named(folder: i32, name: &str, is_folder: bool) -> Heard {
        Heard::Name {
            folder,
            name: name.into(),
            came: true,
            is_folder,
        }
    }

    fn waited(listening: &Listening) -> Vec<Heard> {
        let wait = rustix::time::Timespec::try_from(Duration::from_secs(20)).unwrap();
        let mut on = [rustix::event::PollFd::new(
            listening,
            rustix::event::PollFlags::IN,
        )];
        assert_eq!(rustix::event::poll(&mut on, Some(&wait)), Ok(1));
        listening.heard()
    }

    // Two sandboxes shown one folder each hear what they asked for and nothing else, and one that is
    // gone takes nothing from the other.
    #[test]
    fn each_hears_the_names_it_asked_for_of_a_folder_two_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let folder = std::fs::File::open(dir.path()).unwrap();
        let (one, other) = (Listening::new().unwrap(), Listening::new().unwrap());
        let env = OsString::from(".env");
        let watch = one.also(&folder, [env.clone()], None, false).unwrap();
        let config = OsString::from("config");
        assert_eq!(
            other.also(&folder, [config.clone()], None, false).unwrap(),
            watch
        );
        std::fs::write(dir.path().join("noise"), "").unwrap();
        std::fs::write(dir.path().join(".env"), "").unwrap();
        assert_eq!(waited(&one), [named(watch, ".env", false)]);
        drop(one);
        std::fs::write(dir.path().join("config"), "").unwrap();
        assert_eq!(waited(&other), [named(watch, "config", false)]);
        assert_eq!(other.heard(), []);
    }

    // What comes and is worth asking of is heard, and every folder that comes, and nothing that
    // goes.
    #[test]
    fn what_comes_in_a_folder_is_heard_where_it_is_worth_it() {
        let dir = tempfile::tempdir().unwrap();
        let folder = std::fs::File::open(dir.path()).unwrap();
        std::fs::write(dir.path().join("old.key"), "").unwrap();
        let listening = Listening::new().unwrap();
        let worth: Worth = Arc::new(|name| name.as_bytes().ends_with(b".key"));
        let watch = listening.also(&folder, [], Some(worth), false).unwrap();
        std::fs::remove_file(dir.path().join("old.key")).unwrap();
        std::fs::write(dir.path().join("noise"), "").unwrap();
        std::fs::write(dir.path().join("new.key"), "").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let mut heard = Vec::new();
        while heard.len() < 2 {
            heard.extend(waited(&listening));
        }
        assert_eq!(
            heard,
            [named(watch, "new.key", false), named(watch, "sub", true)]
        );
    }
}
