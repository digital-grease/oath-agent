//! What comes in a folder shown while the sandbox runs, where there was nothing.
//!
//! A secret put where the sandbox cannot write was put there from outside, and is hidden as soon as
//! it is found: a password in a repository's settings, a sign-in to a tool of a toolchain folder.
//! One put where it can may be its own, and its person is told that it can be read.
//!
//! A program inside can make any number of names, so they are looked at a little at a time, what it
//! cannot have made first, and of what it can have made no more than there is any use in telling.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::sandbox::CoverOutcome;
use oath_core::workspace::is_git_name;
use rustix::fs::AtFlags;

use super::{
    Cover, Fallen, Fell, Folder, Refused, TRIED_AGAIN, Watch, What, below, lies_in, parted,
};
use crate::protected::{Mask, MaskKind};
use crate::sandbox::covers::Reached;
use crate::sandbox::covers::names::Heard;

/// How long a command runs before the folders it is shown are looked through and listened to for
/// what comes. **Provisional**: most commands end sooner, and pay nothing for it.
const LOOKED_THROUGH_AFTER: Duration = Duration::from_millis(300);

/// At most how many folders of each one shown are, the shallower first: so many to begin with, and
/// so many once a command has run for a while, which is what a new secret is saved beside. All
/// **Provisional**: looking at a thousand took 40 milliseconds here, and a command that ends within
/// seconds should not cost ten times that.
const MOST_AT_FIRST: usize = 1000;
const MOST_FOLDERS: usize = 10_000;
const DEEPER_AFTER: Duration = Duration::from_secs(5);

/// How much of what the system lets one user listen to is taken for it at most: the person's editor
/// listens too.
const SHARE_LISTENED_TO: usize = 8;

/// At most how many names of one folder are looked at. **Provisional.**
const MOST_NAMES: usize = 10_000;

/// How long this goes on before the sandbox's covers are looked to again. **Provisional.**
const A_WHILE: Duration = Duration::from_millis(3);

/// How often a person is told at once of a secret left readable to one process, and how long what
/// comes after that is gathered into one telling. Both **Provisional**: a program that makes such
/// files itself, as its tests may, says nothing new by the sixth.
const TOLD_AT_ONCE: usize = 5;
const TOLD_TOGETHER: Duration = Duration::from_secs(60);

/// How many of them one process is told of in all: past it, it makes them itself. **Provisional.**
const MOST_LEFT: usize = 1000;

/// At most how many names wait to be looked at where the sandbox can write, and how often all of
/// them are looked through again since more came than the kernel kept. Both **Provisional**.
const MOST_WAITING: usize = 10_000;
const LOOKED_THROUGH_AGAIN: usize = 5;

/// Folders of what programs make again and nobody keeps a secret in, by name: not looked through.
/// **Provisional**; one that says so of itself with a `CACHEDIR.TAG` is none either.
const MADE_AGAIN: &[&str] = &[
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    ".next",
    ".cache",
];

/// How long another name of what may not be written is looked for, the sandbox paused for it.
/// **Provisional.**
const NAMES_LOOKED_FOR: Duration = Duration::from_secs(2);

/// Files a cover lies over that have other names, and what is left to look through for them.
#[derive(Debug)]
struct Seek {
    shown: usize,
    /// Read-only, or hidden.
    what: What,
    /// The covered paths, and what is to be looked at in them for files with more than one name.
    covered: Vec<PathBuf>,
    /// What a repository keeps by its contents, thousands of files that copies of it share: passed
    /// over while the sandbox is paused, and looked at once it goes on.
    kept: Option<BTreeSet<PathBuf>>,
    /// The paths it began with, for one that is to begin again once it is through.
    again: Option<Vec<PathBuf>>,
    /// Each such file, with how many of its names are still to be found.
    files: BTreeMap<Reached, u64>,
    /// The folders to look through for them, once those are known.
    names: Option<Vec<PathBuf>>,
}

/// A path something came at.
#[derive(Debug, Clone)]
struct At {
    shown: usize,
    path: String,
    is_folder: bool,
}

#[derive(Debug)]
pub(super) struct Came {
    /// When the folders shown are to be looked through, until they are.
    look_through: Option<Instant>,
    to_look: VecDeque<(usize, String)>,
    /// Those past the first many, left until then.
    deeper_from: Instant,
    deeper: VecDeque<(usize, String)>,
    /// How many folders were looked through, by the one shown they lie in, and how many may be.
    looked: BTreeMap<usize, usize>,
    most: usize,
    /// How often more came than was kept, and whether that is to be looked for once this pass is
    /// through: one that is begun is never begun again before it ends.
    begun_again: usize,
    again: bool,
    /// Other names of secrets, being looked for.
    seek: VecDeque<Seek>,
    /// What came where the sandbox cannot write, and where it can.
    from_outside: VecDeque<At>,
    from_anywhere: VecDeque<At>,
    /// The secrets left readable; those its person is still to be told of, how often they were, and
    /// from when on they may be again.
    left: BTreeSet<(usize, String)>,
    to_tell: BTreeSet<Fallen>,
    told: usize,
    tell_from: Instant,
    /// Whether what comes where the sandbox can write is listened to no more.
    quiet: bool,
}

impl Came {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            look_through: Some(now + LOOKED_THROUGH_AFTER),
            to_look: VecDeque::new(),
            deeper_from: now + DEEPER_AFTER,
            deeper: VecDeque::new(),
            looked: BTreeMap::new(),
            most: most_folders(),
            begun_again: 0,
            again: false,
            seek: VecDeque::new(),
            from_outside: VecDeque::new(),
            from_anywhere: VecDeque::new(),
            left: BTreeSet::new(),
            to_tell: BTreeSet::new(),
            told: 0,
            tell_from: now,
            quiet: false,
        }
    }

    /// When there is something to look at.
    pub(super) fn next_look(&self) -> Option<Instant> {
        let waits = !(self.to_look.is_empty()
            && self.seek.is_empty()
            && !(self.again && self.look_through.is_none())
            && self.from_outside.is_empty()
            && self.from_anywhere.is_empty());
        let deeper = (!self.deeper.is_empty()).then_some(self.deeper_from);
        let tell = (!self.to_tell.is_empty()).then_some(self.tell_from);
        let later = [self.look_through, deeper, tell];
        waits
            .then(Instant::now)
            .or(later.into_iter().flatten().min())
    }
}

/// How many folders of each one shown are listened to at most on this system.
fn most_folders() -> usize {
    std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        .ok()
        .and_then(|most| most.trim().parse::<usize>().ok())
        .map_or(MOST_AT_FIRST, |most| most / SHARE_LISTENED_TO)
        .min(MOST_FOLDERS)
}

impl Watch {
    /// Take what was heard since the last look: whether any of it concerns a cover, its own name or
    /// a folder's on the way to it. What else came is looked at in its turn.
    pub(super) fn hear(&mut self) -> Result<bool, Refused> {
        let mut concerned = false;
        for heard in self.names.heard() {
            let (watch, name, came, is_folder) = match heard {
                Heard::Name {
                    folder,
                    name,
                    came,
                    is_folder,
                } => (folder, name, came, is_folder),
                Heard::Everything => {
                    concerned = true;
                    self.came.again = true;
                    continue;
                }
                Heard::Much => {
                    self.much_came();
                    continue;
                }
                Heard::Nothing => {
                    return Err("the folders it is shown can no longer be watched".to_owned());
                }
            };
            // A name that is no text is none a cover has or a launch can hide.
            let (Some(folder), Some(name)) = (self.folders.get(&watch), name.to_str()) else {
                continue;
            };
            concerned |= folder.concerns.contains(name);
            let shown = folder.shown;
            let within: Vec<String> = match &folder.held {
                Some(held) => self.plan.shown[shown]
                    .whereabouts(held)
                    .map_err(|e| format!("a folder its covers lie in cannot be followed: {e}"))?
                    .into_iter()
                    .collect(),
                None => folder.was.iter().cloned().collect(),
            };
            for path in within.iter().map(|within| below(within, name)) {
                let of = |cover: &Cover| cover.shown == shown && cover.relative == path;
                if let Some(at) = self.plan.covers.iter().position(of) {
                    concerned = true;
                    if came {
                        self.came_at.insert(at);
                    }
                } else if !self.hidden_in(shown, &path) {
                    self.wait_for(At {
                        shown,
                        path,
                        is_folder,
                    });
                }
            }
        }
        // It makes them faster than they can be looked at.
        if self.came.from_anywhere.len() > MOST_WAITING {
            self.came.from_anywhere.clear();
            self.much_came();
        }
        Ok(concerned)
    }

    /// More came where the sandbox can write than is worth keeping: the folders are looked through
    /// again for it, and past some times there is no use in that.
    fn much_came(&mut self) {
        self.came.begun_again += 1;
        self.came.again = true;
        if self.came.begun_again > LOOKED_THROUGH_AGAIN {
            self.listen_no_more_where_it_writes();
        }
    }

    fn wait_for(&mut self, at: At) {
        if !self.writes(at.shown, &at.path) {
            self.came.from_outside.push_back(at);
        } else if !self.came.quiet {
            self.came.from_anywhere.push_back(at);
        }
    }

    /// Whether a cover lies at `path`.
    fn covered_at(&self, shown: usize, path: &str) -> bool {
        (self.plan.covers.iter()).any(|cover| cover.shown == shown && cover.relative == path)
    }

    /// Whether `path` lies in a folder that is hidden whole.
    fn hidden_in(&self, shown: usize, path: &str) -> bool {
        self.plan.covers.iter().any(|cover| {
            cover.shown == shown && cover.what == What::Secret && lies_in(path, &cover.relative)
        })
    }

    /// Whether the sandbox can write at `path` of a folder shown.
    fn writes(&self, shown: usize, path: &str) -> bool {
        self.plan.shown[shown].writable
            && !self.plan.covers.iter().any(|cover| {
                cover.shown == shown
                    && cover.what == What::ReadOnly
                    && (cover.relative == path || lies_in(path, &cover.relative))
            })
    }

    /// Hear of what comes in each folder the sandbox may only read, from its launch on: a
    /// repository's own, whose settings may be given a password, and a folder shown read-only. What
    /// lies deeper in them is listened to with the rest.
    pub(super) fn follow_what_it_cannot_write(&mut self) -> std::io::Result<()> {
        for (shown, relative) in self.cannot_write() {
            if let Some(held) = self.plan.shown[shown].folder(&relative)? {
                self.follow_what_comes_in(shown, &relative, &held)?;
            }
        }
        Ok(())
    }

    /// The folders the sandbox may only read.
    fn cannot_write(&self) -> BTreeSet<(usize, String)> {
        let covered = self.plan.covers.iter();
        let shown = self.plan.shown.iter().enumerate();
        covered
            .filter(|cover| cover.what == What::ReadOnly)
            .map(|cover| (cover.shown, cover.relative.clone()))
            .chain(
                shown
                    .filter(|(_, shown)| !shown.writable)
                    .map(|(at, _)| (at, String::new())),
            )
            .collect()
    }

    /// Hear of what comes in the folder `held`, at `relative`, and, where the sandbox cannot write,
    /// of what is written there in place: a password put into settings that held none makes no new
    /// file.
    fn follow_what_comes_in(
        &mut self,
        shown: usize,
        relative: &str,
        held: &OwnedFd,
    ) -> std::io::Result<()> {
        let (judge, folder) = (self.plan.judge.clone(), self.plan.shown[shown].clone());
        let worth = Arc::new(move |name: &std::ffi::OsStr| {
            name.to_str()
                .is_some_and(|name| judge.may_be(&folder, name))
        });
        let written = !self.writes(shown, relative);
        let watch = self.names.also(held, [], Some(worth), written)?;
        let folder = self.folders.entry(watch).or_insert_with(|| Folder {
            shown,
            held: None,
            was: BTreeSet::new(),
            concerns: BTreeSet::new(),
        });
        folder.was.insert(relative.to_owned());
        Ok(())
    }

    /// Hear no more of what comes where the sandbox can write, but of what concerns a cover.
    fn listen_no_more_where_it_writes(&mut self) {
        let writable: Vec<i32> = (self.folders.iter())
            .filter(|(_, folder)| (folder.was.iter()).all(|at| self.writes(folder.shown, at)))
            .map(|(watch, _)| *watch)
            .collect();
        self.names.no_longer(writable);
        self.came.from_anywhere.clear();
        self.came.quiet = true;
    }

    /// Look through the folders shown from their tops, those it cannot write first.
    fn look_through_again(&mut self) {
        let mut tops: VecDeque<(usize, String)> = self.cannot_write().into_iter().collect();
        if !self.came.quiet {
            let writable = self.plan.shown.iter().enumerate();
            tops.extend(
                writable
                    .filter(|(_, shown)| shown.writable)
                    .map(|(at, _)| (at, String::new())),
            );
        }
        self.came.looked.clear();
        self.came.deeper.clear();
        self.came.again = false;
        self.came.to_look = tops;
    }

    /// Look at what came and through the folders shown, for a while; what is left is looked at next
    /// time. Whether anything is to be hidden that is not yet.
    pub(super) fn look_at_what_came(&mut self) -> Result<bool, Refused> {
        if (self.came.look_through).is_some_and(|at| at <= Instant::now()) {
            self.came.look_through = None;
            self.came.again = true;
        }
        if self.came.again && self.came.look_through.is_none() && self.came.to_look.is_empty() {
            self.look_through_again();
        }
        let now = Instant::now();
        let deeper = now >= self.came.deeper_from;
        if deeper && !self.came.deeper.is_empty() {
            let deeper = std::mem::take(&mut self.came.deeper);
            self.came.to_look.extend(deeper);
        }
        let until = now + A_WHILE;
        let (mut added, mut left) = (false, BTreeSet::new());
        while Instant::now() < until {
            if let Some(at) = self.came.from_outside.pop_front() {
                added |= self.judge_from_outside(&at)?;
            } else if let Some(mut seek) = self.came.seek.pop_front() {
                let (found, through) = self.seek(&mut seek, until)?;
                added |= found;
                if !through {
                    self.came.seek.push_front(seek);
                } else if let Some(covered) = seek.again.take() {
                    self.came.seek.push_back(Seek {
                        covered,
                        files: BTreeMap::new(),
                        names: None,
                        ..seek
                    });
                }
            } else if self.came.from_anywhere.len() < MOST_WAITING
                && let Some((shown, folder)) = self.came.to_look.pop_front()
            {
                let looked = self.came.looked.get(&shown).copied().unwrap_or_default();
                if looked >= self.came.most {
                    continue;
                }
                if looked >= MOST_AT_FIRST && !deeper {
                    self.came.deeper.push_back((shown, folder));
                    continue;
                }
                self.look_into(shown, &folder);
            } else if let Some(at) = self.came.from_anywhere.pop_front() {
                left.extend(self.judge_from_anywhere(&at));
            } else {
                break;
            }
        }
        self.came.to_tell.extend(left);
        if self.came.left.len() >= MOST_LEFT && !self.came.quiet {
            self.listen_no_more_where_it_writes();
        }
        if self.came.tell_from <= Instant::now() {
            self.tell_what_is_left();
        }
        Ok(added)
    }

    /// Tell its person of the secrets left readable that they were not told of yet.
    pub(super) fn tell_what_is_left(&mut self) {
        let covers = std::mem::take(&mut self.came.to_tell);
        if covers.is_empty() {
            return;
        }
        self.came.told += 1;
        if self.came.told >= TOLD_AT_ONCE {
            self.came.tell_from = Instant::now() + TOLD_TOGETHER;
        }
        (self.told)(Fell {
            outcome: CoverOutcome::LeftReadable,
            covers: covers.into_iter().collect(),
            open_for: Duration::ZERO,
            paused_for: Duration::ZERO,
            ended: None,
        });
    }

    /// What a launch would hide at `path` now, and, where `deep`, within it: tried again where it
    /// changed as it was looked at.
    fn judged(&self, shown: usize, path: &str, deep: bool) -> Result<Vec<Mask>, String> {
        let mut tried = 0;
        loop {
            match self
                .plan
                .judge
                .masks_at(&self.plan.shown[shown], path, deep)
            {
                Ok(masks) => return Ok(masks.unwrap_or_default()),
                Err(why) => {
                    tried += 1;
                    if tried >= TRIED_AGAIN {
                        return Err(why);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Cover what a launch would hide of what came where the sandbox cannot write: whether anything
    /// was. What cannot be judged there ends it, as it refuses a launch.
    fn judge_from_outside(&mut self, at: &At) -> Result<bool, Refused> {
        if at.is_folder {
            self.came.to_look.push_front((at.shown, at.path.clone()));
        }
        let masks = self
            .judged(at.shown, &at.path, false)
            .map_err(|why| format!("what came at `{}` cannot be judged: {why}", at.path))?;
        Ok(self.cover_what(at.shown, masks))
    }

    /// Cover what a launch would hide in what is held read-only at `relative` and is another now:
    /// whether anything was.
    pub(super) fn cover_what_is_in(
        &mut self,
        shown: usize,
        relative: &str,
    ) -> Result<bool, Refused> {
        self.came.to_look.push_front((shown, relative.to_owned()));
        let masks = self
            .judged(shown, relative, true)
            .map_err(|why| format!("what is at `{relative}` now cannot be judged: {why}"))?;
        Ok(self.cover_what(shown, masks))
    }

    fn cover_what(&mut self, shown: usize, masks: Vec<Mask>) -> bool {
        let mut any = false;
        for mask in masks {
            if self.covered_at(shown, &mask.relative) || self.hidden_in(shown, &mask.relative) {
                continue;
            }
            self.new
                .insert(below(&self.plan.shown[shown].target, &mask.relative));
            self.plan.covers.push(Cover {
                shown,
                relative: mask.relative,
                what: of(&mask.kind),
            });
            any = true;
        }
        any
    }

    /// The secrets among what came where the sandbox can write that it can read, each once.
    fn judge_from_anywhere(&mut self, at: &At) -> Vec<Fallen> {
        if at.is_folder && self.came.look_through.is_none() {
            self.came.to_look.push_back((at.shown, at.path.clone()));
        }
        let Ok(masks) = self.judged(at.shown, &at.path, false) else {
            return Vec::new();
        };
        // One that was moved is where its cover is now.
        let covered: BTreeMap<String, usize> = self
            .places()
            .unwrap_or_default()
            .into_iter()
            .map(|one| (one.relative, one.shown))
            .collect();
        masks
            .into_iter()
            .filter(|mask| !matches!(mask.kind, MaskKind::Channel))
            .filter(|mask| {
                !(covered.iter()).any(|(path, shown)| {
                    *shown == at.shown && (*path == mask.relative || lies_in(&mask.relative, path))
                })
            })
            .filter(|mask| self.came.left.insert((at.shown, mask.relative.clone())))
            .map(|mask| Fallen {
                path: below(&self.plan.shown[at.shown].target, &mask.relative),
                what: of(&mask.kind),
            })
            .collect()
    }

    /// Hear of what comes in the folder at `folder` from now on, and look at what is in it.
    fn look_into(&mut self, shown: usize, folder: &str) {
        if self.hidden_in(shown, folder) || MADE_AGAIN.contains(&parted(folder).1) {
            return;
        }
        let Ok(Some(held)) = self.plan.shown[shown].folder(folder) else {
            return;
        };
        *self.came.looked.entry(shown).or_default() += 1;
        if let Err(error) = self.follow_what_comes_in(shown, folder, &held) {
            tracing::warn!(%folder, %error, "what comes in a folder shown to a sandbox is not heard");
            // No more can be listened to: so with every other.
            if error.kind() == std::io::ErrorKind::StorageFull {
                self.came.to_look.clear();
                self.came.deeper.clear();
            }
            return;
        }
        // Read only once it is heard of, so that nothing comes between.
        let Ok(entries) = std::fs::read_dir(format!("/proc/self/fd/{}/.", held.as_raw_fd())) else {
            return;
        };
        let entries: Vec<(String, bool)> = entries
            .flatten()
            .take(MOST_NAMES)
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                let name = entry.file_name().into_string().ok()?;
                (kind.is_dir() || kind.is_file()).then_some((name, kind.is_dir()))
            })
            .collect();
        let has = |wanted: &str| entries.iter().any(|(name, _)| name == wanted);
        // A repository's own holds its settings and those of what lies in it, and thousands of
        // others.
        let repository =
            is_git_name(parted(folder).1) || has("HEAD") && has("objects") && has("refs");
        if !repository && has("CACHEDIR.TAG") {
            return;
        }
        for (name, is_folder) in entries {
            let path = below(folder, &name);
            if self.covered_at(shown, &path) && self.writes(shown, &path) {
                continue;
            }
            if is_folder && (!repository || name == "modules") {
                self.came.to_look.push_back((shown, path.clone()));
            }
            let judged = if repository {
                name == "config"
            } else {
                is_git_name(&name) || self.plan.judge.may_be(&self.plan.shown[shown], &name)
            };
            if judged && !self.covered_at(shown, &path) {
                self.wait_for(At {
                    shown,
                    path,
                    is_folder: false,
                });
            }
        }
    }

    /// Hold by every other name in the folder shown what was just covered and may not be written,
    /// which its cover does not lie over: whether any was. The sandbox is paused for it, and one
    /// whose names cannot all be looked for in time may not go on.
    pub(super) fn hold_other_names(
        &mut self,
        laid: &BTreeSet<(usize, Fallen)>,
    ) -> Result<bool, Refused> {
        let covers = (laid.iter())
            .filter(|(_, fallen)| fallen.what == What::ReadOnly)
            .map(|(cover, _)| *cover)
            .collect();
        let until = Instant::now() + NAMES_LOOKED_FOR;
        let mut any = false;
        for mut seek in self.seeks(&covers) {
            seek.kept = Some(BTreeSet::new());
            let (found, through) = self.seek(&mut seek, until)?;
            any |= found;
            if !through {
                return Err(
                    "what no program may change has another name, which could not be found \
                            in time"
                        .to_owned(),
                );
            }
            let kept: Vec<PathBuf> = seek.kept.take().unwrap_or_default().into_iter().collect();
            if kept.is_empty() {
                continue;
            }
            // One that is begun is never begun again before it ends.
            let of = |one: &&mut Seek| (one.shown, one.what) == (seek.shown, What::ReadOnly);
            match self.came.seek.iter_mut().find(of) {
                Some(begun) => begun.again.get_or_insert_default().extend(kept),
                None => self.came.seek.push_back(Seek {
                    covered: kept,
                    files: BTreeMap::new(),
                    names: None,
                    ..seek
                }),
            }
        }
        Ok(any)
    }

    /// Look for every other name of the secrets just covered, while the sandbox goes on: the next
    /// save made in place would be read by it.
    pub(super) fn seek_other_names(&mut self, covers: &BTreeSet<usize>) {
        let seeks = self.seeks(covers);
        self.came.seek.extend(seeks);
    }

    fn seeks(&self, covers: &BTreeSet<usize>) -> Vec<Seek> {
        let mut seeks: Vec<Seek> = Vec::new();
        for one in self.places().unwrap_or_default() {
            if !covers.contains(&one.cover) {
                continue;
            }
            let what = if one.what == What::ReadOnly {
                What::ReadOnly
            } else {
                What::Secret
            };
            let covered = PathBuf::from(one.relative);
            match (seeks.iter_mut()).find(|seek| (seek.shown, seek.what) == (one.shown, what)) {
                Some(seek) => seek.covered.push(covered),
                None => seeks.push(Seek {
                    shown: one.shown,
                    what,
                    covered: vec![covered],
                    kept: None,
                    again: None,
                    files: BTreeMap::new(),
                    names: None,
                }),
            }
        }
        seeks
    }

    /// Go on with `seek` until `until`: whether another name was covered, and whether it is through.
    /// A file that is reached by a name nothing can be laid over ends the sandbox.
    fn seek(&mut self, seek: &mut Seek, until: Instant) -> Result<(bool, bool), Refused> {
        let mut any = false;
        loop {
            if Instant::now() > until {
                return Ok((any, false));
            }
            let Some(names) = &mut seek.names else {
                let Some(at) = seek.covered.pop() else {
                    if seek.files.is_empty() {
                        return Ok((any, true));
                    }
                    seek.names = Some(vec![PathBuf::new()]);
                    continue;
                };
                self.with_other_names(seek, at)?;
                continue;
            };
            let Some(at) = names.pop() else {
                return Ok((any, true));
            };
            let mut found = Vec::new();
            for (name, about) in self.entries(seek.shown, &at)? {
                use std::os::unix::fs::MetadataExt as _;
                let path = at.join(name);
                if about.is_dir() {
                    names.push(path);
                } else if let Some(left) = seek.files.get_mut(&(about.dev(), about.ino())) {
                    *left = left.saturating_sub(1);
                    found.push(path);
                }
            }
            for path in found {
                any |= self.cover_other_name(seek, &path)?;
            }
            // As many as it has are all there are.
            if seek.files.values().all(|left| *left == 0) {
                return Ok((any, true));
            }
        }
    }

    fn cover_other_name(&mut self, seek: &Seek, path: &Path) -> Result<bool, Refused> {
        let shown = seek.shown;
        let Some(name) = path.to_str() else {
            return Err(
                "what is kept from it was given another name in the folder that is no text, over \
                 which nothing can be laid"
                    .to_owned(),
            );
        };
        let held = |cover: &Cover| {
            cover.shown == shown
                && (cover.relative == name || lies_in(name, &cover.relative))
                && (cover.what == What::Secret || cover.what == seek.what)
        };
        // Where a covered folder was moved to, its cover went with it.
        let moved = (self.places()?.iter()).any(|one| {
            one.shown == shown && (one.relative == name || lies_in(name, &one.relative))
        });
        if moved || self.plan.covers.iter().any(held) {
            return Ok(false);
        }
        if seek.what == What::ReadOnly && !self.plan.shown[shown].writable {
            return Ok(false);
        }
        self.new.insert(below(&self.plan.shown[shown].target, name));
        self.plan.covers.push(Cover {
            shown,
            relative: name.to_owned(),
            what: seek.what,
        });
        Ok(true)
    }

    /// Look at the one path of a cover's, and note what of it, or in it, has more than one name.
    fn with_other_names(&self, seek: &mut Seek, at: PathBuf) -> Result<(), Refused> {
        let (Some(parent), Some(name)) = (at.parent(), at.file_name()) else {
            return Ok(());
        };
        let Ok(Some(folder)) = self.plan.shown[seek.shown].folder(parent) else {
            return Ok(());
        };
        let Ok(stat) = rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return Ok(());
        };
        let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        let names = crate::sandbox::covers::names_it_has(&stat);
        if kind == rustix::fs::FileType::RegularFile && names > 1 {
            seek.files
                .insert(crate::sandbox::covers::identity(&stat), names);
        }
        if kind == rustix::fs::FileType::Directory {
            let entries = self.entries(seek.shown, &at)?;
            for (name, _) in entries {
                let within = at.join(&name);
                match &mut seek.kept {
                    Some(kept) if ["objects", "lfs", "annex"].iter().any(|of| name == *of) => {
                        kept.insert(within);
                    }
                    _ => seek.covered.push(within),
                }
            }
        }
        Ok(())
    }

    /// The first file at or in one of `within`, each a folder shown and a path in it, that `is` one
    /// looked for: the folder shown, and where it is in it. The sandbox is paused for it.
    pub(super) fn found_in(
        &self,
        within: &[(usize, String)],
        is: impl Fn(Reached) -> bool,
    ) -> Result<Option<(usize, String)>, Refused> {
        use std::os::unix::fs::MetadataExt as _;
        let until = Instant::now() + NAMES_LOOKED_FOR;
        let mut left: Vec<(usize, PathBuf)> = Vec::new();
        for (shown, relative) in within {
            if self.file_at(*shown, relative).is_some_and(&is) {
                return Ok(Some((*shown, relative.clone())));
            }
            left.push((*shown, PathBuf::from(relative)));
        }
        while let Some((shown, folder)) = left.pop() {
            if Instant::now() > until {
                return Err(
                    "a program in it had a file open by a name that is gone, and what that is could \
                     not be found in time"
                        .to_owned(),
                );
            }
            for (name, about) in self.entries(shown, &folder)? {
                let path = folder.join(name);
                if about.is_dir() {
                    left.push((shown, path));
                } else if is((about.dev(), about.ino())) {
                    return Ok(Some((shown, path.to_string_lossy().into_owned())));
                }
            }
        }
        Ok(None)
    }

    /// What is in the folder at `at`. One of this user's own that cannot be listed was made so, and
    /// could hold anything: it ends the sandbox, as it refuses a launch. One of another user's is
    /// none the sandbox can have put anything in.
    fn entries(
        &self,
        shown: usize,
        at: &Path,
    ) -> Result<Vec<(std::ffi::OsString, std::fs::Metadata)>, Refused> {
        let Ok(Some(held)) = self.plan.shown[shown].folder(at) else {
            return Ok(Vec::new());
        };
        match std::fs::read_dir(format!("/proc/self/fd/{}/.", held.as_raw_fd())) {
            Ok(entries) => Ok(entries
                .flatten()
                .filter_map(|entry| Some((entry.file_name(), entry.metadata().ok()?)))
                .collect()),
            Err(_)
                if rustix::fs::fstat(&held)
                    .is_ok_and(|stat| stat.st_uid != rustix::process::getuid().as_raw()) =>
            {
                Ok(Vec::new())
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
                "`{}` cannot be looked in for another name of what is kept from it",
                at.display()
            )),
            // Gone as it was looked at.
            Err(_) => Ok(Vec::new()),
        }
    }
}

/// What a cover for a mask of a launch's is for.
const fn of(kind: &MaskKind) -> What {
    match kind {
        MaskKind::SecretFile | MaskKind::SecretDirectory => What::Secret,
        MaskKind::Redacted(_) => What::Configuration,
        MaskKind::Channel => What::Channel,
    }
}
