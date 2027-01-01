//! The host's side: what watches a sandbox's covers from outside, and what it does as one falls.
//!
//! One thread for each sandbox that has a cover, from before its command runs until it ends. It
//! waits on the sandbox's table of mounts, which the kernel says has changed, and on the names put,
//! made and taken away in the folders the covers lie in. As either concerns a cover it pauses the
//! sandbox's cgroup, looks at each path as the sandbox reaches it, has the step ([`super::run`]) lay
//! what is missing, and lets the sandbox go on only once a last look, after everything said by then
//! was taken, finds every path covered.
//!
//! Whatever goes wrong ends the sandbox, however the thread is left: what ends one is held open from
//! before it runs. Between looks it is never long at anything a program inside can make more of.

mod came;

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use oath_core::sandbox::CoverOutcome;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{AtFlags, FileType};

use super::holders::{Device, Held, Nameless, Past, reached_past};
use super::names::Listening;
use super::reins::Reins;
pub use super::shown::Shown;
use super::{Answer, Order, Place, Reached, View, With};
use crate::protected::MaskKind;

/// How long a covered path that was just removed is waited for: `git` removes a file and then
/// writes it. **Provisional.**
const COMES_AGAIN_WITHIN: Duration = Duration::from_millis(100);

/// How long nothing more must have happened before a sandbox goes on. **Provisional.**
const QUIET: Duration = Duration::from_millis(5);
/// The same once more has: a branch being switched, or a program that saves again and again.
/// **Provisional.**
const QUIET_AGAIN: Duration = Duration::from_millis(50);
/// How long it stays paused at most while saves come one upon another, every path covered.
/// **Provisional.**
const PAUSED_AT_MOST: Duration = Duration::from_secs(2);
/// And how long at most while one is not covered, which ends it. **Provisional.**
const UNCOVERED_AT_MOST: Duration = Duration::from_secs(4);
/// How often what is looked at may change as it is looked at before that is no accident.
/// **Provisional.**
const TRIED_AGAIN: usize = 3;

/// How long the step may take. **Provisional**: it takes milliseconds.
const LAID_WITHIN: Duration = Duration::from_secs(5);

/// How long a launched sandbox may take to be built, as its preflight may. **Provisional.**
const BUILT_WITHIN: Duration = Duration::from_secs(10);

/// How often it is looked whether it is. **Provisional**: a sandbox takes a few milliseconds.
const BUILT_YET: Duration = Duration::from_micros(500);

/// When it is looked whether a program still has a secret open that it opened in the moment before
/// it was hidden again: one that reads it as it changes has closed it by the first, and one that has
/// it at the second keeps it. Both **Provisional**.
const STILL_OPEN: [Duration; 2] = [Duration::from_millis(250), Duration::from_secs(2)];

/// How many mounts more than at its launch a sandbox may have come to. **Provisional**: one that
/// moves folders aside and makes them anew has a cover laid in each, and a system bounds how many
/// mounts it holds.
const MOST_MORE: usize = 1000;

/// What a cover is for, which says what lies over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// Held read-only: what may not be written.
    ReadOnly,
    /// Hidden: a secret file or folder.
    Secret,
    /// A repository's configuration, shown without its credential.
    Configuration,
    /// A socket or a FIFO of a program outside.
    Channel,
    /// A file or folder shown over a path of another folder, by which of them it is
    /// ([`super::shown_name`]).
    Shown(usize),
}

/// One path covered at a launch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cover {
    /// Which of the folders shown it lies in.
    pub shown: usize,
    /// Where in it.
    pub relative: String,
    /// What for.
    pub what: What,
}

/// What a sandbox's covers are, and what laying them again takes.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The folders shown.
    pub shown: Vec<Shown>,
    /// The covers.
    pub covers: Vec<Cover>,
    /// The host's folder of what covers are made of, shown inside at [`super::TARGET`].
    pub held: PathBuf,
    /// What runs the step: a program and what it is given.
    pub step: Vec<std::ffi::OsString>,
    /// What says which path a launch hides.
    pub judge: super::judge::Judge,
    /// The folder this sandbox and others share for their temporary files, if it does: through it
    /// their processes can hand each other what they hold, so they are paused together.
    pub shares: Option<PathBuf>,
}

/// One path a cover fell from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fallen {
    /// Where, inside the sandbox.
    pub path: String,
    /// What the cover was for.
    pub what: What,
}

/// What came of a cover's fall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fell {
    /// What became of the paths.
    pub outcome: CoverOutcome,
    /// The paths.
    pub covers: Vec<Fallen>,
    /// How long the sandbox ran on before it was paused, from when the host was told.
    pub open_for: Duration,
    /// How long it was paused.
    pub paused_for: Duration,
    /// Why the sandbox was ended, where it was.
    pub ended: Option<String>,
}

/// What is told of each fall.
pub type Told = Arc<dyn Fn(Fell) + Send + Sync>;

/// Why a sandbox may not go on.
type Refused = String;

/// A sandbox being launched, its command held until its covers are watched.
#[derive(Debug)]
pub struct Launched {
    /// What builds it, whose child its init is.
    pub launcher: u32,
    /// What its command waits to be written to.
    pub release: OwnedFd,
}

/// A sandbox's covers, watched until this is dropped or the sandbox ends.
#[derive(Debug)]
pub struct Watching {
    /// Closed as this is dropped, which ends the thread.
    _until: OwnedFd,
}

/// Ends the sandbox however the thread that watches it is left, but where it is let go.
struct Leash {
    reins: Arc<Reins>,
    let_go: bool,
}

impl Leash {
    fn let_go(mut self) {
        self.let_go = true;
    }
}

impl Drop for Leash {
    fn drop(&mut self) {
        if !self.let_go {
            self.reins.kill();
        }
    }
}

impl Watching {
    /// Watch the covers `plan` names of the sandbox whose init is `init` and whose cgroup is at
    /// `cgroup`, telling `told` of each fall. Returns once it watches, every cover looked at
    /// after that, so that nothing between a launch's own look and this is missed.
    ///
    /// # Errors
    ///
    /// Why the sandbox's covers cannot be watched, which its command must then not run under.
    pub fn start(plan: Plan, init: u32, cgroup: &Path, told: Told) -> std::io::Result<Self> {
        let (until, _until) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let reins = Arc::new(Reins::of(cgroup)?);
        let watch = Watch::begun(plan, init, &reins, &told).map_err(std::io::Error::other)?;
        std::thread::Builder::new()
            .name("oath-covers".to_owned())
            .spawn(move || Watch::until(watch, &until))?;
        Ok(Self { _until })
    }

    /// Watch the covers `plan` names of the sandbox `launched` is building, whose cgroup is at
    /// `cgroup`, from once it is built, and let its command begin only then. One whose covers
    /// cannot be watched is ended with its command not begun, and `told` why.
    ///
    /// # Errors
    ///
    /// Why nothing can watch it, which is ended then, its command not begun.
    pub(crate) fn launched(
        plan: Plan,
        launched: Launched,
        cgroup: &Path,
        told: Told,
    ) -> std::io::Result<Self> {
        let reins = Arc::new(Reins::of(cgroup)?);
        let builds = Builds::of(launched.launcher)?;
        let (until, _until) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        // What its command waits on, held here until its thread has it: a command goes on as soon
        // as nothing holds that, written to or not.
        let held = launched.release.try_clone()?;
        let ends = Arc::clone(&reins);
        let watching = std::thread::Builder::new()
            .name("oath-covers".to_owned())
            .spawn(move || {
                let Launched { launcher, release } = launched;
                // Dropped before what its command waits on is, so that one left any other way than
                // by its command's leave has ended by then.
                let leash = Leash {
                    reins: Arc::clone(&reins),
                    let_go: false,
                };
                match Watch::from_launch(plan, launcher, &reins, &told, &until) {
                    Ok(Some(watch)) => {
                        let _ = rustix::io::write(&release, b"1");
                        drop(release);
                        leash.let_go();
                        Watch::until(watch, &until);
                    }
                    // Ended, or let go of, before it was built.
                    Ok(None) => builds.kill(),
                    Err(why) => {
                        builds.kill();
                        reins.kill();
                        told(ended(why, Duration::ZERO));
                    }
                }
            });
        if watching.is_err() {
            ends.kill();
        }
        drop(held);
        watching.map(|_| Self { _until })
    }
}

/// What builds a sandbox, held as itself: until it is in the sandbox's cgroup, ending that does not
/// end it.
struct Builds(OwnedFd);

impl Builds {
    fn of(launcher: u32) -> std::io::Result<Self> {
        let pid = i32::try_from(launcher)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(|| std::io::Error::other("no process builds it"))?;
        let flags = rustix::process::PidfdFlags::empty();
        Ok(Self(rustix::process::pidfd_open(pid, flags)?))
    }

    fn kill(&self) {
        let _ = rustix::process::pidfd_send_signal(&self.0, rustix::process::Signal::KILL);
    }
}

fn ended(why: String, paused_for: Duration) -> Fell {
    Fell {
        outcome: CoverOutcome::Ended,
        covers: Vec::new(),
        open_for: Duration::ZERO,
        paused_for,
        ended: Some(why),
    }
}

/// End the sandbox, and tell why. One that has ended by itself meanwhile, which is why nothing could
/// be laid in it, was not ended here, and nothing is told: with `init`, its first process, every
/// other of it ends, some of them a little later.
fn end(init: u32, reins: &Reins, told: &Told, since: Instant, why: String) {
    let by_itself = gone(init);
    if reins.populated() {
        reins.kill();
        if !by_itself {
            told(ended(why, since.elapsed()));
        }
    }
}

/// Sandboxes that are paused together.
#[derive(Default)]
struct Group {
    /// Held by the one that looks at all of them.
    turn: Mutex<()>,
    members: Mutex<Vec<Weak<Mutex<Watch>>>>,
}

/// Every group there is, by the folder its sandboxes share.
static GROUPS: Mutex<BTreeMap<PathBuf, Weak<Group>>> = Mutex::new(BTreeMap::new());

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Group {
    /// `watch` among those that share `folder`.
    fn joined(folder: &Path, watch: &Arc<Mutex<Watch>>) -> Arc<Self> {
        let mut groups = lock(&GROUPS);
        groups.retain(|_, group| group.strong_count() > 0);
        let group = groups
            .get(folder)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let new = Arc::new(Self::default());
                groups.insert(folder.to_owned(), Arc::downgrade(&new));
                new
            });
        lock(&group.members).push(Arc::downgrade(watch));
        group
    }

    /// The others of `me`'s that still run.
    fn others(&self, me: &Arc<Mutex<Watch>>) -> Vec<Arc<Mutex<Watch>>> {
        let mut members = lock(&self.members);
        members.retain(|member| member.strong_count() > 0);
        members
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|member| !Arc::ptr_eq(member, me))
            .collect()
    }
}

/// A folder watched for names.
#[derive(Debug)]
struct Folder {
    shown: usize,
    /// Held open where a cover lies in it or below, so that one renamed is followed.
    held: Option<OwnedFd>,
    /// Where it lay, relative to what is shown, as it was first watched and since.
    was: BTreeSet<String>,
    /// The names in it that concern a cover: a cover's own, or a folder's on the way to one.
    concerns: BTreeSet<String>,
}

struct Watch {
    plan: Plan,
    init: u32,
    reins: Arc<Reins>,
    told: Told,
    mounts: Arc<std::fs::File>,
    names: Arc<Listening>,
    /// The sandbox's files as it reaches them; `None` where the system does not let it be looked at.
    view: Option<View>,
    /// The folders watched, by what the kernel names each in what it says.
    folders: BTreeMap<i32, Folder>,
    /// The covers whose path was waited for and did not come again.
    gone: BTreeSet<Cover>,
    /// The mounts it had at its launch and those laid since, by what the kernel numbers each.
    known: BTreeSet<u64>,
    /// How many it had at its launch.
    launched_with: usize,
    /// Where the covers lie that were not there at its launch and have not been told of.
    new: BTreeSet<String>,
    /// When it is to be looked whether what was opened before it was hidden again is still open, of
    /// which covers, and whether that is the last time.
    open_looks: Vec<(Instant, BTreeSet<usize>, bool)>,
    /// The covers at whose path something came, until they are seen to stand.
    came_at: BTreeSet<usize>,
    /// Of those, the paths where nothing is any more, not told of yet.
    taken: BTreeSet<Fallen>,
    came: came::Came,
}

/// A path to be covered as things stand.
struct Laid {
    /// Which cover's it is.
    cover: usize,
    shown: usize,
    relative: String,
    what: What,
    place: Place,
}

impl Watch {
    /// The watch of a sandbox whose mounts are all laid, every cover seen to stand; what fell
    /// between the one and the other is told.
    fn begun(plan: Plan, init: u32, reins: &Arc<Reins>, told: &Told) -> Result<Self, Refused> {
        let refused = |e: std::io::Error| format!("its covers cannot be watched: {e}");
        // Before anything is looked at, so that whatever happens after is said.
        let mounts = std::fs::File::open(format!("/proc/{init}/mounts")).map_err(refused)?;
        let table = mounted(init).map_err(refused)?;
        let mut watch = Self {
            mounts: Arc::new(mounts),
            names: Arc::new(Listening::new().map_err(refused)?),
            view: View::of(init).ok(),
            init,
            reins: Arc::clone(reins),
            told: Arc::clone(told),
            folders: BTreeMap::new(),
            gone: BTreeSet::new(),
            known: table.iter().map(|(id, _)| *id).collect(),
            launched_with: table.len(),
            new: BTreeSet::new(),
            open_looks: Vec::new(),
            came_at: BTreeSet::new(),
            taken: BTreeSet::new(),
            came: came::Came::new(Instant::now()),
            plan,
        };
        watch.follow().map_err(refused)?;
        watch.follow_what_it_cannot_write().map_err(refused)?;
        let since = Instant::now();
        // Where the system keeps the sandbox's files from being looked at, the table of its mounts
        // says it: what was laid moments ago, each over what came before, is all that is in it.
        let stand = if watch.view.is_some() {
            watch.all_stand().unwrap_or(false)
        } else {
            let places: BTreeSet<&[u8]> = table.iter().map(|(_, at)| &**at).collect();
            let laid = watch.places()?;
            (laid.iter()).all(|one| places.contains(one.place.target.as_bytes()))
        };
        if !stand {
            let fell = watch.attend(since)?;
            watch.tell(fell);
        }
        Ok(watch)
    }

    /// The same of one that `launcher` is building, once it has; `None` for one that ended, or was
    /// let go of, before.
    fn from_launch(
        plan: Plan,
        launcher: u32,
        reins: &Arc<Reins>,
        told: &Told,
        until: &OwnedFd,
    ) -> Result<Option<Self>, Refused> {
        let deadline = Instant::now() + BUILT_WITHIN;
        loop {
            // What covers are made of is mounted at its place there once every mount is laid and
            // the sandbox's root is its own.
            if let Some(init) = crate::sandbox::bubblewrap::child_of(launcher)
                && mounted(init)
                    .is_ok_and(|table| (table.iter()).any(|(_, at)| at == super::TARGET.as_bytes()))
            {
                return match Self::begun(plan, init, reins, told) {
                    Ok(watch) => Ok(Some(watch)),
                    // Ended meanwhile, which is why.
                    Err(_) if gone(launcher) => Ok(None),
                    Err(why) => Err(why),
                };
            }
            if gone(launcher) {
                return Ok(None);
            }
            if Instant::now() > deadline {
                return Err(
                    "its sandbox was not built in time for its covers to be watched".into(),
                );
            }
            let wait = rustix::time::Timespec::try_from(BUILT_YET).map_err(|e| e.to_string())?;
            let stopped = poll(&mut [PollFd::new(until, PollFlags::IN)], Some(&wait));
            if matches!(stopped, Ok(1..)) {
                return Ok(None);
            }
        }
    }

    /// Watch until `until` closes or the sandbox is gone.
    fn until(self, until: &OwnedFd) {
        let (mounts, names) = (Arc::clone(&self.mounts), Arc::clone(&self.names));
        let (reins, told) = (Arc::clone(&self.reins), Arc::clone(&self.told));
        let init = self.init;
        let leash = Leash {
            reins: Arc::clone(&reins),
            let_go: false,
        };
        let shares = self.plan.shares.clone();
        let me = Arc::new(Mutex::new(self));
        let group = shares.map(|folder| Group::joined(&folder, &me));
        loop {
            let wait = lock(&me)
                .next_look()
                .and_then(|wait| rustix::time::Timespec::try_from(wait).ok());
            let mut on = [
                PollFd::new(until, PollFlags::IN),
                PollFd::new(&*mounts, PollFlags::PRI | PollFlags::ERR),
                PollFd::new(&*names, PollFlags::IN),
            ];
            let polled = poll(&mut on, wait.as_ref());
            let since = Instant::now();
            let (stopped, moved) = (!on[0].revents().is_empty(), !on[1].revents().is_empty());
            if stopped || !reins.populated() {
                break;
            }
            let looked = match polled {
                Ok(_) => Self::look(&me, group.as_deref(), moved, since),
                Err(rustix::io::Errno::INTR) => continue,
                Err(errno) => Err(format!(
                    "its covers can no longer be watched: {}",
                    std::io::Error::from(errno)
                )),
            };
            if let Err(why) = looked {
                end(init, &reins, &told, since, why);
                break;
            }
        }
        lock(&me).tell_what_is_left();
        leash.let_go();
    }

    /// When there is something to look at though nothing is said, from now.
    fn next_look(&self) -> Option<Duration> {
        let still_open = self.open_looks.iter().map(|(at, ..)| *at).min();
        let now = Instant::now();
        [self.came.next_look(), still_open]
            .into_iter()
            .flatten()
            .min()
            .map(|at| at.saturating_duration_since(now))
    }

    /// Look at what happened to `me`'s sandbox, and at whatever is due: `moved` where its mounts
    /// did.
    fn look(
        me: &Arc<Mutex<Self>>,
        group: Option<&Group>,
        moved: bool,
        since: Instant,
    ) -> Result<(), Refused> {
        let fell = {
            let mut this = lock(me);
            let concerned = this.hear()?;
            if concerned {
                // One of the folders on the way to a cover may be another now, or there again.
                this.follow()
                    .map_err(|e| format!("the folders its covers lie in cannot be watched: {e}"))?;
            }
            // A name says little by itself: that of a folder on the way to a cover is made and
            // moved by the sandbox's own processes. What is seen to stand needs no pause, since
            // whatever happens after is said again.
            moved || concerned && !(this.all_there() && this.all_stand().unwrap_or(false))
        };
        if fell {
            Self::attend_together(me, group, since)?;
        }
        Self::look_what_is_open(me, group)?;
        let hidden = lock(me).look_at_what_came()?;
        if hidden {
            Self::attend_together(me, group, since)?;
        }
        Ok(())
    }

    /// Tell of what fell, what was covered there for the first time apart, and of what came and is
    /// there no longer.
    fn tell(&mut self, fell: Option<Fell>) {
        let mut told = Vec::new();
        if let Some(fell) = &fell {
            let (new, again): (Vec<Fallen>, Vec<Fallen>) =
                (fell.covers.iter().cloned()).partition(|cover| self.new.remove(&cover.path));
            told.extend([(CoverOutcome::Hidden, new), (fell.outcome, again)]);
        }
        let taken = std::mem::take(&mut self.taken);
        told.push((CoverOutcome::NoLongerThere, taken.into_iter().collect()));
        let paused_for = fell.as_ref().map_or(Duration::ZERO, |fell| fell.paused_for);
        let open_for = fell.map_or(Duration::ZERO, |fell| fell.open_for);
        for (outcome, covers) in told {
            if !covers.is_empty() {
                (self.told)(Fell {
                    outcome,
                    covers,
                    open_for,
                    paused_for,
                    ended: None,
                });
            }
        }
    }

    /// Have `work` done with `me`'s sandbox and every other of `group` paused, so that none hands
    /// another anything meanwhile. The others go on whatever comes of it, but for those it ended,
    /// and `me`'s only where nothing is refused.
    fn paused_together<T>(
        me: &Arc<Mutex<Self>>,
        group: Option<&Group>,
        work: impl FnOnce(&mut Self, &mut Vec<&mut Self>) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        let _turn = group.map(|group| lock(&group.turn));
        let others = group.map(|group| group.others(me)).unwrap_or_default();
        let mut others: Vec<MutexGuard<'_, Self>> = others.iter().map(|o| lock(o)).collect();
        let mut this = lock(me);
        let mut paused: Vec<&mut Self> = Vec::new();
        for other in &mut others {
            if !other.reins.populated() {
                continue;
            }
            match other.reins.pause(true) {
                Ok(()) => paused.push(&mut **other),
                Err(why) => end(other.init, &other.reins, &other.told, Instant::now(), why),
            }
        }
        let done = this
            .reins
            .pause(true)
            .and_then(|()| work(&mut this, &mut paused));
        for other in paused {
            if other.reins.populated()
                && let Err(why) = other.reins.pause(false)
            {
                end(other.init, &other.reins, &other.told, Instant::now(), why);
            }
        }
        let done = done?;
        this.reins.pause(false)?;
        Ok(done)
    }

    /// Attend to `me`'s sandbox and to every other of `group`, and tell of each what fell.
    fn attend_together(
        me: &Arc<Mutex<Self>>,
        group: Option<&Group>,
        since: Instant,
    ) -> Result<(), Refused> {
        let mine = Self::paused_together(me, group, |this, others| {
            let mine = this.attend_paused(since);
            for other in others {
                match other.attend_paused(since) {
                    Ok(fell) => other.tell(fell),
                    Err(why) => end(other.init, &other.reins, &other.told, since, why),
                }
            }
            mine
        })?;
        lock(me).tell(mine);
        Ok(())
    }

    /// Pause the sandbox, lay what fell, and let it go on: what fell, or nothing where every cover
    /// stood.
    fn attend(&mut self, since: Instant) -> Result<Option<Fell>, Refused> {
        self.reins.pause(true)?;
        let fell = self.attend_paused(since)?;
        self.reins.pause(false)?;
        Ok(fell)
    }

    /// Lay what fell of the sandbox's covers, which is paused, until every path is seen covered
    /// after everything said by then was taken.
    fn attend_paused(&mut self, since: Instant) -> Result<Option<Fell>, Refused> {
        let paused = Instant::now();
        let mut laid = BTreeSet::new();
        let mut quiet = QUIET;
        let mut tried = 0;
        loop {
            // What is outside goes on changing, so that what was seen may be otherwise by the time
            // it is laid: tried again, and an end only where it is no accident.
            match self.lay_what_is_missing(&mut laid) {
                Ok(true) => {
                    tried = 0;
                    let more = paused.elapsed() <= PAUSED_AT_MOST && self.more_comes(quiet)?;
                    if !more && !self.hold_other_names(&laid)? {
                        break;
                    }
                }
                Ok(false) => {
                    if paused.elapsed() > UNCOVERED_AT_MOST {
                        return Err(
                            "it was replaced again and again without rest, and could not be \
                             covered in time"
                                .to_owned(),
                        );
                    }
                }
                Err(why) => {
                    tried += 1;
                    if tried >= TRIED_AGAIN {
                        return Err(why);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            quiet = QUIET_AGAIN;
        }
        self.came_at.clear();
        self.held_past(&laid)?;
        let secrets: BTreeSet<usize> = laid
            .iter()
            .filter(|(_, fallen)| matches!(fallen.what, What::Secret | What::Configuration))
            .map(|(cover, _)| *cover)
            .collect();
        if !secrets.is_empty() {
            self.seek_other_names(&secrets);
            let at = Instant::now() + STILL_OPEN[0];
            self.open_looks.push((at, secrets, false));
        }
        if laid.is_empty() {
            return Ok(None);
        }
        let covers: BTreeSet<Fallen> = laid.into_iter().map(|(_, fallen)| fallen).collect();
        Ok(Some(Fell {
            outcome: CoverOutcome::LaidAgain,
            covers: covers.into_iter().collect(),
            open_for: paused.saturating_duration_since(since),
            paused_for: paused.elapsed(),
            ended: None,
        }))
    }

    /// Lay what is missing now, adding it to `laid`, whatever comes of the rest: whether, looked at
    /// once more, every path is covered.
    fn lay_what_is_missing(
        &mut self,
        laid: &mut BTreeSet<(usize, Fallen)>,
    ) -> Result<bool, Refused> {
        self.take_what_was_said()?;
        self.hide_what_was_mounted()?;
        self.follow()
            .map_err(|e| format!("the folders its covers lie in cannot be watched: {e}"))?;
        let places = self.places()?;
        let mut reached = false;
        if !self.stand(&places).unwrap_or(false) {
            let order: Vec<Place> = places.iter().map(|one| one.place.clone()).collect();
            let answer = self.step(&order)?;
            reached = !answer.reached.is_empty();
            laid.extend(answer.laid.iter().map(|&at| {
                let fallen = Fallen {
                    path: places[at].place.target.clone(),
                    what: places[at].what,
                };
                (places[at].cover, fallen)
            }));
            self.know_what_was_laid(&places)?;
            // What is held read-only and is another now is looked in as a launch does.
            let mut found = false;
            for &at in &answer.laid {
                if places[at].what == What::ReadOnly {
                    found |= self.cover_what_is_in(places[at].shown, &places[at].relative)?;
                }
            }
            if let Some(why) = answer.failed {
                return Err(why);
            }
            if found {
                return Ok(false);
            }
        }
        // Laying one changes the mounts too, and names are heard a little after what they tell of:
        // taken first, so that whatever is said after the look below is of something it did not
        // see.
        self.take_what_was_said()?;
        let covered = match self.view {
            Some(_) => self.all_stand()?,
            // The step looked from inside, which is all there is.
            None => !reached,
        };
        Ok(covered && !self.hide_what_was_mounted()?)
    }

    /// Take what the kernel has said of the mounts and of names by now.
    fn take_what_was_said(&mut self) -> Result<(), Refused> {
        let mut on = [PollFd::new(&*self.mounts, PollFlags::PRI | PollFlags::ERR)];
        let _ = poll(&mut on, Some(&rustix::time::Timespec::default()));
        self.hear().map(|_| ())
    }

    /// Whether anything more happened within `quiet`, or a covered path that was removed came
    /// again within [`COMES_AGAIN_WITHIN`].
    fn more_comes(&mut self, quiet: Duration) -> Result<bool, Refused> {
        let absent: Vec<(usize, Cover)> = (self.plan.covers.iter().enumerate())
            .filter(|(_, cover)| !self.gone.contains(cover) && !self.there(cover))
            .map(|(at, cover)| (at, cover.clone()))
            .collect();
        let until = Instant::now()
            + if absent.is_empty() {
                quiet
            } else {
                COMES_AGAIN_WITHIN
            };
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                for (at, cover) in absent {
                    // Something came there first, which its person may have saved and a process may
                    // have taken away again.
                    if self.came_at.contains(&at) {
                        self.taken.insert(Fallen {
                            path: below(&self.plan.shown[cover.shown].target, &cover.relative),
                            what: cover.what,
                        });
                    }
                    self.gone.insert(cover);
                }
                return Ok(false);
            }
            let wait = rustix::time::Timespec::try_from(left).map_err(|e| e.to_string())?;
            let mut on = [
                PollFd::new(&*self.mounts, PollFlags::PRI | PollFlags::ERR),
                PollFd::new(&*self.names, PollFlags::IN),
            ];
            match poll(&mut on, Some(&wait)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(std::io::Error::from(errno).to_string()),
            }
            let moved = !on[0].revents().is_empty();
            if self.hear()? || moved {
                return Ok(true);
            }
        }
    }

    /// Whether something is at every cover's path but those already seen to be gone.
    fn all_there(&self) -> bool {
        (self.plan.covers.iter()).all(|cover| self.gone.contains(cover) || self.there(cover))
    }

    /// Whether anything is at `cover`'s path.
    fn there(&self, cover: &Cover) -> bool {
        self.on_host(cover.shown, &cover.relative)
    }

    /// Whether anything is at `relative` of a folder shown, outside.
    fn on_host(&self, shown: usize, relative: &str) -> bool {
        let (parent, name) = parted(relative);
        (self.plan.shown[shown].folder(parent).ok().flatten()).is_some_and(|folder| {
            rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
        })
    }

    /// Whether every path to be covered now is, as the sandbox reaches it.
    fn all_stand(&self) -> Result<bool, Refused> {
        self.stand(&self.places()?)
    }

    /// The same of `places`. What is there outside and reached nowhere inside is no more known to be
    /// covered than what is reached uncovered: a folder it lies in was moved within the sandbox.
    fn stand(&self, places: &[Laid]) -> Result<bool, Refused> {
        let Some(view) = &self.view else {
            return Ok(false);
        };
        for shown in &self.plan.shown {
            let here = view.reach(&shown.target)?;
            let same = here.is_some_and(|here| {
                matches!((super::reached(&here), shown.is()), (Ok(here), Ok(there)) if here == there)
            });
            if !same {
                return Err(format!(
                    "`{}` was moved within it, where what is hidden there cannot be looked at",
                    super::told::place(&shown.target)
                ));
            }
        }
        for (nth, one) in places.iter().enumerate() {
            match view.reach(&one.place.target)? {
                Some(at) if view.covered(&one.place, &at)? => {}
                Some(_) => return Ok(false),
                // Beneath a cover that hides the whole of a folder.
                None if places[..nth]
                    .iter()
                    .any(|outer| lies_in(&one.place.target, &outer.place.target)) => {}
                None if !self.on_host(one.shown, &one.relative) => {}
                None => {
                    return Err(format!(
                        "`{}` cannot be found within it to be looked at",
                        super::told::place(&one.place.target)
                    ));
                }
            }
        }
        Ok(true)
    }

    /// Watch each folder a cover lies in, and each on the way to it, as they are now.
    fn follow(&mut self) -> std::io::Result<()> {
        let mut wanted: BTreeMap<(usize, String), BTreeSet<String>> = BTreeMap::new();
        for cover in &self.plan.covers {
            let mut at = cover.relative.as_str();
            while !at.is_empty() {
                let (parent, name) = parted(at);
                let names = wanted.entry((cover.shown, parent.to_owned())).or_default();
                names.insert(name.to_owned());
                at = parent;
            }
        }
        // One that was removed holds nothing any more.
        self.folders.retain(|_, folder| {
            (folder.held.as_ref())
                .is_none_or(|held| rustix::fs::fstat(held).is_ok_and(|stat| stat.st_nlink > 0))
        });
        let held = (self.folders.values()).filter(|folder| folder.held.is_some());
        if held.count() > wanted.len() + MOST_MORE {
            return Err(std::io::Error::other(
                "the folders they lie in were moved aside too often",
            ));
        }
        for ((shown, relative), names) in wanted {
            let Some(held) = self.plan.shown[shown].folder(&relative)? else {
                continue;
            };
            let listened = names.iter().map(std::ffi::OsString::from);
            let watch = self.names.also(&held, listened, None, false)?;
            let folder = self.folders.entry(watch).or_insert_with(|| Folder {
                shown,
                held: None,
                was: BTreeSet::new(),
                concerns: BTreeSet::new(),
            });
            folder.held.get_or_insert(held);
            folder.was.insert(relative);
            folder.concerns.extend(names);
        }
        Ok(())
    }

    /// Every path to be covered as things stand, an outer one before what lies in it: each cover
    /// at its path, and in the folder it lay in, wherever that is now.
    fn places(&self) -> Result<Vec<Laid>, Refused> {
        let refused = |relative: &str, e: std::io::Error| {
            format!("`{relative}` can no longer be looked at: {e}")
        };
        let mut found: BTreeMap<(usize, String), (With, usize)> = BTreeMap::new();
        for (nth, cover) in self.plan.covers.iter().enumerate() {
            let shown = &self.plan.shown[cover.shown];
            let (parent, name) = parted(&cover.relative);
            let mut at: Vec<(String, OwnedFd)> = Vec::new();
            if let Some(folder) = shown
                .folder(parent)
                .map_err(|e| refused(&cover.relative, e))?
            {
                at.push((cover.relative.clone(), folder));
            }
            for folder in self.folders.values() {
                let (true, Some(held)) = (folder.shown == cover.shown, &folder.held) else {
                    continue;
                };
                if !folder.was.contains(parent) {
                    continue;
                }
                let now = shown
                    .whereabouts(held)
                    .map_err(|e| refused(&cover.relative, e))?;
                if let Some(now) = now.map(|now| below(&now, name))
                    && now != cover.relative
                {
                    let held = held.try_clone().map_err(|e| refused(&now, e))?;
                    at.push((now, held));
                }
            }
            for (relative, folder) in at {
                if let Some(with) = self.with(cover, &folder, name, &relative)? {
                    found.entry((cover.shown, relative)).or_insert((with, nth));
                }
            }
        }
        // By path, so that a folder comes before what is in it.
        Ok(found
            .into_iter()
            .map(|((shown, relative), (with, cover))| Laid {
                place: Place {
                    target: below(&self.plan.shown[shown].target, &relative),
                    with,
                },
                what: self.plan.covers[cover].what,
                cover,
                shown,
                relative,
            })
            .collect())
    }

    /// What lies over `name` in `folder` as things stand, for `cover`; nothing where it needs none.
    fn with(
        &self,
        cover: &Cover,
        folder: &OwnedFd,
        name: &str,
        relative: &str,
    ) -> Result<Option<With>, Refused> {
        let stat = match rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(None),
            Err(errno) => return Err(format!("`{relative}`: {}", std::io::Error::from(errno))),
        };
        let kind = FileType::from_raw_mode(stat.st_mode);
        let empty = || Some(With::Held(super::EMPTY.to_owned()));
        Ok(match (cover.what, kind) {
            // As a launch refuses: laying it would follow it.
            (What::ReadOnly | What::Shown(_), FileType::Symlink) => {
                return Err(format!(
                    "`{relative}` is a link now, which cannot be held in place"
                ));
            }
            (What::ReadOnly, _) => Some(With::Itself),
            (What::Shown(nth), _) => Some(With::Held(super::shown_name(nth))),
            (What::Secret, FileType::Directory) => Some(With::Held(super::EMPTY_FOLDER.to_owned())),
            (What::Secret, FileType::Symlink) => None,
            (What::Secret, _) => empty(),
            (What::Channel, FileType::Socket | FileType::Fifo) => empty(),
            (What::Channel, _) => None,
            (What::Configuration, FileType::RegularFile) => {
                self.without_credential(cover.shown, relative)?
            }
            (What::Configuration, FileType::Directory) => {
                Some(With::Held(super::EMPTY_FOLDER.to_owned()))
            }
            (What::Configuration, FileType::Symlink) => None,
            (What::Configuration, _) => empty(),
        })
    }

    /// The copy of a configuration that lies over it, written for what is there now, as a launch
    /// judges it; nothing where it holds no credential. One that cannot be judged is hidden whole.
    fn without_credential(&self, shown: usize, relative: &str) -> Result<Option<With>, Refused> {
        let hidden = || Ok(Some(With::Held(super::EMPTY.to_owned())));
        let masks = match self.plan.judge.masks(&self.plan.shown[shown], relative) {
            Ok(Some(masks)) => masks,
            Ok(None) => return hidden(),
            Err(why) => {
                tracing::warn!(%relative, %why, "a configuration cannot be judged, and is hidden");
                return hidden();
            }
        };
        let Some(mask) = masks.into_iter().find(|mask| mask.relative == relative) else {
            return Ok(None);
        };
        let MaskKind::Redacted(copy) = mask.kind else {
            return hidden();
        };
        let refused = |e: std::io::Error| format!("`{relative}`: {e}");
        let named = super::copy_name(&copy);
        let path = self.plan.held.join(&named);
        if !path.exists() {
            let new = self.plan.held.join(".new");
            std::fs::write(&new, copy).map_err(refused)?;
            std::fs::rename(&new, &path).map_err(refused)?;
        }
        Ok(Some(With::Held(named)))
    }

    /// Cover what was mounted outside since the launch and came into a folder shown: a vault its
    /// person opened, another machine's folder. No process of the sandbox can have put it there, and
    /// a folder shown read-only shows it writable. Whether there was any.
    fn hide_what_was_mounted(&mut self) -> Result<bool, Refused> {
        let table =
            mounted(self.init).map_err(|e| format!("its mounts can no longer be read: {e}"))?;
        if table.len() > self.launched_with + MOST_MORE {
            return Err(format!(
                "it came to more than {MOST_MORE} mounts beyond those it began with"
            ));
        }
        // The kernel gives the number of one that is gone to another.
        let there: BTreeSet<u64> = table.iter().map(|(id, _)| *id).collect();
        self.known.retain(|id| there.contains(id));
        let mut any = false;
        for (id, place) in table {
            if self.known.contains(&id) {
                continue;
            }
            for (at, shown) in self.plan.shown.iter().enumerate() {
                let Some(rest) = place.strip_prefix(shown.target.as_bytes()) else {
                    continue;
                };
                let relative = match rest {
                    [] => {
                        return Err(format!(
                            "something was mounted over `{}` while it ran",
                            super::told::place(&shown.target)
                        ));
                    }
                    [b'/', relative @ ..] => relative,
                    _ => continue,
                };
                let relative = std::str::from_utf8(relative).map_err(|_| {
                    "something was mounted while it ran at a name that is no text, where it cannot \
                     be hidden"
                        .to_owned()
                })?;
                let cover = Cover {
                    shown: at,
                    relative: relative.to_owned(),
                    what: What::Secret,
                };
                self.new.insert(below(&shown.target, relative));
                if !self.plan.covers.contains(&cover) {
                    self.plan.covers.push(cover);
                }
                any = true;
            }
            self.known.insert(id);
        }
        Ok(any)
    }

    /// Know the mounts just laid at `places` for the host's own.
    fn know_what_was_laid(&mut self, places: &[Laid]) -> Result<(), Refused> {
        let at: BTreeSet<&[u8]> = (places.iter())
            .map(|one| one.place.target.as_bytes())
            .collect();
        let table =
            mounted(self.init).map_err(|e| format!("its mounts can no longer be read: {e}"))?;
        let laid = table.into_iter().filter(|(_, place)| at.contains(&**place));
        self.known.extend(laid.map(|(id, _)| id));
        Ok(())
    }

    /// Refuse to let it go on where one of its processes took hold of what may not be written before
    /// it was covered again, or may have: it would go on past the cover.
    fn held_past(&self, laid: &BTreeSet<(usize, Fallen)>) -> Result<(), Refused> {
        let paths: Vec<String> = (laid.iter())
            .filter(|(_, fallen)| fallen.what == What::ReadOnly)
            .map(|(_, fallen)| fallen.path.clone())
            .collect();
        if paths.is_empty() {
            return Ok(());
        }
        let laid: BTreeSet<usize> = (laid.iter())
            .filter(|(_, fallen)| fallen.what == What::ReadOnly)
            .map(|(cover, _)| *cover)
            .collect();
        let within: Vec<(usize, String)> = (self.places()?.into_iter())
            .filter(|one| laid.contains(&one.cover))
            .map(|one| (one.shown, one.relative))
            .collect();
        let mut nameless = BTreeSet::new();
        let held = reached_past(&self.reins, &paths, &Past::ToWrite, &mut nameless)?;
        match self.or_by_no_name(held, &within, &nameless)? {
            Held::Nothing => Ok(()),
            Held::This(what) | Held::Perhaps(what) => Err(format!(
                "{what} just as it was replaced, and could have gone on changing what is there now"
            )),
        }
    }

    /// Look, where it is due, whether a process of the sandbox, or of one of `group`, still has open
    /// what was opened of a secret before that was hidden again: it would read whatever is saved in
    /// it from then on. One that has at the last look is ended; where it cannot be told, the person
    /// is.
    fn look_what_is_open(me: &Arc<Mutex<Self>>, group: Option<&Group>) -> Result<(), Refused> {
        let now = Instant::now();
        let due: Vec<_> = {
            let mut this = lock(me);
            let looks = std::mem::take(&mut this.open_looks);
            let (due, later) = looks.into_iter().partition(|(at, ..)| *at <= now);
            this.open_looks = later;
            due
        };
        if due.is_empty() {
            return Ok(());
        }
        Self::paused_together(me, group, |this, others| {
            for (_, covers, last) in due {
                // Where each is now, and which file that is, whatever it was called when it was
                // taken.
                let (mut paths, mut files, mut fallen) = (Vec::new(), Vec::new(), Vec::new());
                let mut within = Vec::new();
                for one in this.places()? {
                    if covers.contains(&one.cover) {
                        files.extend(this.file_at(one.shown, &one.relative));
                        fallen.push(Fallen {
                            path: one.place.target.clone(),
                            what: one.what,
                        });
                        paths.push(one.place.target);
                        within.push((one.shown, one.relative));
                    }
                }
                let here: &Self = this;
                let look = |watch: &Self| {
                    let made_of = watch.made_of()?;
                    let past = Past::ToRead {
                        covers: &made_of,
                        files: &files,
                    };
                    let mut nameless = BTreeSet::new();
                    let held = reached_past(&watch.reins, &paths, &past, &mut nameless)?;
                    // What cannot be looked for may be it.
                    here.or_by_no_name(held, &within, &nameless)
                        .or_else(|why| Ok::<_, Refused>(Held::Perhaps(why)))
                };
                let kept = |what: &str| {
                    format!(
                        "{what} from the moment it was replaced on, and could have read whatever \
                         you save in it"
                    )
                };
                let mut again = false;
                for other in others.iter_mut() {
                    match look(other)? {
                        Held::Nothing => {}
                        Held::This(what) if last => {
                            end(other.init, &other.reins, &other.told, now, kept(&what));
                        }
                        Held::Perhaps(_) if last => other.tell_it_may_be_open(&fallen),
                        Held::This(_) | Held::Perhaps(_) => again = true,
                    }
                }
                match look(here)? {
                    Held::Nothing => {}
                    Held::This(what) if last => return Err(kept(&what)),
                    Held::Perhaps(_) if last => this.tell_it_may_be_open(&fallen),
                    Held::This(_) | Held::Perhaps(_) => again = true,
                }
                if again {
                    this.open_looks.push((now + STILL_OPEN[1], covers, true));
                }
            }
            Ok(())
        })
    }

    /// `held`, or, where that is nothing known, what of `nameless` is a file at one of `within`, each
    /// a folder shown and a path in it.
    fn or_by_no_name(
        &self,
        held: Held,
        within: &[(usize, String)],
        nameless: &BTreeSet<Nameless>,
    ) -> Result<Held, Refused> {
        if matches!(held, Held::This(_)) || nameless.is_empty() {
            return Ok(held);
        }
        // What is in memory is told by the number of its file alone, so only one of a file system
        // that is shown counts: a program's own shared memory has such numbers too.
        let shown: BTreeSet<Device> = systems(self.init)
            .map_err(|e| format!("its mounts can no longer be read: {e}"))?
            .into_iter()
            .filter(|(_, at)| (self.plan.shown.iter()).any(|one| one.target.as_bytes() == &**at))
            .map(|(device, _)| device)
            .collect();
        let is = |file: Reached| {
            nameless.iter().any(|held| match held {
                Nameless::File(held) => *held == file,
                Nameless::Mapped(device, inode) => *inode == file.1 && shown.contains(device),
            })
        };
        let known = (self.found_in(within, is)?).map(|(shown, path)| {
            let at = super::told::place(&below(&self.plan.shown[shown].target, &path));
            Held::This(format!(
                "a program in it had `{at}` open by a name that is gone"
            ))
        });
        Ok(known.unwrap_or(held))
    }

    fn tell_it_may_be_open(&self, fallen: &[Fallen]) {
        (self.told)(Fell {
            outcome: CoverOutcome::MayBeOpen,
            covers: fallen.to_vec(),
            open_for: Duration::ZERO,
            paused_for: Duration::ZERO,
            ended: None,
        });
    }

    /// Which file is at `relative` of a folder shown, outside.
    fn file_at(&self, shown: usize, relative: &str) -> Option<Reached> {
        let (parent, name) = parted(relative);
        let folder = self.plan.shown[shown].folder(parent).ok()??;
        let stat = rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        Some(super::identity(&stat))
    }

    /// Which files covers are made of.
    fn made_of(&self) -> Result<Vec<Reached>, Refused> {
        let refused = |e: std::io::Error| format!("what its covers are made of: {e}");
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.plan.held).map_err(refused)? {
            use std::os::unix::fs::MetadataExt as _;
            let about = entry.and_then(|entry| entry.metadata()).map_err(refused)?;
            out.push((about.dev(), about.ino()));
        }
        Ok(out)
    }

    /// Have the step look from inside and lay what is missing.
    fn step(&self, places: &[Place]) -> Result<Answer, Refused> {
        use std::io::{Read as _, Write as _};
        let refused = |e: std::io::Error| format!("its covers cannot be laid: {e}");
        let (program, arguments) = (self.plan.step.split_first())
            .ok_or_else(|| "this host names nothing that lays covers".to_owned())?;
        let mut child = std::process::Command::new(program)
            .args(arguments)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(refused)?;
        let order = serde_json::to_vec(&Order {
            init: self.init,
            places: places.to_vec(),
        })
        .map_err(|e| e.to_string())?;
        if let Some(mut told) = child.stdin.take() {
            told.write_all(&order).map_err(refused)?;
        }
        let Some(mut said) = child.stdout.take() else {
            return Err("its covers cannot be laid: the step says nothing".to_owned());
        };
        let wait = rustix::time::Timespec::try_from(LAID_WITHIN).map_err(|e| e.to_string())?;
        let answered = poll(&mut [PollFd::new(&said, PollFlags::IN)], Some(&wait));
        if !matches!(answered, Ok(1..)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("its covers were not laid in time".to_owned());
        }
        let mut answer = String::new();
        said.read_to_string(&mut answer).map_err(refused)?;
        child.wait().map_err(refused)?;
        serde_json::from_str(&answer).map_err(|e| format!("its covers cannot be laid: {e}"))
    }
}

/// `name` in the folder `within`, which is empty for the top.
fn below(within: &str, name: &str) -> String {
    match (within, name) {
        ("", name) => name.to_owned(),
        (within, "") => within.to_owned(),
        (within, name) => format!("{within}/{name}"),
    }
}

/// The folder a path lies in, empty for the top, and its name in it.
fn parted(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// Whether `path` lies in the folder `within`.
fn lies_in(path: &str, within: &str) -> bool {
    path.strip_prefix(within)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether the process `pid` has ended, reaped or not, or is ending.
fn gone(pid: u32) -> bool {
    super::holders::gone(Path::new(&format!("/proc/{pid}")))
}

/// Every mount of the sandbox whose init is `init`: what the kernel numbers it, and where it is, as
/// the sandbox sees it.
fn mounted(init: u32) -> std::io::Result<Vec<(u64, Vec<u8>)>> {
    let table = std::fs::read(format!("/proc/{init}/mountinfo"))?;
    Ok(table
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            // `id parent device root place options...`
            let mut fields = line.split(|&byte| byte == b' ');
            let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
            Some((id, unescaped(fields.nth(3)?)))
        })
        .collect())
}

/// The device each mount's file system is on, and where the mount is.
fn systems(init: u32) -> std::io::Result<Vec<(Device, Vec<u8>)>> {
    let table = std::fs::read(format!("/proc/{init}/mountinfo"))?;
    Ok(table
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&byte| byte == b' ');
            let (major, minor) = std::str::from_utf8(fields.nth(2)?).ok()?.split_once(':')?;
            let device = (major.parse().ok()?, minor.parse().ok()?);
            Some((device, unescaped(fields.nth(1)?)))
        })
        .collect())
}

/// A path as the kernel's table of mounts writes it, read back: what would end a field is written
/// as three digits.
fn unescaped(written: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(written.len());
    let mut rest = written;
    while let [first, after @ ..] = rest {
        rest = after;
        if *first == b'\\'
            && let [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ] = rest
        {
            out.push(((a - b'0') << 6) | ((b - b'0') << 3) | (c - b'0'));
            rest = after;
        } else {
            out.push(*first);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_place_in_the_table_of_mounts_is_read_as_it_is_named() {
        for (written, named) in [
            ("/workspace/.env", "/workspace/.env"),
            ("/workspace/a\\040b\\011c\\134d", "/workspace/a b\tc\\d"),
            ("/workspace/\\04", "/workspace/\\04"),
        ] {
            assert_eq!(super::unescaped(written.as_bytes()), named.as_bytes());
        }
    }
}
