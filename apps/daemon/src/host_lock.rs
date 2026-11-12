//! The data directory's host lock and the record it holds.
//!
//! One host works in a data directory at a time, since each runs recovery when
//! it starts and recovery ends as lost what no live host is running. The lock
//! is `<data>/host.lock`, taken with `File::try_lock`, and it alone decides
//! exclusion. The file also holds a record of its holder: its pid, the
//! process's start time, its executable's identity, when it started and when it
//! last beat, rewritten each minute while it holds the lock ([`HEARTBEAT`]).
//! `oath daemon status` and `oath daemon stop --signal` read it, and recovery
//! keeps the last sign of life a dead host's record held, so every host that
//! takes the lock reads the record it finds before it writes its own
//! ([`HostLock::previous`]). The record is never trusted for exclusion: a
//! record that names a live process proves nothing a held lock does not.
//!
//! A host's record carries the last sign of life of the host before it
//! ([`HostRecord::inherited`]) from the moment it takes the lock until its
//! recovery has recorded that time on the turns it interrupts, so a host
//! that fails between the two, as one refused by its configuration or its
//! store's migration does, leaves the dead host's time to the next host
//! rather than its own start.

use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::time::{Clock, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, DaemonResult};

/// The lock file's name in the data directory.
pub const LOCK_FILE: &str = "host.lock";

/// How often a host rewrites its record's heartbeat while it holds the
/// lock.
///
/// **Provisional**: a minute bounds how much later than the truth a dead host's
/// last sign of life is read, which the hour of `CONTINUE_WITHIN` dwarfs, at
/// the cost of one small write a minute.
pub const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(60);

/// The largest record read, in bytes. **Provisional**: a record is a few
/// hundred bytes, and a lock file grown past this was not written by a
/// host.
const MAX_RECORD_BYTES: u64 = 16 * 1024;

/// Which kind of host holds the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HostRole {
    /// `oath daemon run`.
    Daemon,
    /// A command running its host in process, or `oath doctor`.
    Command,
}

/// What an executable file is, by what its inode says rather than by its
/// path: a file replaced by rename, or rewritten, is another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableIdentity {
    /// The device holding it.
    pub device: u64,
    /// Its inode.
    pub inode: u64,
    /// Its size, in bytes.
    pub size: u64,
    /// Its change time, in nanoseconds since the epoch.
    pub changed_nanos: i128,
}

impl ExecutableIdentity {
    /// This process's executable, as `/proc/self/exe` names it: the file
    /// the process runs, whether its path still names it or not.
    ///
    /// # Errors
    ///
    /// When it cannot be read.
    pub fn current() -> std::io::Result<Self> {
        Ok(Self::of(&std::fs::metadata("/proc/self/exe")?))
    }

    /// Whether `other` is the same file: the same device, inode and size.
    ///
    /// Not its change time, which a hard link made or a `chmod` moves
    /// without replacing the file, and a running executable cannot be
    /// rewritten in place (`ETXTBSY`): a file replaced by rename is another
    /// inode, and that is what replaced means.
    #[must_use]
    pub const fn same_file(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode && self.size == other.size
    }

    /// The executable `metadata` describes.
    #[must_use]
    pub fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            changed_nanos: i128::from(metadata.ctime()) * 1_000_000_000
                + i128::from(metadata.ctime_nsec()),
        }
    }
}

/// The last sign of life of a host before a record's holder, which the
/// holder carries until its recovery has recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritedLife {
    /// When that host was last known alive.
    pub alive_at: Timestamp,
    /// Whether the holder's recovery had read the store's latest event
    /// into `alive_at` before it wrote any event of its own: then the
    /// store's later events are the holder's, and `alive_at` stands
    /// alone; else it is a heartbeat, read beside the store's latest event.
    #[serde(default)]
    pub events_read: bool,
}

impl InheritedLife {
    /// What a recovery reads it as.
    #[must_use]
    pub const fn previous_host(self) -> oath_runtime::recovery::PreviousHost {
        if self.events_read {
            oath_runtime::recovery::PreviousHost::KnownAliveAt(self.alive_at)
        } else {
            oath_runtime::recovery::PreviousHost::BeatAt(self.alive_at)
        }
    }
}

/// What a host's lock file says of the host that holds it, or held it last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRecord {
    /// The record's form, 1.
    pub version: u32,
    /// The kind of host.
    pub role: HostRole,
    /// Its process.
    pub pid: u32,
    /// The process's start time, in clock ticks since boot, as the
    /// twenty-second field of `/proc/<pid>/stat` gives it: what tells the
    /// process from a later one given the same pid.
    pub process_started: u64,
    /// Its executable's path as `/proc/self/exe` read at its start.
    pub executable: PathBuf,
    /// Its executable's identity at its start.
    pub executable_identity: ExecutableIdentity,
    /// The names of the variables its environment held at its start, in
    /// order, never a value: what `oath daemon status` shows of the
    /// daemon's fixed environment, since a host's process is not dumpable and
    /// its `/proc` environment is no one's to read.
    #[serde(default)]
    pub environment: Vec<String>,
    /// When it took the lock.
    pub started_at: Timestamp,
    /// When it last said it was alive.
    pub heartbeat_at: Timestamp,
    /// The last sign of life of the host before it, while its recovery has
    /// not yet recorded it: copied from the record it found when it took
    /// the lock, and cleared once its recovery has run. Additive: a record
    /// without it, an older build's, reads as carrying none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<InheritedLife>,
}

impl HostRecord {
    /// The record this process writes, as a host of `role`, at `now`.
    ///
    /// # Errors
    ///
    /// When this process's start time or executable cannot be read.
    pub fn of_this_process(role: HostRole, now: Timestamp) -> std::io::Result<Self> {
        let pid = std::process::id();
        let process_started = process_start(pid).ok_or_else(|| {
            std::io::Error::other("this process's start time cannot be read from /proc")
        })?;
        Ok(Self {
            version: 1,
            role,
            pid,
            process_started,
            executable: std::fs::read_link("/proc/self/exe")?,
            executable_identity: ExecutableIdentity::current()?,
            environment: {
                let mut names: Vec<String> = std::env::vars_os()
                    .map(|(name, _)| name.to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            },
            started_at: now,
            heartbeat_at: now,
            inherited: None,
        })
    }

    /// What this record says of the host whose death the next host's
    /// recovery settles: the time it carries for the host before it, where
    /// it carries one, since its holder then failed before recording it;
    /// else its own heartbeat.
    #[must_use]
    pub fn as_previous(&self) -> InheritedLife {
        self.inherited.unwrap_or(InheritedLife {
            alive_at: self.heartbeat_at,
            events_read: false,
        })
    }

    /// The record `data_dir`'s lock file holds, if it holds one this build
    /// reads. Read without the lock, so it may be a dead host's, or one
    /// being rewritten, which reads as none.
    #[must_use]
    pub fn read(data_dir: &Path) -> Option<Self> {
        read_from(&mut std::fs::File::open(data_dir.join(LOCK_FILE)).ok()?)
    }

    /// Whether the file at the path its executable was started from is no
    /// longer the one it started from: replaced, as by an install's rename,
    /// or removed. What `oath status`, `oath daemon status` and doctor say, and
    /// what a daemon tells its clients.
    #[must_use]
    pub fn executable_replaced(&self) -> bool {
        self.executable_replaced_by(std::fs::metadata(&self.executable).ok().as_ref())
    }

    /// [`Self::executable_replaced`]'s rule, for a caller that read the
    /// file's metadata itself, as doctor does to say whether it was
    /// replaced or is gone: `now` is the metadata of the file at the path
    /// the executable was started from, `None` where there is none or it
    /// cannot be read. Judged by [`ExecutableIdentity::same_file`], never
    /// the change time, so `oath status`, the daemon's notice and doctor
    /// never disagree.
    #[must_use]
    pub fn executable_replaced_by(&self, now: Option<&std::fs::Metadata>) -> bool {
        now.is_none_or(|found| {
            !self
                .executable_identity
                .same_file(&ExecutableIdentity::of(found))
        })
    }

    /// Whether the process the record names is running now: its pid is a
    /// live process that started when the record says, not a later one
    /// given the same number.
    #[must_use]
    pub fn is_running(&self) -> bool {
        process_start(self.pid) == Some(self.process_started)
    }
}

/// The start time of process `pid`, in clock ticks since boot, if it runs
/// and is not a zombie.
#[must_use]
pub fn process_start(pid: u32) -> Option<u64> {
    use oath_execution::sandbox::orphans::ProcessTable as _;
    oath_execution::sandbox::orphans::Proc.start_time(pid)
}

fn read_from(file: &mut std::fs::File) -> Option<HostRecord> {
    use std::io::Read as _;
    let mut text = String::new();
    file.take(MAX_RECORD_BYTES).read_to_string(&mut text).ok()?;
    // A record rewritten in place is the new one followed, for a moment,
    // by the old one's tail: the first value is the record.
    serde_json::Deserializer::from_str(&text)
        .into_iter::<HostRecord>()
        .next()?
        .ok()
        .filter(|record| record.version == 1)
}

fn write_to(file: &std::fs::File, record: &HostRecord) -> std::io::Result<()> {
    let mut text = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    text.push(b'\n');
    // Written over the old one and then cut to its length, so the file is
    // never empty between the two.
    file.write_all_at(&text, 0)?;
    file.set_len(text.len() as u64)?;
    file.sync_data()
}

/// The host lock of a data directory, held until dropped.
#[derive(Debug)]
pub struct HostLock {
    file: std::fs::File,
    /// The record the lock held when this host took it: the last sign of
    /// life of the host before, which recovery keeps.
    previous: Option<HostRecord>,
    /// This host's own record, when it writes one.
    record: Option<Arc<std::sync::Mutex<HostRecord>>>,
    clock: Option<Arc<dyn Clock>>,
    /// Dropped to end the heartbeat's thread.
    beating: Option<std::sync::mpsc::Sender<()>>,
    beat: Option<std::thread::JoinHandle<()>>,
}

impl HostLock {
    /// The record the lock file held when this host took the lock: the
    /// previous holder's, alive no longer, or `None` when there was none
    /// this build reads.
    #[must_use]
    pub const fn previous(&self) -> Option<&HostRecord> {
        self.previous.as_ref()
    }

    /// This host's own record as last written, if it writes one.
    #[must_use]
    pub fn record(&self) -> Option<HostRecord> {
        self.record.as_ref().map(|record| {
            record
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    /// What this host's recovery begins after
    /// ([`oath_runtime::recovery::HostRecovery::begin_after`]): the last
    /// sign of life its record carries for the host before it, or, for a
    /// lock that writes no record, what the record it found says.
    #[must_use]
    pub fn previous_host(&self) -> Option<oath_runtime::recovery::PreviousHost> {
        match &self.record {
            Some(record) => record
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .inherited
                .map(InheritedLife::previous_host),
            None => self
                .previous
                .as_ref()
                .map(|record| record.as_previous().previous_host()),
        }
    }

    /// Keep `alive_at`, the last sign of life the recovery read beside the
    /// store's events before writing any of its own, in this host's
    /// record, written now; `None`, where nothing was left running, carries
    /// nothing. A lock that writes no record keeps nothing.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn keep_inherited(&self, alive_at: Option<Timestamp>) -> std::io::Result<()> {
        self.carry(alive_at.map(|alive_at| InheritedLife {
            alive_at,
            events_read: true,
        }))
    }

    /// Carry nothing more for the host before: its recovery has recorded
    /// its last sign of life on what it interrupted. Written now; a write
    /// that fails is the next heartbeat's.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn settled(&self) -> std::io::Result<()> {
        self.carry(None)
    }

    fn carry(&self, inherited: Option<InheritedLife>) -> std::io::Result<()> {
        let Some(record) = &self.record else {
            return Ok(());
        };
        let mut record = record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        record.inherited = inherited;
        write_to(&self.file, &record)
    }

    /// Cut the record this lock found to nothing, while the lock is held:
    /// what `oath restore` does once the restored store is in place. The record
    /// was the last sign of life of whatever host last ran here, not of the
    /// host that ran the restored turns, so the next host reads none
    /// ([`HostLock::previous`]), its recovery judges the host before by the
    /// restored store's events alone, and `oath status` names no host.
    ///
    /// # Errors
    ///
    /// When the file cannot be cut, and for a lock that writes a record of
    /// its own ([`hold_host_lock`]), whose record is its holder's and would
    /// be written again at its next heartbeat: only a lock taken as found
    /// ([`hold_host_lock_as_found`]) clears what it found.
    pub fn clear_found(&self) -> std::io::Result<()> {
        if self.record.is_some() {
            return Err(std::io::Error::other(
                "a host writing its own record cannot clear the one it found",
            ));
        }
        self.file.set_len(0)?;
        self.file.sync_data()
    }

    /// Rewrite this host's heartbeat now, as its thread does each
    /// [`HEARTBEAT`].
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn beat(&self) -> std::io::Result<()> {
        let (Some(record), Some(clock)) = (&self.record, &self.clock) else {
            return Ok(());
        };
        beat(&self.file, record, clock.as_ref())
    }
}

fn beat(
    file: &std::fs::File,
    record: &std::sync::Mutex<HostRecord>,
    clock: &dyn Clock,
) -> std::io::Result<()> {
    let mut record = record
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    record.heartbeat_at = clock.now();
    write_to(file, &record)
}

impl Drop for HostLock {
    fn drop(&mut self) {
        // The thread ends first, so the last beat is this one.
        self.beating.take();
        if let Some(thread) = self.beat.take() {
            let _ = thread.join();
        }
        // Its last sign of life is when it let the lock go.
        if let Err(error) = self.beat() {
            tracing::warn!(%error, "the host lock's last heartbeat could not be written");
        }
    }
}

/// Take `data_dir`'s host lock as a host of `role`, the directory judged
/// first, before anything is made in it: made `0700` where it is not
/// there, and refused where it is a link or another user's. One open to others
/// is tightened by the store that opens in it next, which says so
/// ([`oath_store::Database::notices`]).
///
/// The record the lock file held is read before this host's own is
/// written over it, kept as [`HostLock::previous`], and the new record's
/// heartbeat rewritten each [`HEARTBEAT`] until the lock is dropped. The
/// new record carries the last sign of life the one it found gives for the
/// host whose death this host's recovery settles
/// ([`HostRecord::inherited`]) until [`HostLock::settled`].
///
/// # Errors
///
/// Returns [`DaemonError::Configuration`] when another host holds it, saying
/// which where its record says, the data directory is refused, or the lock
/// file cannot be opened or written.
pub fn hold_host_lock(
    data_dir: &Path,
    role: HostRole,
    clock: Arc<dyn Clock>,
) -> DaemonResult<HostLock> {
    oath_store::paths::make_root(data_dir).map_err(|error| {
        DaemonError::Configuration(format!("the data directory cannot be used: {error}"))
    })?;
    let (file, previous) = lock_host(data_dir)?;
    let path = data_dir.join(LOCK_FILE);
    let written = |error: std::io::Error| {
        DaemonError::Configuration(format!("{} cannot be written: {error}", path.display()))
    };
    // The host before's last sign of life, carried until this host's
    // recovery has recorded it: a host that fails before then leaves it,
    // not its own start, to the next.
    let record = HostRecord {
        inherited: previous.as_ref().map(HostRecord::as_previous),
        ..HostRecord::of_this_process(role, clock.now()).map_err(written)?
    };
    write_to(&file, &record).map_err(written)?;
    let record = Arc::new(std::sync::Mutex::new(record));
    let (beating, stopped) = std::sync::mpsc::channel::<()>();
    let beat = {
        let file = file.try_clone().map_err(written)?;
        let (record, clock) = (Arc::clone(&record), Arc::clone(&clock));
        std::thread::Builder::new()
            .name("oath-heartbeat".to_owned())
            .spawn(move || {
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(HEARTBEAT)
                {
                    if let Err(error) = beat(&file, &record, clock.as_ref()) {
                        tracing::warn!(%error, "the host lock's heartbeat could not be written");
                    }
                }
            })
            .map_err(written)?
    };
    Ok(HostLock {
        file,
        previous,
        record: Some(record),
        clock: Some(clock),
        beating: Some(beating),
        beat: Some(beat),
    })
}

/// [`hold_host_lock`] for a reader that changes nothing, `oath doctor`: the
/// data directory, which must be there, is refused where it is a link or
/// another user's, and left as it is found otherwise, so doctor can say a root
/// open to others rather than tighten it first.
///
/// It writes no record of its own: the record it finds is the last sign of
/// life of the host before, which doctor, running no recovery, would
/// otherwise destroy before any recovery kept it.
///
/// # Errors
///
/// As [`hold_host_lock`].
pub fn hold_host_lock_as_found(data_dir: &Path) -> DaemonResult<HostLock> {
    oath_store::paths::check_root(data_dir).map_err(|error| {
        DaemonError::Configuration(format!("the data directory cannot be used: {error}"))
    })?;
    let (file, previous) = lock_host(data_dir)?;
    Ok(HostLock {
        file,
        previous,
        record: None,
        clock: None,
        beating: None,
        beat: None,
    })
}

/// Whether another host holds `data_dir`'s lock now: taken and let go at
/// once when it is free, writing nothing.
#[must_use]
pub fn held_elsewhere(data_dir: &Path) -> bool {
    let Ok(file) = std::fs::File::open(data_dir.join(LOCK_FILE)) else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

fn lock_host(data_dir: &Path) -> DaemonResult<(std::fs::File, Option<HostRecord>)> {
    let path = data_dir.join(LOCK_FILE);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| {
            DaemonError::Configuration(format!("{} cannot be opened: {error}", path.display()))
        })?;
    match file.try_lock() {
        Ok(()) => {
            let previous = read_from(&mut file);
            Ok((file, previous))
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let holder = read_from(&mut file)
                .filter(HostRecord::is_running)
                .map_or_else(String::new, |record| {
                    format!(
                        " ({}, pid {})",
                        match record.role {
                            HostRole::Daemon => "a daemon",
                            HostRole::Command => "a command",
                        },
                        record.pid
                    )
                });
            Err(DaemonError::Configuration(format!(
                "another oath host{holder} is working in {}; wait for it to finish, or use its \
                 daemon",
                data_dir.display()
            )))
        }
        Err(std::fs::TryLockError::Error(error)) => Err(DaemonError::Configuration(format!(
            "{} cannot be locked: {error}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::time::FixedClock;

    fn clock() -> Arc<FixedClock> {
        Arc::new(FixedClock::frozen(
            Timestamp::from_unix_nanos(1_800_000_000_000_000_000).unwrap(),
        ))
    }

    // A host taking the lock reads the record it finds before writing its own
    // over it, so the last sign of life of the host before is kept; the new
    // record names this process.
    #[test]
    fn a_host_taking_the_lock_keeps_the_record_it_found_and_writes_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let first = hold_host_lock(&data, HostRole::Daemon, clock()).unwrap();
        assert!(first.previous().is_none(), "nothing held it before");
        let written = HostRecord::read(&data).expect("a record");
        assert_eq!(written.pid, std::process::id());
        assert_eq!(written.role, HostRole::Daemon);
        assert!(written.is_running());
        assert_eq!(
            written.executable_identity,
            ExecutableIdentity::current().unwrap()
        );
        drop(first);
        let later = clock();
        later.advance(std::time::Duration::from_secs(90));
        let second = hold_host_lock(&data, HostRole::Command, later).unwrap();
        assert_eq!(
            second.previous().map(|record| record.role),
            Some(HostRole::Daemon),
            "the record before is kept"
        );
        let now = HostRecord::read(&data).unwrap();
        assert_eq!(now.role, HostRole::Command);
        assert!(now.started_at > written.started_at);
    }

    // A host's record carries the last sign of life of the host before it from
    // the moment it takes the lock until its recovery has settled, so a host
    // that fails between the two leaves the dead host's time to the next, not
    // its own start; the time its recovery read beside the store's events
    // stands alone after; once settled, its own heartbeat is what it leaves.
    #[test]
    fn a_hosts_record_carries_the_dead_hosts_last_sign_of_life_until_it_has_settled() {
        use oath_runtime::recovery::PreviousHost;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let later = |minutes: u64| {
            let clock = clock();
            clock.advance(std::time::Duration::from_secs(minutes * 60));
            clock
        };
        let dead = hold_host_lock(&data, HostRole::Daemon, clock()).unwrap();
        assert_eq!(dead.previous_host(), None, "nothing before it");
        let died = dead.record().unwrap().heartbeat_at;
        drop(dead);

        // A host whose start fails before its recovery, its last beat
        // written as it lets the lock go.
        let failing = hold_host_lock(&data, HostRole::Command, later(180)).unwrap();
        assert_eq!(failing.previous_host(), Some(PreviousHost::BeatAt(died)));
        assert_eq!(
            HostRecord::read(&data).unwrap().inherited,
            Some(InheritedLife {
                alive_at: died,
                events_read: false
            }),
            "carried from the moment it took the lock"
        );
        drop(failing);

        let next = hold_host_lock(&data, HostRole::Daemon, later(190)).unwrap();
        assert_eq!(
            next.previous_host(),
            Some(PreviousHost::BeatAt(died)),
            "the dead host's time, not the failed host's start"
        );
        let read = died.saturating_add(std::time::Duration::from_secs(20));
        next.keep_inherited(Some(read)).unwrap();
        drop(next);

        let after = hold_host_lock(&data, HostRole::Daemon, later(200)).unwrap();
        assert_eq!(
            after.previous_host(),
            Some(PreviousHost::KnownAliveAt(read)),
            "read beside the events, it stands alone"
        );
        after.settled().unwrap();
        assert_eq!(HostRecord::read(&data).unwrap().inherited, None);
        let own = after.record().unwrap().heartbeat_at;
        drop(after);
        let last = hold_host_lock(&data, HostRole::Daemon, later(300)).unwrap();
        assert!(matches!(
            last.previous_host(),
            Some(PreviousHost::BeatAt(beat)) if beat >= own
        ));
    }

    // A recovery that found nothing running keeps nothing, so the record
    // carries nothing; a record an older build wrote, with no time carried,
    // reads as carrying none and is judged by its heartbeat.
    #[test]
    fn a_record_with_nothing_carried_is_judged_by_its_heartbeat() {
        use oath_runtime::recovery::PreviousHost;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        drop(hold_host_lock(&data, HostRole::Daemon, clock()).unwrap());
        let next = hold_host_lock(&data, HostRole::Daemon, clock()).unwrap();
        next.keep_inherited(None).unwrap();
        assert_eq!(HostRecord::read(&data).unwrap().inherited, None);
        drop(next);
        let mut older = serde_json::to_value(HostRecord::read(&data).unwrap()).unwrap();
        assert!(older.get("inherited").is_none(), "none written when none");
        older["heartbeat_at"] = serde_json::to_value(clock().now()).unwrap();
        std::fs::write(data.join(LOCK_FILE), older.to_string()).unwrap();
        let record = HostRecord::read(&data).expect("an older record reads");
        assert_eq!(record.inherited, None);
        let doctor = hold_host_lock_as_found(&data).unwrap();
        assert_eq!(
            doctor.previous_host(),
            Some(PreviousHost::BeatAt(record.heartbeat_at))
        );
    }

    // Doctor, which runs no recovery, writes no record over the one it finds,
    // so a dead host's last sign of life outlives it.
    #[test]
    fn doctors_lock_leaves_the_record_it_found() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        drop(hold_host_lock(&data, HostRole::Daemon, clock()).unwrap());
        let before = std::fs::read(data.join(LOCK_FILE)).unwrap();
        let doctor = hold_host_lock_as_found(&data).unwrap();
        assert_eq!(
            doctor.previous().map(|record| record.role),
            Some(HostRole::Daemon)
        );
        drop(doctor);
        assert_eq!(std::fs::read(data.join(LOCK_FILE)).unwrap(), before);
    }

    // A restore's lock, taken as found, cuts the record it found to nothing, so
    // the next host reads no host before it; a lock that writes its own record
    // refuses, and its record stands.
    #[test]
    fn a_lock_taken_as_found_clears_the_record_it_found_and_no_other_does() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        drop(hold_host_lock(&data, HostRole::Daemon, clock()).unwrap());
        let restoring = hold_host_lock_as_found(&data).unwrap();
        assert!(restoring.previous().is_some());
        restoring.clear_found().unwrap();
        drop(restoring);
        assert!(std::fs::read(data.join(LOCK_FILE)).unwrap().is_empty());
        assert_eq!(HostRecord::read(&data), None);
        let next = hold_host_lock(&data, HostRole::Daemon, clock()).unwrap();
        assert_eq!(next.previous(), None);
        assert_eq!(next.previous_host(), None);
        assert!(next.clear_found().is_err());
        drop(next);
        assert!(HostRecord::read(&data).is_some(), "its own record stands");
    }

    // A heartbeat rewrites only the record's time, and the last one is written
    // as the lock is let go.
    #[test]
    fn a_heartbeat_moves_only_the_time_and_the_last_is_written_at_release() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let clock = clock();
        let held = hold_host_lock(&data, HostRole::Daemon, clock.clone()).unwrap();
        let first = HostRecord::read(&data).unwrap();
        clock.advance(std::time::Duration::from_secs(60));
        held.beat().unwrap();
        let second = HostRecord::read(&data).unwrap();
        assert_eq!(
            second.heartbeat_at,
            first
                .heartbeat_at
                .saturating_add(std::time::Duration::from_secs(60))
        );
        assert_eq!(
            HostRecord {
                heartbeat_at: first.heartbeat_at,
                ..second.clone()
            },
            first
        );
        clock.advance(std::time::Duration::from_secs(5));
        drop(held);
        assert_eq!(
            HostRecord::read(&data).unwrap().heartbeat_at,
            second
                .heartbeat_at
                .saturating_add(std::time::Duration::from_secs(5))
        );
    }

    // A record is read as a record or as none, never in part; one rewritten
    // over a longer one is read by its first value.
    #[test]
    fn a_record_is_read_whole_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOCK_FILE);
        std::fs::write(&path, "not a record").unwrap();
        assert!(HostRecord::read(dir.path()).is_none());
        let record = HostRecord::of_this_process(HostRole::Command, clock().now()).unwrap();
        let mut text = serde_json::to_string(&record).unwrap();
        text.push_str("\n ail of an older, longer record\"}");
        std::fs::write(&path, text).unwrap();
        assert_eq!(HostRecord::read(dir.path()), Some(record.clone()));
        let other = HostRecord {
            version: 2,
            ..record
        };
        std::fs::write(&path, serde_json::to_string(&other).unwrap()).unwrap();
        assert!(HostRecord::read(dir.path()).is_none(), "another form");
    }

    // A record names a running process only while the process with its pid
    // started when it says.
    #[test]
    fn a_record_names_a_running_process_only_at_its_start_time() {
        let record = HostRecord::of_this_process(HostRole::Daemon, clock().now()).unwrap();
        assert!(record.is_running());
        let reused = HostRecord {
            process_started: record.process_started + 1,
            ..record.clone()
        };
        assert!(!reused.is_running(), "the same pid, another process");
    }

    // The oath on disk is the one running while the path it started from names
    // the same file; another file renamed over it, and none there at all, are
    // replaced; a hard link made or a `chmod`, which move only its change time,
    // are not.
    #[test]
    fn an_executable_is_replaced_by_another_file_at_its_path_or_none() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath");
        std::fs::write(&path, b"the build").unwrap();
        let record = HostRecord {
            executable: path.clone(),
            executable_identity: ExecutableIdentity::of(&std::fs::metadata(&path).unwrap()),
            ..HostRecord::of_this_process(HostRole::Daemon, clock().now()).unwrap()
        };
        assert!(!record.executable_replaced());
        std::fs::hard_link(&path, dir.path().join("another name")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!record.executable_replaced(), "the same file");
        std::fs::write(dir.path().join("new"), b"the built").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert!(record.executable_replaced(), "another file at its path");
        std::fs::remove_file(&path).unwrap();
        assert!(record.executable_replaced(), "none at its path");
    }

    // A second host is refused, told what holds the lock where the record says,
    // and `held_elsewhere` sees it held without taking it.
    #[test]
    fn a_second_host_is_refused_and_told_who_holds_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        assert!(!held_elsewhere(&data));
        let held = hold_host_lock(&data, HostRole::Daemon, clock()).unwrap();
        assert!(held_elsewhere(&data));
        let refused = hold_host_lock(&data, HostRole::Command, clock()).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains(&format!("a daemon, pid {}", std::process::id())),
            "{refused}"
        );
        drop(held);
        assert!(!held_elsewhere(&data));
    }
}
