//! Sandboxes no live host owns: ended at a host's start, before its
//! processes are recorded lost, and reported by `oath doctor`, which never ends
//! one.
//!
//! A host that dies leaves its sandboxes to bubblewrap's `--die-with-parent`,
//! which a sandbox's namespace init arms only once it has built the sandbox. One
//! killed in that window leaves an init nobody supervises, which goes on to run
//! its command. Every sandbox is in a cgroup of its own inside its host's subtree,
//! so a later host finds what a dead one left:
//!
//! - **In the hosts' slice** ([`SLICE`]): each scope is named for its host's
//!   pid and start time ([`super::cgroup::scope_name`]). A scope whose pid no
//!   longer runs, runs a process started at another time (a reused pid), or
//!   is a zombie, is a dead host's, whichever data directory it served:
//!   nobody supervises what it left, and its own store records each process
//!   lost at its next start. Its `sandbox-*` and `preflight-*` cgroups are
//!   ended by `cgroup.kill` and removed, and the scope is then stopped
//!   through the user manager, whose unit it is, which ends anything else the
//!   dead host left in it and removes its cgroup. A live host's scope is
//!   never touched, nor one holding a process this host cannot see, which
//!   may be a live host in another PID namespace.
//! - **In the host's own delegated cgroup** (the first and third ways of
//!   [`super::cgroup`]): a service restarted, or a container's next host,
//!   finds its predecessor's `sandbox-*` and `preflight-*` cgroups in its
//!   own subtree, and ends and removes them, unless a process is in the
//!   subtree's leaf, which may be a live host's.
//!
//! Only a directory named exactly as a host names a sandbox's or a trial's
//! cgroup is ended; any other name, whoever made it, is left alone. A host makes
//! them in its subtree's shared child, `sandboxes`, whose bounds hold every
//! sandbox at once; the walk reads that child and, for a dead host of an earlier
//! build, the subtree itself.
//!
//! Ending another host's orphans changes nothing canonical, so recovery
//! records no event for it; it fails safely, a cgroup it cannot read or end
//! logged and the host started anyway.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::cgroup::{self, HOST_LEAF, SLICE, UserManager};

/// What the process table says of the host a scope names.
pub trait ProcessTable {
    /// The start time, in clock ticks since boot, of the process `pid` if it
    /// is running; `None` when there is none, or it has ended and waits to be
    /// reaped, a zombie, which supervises nothing.
    fn start_time(&self, pid: u32) -> Option<u64>;
}

/// This machine's process table, read from `/proc`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Proc;

impl ProcessTable for Proc {
    fn start_time(&self, pid: u32) -> Option<u64> {
        let line = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (state, start) = parse_state_and_start(&line)?;
        (!matches!(state, 'Z' | 'X')).then_some(start)
    }
}

/// The state and the start time of a `/proc/<pid>/stat` line, its fields
/// counted from the last `)`, since the command name may hold anything.
fn parse_state_and_start(line: &str) -> Option<(char, u64)> {
    let rest = &line[line.rfind(')')? + 1..];
    let state = rest.split_whitespace().next()?.chars().next()?;
    Some((state, cgroup::parse_start_time(line)?))
}

/// Whose a sandbox cgroup no live host owns was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// A host whose scope it is in, gone.
    DeadHost {
        /// The scope's unit name.
        scope: String,
        /// The host's pid.
        pid: u32,
        /// The host's start time, in clock ticks since boot.
        start: u64,
    },
    /// A previous host that used this host's own delegated cgroup.
    Predecessor,
}

/// A sandbox's or a trial's cgroup no live host owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orphan {
    /// Where it is, in the cgroup filesystem.
    pub cgroup: PathBuf,
    /// Whose it was.
    pub owner: Owner,
    /// How many processes were in it when it was found.
    pub processes: usize,
}

/// A dead host's scope in the hosts' slice, and the sandbox cgroups in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadScope {
    /// The scope's unit name.
    pub unit: String,
    /// Where it is, in the cgroup filesystem.
    pub dir: PathBuf,
    /// The host's pid.
    pub pid: u32,
    /// The host's start time, in clock ticks since boot.
    pub start: u64,
    /// Its `sandbox-*` and `preflight-*` cgroups.
    pub sandboxes: Vec<PathBuf>,
}

impl DeadScope {
    fn owner(&self) -> Owner {
        Owner::DeadHost {
            scope: self.unit.clone(),
            pid: self.pid,
            start: self.start,
        }
    }
}

/// Every scope in `slice` whose host, by pid and start time, is gone, with
/// its sandbox cgroups. A slice that does not exist holds none.
///
/// Skipped: an entry that is not a directory (a link included), one not
/// named exactly as a host names its scope, a live host's, one holding a
/// process this host cannot see, which the kernel lists as pid 0, one gone
/// by the time it is read, and one that cannot be read, which is logged.
///
/// # Errors
///
/// Returns the failure to read `slice`.
pub fn dead_scopes(slice: &Path, processes: &dyn ProcessTable) -> std::io::Result<Vec<DeadScope>> {
    let entries = match std::fs::read_dir(slice) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut dead = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Some(unit) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((pid, start)) = cgroup::parse_scope_name(&unit) else {
            continue;
        };
        if processes.start_time(pid) == Some(start) {
            continue;
        }
        let dir = entry.path();
        if holds_unseen_process(&dir) {
            tracing::warn!(scope = %unit,
                "a host's scope holds a process this host cannot see, and is left alone");
            continue;
        }
        // A dead host's scope is collected by its manager once it is empty,
        // so one listed a moment ago may be gone by now: it is gone, which is
        // what the sweep wants, and the rest are still read. One that cannot
        // be read is skipped alone, and said, rather than leaving every
        // other dead host's sandboxes running.
        let sandboxes = match sandbox_cgroups(&dir) {
            Ok(found) => found,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(scope = %unit, error = %e,
                    "a dead host's scope could not be read, and is left for the next start");
                continue;
            }
        };
        dead.push(DeadScope {
            sandboxes,
            unit,
            dir,
            pid,
            start,
        });
    }
    dead.sort_by(|a, b| a.unit.cmp(&b.unit));
    Ok(dead)
}

/// Whether the scope at `dir`, or its host's leaf, lists a process as pid 0:
/// one in another PID namespace, which this host cannot tell from a live
/// host.
fn holds_unseen_process(dir: &Path) -> bool {
    [
        dir.join("cgroup.procs"),
        dir.join(HOST_LEAF).join("cgroup.procs"),
    ]
    .iter()
    .any(|procs| {
        cgroup::read(procs)
            .unwrap_or_default()
            .lines()
            .any(|pid| pid.trim() == "0")
    })
}

/// The cgroups a host's subtree `dir` holds named exactly as a host names a
/// sandbox's or a trial's, each a directory and not a link, in name order:
/// those in its shared child, [`cgroup::SANDBOXES`], where a host makes them,
/// and those beside it, where a host of an earlier build made them. A shared
/// child that is a link, or not there, holds none.
fn sandbox_cgroups(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = named_sandboxes(dir)?;
    let shared = dir.join(cgroup::SANDBOXES);
    if std::fs::symlink_metadata(&shared).is_ok_and(|meta| meta.is_dir()) {
        match named_sandboxes(&shared) {
            Ok(within) => found.extend(within),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    found.sort();
    Ok(found)
}

/// The cgroups directly in `dir` named as a host names a sandbox's or a
/// trial's, each a directory and not a link.
fn named_sandboxes(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(cgroup::is_sandbox_cgroup_name)
        {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// The sandbox cgroups a previous host left in `own`, the host's own
/// delegated cgroup, which the host `pid` is about to take or has found at
/// its start.
///
/// # Errors
///
/// Refuses when a process other than `pid` is in the subtree's leaf: it may
/// be a live host using the same cgroup, whose sandboxes are not this
/// host's to end, and the cgroup is then not this host's to take either.
pub fn predecessor_cgroups(own: &Path, pid: u32) -> Result<Vec<PathBuf>, String> {
    let leaf = own.join(HOST_LEAF).join("cgroup.procs");
    match cgroup::read(&leaf) {
        Ok(procs) => {
            let others = procs
                .split_whitespace()
                .filter(|p| p.parse::<u32>().ok() != Some(pid))
                .count();
            if others > 0 {
                return Err(format!(
                    "{others} other processes are in its leaf {}, which may be a live host's",
                    own.join(HOST_LEAF).display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", leaf.display())),
    }
    sandbox_cgroups(own).map_err(|e| format!("{}: {e}", own.display()))
}

/// End and remove the sandbox cgroups a previous host left in `own`, the
/// host's own delegated cgroup, and say how many.
///
/// # Errors
///
/// Returns why one could not be ended, or why none may be
/// ([`predecessor_cgroups`]).
pub(super) fn end_predecessors(own: &Path, pid: u32) -> Result<usize, String> {
    let found = predecessor_cgroups(own, pid)?;
    for cgroup in &found {
        end_cgroup(cgroup)?;
    }
    Ok(found.len())
}

/// How many processes are in the cgroup at `dir`.
fn processes_in(dir: &Path) -> usize {
    cgroup::read(&dir.join("cgroup.procs"))
        .unwrap_or_default()
        .split_whitespace()
        .count()
}

/// How often ending a cgroup looks again for it to be empty.
const EMPTY_POLL: Duration = Duration::from_millis(2);

/// End every process in the cgroup at `dir` by `cgroup.kill`, wait for it to
/// empty, within the teardown bound, and remove it with whatever cgroups it
/// holds. A cgroup already gone is ended.
///
/// # Errors
///
/// Returns why it could not be ended or removed.
fn end_cgroup(dir: &Path) -> Result<(), String> {
    let deadline = Instant::now() + super::TEARDOWN_LIMIT;
    loop {
        if !dir.exists() {
            return Ok(());
        }
        if let Err(e) = cgroup::write(&dir.join("cgroup.kill"), "1")
            && dir.exists()
        {
            return Err(format!("{}: cgroup.kill: {e}", dir.display()));
        }
        if !cgroup::populated_at(dir) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{} did not empty in {:?}",
                dir.display(),
                super::TEARDOWN_LIMIT
            ));
        }
        std::thread::sleep(EMPTY_POLL);
    }
    remove_tree(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Remove the empty cgroup at `dir` and every cgroup below it, the deepest
/// first. One already gone is removed.
fn remove_tree(dir: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_tree(&entry.path())?;
        }
    }
    match std::fs::remove_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The hosts' slice of this user's systemd manager, where every host's
/// scope is: the manager's cgroup is `user@<uid>.service` in
/// `user-<uid>.slice`, by systemd's fixed layout, and [`SLICE`] is in its
/// `app.slice`.
fn user_slice(mount: &Path) -> PathBuf {
    let uid = rustix::process::geteuid().as_raw();
    mount
        .join("user.slice")
        .join(format!("user-{uid}.slice"))
        .join(format!("user@{uid}.service"))
        .join("app.slice")
        .join(SLICE)
}

/// What a host's start did to the sandboxes no live host owned.
#[derive(Debug, Default)]
pub struct Sweep {
    /// Each cgroup ended and removed, as it was found.
    pub ended: Vec<Orphan>,
    /// Each dead host's scope stopped through the user manager.
    pub scopes_stopped: Vec<String>,
    /// What could not be read, ended or stopped, for the log.
    pub failures: Vec<String>,
}

/// End every sandbox no live host owns on this machine, in the hosts' slice
/// and in this host's own delegated cgroup, at a host's start, before its
/// processes are recorded lost.
///
/// Never fails: what it cannot read or end is in [`Sweep::failures`], for
/// the caller to log, and the host goes on.
#[must_use]
pub fn end_orphaned_sandboxes() -> Sweep {
    let mut sweep = Sweep::default();
    let mount = match cgroup::cgroup2_mount() {
        Ok(mount) => mount,
        Err(why) => {
            sweep.failures.push(why);
            return sweep;
        }
    };
    let slice = user_slice(&mount);
    match dead_scopes(&slice, &Proc) {
        Ok(scopes) => {
            let mut manager: Option<Result<UserManager, String>> = None;
            for scope in scopes {
                for dir in &scope.sandboxes {
                    let found = Orphan {
                        cgroup: dir.clone(),
                        owner: scope.owner(),
                        processes: processes_in(dir),
                    };
                    match end_cgroup(dir) {
                        Ok(()) => sweep.ended.push(found),
                        Err(why) => sweep.failures.push(why),
                    }
                }
                // The scope is the manager's unit: stopped through it, never
                // removed behind its back.
                match manager.get_or_insert_with(UserManager::connect) {
                    Ok(manager) => match manager.stop_unit(&scope.unit) {
                        Ok(()) => sweep.scopes_stopped.push(scope.unit),
                        Err(why) => sweep.failures.push(why),
                    },
                    // With no manager to ask, an emptied scope is still
                    // collected by the manager that made it.
                    Err(why) => tracing::debug!(scope = %scope.unit, %why,
                        "a dead host's scope is left for its manager to collect"),
                }
            }
        }
        Err(e) => sweep.failures.push(format!("{}: {e}", slice.display())),
    }
    for dir in own_predecessors(&mount) {
        let found = Orphan {
            processes: processes_in(&dir),
            cgroup: dir,
            owner: Owner::Predecessor,
        };
        match end_cgroup(&found.cgroup) {
            Ok(()) => sweep.ended.push(found),
            Err(why) => sweep.failures.push(why),
        }
    }
    sweep
}

/// Every sandbox no live host owns on this machine, as [`end_orphaned_sandboxes`]
/// would find them, for `oath doctor`: read, never ended or changed.
///
/// # Errors
///
/// Returns why the cgroup hierarchy or the hosts' slice could not be read.
pub fn orphaned_sandboxes() -> Result<Vec<Orphan>, String> {
    let mount = cgroup::cgroup2_mount()?;
    let slice = user_slice(&mount);
    let mut found = Vec::new();
    for scope in dead_scopes(&slice, &Proc).map_err(|e| format!("{}: {e}", slice.display()))? {
        for dir in &scope.sandboxes {
            found.push(Orphan {
                cgroup: dir.clone(),
                owner: scope.owner(),
                processes: processes_in(dir),
            });
        }
    }
    found.extend(own_predecessors(&mount).into_iter().map(|dir| Orphan {
        processes: processes_in(&dir),
        cgroup: dir,
        owner: Owner::Predecessor,
    }));
    Ok(found)
}

/// The sandbox cgroups a previous host left in this host's own cgroup, when
/// the cgroup is one this host would take (`cgroup::own_cgroup_is_hosts`)
/// and this process has not yet looked for its subtree. A cgroup with no
/// such children is not asked about, so an ordinary start, in a terminal's
/// scope, asks no manager anything; one whose leaf holds a process, which
/// may be a live host's, gives none.
fn own_predecessors(mount: &Path) -> Vec<PathBuf> {
    if cgroup::host_looked() {
        return Vec::new();
    }
    let Some(own) = cgroup::own_cgroup() else {
        return Vec::new();
    };
    let dir = mount.join(own.trim_start_matches('/'));
    if sandbox_cgroups(&dir).map_or(true, |found| found.is_empty()) {
        return Vec::new();
    }
    let pid = std::process::id();
    let found =
        cgroup::own_cgroup_is_hosts(&dir, &own, pid).and_then(|_| predecessor_cgroups(&dir, pid));
    found.unwrap_or_else(|why| {
        tracing::warn!(cgroup = %dir.display(), %why,
            "sandbox cgroups in the host's own cgroup are not this host's to end");
        Vec::new()
    })
}

/// Held for reading by a test that starts a host, whose start ends every
/// dead host's sandboxes, and for writing by one that kills a host and
/// watches what its orphan does, so that nothing else of this test binary
/// ends that orphan first. nextest runs each test in a process of its own
/// and gives such a test the whole run to itself (`.config/nextest.toml`);
/// this covers `cargo test`, which runs a binary's tests side by side.
#[cfg(test)]
pub(super) static HOSTS_STARTING: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A process table of the test's own.
    #[derive(Default)]
    struct Table(BTreeMap<u32, u64>);

    impl ProcessTable for Table {
        fn start_time(&self, pid: u32) -> Option<u64> {
            self.0.get(&pid).copied()
        }
    }

    const SANDBOX: &str = "sandbox-0190a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b";

    fn mkdir(path: &Path) {
        std::fs::create_dir_all(path).unwrap();
    }

    /// A host's scope standing in a directory, with its leaf, a sandbox's
    /// cgroup and a trial's.
    fn scope(slice: &Path, name: &str) -> PathBuf {
        let dir = slice.join(name);
        mkdir(&dir.join(HOST_LEAF));
        std::fs::write(dir.join("cgroup.procs"), "").unwrap();
        std::fs::write(dir.join(HOST_LEAF).join("cgroup.procs"), "").unwrap();
        mkdir(&dir.join(SANDBOX));
        mkdir(&dir.join("preflight-100-0"));
        dir
    }

    fn units(found: &[DeadScope]) -> Vec<&str> {
        found.iter().map(|s| s.unit.as_str()).collect()
    }

    #[test]
    fn a_scope_whose_host_is_gone_is_dead_and_a_live_hosts_is_left_alone() {
        // By pid and start time, so a live host's scope is never touched.
        let slice = tempfile::tempdir().unwrap();
        scope(slice.path(), "oath-host-100-5000.scope");
        scope(slice.path(), "oath-host-200-6000.scope");
        let table = Table([(200, 6000)].into());
        let found = dead_scopes(slice.path(), &table).unwrap();
        assert_eq!(units(&found), ["oath-host-100-5000.scope"]);
        assert_eq!((found[0].pid, found[0].start), (100, 5000));
        assert_eq!(
            found[0].sandboxes,
            [
                slice
                    .path()
                    .join("oath-host-100-5000.scope/preflight-100-0"),
                slice
                    .path()
                    .join(format!("oath-host-100-5000.scope/{SANDBOX}")),
            ]
        );
    }

    /// A process table that, asked about `pid`, removes `scope` first, as a
    /// manager collecting an emptied scope does while the sweep reads.
    struct Collecting {
        pid: u32,
        scope: PathBuf,
    }

    impl ProcessTable for Collecting {
        fn start_time(&self, pid: u32) -> Option<u64> {
            if pid == self.pid {
                let _ = std::fs::remove_dir_all(&self.scope);
            }
            None
        }
    }

    #[test]
    fn a_dead_scope_collected_while_the_sweep_reads_it_is_gone_and_the_others_are_still_found() {
        // A scope its manager removes between the slice's listing and its own
        // reading is gone, not a failure of the whole sweep, so another dead
        // host's sandboxes are still found and ended.
        let slice = tempfile::tempdir().unwrap();
        let collected = scope(slice.path(), "oath-host-100-5000.scope");
        scope(slice.path(), "oath-host-300-7000.scope");
        let table = Collecting {
            pid: 100,
            scope: collected.clone(),
        };
        let found = dead_scopes(slice.path(), &table).unwrap();
        assert!(!collected.exists());
        assert_eq!(units(&found), ["oath-host-300-7000.scope"]);
        assert_eq!(found[0].sandboxes.len(), 2);
    }

    #[test]
    fn a_pid_reused_by_a_process_started_at_another_time_is_a_dead_host() {
        // A pid alone is not a process's identity.
        let slice = tempfile::tempdir().unwrap();
        scope(slice.path(), "oath-host-300-7000.scope");
        let reused = Table([(300, 7001)].into());
        assert_eq!(
            units(&dead_scopes(slice.path(), &reused).unwrap()),
            ["oath-host-300-7000.scope"]
        );
        let alive = Table([(300, 7000)].into());
        assert!(dead_scopes(slice.path(), &alive).unwrap().is_empty());
    }

    #[test]
    fn a_scope_holding_a_process_this_host_cannot_see_is_left_alone() {
        // The kernel lists a process of another PID namespace as 0: it may
        // be a live host this one cannot see.
        let slice = tempfile::tempdir().unwrap();
        let dir = scope(slice.path(), "oath-host-400-8000.scope");
        std::fs::write(dir.join(HOST_LEAF).join("cgroup.procs"), "0\n").unwrap();
        assert!(
            dead_scopes(slice.path(), &Table::default())
                .unwrap()
                .is_empty()
        );
        std::fs::write(dir.join(HOST_LEAF).join("cgroup.procs"), "").unwrap();
        std::fs::write(dir.join("cgroup.procs"), "0\n").unwrap();
        assert!(
            dead_scopes(slice.path(), &Table::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_name_no_host_gives_its_scope_or_its_sandbox_is_never_touched() {
        // Only what a host names as it names its own is ended: anything else
        // in the slice or a scope, whoever made it, is left alone.
        let slice = tempfile::tempdir().unwrap();
        for hostile in [
            "oath-host-500-9000.scope.evil",
            "oath-host-0500-9000.scope",
            "oath-host-500-09000.scope",
            "oath-host--1-9000.scope",
            "oath-host-+500-9000.scope",
            "oath-host-0-9000.scope",
            "oath-host-500-9000-1.scope",
            "oath-host-500.scope",
            "oath-host-4294967296-1.scope",
            "xoath-host-500-9000.scope",
            "oath-host-500-9000.service",
        ] {
            scope(slice.path(), hostile);
        }
        // Not a directory, and a link to a directory.
        std::fs::write(slice.path().join("oath-host-600-1.scope"), "").unwrap();
        let target = scope(slice.path(), "elsewhere");
        std::os::unix::fs::symlink(&target, slice.path().join("oath-host-601-1.scope")).unwrap();
        assert!(
            dead_scopes(slice.path(), &Table::default())
                .unwrap()
                .is_empty()
        );

        let dir = scope(slice.path(), "oath-host-700-1.scope");
        for name in [
            "sandbox-not-an-id",
            "sandbox-0190A3C4-5B6D-7E8F-9A0B-1C2D3E4F5A6B",
            "sandbox-0190a3c45b6d7e8f9a0b1c2d3e4f5a6b",
            "sandbox-{0190a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b}",
            "sandbox-sandbox_0190a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6b",
            "preflight-1",
            "preflight-01-2",
            "preflight-1-2-3",
            "preflight--1-2",
            HOST_LEAF,
            "user-made",
        ] {
            mkdir(&dir.join(name));
        }
        std::os::unix::fs::symlink(&target, dir.join("preflight-9-9")).unwrap();
        let found = dead_scopes(slice.path(), &Table::default()).unwrap();
        assert_eq!(units(&found), ["oath-host-700-1.scope"]);
        assert_eq!(
            found[0].sandboxes,
            [dir.join("preflight-100-0"), dir.join(SANDBOX)]
        );
    }

    // A host makes its sandboxes in its subtree's shared child, so recovery's
    // walk reads it, beside the subtree itself, where a host of an earlier
    // build made them; a shared child that is a link is no host's and is not
    // entered, and in it, as beside it, only a name a host gives is taken.
    #[test]
    fn the_walk_reads_the_shared_child_and_the_subtree_an_earlier_build_used() {
        let slice = tempfile::tempdir().unwrap();
        let dir = scope(slice.path(), "oath-host-800-2.scope");
        let shared = dir.join(cgroup::SANDBOXES);
        let newer = "sandbox-0190a3c4-5b6d-7e8f-9a0b-1c2d3e4f5a6c";
        mkdir(&shared.join(newer));
        mkdir(&shared.join("preflight-800-4"));
        mkdir(&shared.join("not-a-sandbox"));
        let found = dead_scopes(slice.path(), &Table::default()).unwrap();
        assert_eq!(
            found[0].sandboxes,
            [
                dir.join("preflight-100-0"),
                dir.join(SANDBOX),
                shared.join("preflight-800-4"),
                shared.join(newer),
            ]
        );
        let own = tempfile::tempdir().unwrap();
        mkdir(&own.path().join(cgroup::SANDBOXES).join(SANDBOX));
        assert_eq!(
            predecessor_cgroups(own.path(), 1).unwrap(),
            [own.path().join(cgroup::SANDBOXES).join(SANDBOX)]
        );
        let elsewhere = tempfile::tempdir().unwrap();
        mkdir(&elsewhere.path().join(newer));
        let linked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), linked.path().join(cgroup::SANDBOXES))
            .unwrap();
        assert!(predecessor_cgroups(linked.path(), 1).unwrap().is_empty());
    }

    #[test]
    fn a_slice_no_host_has_made_holds_no_dead_scope() {
        let slice = tempfile::tempdir().unwrap();
        assert!(
            dead_scopes(&slice.path().join("absent"), &Table::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_predecessors_sandboxes_are_found_in_the_hosts_own_cgroup_unless_its_leaf_is_held() {
        // A restarted service ends what its predecessor left in its own
        // subtree, but a process in the leaf may be a live host.
        let own = tempfile::tempdir().unwrap();
        mkdir(&own.path().join(SANDBOX));
        mkdir(&own.path().join("preflight-41-3"));
        mkdir(&own.path().join("unrelated"));
        assert_eq!(
            predecessor_cgroups(own.path(), 42).unwrap(),
            [own.path().join("preflight-41-3"), own.path().join(SANDBOX)]
        );
        mkdir(&own.path().join(HOST_LEAF));
        std::fs::write(own.path().join(HOST_LEAF).join("cgroup.procs"), "").unwrap();
        assert_eq!(predecessor_cgroups(own.path(), 42).unwrap().len(), 2);
        std::fs::write(own.path().join(HOST_LEAF).join("cgroup.procs"), "42\n").unwrap();
        assert_eq!(predecessor_cgroups(own.path(), 42).unwrap().len(), 2);
        std::fs::write(own.path().join(HOST_LEAF).join("cgroup.procs"), "42\n77\n").unwrap();
        let why = predecessor_cgroups(own.path(), 42).unwrap_err();
        assert!(why.contains("live host"), "{why}");
    }

    #[test]
    fn a_zombie_is_a_host_that_has_ended() {
        let line = |state: &str| {
            format!("4242 (a) b) {state} 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 19 20")
        };
        assert_eq!(parse_state_and_start(&line("S")), Some(('S', 987_654)));
        assert_eq!(parse_state_and_start(&line("Z")), Some(('Z', 987_654)));
        assert!(Proc.start_time(std::process::id()).is_some());
        assert_eq!(Proc.start_time(u32::MAX), None);
        // A child that has exited and is not yet reaped: a zombie, which
        // supervises nothing, though its pid and start time still read.
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let zombie = within(Duration::from_secs(10), || {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|line| parse_state_and_start(&line))
                .is_some_and(|(state, _)| state == 'Z')
        });
        assert!(zombie, "the child exited");
        assert_eq!(Proc.start_time(pid), None);
        child.wait().unwrap();
    }

    #[test]
    fn a_scopes_name_reads_back_only_as_a_host_writes_it() {
        assert_eq!(
            cgroup::parse_scope_name(&cgroup::scope_name(4242, 987_654)),
            Some((4242, 987_654))
        );
        for name in [
            "oath-host-1-2.scope\n",
            "oath-host-1-2",
            "oath-host-1-2.scope.scope",
        ] {
            assert_eq!(cgroup::parse_scope_name(name), None, "{name:?}");
        }
        assert!(cgroup::is_sandbox_cgroup_name(SANDBOX));
        assert!(cgroup::is_sandbox_cgroup_name(
            &cgroup::preflight_cgroup_name(1, 0)
        ));
        assert!(!cgroup::is_sandbox_cgroup_name("sandbox-"));
    }

    // ── A real host, killed ────────────────────────────────────────────────

    /// Set for the helper below when a test runs it as the host it kills:
    /// where it reports what it launched.
    const HELD_HOST: &str = "OATH_TEST_HELD_HOST";

    /// What the command running in the held sandbox carries, so a test can
    /// tell its own orphan's processes from anything else's.
    const MARK: &str = "oath-orphan-test-mark";

    /// Not a test of its own: the host the next test starts and kills. It
    /// launches a sandbox whose namespace init is held in its setup, before
    /// it asks to die with its parent, as
    /// `a_sandbox_dropped_while_it_is_built_does_not_outlive_its_owner`
    /// holds it (`--file 0` copies standard input, which stays open, into
    /// the sandbox while it builds it), reports the launcher, the init and
    /// the cgroup, and waits to be killed.
    #[test]
    #[ignore = "run by a_host_killed_while_its_sandbox_is_built_leaves_nothing_once_the_next_host_starts, as the host it kills"]
    fn held_host() {
        use std::ffi::OsString;

        use oath_core::process::CommandLine;

        use crate::sandbox::{
            BubblewrapBackend, HostBindings, SandboxBackend, SystemLayout, WorkspaceAccess,
            derive_spec,
        };

        let Some(report) = std::env::var_os(HELD_HOST) else {
            return;
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let layout = SystemLayout::discover();
        let spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let backend = BubblewrapBackend::locate();
        let mut prepared = runtime
            .block_on(backend.prepare(&spec, &bindings))
            .expect("this host builds sandboxes");
        prepared
            .options
            .extend(["--tmpfs", "/held", "--file", "0", "/held/gate"].map(OsString::from));
        let command = CommandLine {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!("while true; do sleep 0.05; done # {MARK}"),
            ],
        };
        let mut spawned = backend
            .spawn(
                &prepared,
                oath_core::ids::SandboxId::generate(),
                "/",
                &command,
                true,
            )
            .unwrap();
        // Held open, so the init stays in its setup until this host dies.
        let _gate = spawned.child.stdin.take().expect("standard input is piped");
        let launcher = spawned.child.id().expect("the launcher is running");
        let cgroup = spawned
            .cgroup()
            .expect("placed in a cgroup")
            .path()
            .to_owned();
        let deadline = Instant::now() + Duration::from_secs(20);
        let init = loop {
            if let Some(init) = super::super::bubblewrap::child_of(launcher) {
                break init;
            }
            assert!(Instant::now() < deadline, "bubblewrap made no namespace");
            std::thread::sleep(Duration::from_millis(5));
        };
        // And a process of its own outside any sandbox, in its leaf, which
        // outlives it too: only the scope's stop ends it.
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 600 >/dev/null 2>&1 & echo $!"])
            .output()
            .unwrap();
        let stray = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let written = PathBuf::from(&report).with_extension("partial");
        std::fs::write(
            &written,
            format!("{launcher} {init} {stray} {}", cgroup.display()),
        )
        .unwrap();
        std::fs::rename(&written, &report).unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Whether `pid` has exited, by its pidfd: reaped, or a zombie waiting to
    /// be.
    fn has_exited(pidfd: &std::os::fd::OwnedFd, pid: u32) -> bool {
        let reaped =
            rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::CHILD).is_err();
        reaped || Proc.start_time(pid).is_none()
    }

    /// Poll `probe` until it holds, for at most `limit`.
    fn within(limit: Duration, mut probe: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if probe() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether a process in the cgroup at `dir` is the held sandbox's
    /// command, running.
    fn runs_the_command(dir: &Path) -> bool {
        cgroup::read(&dir.join("cgroup.procs"))
            .unwrap_or_default()
            .split_whitespace()
            .any(|pid| {
                std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|line| String::from_utf8_lossy(&line).contains(MARK))
            })
    }

    #[test]
    fn a_host_killed_while_its_sandbox_is_built_leaves_nothing_once_the_next_host_starts() {
        // "A host's death": a host killed with SIGKILL while its sandbox's init
        // is still in its setup, before it has asked to die with its parent,
        // leaves an init that goes on to run its command with nobody
        // supervising it. Doctor's reading finds it and ends nothing; the next
        // host's start ends it by its cgroup, and the dead host's scope goes.
        // Every host that starts ends a dead one's sandboxes, so nothing else
        // runs beside this test (`HOSTS_STARTING`, `.config/nextest.toml`).
        let _alone = HOSTS_STARTING
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("held");
        let mut host = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sandbox::orphans::tests::held_host",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HELD_HOST, &report)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        if !within(Duration::from_secs(60), || report.exists()) {
            let _ = host.kill();
            let _ = host.wait();
            panic!("the held host launched nothing");
        }
        let reported = std::fs::read_to_string(&report).unwrap();
        let mut fields = reported.splitn(4, ' ');
        let _launcher: u32 = fields.next().unwrap().parse().unwrap();
        let init_pid: u32 = fields.next().unwrap().parse().unwrap();
        let stray: u32 = fields.next().unwrap().parse().unwrap();
        let cgroup = PathBuf::from(fields.next().unwrap());
        let scope = cgroup.parent().unwrap().to_owned();
        let pid = rustix::process::Pid::from_raw(i32::try_from(init_pid).unwrap()).unwrap();
        let init = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();

        // SIGKILL, and reaped: the host is gone.
        host.kill().unwrap();
        host.wait().unwrap();

        // Its init outlives it, held in its setup rather than armed to die
        // with it, and runs the command once its gate closes.
        let outlived = within(Duration::from_secs(20), || runs_the_command(&cgroup));
        if !outlived {
            let _ = rustix::process::pidfd_send_signal(&init, rustix::process::Signal::KILL);
        }
        assert!(outlived, "the orphan never ran: the row tests nothing");
        assert!(!has_exited(&init, init_pid));

        // Doctor's reading finds it, and ends nothing.
        let found = orphaned_sandboxes().unwrap();
        assert!(
            found.iter().any(|orphan| orphan.cgroup == cgroup
                && orphan.processes > 0
                && matches!(orphan.owner, Owner::DeadHost { .. })),
            "{found:?}"
        );
        assert!(runs_the_command(&cgroup), "reading ended nothing");

        // The next host starts.
        let sweep = end_orphaned_sandboxes();
        let ended = within(Duration::from_secs(20), || has_exited(&init, init_pid));
        if !ended {
            let _ = rustix::process::pidfd_send_signal(&init, rustix::process::Signal::KILL);
        }
        assert!(
            ended,
            "the orphan outlived the next host's start: {sweep:?}"
        );
        assert!(!cgroup.exists(), "its cgroup is removed: {sweep:?}");
        assert!(
            sweep.ended.iter().any(|orphan| orphan.cgroup == cgroup),
            "{sweep:?}"
        );
        // The scope is stopped through its manager, which ends what else the
        // dead host left in it, and removes it.
        assert!(
            within(Duration::from_secs(20), || Proc.start_time(stray).is_none()),
            "what the dead host left outside its sandboxes is ended: {sweep:?}"
        );
        assert!(
            within(Duration::from_secs(20), || !scope.exists()),
            "the dead host's scope is stopped: {sweep:?}"
        );
    }

    /// Start `sleep` where this process is not its parent, so that once it
    /// is killed nothing here holds it as a zombie, and return its pid.
    fn orphaned_sleep() -> u32 {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 600 >/dev/null 2>&1 & echo $!"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn a_predecessors_sandbox_in_the_hosts_own_cgroup_is_ended_and_removed_unless_its_leaf_is_held()
    {
        // A host taking its own delegated cgroup ends what a dead predecessor
        // left in it first, by cgroup.kill, and removes it; a process in the
        // leaf may be a live host, and stops it. The cgroup standing for the
        // host's own is made in this test host's subtree, which is its to
        // write.
        let subtree = cgroup::HostSubtree::host().expect("this host has a delegated subtree");
        let own = subtree.path().join(format!(
            "own-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sandbox = own.join(SANDBOX);
        let leaf = own.join(HOST_LEAF);
        for dir in [&own, &sandbox, &leaf] {
            std::fs::create_dir(dir).unwrap();
        }
        let left = orphaned_sleep();
        cgroup::write(&sandbox.join("cgroup.procs"), &left.to_string()).unwrap();
        let other = orphaned_sleep();
        cgroup::write(&leaf.join("cgroup.procs"), &other.to_string()).unwrap();

        let refused = end_predecessors(&own, std::process::id());
        assert!(refused.is_err(), "{refused:?}");
        assert!(
            Proc.start_time(left).is_some(),
            "nothing ended while the leaf is held"
        );
        assert!(sandbox.exists());

        // The leaf emptied, as a dead host's is.
        cgroup::write(&leaf.join("cgroup.kill"), "1").unwrap();
        assert!(within(Duration::from_secs(10), || !cgroup::populated_at(
            &leaf
        )));
        assert_eq!(end_predecessors(&own, std::process::id()), Ok(1));
        assert!(
            within(Duration::from_secs(10), || Proc.start_time(left).is_none()),
            "the predecessor's sandbox is ended"
        );
        assert!(!sandbox.exists(), "and removed");

        for dir in [&leaf, &own] {
            std::fs::remove_dir(dir).unwrap();
        }
    }
}
