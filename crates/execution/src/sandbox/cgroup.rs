//! The sandbox's cgroups: the host's delegated subtree, and a cgroup of its
//! own for every sandbox.
//!
//! # The host's subtree
//!
//! A sandbox's cgroup is made inside a subtree the host may write, found or
//! made once, at the host's first launch, and kept for the life of the
//! process ([`HostSubtree::host`]). In order (as amended):
//!
//! 1. **The host's own cgroup, when its manager delegated it**: the cgroup
//!    carries systemd's delegation mark, the extended attribute
//!    `user.delegate` or `trusted.delegate` that the system manager sets on
//!    a unit with `Delegate=yes`, or the user's systemd manager, asked over
//!    the session bus, says the unit holding the host has `Delegate=yes` and
//!    that cgroup is the unit's own. A daemon run as a service with
//!    `Delegate=yes` stays in its service, so systemd ends its sandboxes with
//!    it. The host must also be able to write the cgroup and be the only
//!    process in it.
//! 2. **A transient systemd scope**, asked of the user's systemd manager over
//!    the session bus, with `Delegate=yes`, holding the host process, in a
//!    slice of its own ([`SLICE`]) and named for the host's pid and start
//!    time ([`scope_name`]), so a later host can tell a live host's scope
//!    from a dead one's.
//! 3. **The host's own cgroup, when no user manager answers at all**, as in
//!    a container given its cgroup: the host may write its `cgroup.procs`
//!    and `cgroup.subtree_control`, and is the only process in it. Under a
//!    user manager that is no evidence of delegation, since every unit's
//!    cgroup there is the user's whether delegated or not, and taking one
//!    the manager did not delegate would fight it; so a manager that answers
//!    and refuses the scope leaves no third choice.
//! 4. **Otherwise nothing**, and every launch is refused as
//!    `RESTRICTION_UNAVAILABLE`: a sandbox without its cgroup is a sandbox
//!    without its memory bound, and there is no weaker fallback.
//!
//! Taking its own cgroup, the host first ends and removes the sandboxes a
//! dead predecessor left in it ([`super::orphans`]), refusing the cgroup if
//! another process is in its leaf, which may be a live host's.
//!
//! Inside, the host moves itself into a leaf, [`HOST_LEAF`] (its whole
//! thread group moves with it, since a pid written to `cgroup.procs` moves
//! the process), so that the subtree may enable the memory, pids and cpu
//! controllers for its children, which a cgroup holding processes of its own
//! may not. Every sandbox is then a child of one more child, [`SANDBOXES`],
//! `sandboxes/sandbox-<sandbox id>`, and each preflight trial one of its own
//! beside them.
//!
//! # Sandboxes together
//!
//! Each sandbox's cgroup bounds that sandbox, and [`SANDBOXES`] bounds them
//! all at once: `memory.max` three quarters of the machine's memory
//! ([`super::sandboxes_memory_max_bytes`]) and `pids.max`
//! [`SANDBOXES_TASKS_MAX`], written before any sandbox is made in it, so
//! several sandboxes, each within its own bound, cannot together take the
//! machine from the host. A sandbox the kernel ends at the shared bound is
//! ended whole, its own cgroup being the one `memory.oom.group` names, and
//! recorded `MEMORY` as at its own. The host's leaf asks the kernel to keep
//! [`HOST_MEMORY_MIN`] of its memory under pressure (`memory.min`), where the
//! subtree's delegation allows the write; its protection reaches no further
//! than the subtree's own, which the host's manager sets. A subtree whose
//! shared child cannot be made or bounded is refused, as one missing a
//! controller is: the host launches nothing.
//!
//! # A sandbox's cgroup
//!
//! [`SandboxCgroup`] is made with its limits written before anything is
//! placed in it. The launch's trampoline moves itself in before it becomes
//! bubblewrap, so everything bubblewrap starts is born inside, and nothing
//! started there can leave: there is no `/sys` in a sandbox, the cgroup
//! namespace makes the sandbox's own cgroup its root, and the syscall filter
//! refuses every mount call. Ending it is one write to `cgroup.kill`, which
//! reaches every process in it however it detached. Dropping it ends what
//! is in it and removes it, once empty: a sandbox's cgroup never outlives
//! the owner of its sandbox.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use oath_core::ids::SandboxId;
use oath_core::sandbox::{ResourceLimits, SandboxDenialReason};

use super::{CgroupEvents, SandboxRefusal};

/// The slice every host's scope is made in.
///
/// **Provisional**. A slice of the hosts' own groups every host's scope in one
/// place, where a later host's recovery can find the scopes a dead host left
/// ("A host's death"), and where an administrator can bound all of them at
/// once. systemd makes it on first use and keeps it, empty, once the last scope
/// in it is gone, as it keeps every slice it made implicitly.
pub const SLICE: &str = "app-oath.slice";

/// The leaf the host process moves itself into, inside its subtree.
pub const HOST_LEAF: &str = "host";

/// The child of the host's subtree every sandbox's cgroup is made in, and
/// whose bounds hold them all at once.
pub const SANDBOXES: &str = "sandboxes";

/// The most tasks every sandbox together may hold, [`SANDBOXES`]'s
/// `pids.max`.
///
/// **Provisional**: room for several sandboxes at their own bound of 512 at
/// once, and well under a user's default limit on processes, so the person's
/// own programs and the host can still start theirs beside every sandbox.
pub const SANDBOXES_TASKS_MAX: u64 = 4096;

/// The memory the host's leaf asks the kernel to keep for it under
/// pressure, its `memory.min`, where the subtree's delegation allows it.
///
/// **Provisional**: the host's working set with its caches, so the process
/// holding the ledger is the last the kernel takes pages from.
pub const HOST_MEMORY_MIN: u64 = 256 << 20;

/// The controllers a sandbox's cgroup needs: its memory bound, its task
/// bound, and its CPU weight.
pub const CONTROLLERS: [&str; 3] = ["memory", "pids", "cpu"];

/// How long the host waits for the user manager to move it into its scope.
///
/// **Provisional.** A transient scope's start job runs in milliseconds; ten
/// seconds bounds a manager that accepted the request and never ran it, which
/// would otherwise hold the first launch forever.
const SCOPE_WAIT: Duration = Duration::from_secs(10);

/// How long the host waits for the user's systemd manager to join a session
/// bus that answers without it, where this user has a manager
/// ([`user_manager_runs`]).
///
/// **Provisional.** The user's session bus is started when a program first
/// connects to it, and the manager joins it only once it has started, so the
/// first program to ask a bus no program had used finds no manager on it
/// for the moment between. Taken at its word, that would refuse every
/// sandbox for the life of the host, the subtree being found once, or take
/// for undelegated a cgroup a manager runs. CI found it twice: its runner's
/// bus is started by its tests, and a shard's first sandbox was refused 170
/// milliseconds after the bus started (2026-11-13). The manager joins in
/// milliseconds; two seconds bounds one that never does, as on a separate
/// session bus started without it.
const MANAGER_JOIN_WAIT: Duration = Duration::from_secs(2);

/// How often the bus is asked again while the host waits for the manager.
const MANAGER_JOIN_LOOK: Duration = Duration::from_millis(20);

/// The systemd manager's bus name, object and interface.
const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// How the host came by its subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delegation {
    /// A transient scope the user's systemd manager made and delegated.
    TransientScope {
        /// The scope's unit name.
        unit: String,
    },
    /// The host's own cgroup, delegated to it alone.
    OwnCgroup,
}

/// The cgroup subtree the host makes its sandboxes' cgroups in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSubtree {
    dir: PathBuf,
    delegation: Delegation,
    host_memory_min: Option<u64>,
}

/// The subtree of this host process, or why it has none, found once.
static HOST: OnceLock<Result<HostSubtree, String>> = OnceLock::new();

impl HostSubtree {
    /// This host process's subtree, found or made at the first call and kept
    /// for the life of the process: probed once, and a failure is as final
    /// as a success, so a host that could not get one refuses every launch
    /// rather than asking again at each.
    ///
    /// # Errors
    ///
    /// Returns a `RESTRICTION_UNAVAILABLE` refusal, saying why, when the host
    /// has no delegated subtree.
    pub fn host() -> Result<&'static Self, SandboxRefusal> {
        HOST.get_or_init(establish)
            .as_ref()
            .map_err(|why| SandboxRefusal::new(SandboxDenialReason::RestrictionUnavailable, why))
    }

    /// Take `dir`, a cgroup delegated to this host and holding `pid` alone,
    /// as the subtree: check its controllers and `cgroup.kill`, move `pid`
    /// into [`HOST_LEAF`], enable [`CONTROLLERS`] for its children, ask
    /// [`HOST_MEMORY_MIN`] for the leaf where the delegation allows it, and
    /// make [`SANDBOXES`] with its shared bounds, `memory.max` of
    /// `sandboxes_memory_max` and `pids.max` of [`SANDBOXES_TASKS_MAX`], and
    /// the same controllers enabled for the sandboxes in it.
    ///
    /// Fails closed: anything missing is an error, and nothing is enabled
    /// that was not checked. Public so a test can point it at a cgroup it
    /// made, or at a directory standing in for one.
    ///
    /// # Errors
    ///
    /// Returns why `dir` cannot be the subtree.
    pub fn adopt(dir: &Path, pid: u32, delegation: Delegation) -> Result<Self, String> {
        Self::adopt_bounded(dir, pid, delegation, super::sandboxes_memory_max_bytes())
    }

    /// [`Self::adopt`], with every sandbox together bounded to
    /// `sandboxes_memory_max` bytes: a test's stand-in for a cgroup names a
    /// bound of its own, and the host's is three quarters of the machine.
    ///
    /// # Errors
    ///
    /// As [`Self::adopt`].
    pub fn adopt_bounded(
        dir: &Path,
        pid: u32,
        delegation: Delegation,
        sandboxes_memory_max: u64,
    ) -> Result<Self, String> {
        let controllers = read(&dir.join("cgroup.controllers"))
            .map_err(|e| format!("{}: its controllers cannot be read: {e}", dir.display()))?;
        let available: Vec<&str> = controllers.split_whitespace().collect();
        let missing: Vec<&str> = CONTROLLERS
            .iter()
            .copied()
            .filter(|c| !available.contains(c))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "{} is not given the {} controller{}",
                dir.display(),
                missing.join(", "),
                if missing.len() == 1 { "" } else { "s" }
            ));
        }
        if !dir.join("cgroup.kill").is_file() {
            return Err(format!(
                "{} has no cgroup.kill, so a sandbox could not be ended whole",
                dir.display()
            ));
        }
        let leaf = dir.join(HOST_LEAF);
        match std::fs::create_dir(&leaf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", leaf.display())),
        }
        write(&leaf.join("cgroup.procs"), &pid.to_string())
            .map_err(|e| format!("the host could not move into {}: {e}", leaf.display()))?;
        let enable = CONTROLLERS
            .iter()
            .map(|c| format!("+{c}"))
            .collect::<Vec<_>>()
            .join(" ");
        write(&dir.join("cgroup.subtree_control"), &enable).map_err(|e| {
            format!(
                "{}: the {} controllers could not be enabled: {e}",
                dir.display(),
                CONTROLLERS.join(", ")
            )
        })?;
        let enabled = read(&dir.join("cgroup.subtree_control")).map_err(|e| e.to_string())?;
        // The kernel lists them by name; a directory standing in for a
        // cgroup keeps what was written, each with its `+`.
        let enabled: Vec<&str> = enabled
            .split_whitespace()
            .map(|c| c.trim_start_matches('+'))
            .collect();
        if let Some(missing) = CONTROLLERS.iter().find(|c| !enabled.contains(c)) {
            return Err(format!(
                "{}: the {missing} controller did not stay enabled",
                dir.display()
            ));
        }
        // The host's own memory kept under pressure, where the delegation
        // lets the leaf ask for it; a subtree that cannot is used as it is.
        let host_memory_min = match write(&leaf.join("memory.min"), &HOST_MEMORY_MIN.to_string()) {
            Ok(()) => Some(HOST_MEMORY_MIN),
            Err(error) => {
                tracing::info!(%error, leaf = %leaf.display(),
                    "the host's leaf could not ask the kernel to keep its memory under pressure");
                None
            }
        };
        sandboxes_bounded(dir, sandboxes_memory_max)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            delegation,
            host_memory_min,
        })
    }

    /// The child every sandbox's cgroup is made in, whose bounds hold them
    /// all at once.
    #[must_use]
    pub fn sandboxes(&self) -> PathBuf {
        self.dir.join(SANDBOXES)
    }

    /// The memory the host's leaf asked the kernel to keep for it under
    /// pressure, `None` where its delegation did not allow the write.
    #[must_use]
    pub const fn host_memory_min(&self) -> Option<u64> {
        self.host_memory_min
    }

    /// Where the subtree is, in the cgroup filesystem.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// How the host came by it.
    #[must_use]
    pub const fn delegation(&self) -> &Delegation {
        &self.delegation
    }

    /// Make the cgroup `name` inside the subtree, with `limits` written
    /// before anything is placed in it.
    ///
    /// # Errors
    ///
    /// Returns the failure to make it or to write a limit; a cgroup made and
    /// not fully limited is removed again.
    pub fn sandbox(&self, name: &str, limits: &ResourceLimits) -> std::io::Result<SandboxCgroup> {
        SandboxCgroup::create(&self.sandboxes(), name, limits)
    }
}

/// Make [`SANDBOXES`] in the subtree `dir`, or take the one a predecessor
/// left, and write its shared bounds before any sandbox is made in it: its
/// `memory.max`, `memory_max` bytes, and its `pids.max`,
/// [`SANDBOXES_TASKS_MAX`], and [`CONTROLLERS`] enabled for its children.
/// Fails closed: a bound that does not take refuses the subtree.
fn sandboxes_bounded(dir: &Path, memory_max: u64) -> Result<(), String> {
    let sandboxes = dir.join(SANDBOXES);
    match std::fs::create_dir(&sandboxes) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", sandboxes.display())),
    }
    let bound = |file: &str, value: String| {
        write(&sandboxes.join(file), &value).map_err(|e| {
            format!(
                "{}/{file}: every sandbox together could not be bounded: {e}",
                sandboxes.display()
            )
        })
    };
    bound("memory.max", memory_max.to_string())?;
    bound("pids.max", SANDBOXES_TASKS_MAX.to_string())?;
    let enable = CONTROLLERS
        .iter()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");
    bound("cgroup.subtree_control", enable)?;
    let enabled = read(&sandboxes.join("cgroup.subtree_control")).map_err(|e| e.to_string())?;
    let enabled: Vec<&str> = enabled
        .split_whitespace()
        .map(|c| c.trim_start_matches('+'))
        .collect();
    if let Some(missing) = CONTROLLERS.iter().find(|c| !enabled.contains(c)) {
        return Err(format!(
            "{}: the {missing} controller did not stay enabled",
            sandboxes.display()
        ));
    }
    Ok(())
}

/// Find or make this host's subtree (the module documentation's order).
fn establish() -> Result<HostSubtree, String> {
    let mount = cgroup2_mount()?;
    let pid = std::process::id();
    let own = own_cgroup().ok_or("the host's own cgroup cannot be read")?;
    let own_dir = mount.join(own.trim_start_matches('/'));
    let manager = UserManager::connect();
    // 1. Its own cgroup, when its manager delegated it.
    let own_first = match own_delegation(&own_dir, &own, pid, manager.as_ref().ok()) {
        Ok(by) => match take_own(&own_dir, pid) {
            Ok(subtree) => {
                tracing::info!(cgroup = %own_dir.display(), delegated_by = %by,
                    "the host's sandboxes are in its own delegated cgroup");
                return Ok(subtree);
            }
            Err(why) => format!("its own cgroup is delegated ({by}), but {why}"),
        },
        Err(why) => why,
    };
    match manager {
        // 2. A scope of its own, from the manager that answered. A manager
        // that answers and refuses leaves no third choice: under it, a
        // writable cgroup is no evidence of delegation.
        Ok(manager) => {
            let start = own_start_time().ok_or("the host's start time cannot be read")?;
            let unit = scope_name(pid, start);
            match manager
                .start_scope(&unit, pid)
                .and_then(|()| wait_for_scope(&unit))
            {
                Ok(path) => HostSubtree::adopt(
                    &mount.join(path.trim_start_matches('/')),
                    pid,
                    Delegation::TransientScope { unit },
                ),
                Err(why) => Err(format!(
                    "no delegated cgroup for the host's sandboxes: {why}; and the host's own \
                     cgroup is not delegated to it ({own_first})"
                )),
            }
        }
        // 3. No user manager at all, as in a container given its cgroup.
        Err(absent) => take_own(&own_dir, pid).map_err(|why| {
            format!(
                "no delegated cgroup for the host's sandboxes: no systemd user manager \
                 ({absent}), and the host's own cgroup is not delegated to it alone ({why})"
            )
        }),
    }
}

/// Take the host's own cgroup `dir` as its subtree: it must be the host's to
/// write and hold no other process, and what a dead predecessor left in it
/// is ended and removed first.
fn take_own(dir: &Path, pid: u32) -> Result<HostSubtree, String> {
    delegated_to_host_alone(dir, pid)?;
    let ended = super::orphans::end_predecessors(dir, pid)?;
    if ended > 0 {
        tracing::info!(count = ended, cgroup = %dir.display(),
            "ended the sandboxes a previous host left in its own cgroup");
    }
    HostSubtree::adopt(dir, pid, Delegation::OwnCgroup)
}

/// Whether the host's own cgroup, `dir` at `path` in the hierarchy, is one
/// the host would take as its subtree by the module documentation's rule:
/// delegated by its manager, or, with no user manager at all, the host's to
/// write and its alone. What a dead predecessor left in such a cgroup is
/// this host's to end; in any other, nothing is. `Ok` says why it is.
///
/// # Errors
///
/// Returns why it is not.
pub(super) fn own_cgroup_is_hosts(dir: &Path, path: &str, pid: u32) -> Result<String, String> {
    let manager = UserManager::connect();
    match own_delegation(dir, path, pid, manager.as_ref().ok()) {
        Ok(by) => delegated_to_host_alone(dir, pid).map(|()| by),
        Err(why) => match manager {
            Ok(_) => Err(why),
            Err(absent) => delegated_to_host_alone(dir, pid).map(|()| {
                format!("no systemd user manager ({absent}), and it is the host's alone")
            }),
        },
    }
}

/// Whether the host's own cgroup, `dir` at `path` in the hierarchy, is one
/// its manager delegated: the delegation mark systemd sets, or the user
/// manager's word for the unit holding `pid`. `Ok` says by what.
///
/// # Errors
///
/// Returns why it is not taken to be delegated.
pub(super) fn own_delegation(
    dir: &Path,
    path: &str,
    pid: u32,
    manager: Option<&UserManager>,
) -> Result<String, String> {
    if let Some(mark) = delegation_mark(dir) {
        return Ok(format!("systemd's {mark} mark"));
    }
    let Some(manager) = manager else {
        return Err("it carries no delegation mark".to_owned());
    };
    match manager.unit_of(pid)? {
        Some(unit) if unit.delegate && unit.control_group == path => {
            Ok(format!("{}, which has Delegate=yes", unit.id))
        }
        Some(unit) if unit.delegate => Err(format!(
            "{} has Delegate=yes, but the host is not at its cgroup's top",
            unit.id
        )),
        Some(unit) => Err(format!("{} does not have Delegate=yes", unit.id)),
        None => Err("no unit of the user's systemd manager holds it".to_owned()),
    }
}

/// The extended attribute systemd marks a delegated cgroup with, if `dir`
/// carries it: `user.delegate`, readable by anyone, or `trusted.delegate`,
/// which only a privileged reader can see. The user manager sets neither on
/// its own units (systemd 262, read 2026-10-29); the system manager sets
/// both on a unit with `Delegate=yes`, `user@.service` among them.
fn delegation_mark(dir: &Path) -> Option<&'static str> {
    ["user.delegate", "trusted.delegate"]
        .into_iter()
        .find(|name| {
            let mut value = [0_u8; 8];
            rustix::fs::getxattr(dir, *name, &mut value).is_ok_and(|n| value[..n] == *b"1")
        })
}

/// Whether this process has already looked for its subtree, found or not:
/// what is in it, if any, is then this host's own.
pub(super) fn host_looked() -> bool {
    HOST.get().is_some()
}

/// A sandbox's cgroup's name: `sandbox-` and the sandbox's identity, without
/// its kind's prefix.
#[must_use]
pub fn sandbox_cgroup_name(sandbox: SandboxId) -> String {
    let id = sandbox.to_string();
    format!(
        "sandbox-{}",
        id.strip_prefix("sandbox_").unwrap_or(id.as_str())
    )
}

/// A preflight trial's cgroup's name: the host process's and its count of
/// trials.
#[must_use]
pub fn preflight_cgroup_name(pid: u32, n: u64) -> String {
    format!("preflight-{pid}-{n}")
}

/// Whether `name` is exactly what [`sandbox_cgroup_name`] or
/// [`preflight_cgroup_name`] makes: the only cgroups a host ends in a
/// subtree it did not make, so a directory of any other name, whoever made
/// it, is never touched.
#[must_use]
pub fn is_sandbox_cgroup_name(name: &str) -> bool {
    if let Some(id) = name.strip_prefix("sandbox-") {
        return format!("sandbox_{id}")
            .parse::<SandboxId>()
            .is_ok_and(|sandbox| sandbox_cgroup_name(sandbox) == name);
    }
    name.strip_prefix("preflight-")
        .and_then(|rest| rest.split_once('-'))
        .and_then(|(pid, n)| Some((pid.parse::<u32>().ok()?, n.parse::<u64>().ok()?)))
        .is_some_and(|(pid, n)| preflight_cgroup_name(pid, n) == name)
}

/// The scope's name for the host `pid` started at `start`, in clock ticks
/// since boot. **Provisional**.
#[must_use]
pub fn scope_name(pid: u32, start: u64) -> String {
    format!("oath-host-{pid}-{start}.scope")
}

/// The host `pid` and start time a scope's name gives, when the name is
/// exactly one [`scope_name`] makes: no other text, no sign, no leading
/// zero, nothing a host's scope could not be called.
#[must_use]
pub fn parse_scope_name(name: &str) -> Option<(u32, u64)> {
    let (pid, start) = name
        .strip_prefix("oath-host-")?
        .strip_suffix(".scope")?
        .split_once('-')?;
    let pid: u32 = pid.parse().ok()?;
    let start: u64 = start.parse().ok()?;
    (pid > 0 && scope_name(pid, start) == name).then_some((pid, start))
}

/// What the user's systemd manager says of the unit holding a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ManagedUnit {
    /// The unit's name.
    pub id: String,
    /// Whether it has `Delegate=yes`.
    pub delegate: bool,
    /// Its cgroup, from the hierarchy's root.
    pub control_group: String,
}

/// The user's systemd manager, reached over the session bus.
#[derive(Debug)]
pub(super) struct UserManager {
    bus: zbus::blocking::Connection,
}

impl UserManager {
    /// Reach it: the session bus, with the manager's name owned on it,
    /// waited for within [`MANAGER_JOIN_WAIT`] where this user has a
    /// manager, which may be joining a bus this connection started.
    ///
    /// # Errors
    ///
    /// Returns why no user manager answers: no session bus, or none on it.
    pub(super) fn connect() -> Result<Self, String> {
        let bus = zbus::blocking::Connection::session()
            .map_err(|e| format!("the user's session bus cannot be reached: {e}"))?;
        let wait = if user_manager_runs() {
            MANAGER_JOIN_WAIT
        } else {
            Duration::ZERO
        };
        let owned = owned_within(wait, || {
            bus.call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &(SYSTEMD,),
            )
            .and_then(|reply| reply.body().deserialize())
            .map_err(|e| format!("the user's session bus did not answer: {e}"))
        })?;
        if !owned {
            return Err(if wait.is_zero() {
                "no systemd manager is on the user's session bus".to_owned()
            } else {
                format!(
                    "no systemd manager is on the user's session bus: this user's manager \
                     runs, and did not join it within {} seconds",
                    wait.as_secs()
                )
            });
        }
        Ok(Self { bus })
    }

    fn call<B>(&self, method: &str, body: &B) -> zbus::Result<zbus::Message>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.bus.call_method(
            Some(SYSTEMD),
            SYSTEMD_PATH,
            Some(SYSTEMD_MANAGER),
            method,
            body,
        )
    }

    fn property(
        &self,
        unit: &zbus::zvariant::OwnedObjectPath,
        interface: &str,
        name: &str,
    ) -> Result<zbus::zvariant::OwnedValue, String> {
        self.bus
            .call_method(
                Some(SYSTEMD),
                unit.as_str(),
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(interface, name),
            )
            .and_then(|reply| reply.body().deserialize())
            .map_err(|e| format!("the user's systemd manager did not say {name}: {e}"))
    }

    /// The unit holding `pid`, or `None` when no unit of this manager does.
    ///
    /// # Errors
    ///
    /// Returns why the manager could not be asked.
    pub(super) fn unit_of(&self, pid: u32) -> Result<Option<ManagedUnit>, String> {
        let path: zbus::zvariant::OwnedObjectPath = match self
            .call("GetUnitByPID", &(pid,))
            .and_then(|reply| reply.body().deserialize())
        {
            Ok(path) => path,
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.systemd1.NoUnitForPID" =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("the user's systemd manager was not asked: {e}")),
        };
        let id = String::try_from(self.property(&path, "org.freedesktop.systemd1.Unit", "Id")?)
            .map_err(|e| e.to_string())?;
        // Only a service and a scope hold processes the host could be.
        let interface = if id.ends_with(".service") {
            "org.freedesktop.systemd1.Service"
        } else if id.ends_with(".scope") {
            "org.freedesktop.systemd1.Scope"
        } else {
            return Ok(Some(ManagedUnit {
                id,
                delegate: false,
                control_group: String::new(),
            }));
        };
        let delegate = bool::try_from(self.property(&path, interface, "Delegate")?)
            .map_err(|e| e.to_string())?;
        let control_group = String::try_from(self.property(&path, interface, "ControlGroup")?)
            .map_err(|e| e.to_string())?;
        Ok(Some(ManagedUnit {
            id,
            delegate,
            control_group,
        }))
    }

    /// Ask for the scope `unit`, holding `pid`, delegated, in [`SLICE`].
    ///
    /// # Errors
    ///
    /// Returns the manager's refusal.
    pub(super) fn start_scope(&self, unit: &str, pid: u32) -> Result<(), String> {
        use zbus::zvariant::Value;
        let properties: Vec<(&str, Value<'_>)> = vec![
            ("Description", Value::from("oath host and its sandboxes")),
            ("Slice", Value::from(SLICE)),
            ("Delegate", Value::from(true)),
            ("PIDs", Value::from(vec![pid])),
            // Removed when it ends however it ends, so a failed scope is not
            // left listed.
            ("CollectMode", Value::from("inactive-or-failed")),
        ];
        let auxiliary: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
        self.call("StartTransientUnit", &(unit, "fail", properties, auxiliary))
            .map_err(|e| format!("the user's systemd manager refused the scope: {e}"))?;
        Ok(())
    }

    /// Stop the unit `unit`: the manager ends whatever is still in it and
    /// removes its cgroup. A unit no longer loaded is already stopped.
    ///
    /// # Errors
    ///
    /// Returns the manager's refusal.
    pub(super) fn stop_unit(&self, unit: &str) -> Result<(), String> {
        match self.call("StopUnit", &(unit, "replace")) {
            Ok(_) => Ok(()),
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.systemd1.NoSuchUnit" =>
            {
                Ok(())
            }
            Err(e) => Err(format!(
                "the user's systemd manager did not stop {unit}: {e}"
            )),
        }
    }
}

/// Wait for this process to be in the scope `unit`, and return its cgroup
/// path. The manager answers with a job, and moves the process when the job
/// runs.
fn wait_for_scope(unit: &str) -> Result<String, String> {
    let deadline = Instant::now() + SCOPE_WAIT;
    loop {
        if let Some(path) = own_cgroup()
            && path.rsplit('/').next() == Some(unit)
        {
            return Ok(path);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the user's systemd manager did not move the host into {unit} in {SCOPE_WAIT:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Whether `dir`, the host's own cgroup, is delegated to it alone: it may
/// write the cgroup's `cgroup.procs` and `cgroup.subtree_control`, and `pid`
/// is the only process in it.
pub(super) fn delegated_to_host_alone(dir: &Path, pid: u32) -> Result<(), String> {
    for file in ["cgroup.procs", "cgroup.subtree_control"] {
        rustix::fs::access(dir.join(file), rustix::fs::Access::WRITE_OK)
            .map_err(|e| format!("its {file} is not the host's to write: {e}"))?;
    }
    let procs = read(&dir.join("cgroup.procs")).map_err(|e| e.to_string())?;
    let others = procs
        .split_whitespace()
        .filter(|p| p.parse::<u32>().ok() != Some(pid))
        .count();
    if others > 0 {
        return Err(format!("{others} other processes are in it"));
    }
    Ok(())
}

/// Whether systemd runs a manager for this user: its `user@<uid>.service`
/// cgroup is where systemd makes it. Where it is not, as in a container
/// given a cgroup tree of its own, the bus's word is taken at once, as it
/// always was.
fn user_manager_runs() -> bool {
    let uid = rustix::process::getuid().as_raw();
    cgroup2_mount().is_ok_and(|mount| {
        mount
            .join(format!("user.slice/user-{uid}.slice/user@{uid}.service"))
            .is_dir()
    })
}

/// Whether `owned` says the name is owned, asked again every
/// [`MANAGER_JOIN_LOOK`] until it does or `wait` has passed, and asked once
/// where `wait` is zero.
///
/// # Errors
///
/// Returns the first error `owned` gives.
fn owned_within(
    wait: Duration,
    mut owned: impl FnMut() -> Result<bool, String>,
) -> Result<bool, String> {
    let deadline = Instant::now() + wait;
    loop {
        if owned()? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(MANAGER_JOIN_LOOK);
    }
}

/// Where the unified cgroup hierarchy is mounted, from this process's mount
/// table. A host with no cgroup v2 hierarchy has none.
pub(super) fn cgroup2_mount() -> Result<PathBuf, String> {
    let table = read(Path::new("/proc/self/mountinfo"))
        .map_err(|e| format!("the mount table cannot be read: {e}"))?;
    parse_cgroup2_mount(&table).ok_or_else(|| "cgroup v2 is not mounted".to_owned())
}

/// The mount point of the first `cgroup2` filesystem in a `mountinfo` table
/// (`proc(5)`): the fifth field, and the type after the ` - ` separator.
fn parse_cgroup2_mount(table: &str) -> Option<PathBuf> {
    table.lines().find_map(|line| {
        let (fields, rest) = line.split_once(" - ")?;
        if rest.split_whitespace().next()? != "cgroup2" {
            return None;
        }
        let point = fields.split_whitespace().nth(4)?;
        Some(PathBuf::from(unescape_mount_path(point)))
    })
}

/// A `mountinfo` path, whose spaces, tabs, newlines and backslashes are
/// written as octal escapes.
fn unescape_mount_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let digits: String = chars.clone().take(3).collect();
            if digits.len() == 3
                && let Ok(byte) = u8::from_str_radix(&digits, 8)
            {
                out.push(char::from(byte));
                for _ in 0..3 {
                    chars.next();
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// This process's cgroup path in the unified hierarchy.
pub(super) fn own_cgroup() -> Option<String> {
    parse_own_cgroup(&read(Path::new("/proc/self/cgroup")).ok()?)
}

/// The unified hierarchy's line of a `/proc/<pid>/cgroup` (`0::<path>`).
fn parse_own_cgroup(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
}

/// This process's start time, in clock ticks since boot (`proc(5)`, the
/// twenty-second field of `/proc/self/stat`).
fn own_start_time() -> Option<u64> {
    parse_start_time(&read(Path::new("/proc/self/stat")).ok()?)
}

/// The start time of a `/proc/<pid>/stat` line, its fields counted from the
/// last `)`, since the command name may hold anything.
pub(super) fn parse_start_time(line: &str) -> Option<u64> {
    line[line.rfind(')')? + 1..]
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// One sandbox's cgroup, in the host's subtree.
///
/// Dropping it ends whatever is still in it and removes it, at once if it
/// is empty and otherwise once it empties, on a short-lived thread of its
/// own: a sandbox's cgroup never outlives the owner of its sandbox.
#[derive(Debug)]
pub struct SandboxCgroup {
    dir: PathBuf,
}

impl SandboxCgroup {
    fn create(parent: &Path, name: &str, limits: &ResourceLimits) -> std::io::Result<Self> {
        let invalid = |what: &str| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("the spec names no {what}"),
            )
        };
        let memory_max = limits
            .memory_max_bytes
            .ok_or_else(|| invalid("memory.max"))?;
        let swap_max = limits
            .memory_swap_max_bytes
            .ok_or_else(|| invalid("memory.swap.max"))?;
        let tasks_max = limits.tasks_max.ok_or_else(|| invalid("pids.max"))?;
        let cpu_weight = limits.cpu_weight.ok_or_else(|| invalid("cpu.weight"))?;
        let dir = parent.join(name);
        // A name already taken is refused, never shared: another sandbox's
        // cgroup is not this one's to limit, read or end.
        std::fs::create_dir(&dir)?;
        let cgroup = Self { dir };
        // Each limit before anything is in it; a cgroup that cannot be fully
        // limited is removed as it is dropped, and the launch refused.
        cgroup.write("memory.max", &memory_max.to_string())?;
        cgroup.write("memory.swap.max", &swap_max.to_string())?;
        cgroup.write("memory.oom.group", "1")?;
        cgroup.write("pids.max", &tasks_max.to_string())?;
        cgroup.write("cpu.weight", &cpu_weight.to_string())?;
        Ok(cgroup)
    }

    /// Where it is, in the cgroup filesystem.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// End every process in it, at once (`cgroup.kill`).
    ///
    /// # Errors
    ///
    /// Returns the failure to write `cgroup.kill`.
    pub fn kill(&self) -> std::io::Result<()> {
        self.write("cgroup.kill", "1")
    }

    /// Whether any process is in it (`cgroup.events`). One that cannot be
    /// read is taken to be populated, so nothing waits on it as if empty.
    #[must_use]
    pub fn populated(&self) -> bool {
        populated_at(&self.dir)
    }

    /// What its limits did (`memory.events`, `pids.events`), counted since it
    /// was made. A file that cannot be read counts nothing.
    #[must_use]
    pub fn events(&self) -> CgroupEvents {
        let memory = read(&self.dir.join("memory.events")).unwrap_or_default();
        let pids = read(&self.dir.join("pids.events")).unwrap_or_default();
        CgroupEvents {
            oom_kills: key_value(&memory, "oom_kill")
                .unwrap_or(0)
                .saturating_add(key_value(&memory, "oom_group_kill").unwrap_or(0)),
            tasks_refused: key_value(&pids, "max").unwrap_or(0),
        }
    }

    fn write(&self, file: &str, value: &str) -> std::io::Result<()> {
        write(&self.dir.join(file), value).map_err(|e| {
            std::io::Error::new(e.kind(), format!("{}/{file}: {e}", self.dir.display()))
        })
    }
}

impl Drop for SandboxCgroup {
    fn drop(&mut self) {
        let dir = std::mem::take(&mut self.dir);
        if !dir.exists() {
            return;
        }
        if populated_at(&dir) {
            let _ = write(&dir.join("cgroup.kill"), "1");
        }
        if std::fs::remove_dir(&dir).is_ok() {
            return;
        }
        // Still emptying: what was killed is not yet gone. Removed once it
        // is, within the teardown bound, or left for the scope's removal,
        // which takes every cgroup inside it.
        let removal = std::thread::Builder::new()
            .name("oath-cgroup-removal".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + super::TEARDOWN_LIMIT;
                while populated_at(&dir) && Instant::now() < deadline {
                    let _ = write(&dir.join("cgroup.kill"), "1");
                    std::thread::sleep(Duration::from_millis(2));
                }
                if let Err(error) = std::fs::remove_dir(&dir) {
                    tracing::warn!(%error, cgroup = %dir.display(),
                        "an ended sandbox's cgroup could not be removed");
                }
            });
        if let Err(error) = removal {
            tracing::warn!(%error, "an ended sandbox's cgroup is left for its scope's removal");
        }
    }
}

/// Whether any process is in the cgroup at `dir`; one whose events cannot be
/// read is taken to be populated.
pub(super) fn populated_at(dir: &Path) -> bool {
    read(&dir.join("cgroup.events"))
        .ok()
        .and_then(|events| key_value(&events, "populated"))
        != Some(0)
}

/// The number on the line `key <number>` of a flat-keyed cgroup file.
fn key_value(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok()).flatten()
    })
}

pub(super) fn read(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Write `value` to a cgroup control file in one `write`, as the kernel
/// reads each.
pub(super) fn write(path: &Path, value: &str) -> std::io::Result<()> {
    std::fs::write(path, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory standing in for a delegated cgroup.
    fn fake_cgroup(controllers: &str, kill: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.controllers"), controllers).unwrap();
        std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
        std::fs::write(dir.path().join("cgroup.subtree_control"), "").unwrap();
        if kill {
            std::fs::write(dir.path().join("cgroup.kill"), "").unwrap();
        }
        dir
    }

    fn limits() -> ResourceLimits {
        ResourceLimits {
            max_processes: 256,
            max_open_files: 1024,
            max_file_size_bytes: 1 << 30,
            core_dump_bytes: 0,
            memory_max_bytes: Some(1 << 30),
            memory_swap_max_bytes: Some(0),
            tasks_max: Some(512),
            cpu_weight: Some(50),
        }
    }

    #[test]
    fn a_subtree_missing_a_controller_is_refused() {
        // Cgroup v2 without the memory, pids or cpu controller is
        // RESTRICTION_UNAVAILABLE, and nothing is moved or enabled.
        for given in ["cpuset cpu io pids", "memory pids", "cpu memory"] {
            let dir = fake_cgroup(given, true);
            let why = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap_err();
            assert!(why.contains("controller"), "{given}: {why}");
            assert!(
                !dir.path().join(HOST_LEAF).exists(),
                "{given}: moved anyway"
            );
            assert_eq!(
                std::fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
                ""
            );
        }
    }

    #[test]
    fn a_subtree_without_cgroup_kill_is_refused() {
        // A stop is one write to `cgroup.kill`.
        let dir = fake_cgroup("cpuset cpu io memory pids", false);
        let why = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap_err();
        assert!(why.contains("cgroup.kill"), "{why}");
    }

    #[test]
    fn a_subtree_moves_the_host_into_its_leaf_and_enables_the_three_controllers() {
        // The host in a leaf of its own, so the subtree may enable controllers
        // for its children.
        let dir = fake_cgroup("cpuset cpu io memory pids", true);
        let subtree = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("host/cgroup.procs")).unwrap(),
            "4242"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
            "+memory +pids +cpu"
        );
        assert_eq!(subtree.delegation(), &Delegation::OwnCgroup);
    }

    // (provisional, the numbers): every sandbox's cgroup is made in one shared
    // child, bounded before any is, three quarters of the machine and 4,096
    // tasks, with the controllers enabled for the sandboxes in it; and the
    // host's leaf asks for 256 MiB kept under pressure.
    #[test]
    fn every_sandbox_is_made_in_one_shared_child_bounded_before_any_and_the_host_kept() {
        let dir = fake_cgroup("cpuset cpu io memory pids", true);
        let subtree =
            HostSubtree::adopt_bounded(dir.path(), 4242, Delegation::OwnCgroup, 96 << 20).unwrap();
        let shared = dir.path().join(SANDBOXES);
        assert_eq!(subtree.sandboxes(), shared);
        let read = |file: &str| std::fs::read_to_string(shared.join(file)).unwrap();
        assert_eq!(read("memory.max"), (96u64 << 20).to_string());
        assert_eq!(read("pids.max"), "4096");
        assert_eq!(read("cgroup.subtree_control"), "+memory +pids +cpu");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("host/memory.min")).unwrap(),
            (256u64 << 20).to_string()
        );
        assert_eq!(subtree.host_memory_min(), Some(256 << 20));
        let made = subtree.sandbox("sandbox-x", &limits()).unwrap();
        assert_eq!(made.path(), shared.join("sandbox-x"));
        std::mem::forget(made);
        assert_eq!(SANDBOXES_TASKS_MAX, 4096);
        assert_eq!(HOST_MEMORY_MIN, 256 << 20);
        let total = super::super::sandboxes_memory_max_bytes();
        assert!(
            total > super::super::memory_max_bytes(),
            "above any one sandbox's"
        );
        assert_eq!(total % (1 << 20), 0);
        // Three quarters of the machine, as `sysinfo` reads it.
        let info = rustix::system::sysinfo();
        #[allow(clippy::useless_conversion)]
        let machine = u64::from(info.totalram).saturating_mul(u64::from(info.mem_unit.max(1)));
        assert_eq!(total, machine / 4 * 3 / (1 << 20) * (1 << 20));
    }

    // A shared child whose bound does not take refuses the subtree, failing
    // closed, so the host launches nothing; a leaf whose delegation does not
    // allow `memory.min` is used as it is.
    #[test]
    fn a_shared_child_that_cannot_be_bounded_refuses_the_subtree() {
        let dir = fake_cgroup("cpuset cpu io memory pids", true);
        std::fs::create_dir_all(dir.path().join(SANDBOXES).join("memory.max")).unwrap();
        let why = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap_err();
        assert!(why.contains("every sandbox together"), "{why}");
        // A shared child whose controllers do not stay enabled, here one
        // whose control file discards what it is given.
        let dir = fake_cgroup("cpuset cpu io memory pids", true);
        std::fs::create_dir_all(dir.path().join(SANDBOXES)).unwrap();
        std::os::unix::fs::symlink(
            "/dev/null",
            dir.path().join(SANDBOXES).join("cgroup.subtree_control"),
        )
        .unwrap();
        let why = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap_err();
        assert!(why.contains("did not stay enabled"), "{why}");
        let dir = fake_cgroup("cpuset cpu io memory pids", true);
        std::fs::create_dir_all(dir.path().join("host/memory.min")).unwrap();
        let subtree = HostSubtree::adopt(dir.path(), 4242, Delegation::OwnCgroup).unwrap();
        assert_eq!(subtree.host_memory_min(), None);
    }

    #[test]
    fn a_sandboxs_cgroup_is_limited_before_anything_is_in_it() {
        // Every limit written as the spec names it.
        let dir = tempfile::tempdir().unwrap();
        let cgroup = SandboxCgroup::create(dir.path(), "sandbox-x", &limits()).unwrap();
        let read = |file: &str| std::fs::read_to_string(cgroup.path().join(file)).unwrap();
        assert_eq!(read("memory.max"), (1u64 << 30).to_string());
        assert_eq!(read("memory.swap.max"), "0");
        assert_eq!(read("memory.oom.group"), "1");
        assert_eq!(read("pids.max"), "512");
        assert_eq!(read("cpu.weight"), "50");
        // A directory, not a cgroup: nothing to end or remove.
        std::mem::forget(cgroup);
    }

    #[test]
    fn a_spec_without_every_cgroup_limit_gets_no_cgroup() {
        // A limit the spec does not name is not guessed.
        let dir = tempfile::tempdir().unwrap();
        for unset in 0..4 {
            let mut limits = limits();
            match unset {
                0 => limits.memory_max_bytes = None,
                1 => limits.memory_swap_max_bytes = None,
                2 => limits.tasks_max = None,
                _ => limits.cpu_weight = None,
            }
            let name = format!("sandbox-{unset}");
            assert!(SandboxCgroup::create(dir.path(), &name, &limits).is_err());
            assert!(!dir.path().join(&name).exists(), "{unset}");
        }
    }

    #[test]
    fn a_name_already_taken_is_refused_rather_than_shared() {
        // Another sandbox's cgroup is not this one's to limit, read or end.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sandbox-x")).unwrap();
        std::fs::write(dir.path().join("sandbox-x/marker"), "theirs").unwrap();
        assert!(SandboxCgroup::create(dir.path(), "sandbox-x", &limits()).is_err());
        assert!(dir.path().join("sandbox-x/marker").exists());
    }

    #[test]
    fn events_count_memory_kills_and_refused_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let cgroup = SandboxCgroup {
            dir: dir.path().to_path_buf(),
        };
        std::fs::write(
            dir.path().join("memory.events"),
            "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\noom_group_kill 1\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("pids.events"), "max 3\n").unwrap();
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(
            cgroup.events(),
            CgroupEvents {
                oom_kills: 2,
                tasks_refused: 3
            }
        );
        assert!(!cgroup.populated());
        std::fs::write(dir.path().join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        assert!(cgroup.populated());
        std::fs::remove_file(dir.path().join("cgroup.events")).unwrap();
        assert!(cgroup.populated(), "unreadable is taken as populated");
        std::mem::forget(cgroup);
    }

    #[test]
    fn the_mount_table_and_the_process_files_are_read_past_hostile_text() {
        let table = "24 1 0:22 / /proc rw - proc proc rw\n\
                     30 24 0:26 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw,nsdelegate\n";
        assert_eq!(
            parse_cgroup2_mount(table),
            Some(PathBuf::from("/sys/fs/cgroup"))
        );
        assert_eq!(
            parse_cgroup2_mount("30 24 0:26 / /a\\040b rw - cgroup2 none rw\n"),
            Some(PathBuf::from("/a b"))
        );
        assert_eq!(
            parse_cgroup2_mount("30 24 0:26 / /sys/fs/cgroup/memory rw - cgroup memory rw\n"),
            None,
            "a v1 hierarchy is not the unified one"
        );
        assert_eq!(
            parse_own_cgroup("1:name=systemd:/x\n0::/user.slice/a.scope\n"),
            Some("/user.slice/a.scope".to_owned())
        );
        let stat = "4242 (a) b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 19 20";
        assert_eq!(parse_start_time(stat), Some(987_654));
        assert_eq!(scope_name(4242, 987_654), "oath-host-4242-987654.scope");
    }

    #[test]
    fn systemds_delegation_mark_is_read_and_nothing_else_counts_as_one() {
        // The system manager marks a delegated cgroup with `user.delegate` (and
        // `trusted.delegate`) set to "1".
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(delegation_mark(dir.path()), None);
        let set = |value: &[u8]| {
            rustix::fs::setxattr(
                dir.path(),
                "user.delegate",
                value,
                rustix::fs::XattrFlags::empty(),
            )
            .expect("this file system keeps user attributes");
        };
        set(b"0");
        assert_eq!(delegation_mark(dir.path()), None);
        set(b"10");
        assert_eq!(delegation_mark(dir.path()), None);
        set(b"1");
        assert_eq!(delegation_mark(dir.path()), Some("user.delegate"));
    }

    /// Set for the helper below when a test runs it as a user service: where
    /// it reports the subtree it found.
    const IN_SERVICE: &str = "OATH_TEST_HOST_IN_SERVICE";

    /// Not a test of its own: the host the next test runs as a systemd user
    /// service. Before it looks for its subtree, it leaves a predecessor's
    /// sandbox in its own cgroup, a cgroup named as a host names one with a
    /// process in it, and starts as a host starts, its recovery's sweep
    /// first; then leaves another, and looks for its subtree. It reports how
    /// it came by its subtree, and which of the two were ended.
    #[test]
    #[ignore = "run by a_daemon_run_as_a_delegated_user_service_keeps_its_sandboxes_in_its_service"]
    fn host_in_a_service() {
        use super::super::orphans::{Owner, Proc, ProcessTable as _, end_orphaned_sandboxes};

        let Some(report) = std::env::var_os(IN_SERVICE) else {
            return;
        };
        let own = cgroup2_mount()
            .unwrap()
            .join(own_cgroup().unwrap().trim_start_matches('/'));
        // A predecessor's sandbox: a process this one is not the parent of,
        // in a cgroup named as a host names a sandbox's.
        let left = || {
            let dir = own.join(sandbox_cgroup_name(SandboxId::generate()));
            std::fs::create_dir(&dir).unwrap();
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", "sleep 600 >/dev/null 2>&1 & echo $!"])
                .output()
                .unwrap();
            let pid: u32 = String::from_utf8(out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            write(&dir.join("cgroup.procs"), &pid.to_string()).unwrap();
            (dir, pid)
        };
        // Ending returns once the cgroup is empty, so its process has gone
        // by then, or is a zombie, which counts as gone; two seconds is room.
        let ended = |dir: &Path, pid: u32| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Proc.start_time(pid).is_some() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            !dir.exists() && Proc.start_time(pid).is_none()
        };
        let (first, first_pid) = left();
        let sweep = end_orphaned_sandboxes();
        let recovered = ended(&first, first_pid)
            && sweep
                .ended
                .iter()
                .any(|orphan| orphan.cgroup == first && orphan.owner == Owner::Predecessor);
        let (second, second_pid) = left();
        let found = match HostSubtree::host() {
            Ok(subtree) => match subtree.delegation() {
                Delegation::OwnCgroup => format!("own {}", subtree.path().display()),
                Delegation::TransientScope { unit } => format!("scope {unit}"),
            },
            Err(refusal) => format!("refused {}", refusal.detail),
        };
        let taken = ended(&second, second_pid);
        std::fs::write(
            report,
            format!("{found}\nrecovered {recovered}\ntaken {taken}\n"),
        )
        .unwrap();
    }

    /// Run [`host_in_a_service`] as a transient user service, delegated or
    /// not, and return what it reported.
    fn host_run_as_a_user_service(delegate: bool) -> String {
        // Its start ends every dead host's sandboxes.
        let _starting = super::super::orphans::HOSTS_STARTING
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report");
        let unit = format!(
            "oath-test-host-{}-{}-{}.service",
            std::process::id(),
            u8::from(delegate),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let status = std::process::Command::new("systemd-run")
            .args(["--user", "--wait", "--collect", "--quiet"])
            .arg(format!("--unit={unit}"))
            .arg(format!(
                "--property=Delegate={}",
                if delegate { "yes" } else { "no" }
            ))
            .arg(format!("--setenv={IN_SERVICE}={}", report.display()))
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sandbox::cgroup::tests::host_in_a_service",
                "--ignored",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .expect("systemd-run is installed, as the sandbox tests need a user manager");
        assert!(status.success(), "the service ran: {status}");
        std::fs::read_to_string(&report).unwrap()
    }

    #[test]
    fn a_daemon_run_as_a_delegated_user_service_keeps_its_sandboxes_in_its_service() {
        // "Where documents disagree" item 1, resolved: a host whose user
        // service has Delegate=yes takes its own cgroup first, so systemd ends
        // its sandboxes with the service, and ends what a dead predecessor left
        // in it, at its start and as it takes it. One whose service does not is
        // given a scope of its own, though its cgroup is writable and holds it
        // alone, since under the user manager that is no evidence of
        // delegation, and what is in its cgroup is not its to end.
        let delegated = host_run_as_a_user_service(true);
        let mut lines = delegated.lines();
        let found = lines.next().unwrap();
        assert!(
            found.starts_with("own ") && found.ends_with(".service"),
            "{delegated}"
        );
        assert_eq!(
            lines.collect::<Vec<_>>(),
            ["recovered true", "taken true"],
            "{delegated}"
        );
        let plain = host_run_as_a_user_service(false);
        let mut lines = plain.lines();
        assert!(
            lines.next().unwrap().starts_with("scope oath-host-"),
            "{plain}"
        );
        assert_eq!(
            lines.collect::<Vec<_>>(),
            ["recovered false", "taken false"],
            "{plain}"
        );
    }

    // The race CI found (MANAGER_JOIN_WAIT): where this user has a manager,
    // a bus that answers without it is asked again until the manager joins,
    // which ends the wait at once.
    #[test]
    fn a_manager_joining_the_bus_late_is_waited_for_until_it_joins() {
        let mut asked = 0;
        let start = Instant::now();
        let owned = owned_within(Duration::from_secs(10), || {
            asked += 1;
            Ok(asked == 3)
        });
        assert_eq!(owned, Ok(true));
        assert_eq!(asked, 3, "asked until it joined, and no more");
        assert!(start.elapsed() < Duration::from_secs(5), "not the bound");
    }

    // Where no manager is expected, a bus that answers without one is taken
    // at its word at once; and one that never joins is given up on at the
    // bound, so the first launch is never held past it.
    #[test]
    fn a_bus_without_the_manager_is_taken_at_its_word_at_once_or_at_the_bound() {
        let mut asked = 0;
        let start = Instant::now();
        assert_eq!(
            owned_within(Duration::ZERO, || {
                asked += 1;
                Ok(false)
            }),
            Ok(false)
        );
        assert_eq!(asked, 1);
        assert!(start.elapsed() < Duration::from_millis(500));

        let start = Instant::now();
        assert_eq!(
            owned_within(Duration::from_millis(200), || Ok(false)),
            Ok(false)
        );
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(200), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    // A bus that does not answer is not waited on: its error is the answer.
    #[test]
    fn a_bus_that_does_not_answer_is_not_waited_on() {
        let mut asked = 0;
        let start = Instant::now();
        assert_eq!(
            owned_within(Duration::from_secs(10), || {
                asked += 1;
                Err("the user's session bus did not answer".to_owned())
            }),
            Err("the user's session bus did not answer".to_owned())
        );
        assert_eq!(asked, 1);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
