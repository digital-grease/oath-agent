//! The sandbox's cgroups: the host's delegated subtree, and a cgroup of its
//! own for every sandbox.
//!
//! # The host's subtree
//!
//! A sandbox's cgroup is made inside a subtree the host may write, found or
//! made once, at the host's first launch, and kept for the life of the
//! process ([`HostSubtree::host`]). In order:
//!
//! 1. **A transient systemd scope**, asked of the user's systemd manager over
//!    the session bus, with `Delegate=yes`, holding the host process, in a
//!    slice of its own ([`SLICE`]) and named for the host's pid and start
//!    time ([`scope_name`]), so a later host can tell a live host's scope
//!    from a dead one's.
//! 2. **The host's own cgroup**, when it is delegated to the host alone, as a
//!    container given its cgroup is: the host may write its `cgroup.procs`
//!    and `cgroup.subtree_control`, and is the only process in it.
//! 3. **Otherwise nothing**, and every launch is refused as
//!    `RESTRICTION_UNAVAILABLE`: a sandbox without its cgroup is a sandbox
//!    without its memory bound, and there is no weaker fallback.
//!
//! Inside, the host moves itself into a leaf, [`HOST_LEAF`] (its whole
//! thread group moves with it, since a pid written to `cgroup.procs` moves
//! the process), so that the subtree may enable the memory, pids and cpu
//! controllers for its children, which a cgroup holding processes of its own
//! may not. Each sandbox is then a child, `sandbox-<sandbox id>`, and each
//! preflight trial one of its own.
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

/// The controllers a sandbox's cgroup needs: its memory bound, its task
/// bound, and its CPU weight.
pub const CONTROLLERS: [&str; 3] = ["memory", "pids", "cpu"];

/// How long the host waits for the user manager to move it into its scope.
///
/// **Provisional.** A transient scope's start job runs in milliseconds; ten
/// seconds bounds a manager that accepted the request and never ran it, which
/// would otherwise hold the first launch forever.
const SCOPE_WAIT: Duration = Duration::from_secs(10);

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
    /// into [`HOST_LEAF`], and enable [`CONTROLLERS`] for its children.
    ///
    /// Fails closed: anything missing is an error, and nothing is enabled
    /// that was not checked. Public so a test can point it at a cgroup it
    /// made, or at a directory standing in for one.
    ///
    /// # Errors
    ///
    /// Returns why `dir` cannot be the subtree.
    pub fn adopt(dir: &Path, pid: u32, delegation: Delegation) -> Result<Self, String> {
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
        Ok(Self {
            dir: dir.to_path_buf(),
            delegation,
        })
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
        SandboxCgroup::create(&self.dir, name, limits)
    }
}

/// Find or make this host's subtree (the module documentation's order).
fn establish() -> Result<HostSubtree, String> {
    let mount = cgroup2_mount()?;
    let pid = std::process::id();
    let scope = match own_start_time() {
        Some(start) => {
            let unit = scope_name(pid, start);
            match request_scope(&unit, pid).and_then(|()| wait_for_scope(&unit)) {
                Ok(path) => {
                    return HostSubtree::adopt(
                        &mount.join(path.trim_start_matches('/')),
                        pid,
                        Delegation::TransientScope { unit },
                    );
                }
                Err(why) => why,
            }
        }
        None => "the host's start time cannot be read".to_owned(),
    };
    let own = own_cgroup().ok_or("the host's own cgroup cannot be read")?;
    let dir = mount.join(own.trim_start_matches('/'));
    match delegated_to_host_alone(&dir, pid) {
        Ok(()) => HostSubtree::adopt(&dir, pid, Delegation::OwnCgroup),
        Err(why) => Err(format!(
            "no delegated cgroup for the host's sandboxes: no systemd user scope ({scope}), \
             and the host's own cgroup is not delegated to it alone ({why})"
        )),
    }
}

/// The scope's name for the host `pid` started at `start`, in clock ticks
/// since boot. **Provisional**.
#[must_use]
pub fn scope_name(pid: u32, start: u64) -> String {
    format!("oath-host-{pid}-{start}.scope")
}

/// Ask the user's systemd manager for the scope `unit`, holding `pid`,
/// delegated, in [`SLICE`].
fn request_scope(unit: &str, pid: u32) -> Result<(), String> {
    use zbus::zvariant::Value;
    let bus = zbus::blocking::Connection::session()
        .map_err(|e| format!("the user's session bus cannot be reached: {e}"))?;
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
    bus.call_method(
        Some(SYSTEMD),
        SYSTEMD_PATH,
        Some(SYSTEMD_MANAGER),
        "StartTransientUnit",
        &(unit, "fail", properties, auxiliary),
    )
    .map_err(|e| format!("the user's systemd manager refused the scope: {e}"))?;
    Ok(())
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
fn delegated_to_host_alone(dir: &Path, pid: u32) -> Result<(), String> {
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

/// Where the unified cgroup hierarchy is mounted, from this process's mount
/// table. A host with no cgroup v2 hierarchy has none.
fn cgroup2_mount() -> Result<PathBuf, String> {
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
fn own_cgroup() -> Option<String> {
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
fn parse_start_time(line: &str) -> Option<u64> {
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
fn populated_at(dir: &Path) -> bool {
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

fn read(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Write `value` to a cgroup control file in one `write`, as the kernel
/// reads each.
fn write(path: &Path, value: &str) -> std::io::Result<()> {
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
}
