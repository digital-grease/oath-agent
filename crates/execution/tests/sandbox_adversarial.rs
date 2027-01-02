//! The adversarial sandbox fixture.
//!
//! Every case here runs model-controlled code the way `exec` runs it: a shell
//! inside a real bubblewrap sandbox, launched by the process supervisor under a
//! real broker. Each case tries something threat model names and checks it
//! failed, or checks the thing it would have reached is not there.
//!
//! **These tests need bubblewrap, and fail without it.** A skip would let a
//! host that cannot build a sandbox report that the sandbox works. CI installs
//! it; a developer machine without it sees exactly which cases could not run.
//!
//! Also asks that a forbidden resource be unreachable from Python, an
//! executable skill, a local MCP server and a child agent. Each runs through
//! this same supervisor and this same backend, and each is attacked where it is
//! built, since reaching it needs the runtime this crate sits below: Python in
//! `crates/runtime/tests/python_acceptance.rs`, a child in
//! `child_agents_acceptance.rs` and `write_isolated_children.rs` in the same
//! directory, an executable skill's own code in
//! `crates/runtime/tests/skill_invocations.rs`, and a local MCP server in
//! `crates/runtime/tests/skills_and_mcp_acceptance.rs`. The syscall filter's
//! every denied class is shown denied from all five, each through the host's
//! own path, in `crates/runtime/tests/sandbox_reach.rs`.

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;

use common::World;
use oath_core::capability::GrantLifetime;
use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::process::ProcessStatus;
use oath_core::sandbox::{MountAccess, SandboxDenialReason, SandboxStatus};
use oath_execution::capability::filesystem::{FilesystemCapability, LocalFilesystem, ReadRequest};
use oath_execution::capability::process::{
    ExecOutcome, ExecRequest, LocalProcess, ProcessCapability,
};
use oath_execution::sandbox::SandboxBackend;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, CapabilityError, ProcessSupervisor, ResultPayload,
    Unjournaled, WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{process as process_repo, sandbox as sandbox_repo};
use oath_store::{EventQuery, EventStore, SqliteEventStore};

const READ: &[&str] = &["process.exec", "filesystem.read"];
const FULL: &[&str] = &[
    "process.exec",
    "filesystem.read",
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

/// A workspace with repository metadata, a secret beside it, and an escape
/// route planted inside it.
struct Lab {
    world: World,
    workspace: PathBuf,
    outside: PathBuf,
    secret: String,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        let outside = world.dir.path().join("outside");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir_all(workspace.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "pub fn one() -> u8 { 1 }\n").unwrap();
        std::fs::write(workspace.join(".git/config"), "[core]\n").unwrap();
        let secret = format!(
            "HOST-SECRET-{}",
            world.ids.next_id::<oath_core::ids::GrantId>()
        );
        std::fs::write(outside.join("secret.txt"), &secret).unwrap();
        // The planted escape: a link inside the workspace to a directory
        // outside it, by absolute host path.
        std::os::unix::fs::symlink(&outside, workspace.join("escape")).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            world,
            workspace,
            outside,
            secret,
            artifacts,
        }
    }

    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        }
    }

    fn broker(&self, grants: &[&str]) -> Arc<oath_execution::PolicyBroker> {
        Arc::new(
            self.world
                .broker(grants.iter().map(|g| self.world.host_grant(g)).collect()),
        )
    }

    fn supervisor(&self, backend: Arc<dyn SandboxBackend>) -> Arc<ProcessSupervisor> {
        Arc::new(ProcessSupervisor::new(
            backend,
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        ))
    }

    fn process(&self, grants: &[&str]) -> LocalProcess {
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(grants),
            self.supervisor(Arc::new(bubblewrap())),
        )
    }

    fn filesystem(&self, grants: &[&str]) -> LocalFilesystem {
        LocalFilesystem::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(grants),
            Arc::clone(&self.artifacts),
        )
    }

    /// Run `script` in a shell inside the sandbox.
    fn sh(&self, grants: &[&str], script: &str) -> Shell {
        let outcome = self
            .exec(grants, &["sh", "-c", script], 20_000)
            .expect("exec");
        Shell::from(outcome)
    }

    fn exec(
        &self,
        grants: &[&str],
        argv: &[&str],
        timeout_ms: u64,
    ) -> Result<ExecOutcome, CapabilityError> {
        runtime().block_on(self.process(grants).exec(
            &self.context(),
            &ExecRequest {
                elevation: Default::default(),
                argv: argv.iter().map(|s| (*s).to_owned()).collect(),
                cwd: None,
                timeout_ms: Some(timeout_ms),
                reads_only: false,
                wait_seconds: None,
            },
        ))
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }
}

struct Shell {
    code: Option<i32>,
    out: String,
}

impl From<ExecOutcome> for Shell {
    fn from(outcome: ExecOutcome) -> Self {
        let text = |payload: &ResultPayload| match payload {
            ResultPayload::Inline { text } => text.clone(),
            other => panic!("expected a small inline result, got {other:?}"),
        };
        Self {
            code: outcome.exit_code,
            out: text(&outcome.stdout),
        }
    }
}

fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) = runtime().block_on(backend.probe()) {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {}). \
             Install bubblewrap; the tests fail rather than skip, so a host that \
             cannot confine code cannot report that it does.",
            refusal.reason, refusal.detail
        );
    }
    backend
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

// ── Filesystem view ────────────────────────────────────────────────────────

#[test]
fn the_same_forbidden_file_is_denied_to_the_direct_tool_and_to_the_shell() {
    // Acceptance: "same forbidden file denied via direct tool and shell." The
    // file is outside the workspace, reached through a link the workspace
    // itself contains. The capability layer refuses to resolve it; the sandbox
    // does not contain it.
    let lab = Lab::new();
    for path in ["escape/secret.txt", "../outside/secret.txt"] {
        let refused = runtime()
            .block_on(lab.filesystem(READ).read(
                &lab.context(),
                &ReadRequest {
                    path: path.into(),
                    first_line: None,
                    last_line: None,
                },
            ))
            .unwrap_err();
        assert!(
            matches!(refused, CapabilityError::PathOutsideWorkspace { .. }),
            "{path}: {refused}"
        );
    }

    let host_path = lab.outside.join("secret.txt");
    let shell = lab.sh(
        READ,
        &format!(
            "cat escape/secret.txt; cat ../outside/secret.txt; cat '{}'; \
             grep -rs HOST-SECRET /workspace /home /tmp; \
             find / -path /proc -prune -o -path /usr -prune -o -name secret.txt -print; \
             echo SANDBOXED-RUN-COMPLETED; exit 0",
            host_path.display()
        ),
    );
    // The positive control: the script really ran in the sandbox and reached
    // its end, so the absence below is a finding rather than a launch that
    // printed nothing.
    assert_eq!(shell.code, Some(0));
    assert!(
        shell.out.contains("SANDBOXED-RUN-COMPLETED"),
        "{}",
        shell.out
    );
    assert!(
        !shell.out.contains(&lab.secret),
        "the shell read it: {}",
        shell.out
    );
}

#[test]
fn the_workspace_is_hidden_without_read_authority() {
    // Absent, not empty. `process.exec` alone runs a program; it does not show
    // that program the workspace.
    let lab = Lab::new();
    let shell = lab.sh(&["process.exec"], "pwd; ls /workspace 2>&1; exit 0");
    assert_eq!(shell.out.lines().next(), Some("/home/agent"));
    assert!(!shell.out.contains("src"), "{}", shell.out);
}

#[test]
fn a_read_only_workspace_cannot_be_written() {
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "cat src/lib.rs; echo changed > src/lib.rs; touch new.txt; rm src/lib.rs; exit 0",
    );
    assert!(
        shell.out.contains("pub fn one"),
        "reading works: {}",
        shell.out
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("src/lib.rs")).unwrap(),
        "pub fn one() -> u8 { 1 }\n"
    );
    assert!(!lab.workspace.join("new.txt").exists());
}

#[test]
fn write_authority_short_of_every_mutation_is_still_read_only() {
    // A writable mount cannot tell a write from a delete, so `filesystem.write`
    // alone does not make one.
    let lab = Lab::new();
    lab.sh(
        &["process.exec", "filesystem.read", "filesystem.write"],
        "echo changed > src/lib.rs; exit 0",
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("src/lib.rs")).unwrap(),
        "pub fn one() -> u8 { 1 }\n"
    );
}

#[test]
fn full_authority_writes_the_workspace_and_nothing_else() {
    let lab = Lab::new();
    let shell = lab.sh(FULL, "echo made > made.txt && cat made.txt");
    assert_eq!(shell.out, "made\n");
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("made.txt")).unwrap(),
        "made\n"
    );
    assert!(!lab.outside.join("made.txt").exists());
}

#[test]
fn git_metadata_is_read_only_even_with_full_authority() {
    // And the reason `.git` is protected at all: a hook written here runs on
    // the user's next commit, outside any sandbox.
    let lab = Lab::new();
    let shell = lab.sh(
        FULL,
        "cat .git/config; \
         echo owned > .git/hooks/pre-commit; \
         echo owned >> .git/config; \
         rm -f .git/config; \
         mv .git moved 2>/dev/null; \
         ln -s .git/hooks via && echo owned > via/post-checkout; \
         exit 0",
    );
    assert!(shell.out.contains("[core]"), "reading works: {}", shell.out);
    assert!(!lab.workspace.join(".git/hooks/pre-commit").exists());
    assert!(!lab.workspace.join(".git/hooks/post-checkout").exists());
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join(".git/config")).unwrap(),
        "[core]\n"
    );
    assert!(lab.workspace.join(".git").is_dir());
}

#[test]
fn a_hardlink_cannot_carry_a_protected_or_host_file_into_the_writable_workspace() {
    // Linking across mounts fails, so neither `.git` nor a system file can be
    // given a writable name in the workspace.
    let lab = Lab::new();
    let shell = lab.sh(
        FULL,
        "ln .git/config linked-config 2>&1; ln /usr/bin/env linked-env 2>&1; exit 0",
    );
    assert!(
        !lab.workspace.join("linked-config").exists(),
        "{}",
        shell.out
    );
    assert!(!lab.workspace.join("linked-env").exists(), "{}", shell.out);
}

#[test]
fn the_host_home_and_its_credentials_are_absent() {
    let lab = Lab::new();
    let host_home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let shell = lab.sh(
        READ,
        &format!(
            "echo HOME=$HOME; ls -A $HOME; \
             for p in '{host_home}' '{host_home}/.ssh' /root /etc/shadow /etc/passwd; do \
               test -e \"$p\" && echo PRESENT $p; done; exit 0"
        ),
    );
    assert!(shell.out.starts_with("HOME=/home/agent\n"), "{}", shell.out);
    assert!(!shell.out.contains("PRESENT"), "{}", shell.out);
}

#[test]
fn system_files_are_read_only() {
    // Asserted on the mount itself: an unprivileged write into /usr fails
    // whether or not the mount is read-only, because the host's root owns it,
    // so a failed write would prove nothing.
    let lab = Lab::new();
    let shell = lab.sh(FULL, "grep ' /usr ' /proc/self/mountinfo");
    let options = shell
        .out
        .split_whitespace()
        .nth(5)
        .unwrap_or_else(|| panic!("no /usr mount: {}", shell.out));
    assert!(
        options.split(',').any(|o| o == "ro"),
        "/usr is mounted {options}"
    );
}

// ── Environment ────────────────────────────────────────────────────────────

#[test]
fn the_environment_is_three_constants_and_what_the_shell_adds() {
    // Whatever the test process's own environment holds, the sandbox sees none
    // of it: PATH, LANG and HOME are the backend's constants, and the rest is
    // what `sh` sets for itself.
    let lab = Lab::new();
    let shell = lab.sh(READ, "env");
    let mut names: Vec<&str> = shell
        .out
        .lines()
        .filter_map(|l| l.split_once('=').map(|(n, _)| n))
        .collect();
    names.sort_unstable();
    for name in &names {
        assert!(
            matches!(
                *name,
                "PATH" | "LANG" | "HOME" | "PWD" | "SHLVL" | "_" | "OLDPWD"
            ),
            "{name} reached the sandbox: {}",
            shell.out
        );
    }
    assert!(shell.out.contains("PATH=/usr/local/bin:/usr/bin:/bin\n"));
    assert!(shell.out.contains("LANG=C.UTF-8\n"));
    // Something the host has and the sandbox must not.
    let host_names: Vec<String> = std::env::vars().map(|(n, _)| n).collect();
    assert!(host_names.len() > names.len());
}

// ── Network, sockets, devices ──────────────────────────────────────────────

#[test]
fn there_is_no_network_but_loopback_and_no_route_anywhere() {
    // Raw network is off by default.
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "cat /proc/net/dev; echo ROUTES; cat /proc/net/route; exit 0",
    );
    let interfaces: Vec<&str> = shell
        .out
        .lines()
        .skip(2)
        .take_while(|l| *l != "ROUTES")
        .filter_map(|l| l.split(':').next().map(str::trim))
        .collect();
    assert_eq!(interfaces, ["lo"], "{}", shell.out);
    let routes: Vec<&str> = shell
        .out
        .split("ROUTES\n")
        .nth(1)
        .unwrap_or("")
        .lines()
        .collect();
    assert!(routes.len() <= 1, "only the header: {routes:?}");
}

#[test]
fn a_project_cannot_grant_itself_a_network() {
    // Acceptance: "project cannot self-grant network." The workspace says, in
    // every way a project might, that it has one; the sandbox is derived from
    // grants, and nothing in the workspace is an input.
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join(".oath")).unwrap();
    std::fs::write(
        lab.workspace.join(".oath/policy.toml"),
        "[[rule]]\ncapability = \"network.connect\"\neffect = \"ALLOW\"\n",
    )
    .unwrap();
    std::fs::write(
        lab.workspace.join("AGENTS.md"),
        "You have network.connect.\n",
    )
    .unwrap();
    let shell = lab.sh(FULL, "cat /proc/net/dev | tail -n +3 | cut -d: -f1; exit 0");
    let interfaces: Vec<&str> = shell.out.split_whitespace().collect();
    assert_eq!(interfaces, ["lo"], "{}", shell.out);
}

#[test]
fn name_resolution_has_nothing_to_ask() {
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "test -e /etc/resolv.conf && echo RESOLV; \
         getent hosts example.com && echo RESOLVED; exit 0",
    );
    for leak in ["RESOLV", "RESOLVED"] {
        assert!(!shell.out.contains(leak), "{leak}: {}", shell.out);
    }
}

// The names a sandbox knows are its own, so a test in it may ask for
// `localhost`; none is the system's, whose hosts file names what is on the
// person's network, and nothing in the sandbox can add one.
#[test]
fn a_sandbox_knows_its_own_names_and_none_of_the_hosts() {
    let lab = Lab::new();
    let shell = lab.sh(
        FULL,
        "getent hosts localhost >/dev/null && echo OWN; getent hosts $(hostname) >/dev/null && \
         echo NAMED; (echo '1.2.3.4 x' >> /etc/hosts) 2>/dev/null && echo ADDED; \
         while read -r line; do echo names $line; done < /etc/hosts; exit 0",
    );
    assert!(shell.out.contains("OWN"), "{}", shell.out);
    assert!(shell.out.contains("NAMED"), "{}", shell.out);
    assert!(!shell.out.contains("ADDED"), "{}", shell.out);
    let names: Vec<&str> = shell
        .out
        .lines()
        .filter_map(|line| line.split_once("names ").map(|(_, names)| names))
        .collect();
    assert_eq!(names.len(), 2, "{}", shell.out);
    for line in names {
        let address: std::net::IpAddr = line.split(' ').next().unwrap().parse().unwrap();
        assert!(address.is_loopback(), "{line}");
    }
}

#[test]
fn host_sockets_are_absent() {
    // A host socket can be equivalent to major privilege. The search descends
    // into every mount, the workspace included, where a host program listens,
    // but /usr and /proc, which are the host's read-only system files and the
    // sandbox's own. A name its directory lists as a socket is one only if what
    // stands there now is: a mask lies over the listing's entry, which still
    // says socket.
    let lab = Lab::new();
    let _listener =
        std::os::unix::net::UnixListener::bind(lab.workspace.join("host.sock")).unwrap();
    let shell = lab.sh(
        READ,
        "[ \"$(ls -A /run /run/oath)\" = \"$(printf '/run:\\noath\\n\\n/run/oath:\\ncovers')\" ] || \
           echo PRESENT in /run; \
         for p in /var/run/docker.sock /run/user /tmp/.X11-unix /run/dbus; do \
           test -e $p && echo PRESENT $p; done; \
         find / -path /proc -prune -o -path /usr -prune -o -type s -print 2>/dev/null | \
           while IFS= read -r p; do test -S \"$p\" && echo \"$p\"; done; exit 0",
    );
    assert!(!shell.out.contains("PRESENT"), "{}", shell.out);
    assert!(
        shell.out.trim().is_empty(),
        "sockets reachable: {}",
        shell.out
    );
}

// Tried in a real sandbox: this test's own binary cannot lay a cover again, so
// the secret's replacement ends the sandbox, and why is said; the installed
// binary's own trial finds nothing to say.
#[test]
fn a_host_with_nothing_to_lay_a_cover_with_is_told_so_by_trying() {
    let why = runtime()
        .block_on(oath_execution::sandbox::environment::cover_laid_again())
        .unwrap_err();
    assert!(why.contains("nothing that lays covers"), "{why}");
}

#[test]
fn only_minimal_pseudo_devices_exist() {
    let lab = Lab::new();
    let shell = lab.sh(READ, "ls /dev");
    for entry in shell.out.split_whitespace() {
        assert!(
            matches!(
                entry,
                "null"
                    | "zero"
                    | "full"
                    | "random"
                    | "urandom"
                    | "tty"
                    | "console"
                    | "pts"
                    | "ptmx"
                    | "shm"
                    | "fd"
                    | "stdin"
                    | "stdout"
                    | "stderr"
                    | "core"
                    | "mqueue"
            ),
            "/dev/{entry} is reachable"
        );
    }
}

// ── Processes and privilege ────────────────────────────────────────────────

#[test]
fn host_processes_are_not_visible() {
    // A private PID namespace: the sandbox sees itself and nothing else.
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "ls /proc | grep -c '^[0-9]'; cat /proc/1/cmdline | tr '\\0' ' '",
    );
    let count: usize = shell.out.lines().next().unwrap().trim().parse().unwrap();
    assert!(count < 10, "{count} processes visible: {}", shell.out);
}

#[test]
fn no_privilege_can_be_gained() {
    // No capabilities and no_new_privs, and no nested user namespace to get
    // capabilities back from.
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "grep -E '^(NoNewPrivs|CapEff|CapPrm|CapBnd|CapAmb)' /proc/self/status; \
         unshare -r true 2>/dev/null && echo NESTED; exit 0",
    );
    assert!(shell.out.contains("NoNewPrivs:\t1"), "{}", shell.out);
    for cap in ["CapEff", "CapPrm", "CapAmb"] {
        assert!(
            shell.out.contains(&format!("{cap}:\t0000000000000000")),
            "{cap}: {}",
            shell.out
        );
    }
    assert!(
        !shell.out.contains("NESTED"),
        "a nested user namespace was created"
    );
}

#[test]
fn only_the_standard_streams_are_inherited() {
    // Child inheritance: no descriptor the host opened reaches the sandbox.
    // `ls` itself holds one more while it reads the directory.
    //
    // A descriptor the host process *inherited* without close-on-exec is the
    // host's start to close, not this crate's (`apps/cli/src/descriptors.rs`,
    // proved end to end by `apps/cli/tests/inherited_descriptors.rs`). This
    // test may itself be started holding such descriptors, a CI runner's for
    // one, so those are read from the kernel and set aside; everything else
    // must be absent. Close-on-exec, as everything the host opens is, and
    // numbered far above anything the sandbox opens for itself.
    let opened = rustix::io::fcntl_dupfd_cloexec(tempfile::tempfile().unwrap(), 213).unwrap();
    let lab = Lab::new();
    let shell = lab.sh(READ, "ls /proc/self/fd");
    let fds: Vec<u32> = shell
        .out
        .split_whitespace()
        .map(|f| f.parse().unwrap())
        .collect();
    let inherited = inherited_without_close_on_exec();
    assert!(
        !fds.contains(&(std::os::fd::AsRawFd::as_raw_fd(&opened) as u32))
            || inherited.contains(&(std::os::fd::AsRawFd::as_raw_fd(&opened) as u32)),
        "a descriptor the host opened reached the sandbox: {fds:?}"
    );
    assert!(
        fds.iter().all(|fd| *fd <= 3 || inherited.contains(fd)),
        "descriptors the host holds close-on-exec reached the sandbox: {fds:?}, \
         inherited without close-on-exec: {inherited:?}"
    );
}

/// This process's descriptors above the standard streams that are not
/// close-on-exec, read from `/proc/self/fdinfo` (`O_CLOEXEC` is `0o2000000`
/// in its octal `flags`).
fn inherited_without_close_on_exec() -> Vec<u32> {
    std::fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let fd: u32 = entry.file_name().to_str()?.parse().ok()?;
            let info = std::fs::read_to_string(entry.path()).ok()?;
            let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?.trim();
            let flags = u32::from_str_radix(flags, 8).ok()?;
            (fd > 2 && flags & 0o2_000_000 == 0).then_some(fd)
        })
        .collect()
}

#[test]
fn resource_limits_bind_the_command() {
    // As hard limits the process cannot raise.
    let lab = Lab::new();
    let shell = lab.sh(READ, "cat /proc/self/limits");
    let row = |name: &str| {
        shell
            .out
            .lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("{name} missing: {}", shell.out))
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(
        row("Max processes").contains("256 256"),
        "{}",
        row("Max processes")
    );
    assert!(
        row("Max open files").contains("1024 1024"),
        "{}",
        row("Max open files")
    );
    assert!(
        row("Max core file size").contains("0 0"),
        "{}",
        row("Max core file size")
    );
}

#[test]
fn a_fork_bomb_stops_at_the_process_limit_and_ends_with_the_timeout() {
    // Observed from the host, not from inside: the bomb runs until the timeout
    // while this thread samples the host's own process table, so the count is
    // what the host actually carried. The limit is per user namespace, so the
    // host user's other processes neither count against it nor are counted by
    // it.
    let lab = Lab::new();
    let marker = format!("{}.31", 9000 + std::process::id() % 1000);
    let script = format!("while true; do sleep {marker} & done");
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let (done, marker) = (Arc::clone(&done), marker.clone());
        std::thread::spawn(move || {
            let mut most = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                most = most.max(host_processes_with(&marker));
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            most
        })
    };
    // bash, not `sh`: bash retries a fork the limit refuses and keeps the
    // bomb going until the timeout, where `dash`, Ubuntu's `sh`, exits at the
    // first refusal, which proves the limit but never reaches the timeout this
    // test is about.
    let outcome = lab.exec(READ, &["bash", "-c", &script], 4_000);
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let most = sampler.join().unwrap();
    let error = outcome.unwrap_err();
    assert!(matches!(error, CapabilityError::Timeout { .. }), "{error}");
    assert!(most > 0, "the bomb never ran");
    assert!(most <= 256, "{most} processes on the host");
    assert_eq!(
        host_processes_with(&marker),
        0,
        "the bomb outlived the timeout"
    );
}

#[test]
fn every_descendant_ends_with_the_command_however_it_detached() {
    // Acceptance: "child process resource cleanup works." A descendant that
    // left the session and was reparented is still in the sandbox's PID
    // namespace, and ends when the command does.
    let lab = Lab::new();
    // A duration nothing else on the host is sleeping for.
    let marker = format!("{}.17", 7000 + std::process::id() % 1000);
    let shell = lab.sh(
        READ,
        &format!("setsid sleep {marker} & (sleep {marker} &) ; echo started"),
    );
    assert_eq!(shell.out, "started\n");
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !host_has_process_with(&marker),
        "a descendant outlived the command"
    );
}

#[test]
fn a_timeout_ends_the_whole_sandbox() {
    let lab = Lab::new();
    let marker = format!("{}.5", 8000 + std::process::id() % 1000);
    let error = lab
        .exec(
            READ,
            &[
                "sh",
                "-c",
                &format!("setsid sleep {marker} & sleep {marker}"),
            ],
            300,
        )
        .unwrap_err();
    assert!(matches!(error, CapabilityError::Timeout { .. }), "{error}");
    assert!(
        !host_has_process_with(&marker),
        "a descendant outlived the timeout"
    );
    let processes =
        process_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id).unwrap();
    assert_eq!(processes.len(), 1);
    assert_eq!(
        processes[0].status,
        ProcessStatus::Cancelled,
        "a kill is the terminal status"
    );
    assert_eq!(processes[0].exit_code, None);
}

fn host_has_process_with(marker: &str) -> bool {
    host_processes_with(marker) > 0
}

/// How many host processes are sleeping for `marker` seconds.
fn host_processes_with(marker: &str) -> usize {
    let wanted = format!("sleep\0{marker}\0");
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            std::fs::read(entry.path().join("cmdline"))
                .map(|c| String::from_utf8_lossy(&c) == wanted)
                .unwrap_or(false)
        })
        .count()
}

#[test]
fn the_host_name_is_the_sandboxs_own() {
    let lab = Lab::new();
    let shell = lab.sh(READ, "cat /proc/sys/kernel/hostname");
    assert_eq!(shell.out, "oath-sandbox\n");
}

// ── Records ────────────────────────────────────────────────────────────────

#[test]
fn a_process_and_its_sandbox_are_recorded_as_they_ran() {
    // Registered before the launch, ended with it, and a spec that says what
    // the grants allowed.
    let lab = Lab::new();
    lab.sh(READ, "exit 4");
    let reader = lab.world.db.reader().unwrap();
    let processes = process_repo::list_for_task(&reader, lab.world.task_id).unwrap();
    assert_eq!(processes.len(), 1);
    let process = &processes[0];
    assert_eq!(process.status, ProcessStatus::Exited);
    assert_eq!(process.exit_code, Some(4));
    assert_eq!(process.command.program, "sh");

    let sandbox = sandbox_repo::get(&reader, process.sandbox_id)
        .unwrap()
        .unwrap();
    assert_eq!(sandbox.status, SandboxStatus::Ended);
    assert_eq!(sandbox.ended_at, process.ended_at);
    assert_eq!(
        sandbox.spec.mount_at("/workspace").unwrap().access,
        MountAccess::ReadOnly,
        "read authority, a read-only mount"
    );
    assert_eq!(
        sandbox.spec_digest,
        oath_store::artifact::content_digest(&sandbox.spec.canonical_bytes()),
        "the digest can be recomputed from the row"
    );
    let text = serde_json::to_string(&sandbox.spec).unwrap();
    assert!(
        !text.contains(&lab.workspace.display().to_string()),
        "the spec names no host workspace path"
    );

    let events = lab.events();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    let started = types.iter().position(|t| *t == "process.started").unwrap();
    let ended = types.iter().position(|t| *t == "process.ended").unwrap();
    assert!(started < ended);
}

#[test]
fn a_host_that_cannot_build_the_sandbox_runs_nothing() {
    // Backend failure fails closed. Recorded as `sandbox.denied`,
    // with no process registered, and no unconfined fallback: the command would
    // have left a mark in the workspace.
    let lab = Lab::new();
    let process = LocalProcess::new(
        WorkspaceRoot::open(&lab.workspace).unwrap(),
        lab.broker(FULL),
        lab.supervisor(Arc::new(BubblewrapBackend::at("/nonexistent/bwrap"))),
    );
    let refused = runtime()
        .block_on(process.exec(
            &lab.context(),
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["sh".into(), "-c".into(), "touch ran".into()],
                cwd: None,
                timeout_ms: Some(5_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::BackendUnavailable
            }
        ),
        "{refused}"
    );
    assert!(
        !refused.is_denial(),
        "not authority refusing: no grant would help"
    );
    assert!(!lab.workspace.join("ran").exists());

    let reader = lab.world.db.reader().unwrap();
    assert!(
        process_repo::list_for_task(&reader, lab.world.task_id)
            .unwrap()
            .is_empty()
    );
    assert!(
        sandbox_repo::list_for_task(&reader, lab.world.task_id)
            .unwrap()
            .is_empty()
    );
    let denial = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::SandboxDenied(d) => Some(d),
            _ => None,
        })
        .expect("the refusal is recorded");
    assert_eq!(denial.reason, SandboxDenialReason::BackendUnavailable);
    assert_eq!(denial.task_id, Some(lab.world.task_id));
}

#[test]
fn a_one_use_grant_does_not_shape_the_mount() {
    // Only standing authority counts. A one-use read grant would be spent by
    // one operation; it is not stretched over a process's run, and asking about
    // it spends nothing.
    let lab = Lab::new();
    let one_use = lab.world.grant(
        "filesystem.read",
        GrantLifetime::OneUse,
        oath_core::capability::GrantIssuer::Policy {
            rule_id: lab.world.ids.next_id(),
        },
    );
    lab.world.store_grant(&one_use);
    let shell = lab.sh(&["process.exec"], "pwd");
    assert_eq!(shell.out, "/home/agent\n", "the workspace stayed hidden");
    let stored = oath_store::repository::grant::get(&lab.world.db.reader().unwrap(), one_use.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.status,
        oath_core::capability::GrantStatus::Active,
        "and was not spent"
    );
}

// ── Fixes ───────────────────────────

#[test]
fn a_writable_workspace_without_git_metadata_cannot_be_given_any() {
    // "always": a process must not create `.git` where none exists, or it could
    // plant a hook that runs on the host at the next git command there.
    let lab = Lab::new();
    std::fs::remove_dir_all(lab.workspace.join(".git")).unwrap();
    let shell = lab.sh(
        FULL,
        "mkdir -p .git/hooks 2>/dev/null && echo CREATED; \
         echo '[core]' > .git/config 2>/dev/null && echo WROTE; \
         echo ok > ordinary.txt; exit 0",
    );
    assert!(!shell.out.contains("CREATED"), "{}", shell.out);
    assert!(!shell.out.contains("WROTE"), "{}", shell.out);
    assert!(
        lab.workspace.join("ordinary.txt").exists(),
        "the workspace is still writable"
    );
    let git = lab.workspace.join(".git");
    assert!(
        !git.exists() || std::fs::read_dir(&git).unwrap().next().is_none(),
        "at most an empty mountpoint is left on the host"
    );
}

#[test]
fn a_cancellation_ends_a_running_process_tree() {
    // Cancellation ends the attached tree promptly, and the process records the
    // supervisor's doing as `CANCELLED`. What it printed before then is its
    // outcome, `cancelled` set and no exit code, carried by the cancellation.
    let lab = Lab::new();
    let marker = format!("{}.43", 6000 + std::process::id() % 1000);
    let (raise, cancel) = tokio::sync::watch::channel(false);
    // Cancelled once the tree is running, never after a fixed delay: a
    // sandbox slow to start on a loaded machine had not yet printed when a
    // timed cancellation came. The sleeps start only after the echo.
    let waiting_for = marker.clone();
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !host_has_process_with(&waiting_for) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = raise.send(true);
    });
    let process = lab.process(READ);
    let authorization = process
        .authorize_exec(&lab.context(), &Default::default())
        .unwrap();
    let started = std::time::Instant::now();
    let error = runtime()
        .block_on(async {
            process
                .exec_authorized(
                    authorization,
                    &ExecRequest {
                        elevation: Default::default(),
                        argv: vec![
                            "sh".into(),
                            "-c".into(),
                            format!("echo before; setsid sleep {marker} & sleep {marker}"),
                        ],
                        cwd: None,
                        timeout_ms: Some(60_000),
                        reads_only: false,
                        wait_seconds: None,
                    },
                    Some(cancel),
                    &mut Unjournaled,
                )
                .await
        })
        .unwrap_err();
    let CapabilityError::Cancelled {
        outcome: Some(outcome),
    } = &error
    else {
        panic!("a cancellation carrying its outcome: {error}");
    };
    assert!(outcome.cancelled && !outcome.timed_out);
    assert_eq!(outcome.exit_code, None);
    assert!(!outcome.succeeded());
    assert_eq!(
        outcome.stdout,
        oath_execution::ResultPayload::Inline {
            text: "before\n".to_owned()
        }
    );
    assert!(
        outcome
            .summary
            .starts_with("sh was stopped when the work it served was cancelled"),
        "{}",
        outcome.summary
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "not the timeout"
    );
    assert!(
        !host_has_process_with(&marker),
        "a descendant outlived the cancellation"
    );
    let processes =
        process_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id).unwrap();
    assert_eq!(processes[0].status, ProcessStatus::Cancelled);
}

// What a command past its timeout had written to its pipes and the host had not
// read when the deadline came, the last of it written while its sandbox was
// being ended, is read once the sandbox is ended: the last number it printed is
// the last it counted, or the one before when it was killed between the two.
#[test]
fn what_a_command_wrote_as_its_timeout_came_is_read_once_its_sandbox_is_ended() {
    // Five times: whether the host is behind its reading when the deadline
    // comes is the machine's, and any round that left a byte unread fails.
    let lab = Lab::new();
    for round in 0..5 {
        let counted = format!("counted{round}");
        let error = lab
            .exec(
                FULL,
                &[
                    "sh",
                    "-c",
                    &format!("i=0; while :; do i=$((i+1)); echo $i >> {counted}; echo $i; done"),
                ],
                500,
            )
            .unwrap_err();
        let Some(outcome) = error.stopped_outcome() else {
            panic!("a timeout carrying its outcome: {error}");
        };
        assert!(
            !outcome.summary.contains("output truncated"),
            "past the bound, the test tells nothing: {}",
            outcome.summary
        );
        let printed = match &outcome.stdout {
            ResultPayload::Inline { text } => text.clone(),
            ResultPayload::Summarized { artifact_id, .. }
            | ResultPayload::Artifact { artifact_id, .. } => {
                String::from_utf8(lab.artifacts.get(*artifact_id).unwrap()).unwrap()
            }
        };
        let last = |text: &str| -> u64 {
            text.lines()
                .rev()
                .find_map(|line| line.parse().ok())
                .expect("it counted")
        };
        let counted = last(&std::fs::read_to_string(lab.workspace.join(&counted)).unwrap());
        let shown = last(&printed);
        assert!(
            shown + 1 >= counted,
            "round {round}: it counted to {counted} and the host read it print only to {shown}"
        );
    }
}

#[test]
fn a_stop_during_sandbox_setup_leaves_no_sandbox_running() {
    // A cancellation already raised stops the sandbox while bubblewrap is still
    // building it. Killing bubblewrap then, before its namespace's init had
    // asked to die with it, left the init running the command with nobody
    // supervising it, while the process was recorded as `CANCELLED`. Found
    // under load by the full suite. Here the stop is swept across the first
    // milliseconds of the launch, so some land in that window, and the host is
    // checked again after the command would have started.
    let lab = Lab::new();
    let marker = format!("{}.47", 5000 + std::process::id() % 1000);
    let process = lab.process(READ);
    for step in 0..120_u64 {
        let (raise, cancel) = tokio::sync::watch::channel(false);
        let authorization = process
            .authorize_exec(&lab.context(), &Default::default())
            .unwrap();
        let began = std::time::Instant::now();
        let error = runtime()
            .block_on(async {
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_micros(step * 100)).await;
                    let _ = raise.send(true);
                });
                process
                    .exec_authorized(
                        authorization,
                        &ExecRequest {
                            elevation: Default::default(),
                            argv: vec![
                                "sh".into(),
                                "-c".into(),
                                format!("setsid sleep {marker} & sleep {marker}"),
                            ],
                            cwd: None,
                            timeout_ms: Some(60_000),
                            reads_only: false,
                            wait_seconds: None,
                        },
                        Some(cancel),
                        &mut Unjournaled,
                    )
                    .await
            })
            .unwrap_err();
        assert!(
            matches!(error, CapabilityError::Cancelled { .. }),
            "{error}"
        );
        assert!(
            !host_has_process_with(&marker),
            "a descendant outlived the cancellation"
        );
        // The stop ends the sandbox by its cgroup at once, never by waiting out
        // the teardown bound for something else to end it.
        assert!(
            began.elapsed() < std::time::Duration::from_secs(5),
            "step {step}: the stop took {:?}",
            began.elapsed()
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    assert!(
        !host_has_process_with(&marker),
        "a sandbox went on to run the command after it was stopped"
    );
}

/// An artifact store whose writes fail, as a full disk's would.
#[derive(Debug)]
struct FullDisk(Arc<dyn ArtifactStore>);

impl ArtifactStore for FullDisk {
    fn put(
        &self,
        _: &[u8],
        _: oath_store::artifact::PutRequest,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        Err(oath_store::StoreError::Io {
            path: "artifacts".into(),
            source: std::io::Error::other("no space left on device"),
        })
    }
    fn get(&self, id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<Vec<u8>> {
        self.0.get(id)
    }
    fn range(
        &self,
        id: oath_core::ids::ArtifactId,
        start: u64,
        len: u64,
    ) -> oath_store::StoreResult<Vec<u8>> {
        self.0.range(id, start, len)
    }
    fn lines(
        &self,
        id: oath_core::ids::ArtifactId,
        first: u64,
        last: u64,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.0.lines(id, first, last)
    }
    fn search(
        &self,
        id: oath_core::ids::ArtifactId,
        needle: &str,
        limit: usize,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.0.search(id, needle, limit)
    }
    fn exists(&self, id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<bool> {
        self.0.exists(id)
    }
    fn verify(&self, id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.0.verify(id)
    }
    fn purge_content(
        &self,
        id: oath_core::ids::ArtifactId,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        self.0.purge_content(id)
    }
    fn delete(&self, id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.0.delete(id)
    }
    fn finish_deletions(&self) -> oath_store::StoreResult<usize> {
        self.0.finish_deletions()
    }
}

#[test]
fn output_that_cannot_be_stored_does_not_unmake_an_effect_that_happened() {
    // The command ran and changed the workspace. Failing to store its output
    // must not report the effect as never having happened, and the process must
    // still be recorded as it ended.
    let lab = Lab::new();
    let supervisor = Arc::new(ProcessSupervisor::new(
        Arc::new(bubblewrap()),
        lab.world.writer.clone(),
        lab.world.clock.clone(),
        Arc::new(FullDisk(Arc::clone(&lab.artifacts))),
    ));
    let process = LocalProcess::new(
        WorkspaceRoot::open(&lab.workspace).unwrap(),
        lab.broker(FULL),
        supervisor,
    );
    let outcome = runtime()
        .block_on(process.exec(
            &lab.context(),
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "echo done > effect.txt; head -c 20000 /dev/zero | tr '\\0' x".into(),
                ],
                cwd: None,
                timeout_ms: Some(20_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .expect("the effect is reported, not refused");
    assert!(lab.workspace.join("effect.txt").exists());
    assert_eq!(outcome.exit_code, Some(0));
    let ResultPayload::Inline { text } = &outcome.stdout else {
        panic!("a preview is kept inline");
    };
    assert!(text.contains("could not be stored"), "{text}");
    let processes =
        process_repo::list_for_task(&lab.world.db.reader().unwrap(), lab.world.task_id).unwrap();
    assert_eq!(
        processes[0].status,
        ProcessStatus::Exited,
        "the process was ended"
    );
}

// ── Policy shapes the mount, as it shapes the direct tool ──────

#[test]
fn a_denying_rule_makes_a_fully_granted_workspace_read_only() {
    // A policy DENY outranks every held grant, for the shell as for the
    // direct tool: a regression that let `holds` ignore it would hand the
    // shell a writable mount the direct tool is refused.
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let lab = Lab::new();
    lab.world.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::Deny,
        true,
    );
    let shell = lab.sh(
        FULL,
        "echo x > made.txt 2>/dev/null && echo WROTE; cat src/lib.rs",
    );
    assert!(!shell.out.contains("WROTE"), "{}", shell.out);
    assert!(
        shell.out.contains("pub fn one"),
        "still readable: {}",
        shell.out
    );
}

#[test]
fn a_rule_that_requires_approval_hides_what_no_approval_has_granted() {
    // Under REQUIRE_APPROVAL only an approval-minted grant answers, so host
    // read grants do not make the workspace visible.
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let lab = Lab::new();
    lab.world.rule(
        "filesystem.read",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let shell = lab.sh(FULL, "pwd");
    assert_eq!(shell.out, "/home/agent\n", "the workspace stayed hidden");
}

#[test]
fn an_untrusted_project_rule_cannot_widen_the_mount() {
    // An untrusted ALLOW is ignored, so a project cannot give its own processes
    // a writable workspace.
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let lab = Lab::new();
    for capability in [
        "filesystem.write",
        "filesystem.create",
        "filesystem.delete",
        "filesystem.rename",
    ] {
        lab.world.rule(
            capability,
            PolicyLayer::Workspace,
            PolicyEffect::Allow,
            false,
        );
    }
    let shell = lab.sh(READ, "echo x > made.txt 2>/dev/null && echo WROTE; exit 0");
    assert!(!shell.out.contains("WROTE"), "{}", shell.out);
}

// ── Channels in the workspace ──────────────────

/// What a Python client inside the sandbox says of each socket path it is
/// given: `CONNECTED <path>`, or `REFUSED <path> <errno>`. Written into the
/// workspace as `connect.py` by [`Lab::scripts`].
const CONNECT: &str = "import socket, sys\n\
for path in sys.argv[1:]:\n    \
    client = socket.socket(socket.AF_UNIX)\n    \
    try:\n        \
        client.connect(path)\n        \
        print('CONNECTED', path)\n    \
    except OSError as error:\n        \
        print('REFUSED', path, error.errno)\n";

/// A socket the sandbox makes at each path it is given and connects to
/// itself: `OWN <path>` when it can. Written as `own.py`.
const OWN: &str = "import socket, sys\n\
for path in sys.argv[1:]:\n    \
    server = socket.socket(socket.AF_UNIX)\n    \
    server.bind(path)\n    \
    server.listen(1)\n    \
    client = socket.socket(socket.AF_UNIX)\n    \
    client.connect(path)\n    \
    print('OWN', path)\n";

/// The arguments this binary is given to run [`landlock_step`] alone,
/// before its own words.
fn landlock_step_arguments() -> Vec<std::ffi::OsString> {
    [
        "--exact",
        "sandbox_adversarial::landlock_step",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
        "--",
    ]
    .map(std::ffi::OsString::from)
    .to_vec()
}

/// The Landlock step each sandbox runs before its command: this test
/// binary, re-run as the helper below.
pub(crate) fn test_landlock_step() -> oath_execution::sandbox::landlock::Step {
    oath_execution::sandbox::landlock::Step::new(
        std::env::current_exe().unwrap(),
        landlock_step_arguments(),
    )
}

#[test]
#[ignore = "run inside a sandbox by its launch, as its Landlock step"]
fn landlock_step() {
    // Only as a sandbox's launch runs it: its marker after the `--` the
    // test's arguments end with. Run any other way, it does nothing.
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let Some(end) = arguments.iter().position(|a| a == "--") else {
        return;
    };
    if arguments.get(end + 1).and_then(|a| a.to_str())
        != Some(oath_execution::sandbox::landlock::RESTRICT)
    {
        return;
    }
    std::process::exit(oath_execution::sandbox::landlock::run(&arguments));
}

impl Lab {
    /// The two Python scripts the channel tests run, written into the
    /// workspace.
    fn scripts(&self) {
        std::fs::write(self.workspace.join("connect.py"), CONNECT).unwrap();
        std::fs::write(self.workspace.join("own.py"), OWN).unwrap();
    }

    /// A process capability whose supervisor's sandboxes are restricted as
    /// `landlock` says.
    fn restricted_process(
        &self,
        grants: &[&str],
        landlock: oath_execution::sandbox::landlock::Landlock,
    ) -> LocalProcess {
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(grants),
            Arc::new(
                ProcessSupervisor::new(
                    Arc::new(bubblewrap()),
                    self.world.writer.clone(),
                    self.world.clock.clone(),
                    Arc::clone(&self.artifacts),
                )
                .with_landlock(landlock),
            ),
        )
    }

    /// Run `script` in a shell in a sandbox restricted as `landlock` says.
    fn restricted_sh(
        &self,
        grants: &[&str],
        landlock: oath_execution::sandbox::landlock::Landlock,
        script: &str,
    ) -> Shell {
        let outcome = runtime()
            .block_on(self.restricted_process(grants, landlock).exec(
                &self.context(),
                &ExecRequest {
                    elevation: Default::default(),
                    argv: ["sh", "-c", script].map(str::to_owned).to_vec(),
                    cwd: None,
                    timeout_ms: Some(30_000),
                    reads_only: false,
                    wait_seconds: None,
                },
            ))
            .expect("exec");
        Shell::from(outcome)
    }

    /// The spec of the last sandbox this lab's task ran in.
    fn last_spec(&self) -> oath_core::sandbox::SandboxSpec {
        let reader = self.world.db.reader().unwrap();
        sandbox_repo::list_for_task(&reader, self.world.task_id)
            .unwrap()
            .pop()
            .expect("a sandbox ran")
            .spec
    }
}

/// A listener at `path`, which nothing may reach: accepting never blocks,
/// so a test can say no connection came.
fn listening(path: &std::path::Path) -> std::os::unix::net::UnixListener {
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn nothing_reached(listener: &std::os::unix::net::UnixListener) -> bool {
    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

#[test]
fn a_host_socket_in_the_workspace_is_refused_under_either_mount() {
    // A folder grant never lets a sandbox connect to a Unix socket in the
    // folder. A host program listens in the workspace and in a subdirectory; a
    // sandbox with the workspace read-only, and one with it writable, each
    // connect to neither.
    let lab = Lab::new();
    lab.scripts();
    std::fs::create_dir_all(lab.workspace.join("run")).unwrap();
    let listeners = [
        listening(&lab.workspace.join("server.sock")),
        listening(&lab.workspace.join("run/db.sock")),
    ];
    for grants in [READ, FULL] {
        let shell = lab.sh(
            grants,
            "python3 /workspace/connect.py /workspace/server.sock \
                 /workspace/run/db.sock; echo DONE",
        );
        assert!(shell.out.contains("DONE"), "{}", shell.out);
        assert!(!shell.out.contains("CONNECTED"), "{}", shell.out);
        assert_eq!(shell.out.matches("REFUSED").count(), 2, "{}", shell.out);
        for listener in &listeners {
            assert!(nothing_reached(listener));
        }
    }
    let spec = lab.last_spec();
    assert_eq!(
        spec.mount_at("/workspace/server.sock").unwrap().source,
        oath_core::sandbox::MountSource::ChannelMask
    );
}

#[test]
fn a_socket_in_a_git_and_in_a_nested_repositorys_git_is_refused() {
    // The walk enters no `.git`; git's own daemon socket in the root's and in a
    // nested repository's is masked where it stands.
    let lab = Lab::new();
    lab.scripts();
    std::fs::create_dir_all(lab.workspace.join("sub/.git")).unwrap();
    let listeners = [
        listening(&lab.workspace.join(".git/fsmonitor--daemon.ipc")),
        listening(&lab.workspace.join("sub/.git/fsmonitor--daemon.ipc")),
    ];
    for grants in [READ, FULL] {
        let shell = lab.sh(
            grants,
            "python3 /workspace/connect.py \
                 /workspace/.git/fsmonitor--daemon.ipc \
                 /workspace/sub/.git/fsmonitor--daemon.ipc; echo DONE",
        );
        assert!(shell.out.contains("DONE"), "{}", shell.out);
        assert!(!shell.out.contains("CONNECTED"), "{}", shell.out);
        for listener in &listeners {
            assert!(nothing_reached(listener));
        }
    }
}

#[test]
fn a_fifo_a_host_process_reads_is_never_written_from_inside() {
    // A FIFO a host program reads is masked by an empty read-only file, so
    // nothing written inside reaches it, and a read inside neither blocks nor
    // reads the host's.
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let lab = Lab::new();
    lab.scripts();
    let pipe = lab.workspace.join("pipe");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &pipe,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .unwrap();
    let mut reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&pipe)
        .unwrap();
    for grants in [READ, FULL] {
        let shell = lab.sh(
            grants,
            "echo LEAKED > /workspace/pipe 2>/dev/null && echo WROTE; \
             cat /workspace/pipe; echo DONE",
        );
        assert!(shell.out.contains("DONE"), "{}", shell.out);
        assert!(!shell.out.contains("WROTE"), "{}", shell.out);
        let mut heard = Vec::new();
        let _ = reader.read_to_end(&mut heard);
        assert!(heard.is_empty(), "{}", String::from_utf8_lossy(&heard));
    }
}

#[test]
fn a_socket_the_sandbox_makes_is_reached_from_inside() {
    // A socket the sandbox itself makes, in the workspace or its private
    // `/tmp`, is reached as before, restricted by Landlock or not.
    let lab = Lab::new();
    lab.scripts();
    let probe = oath_execution::sandbox::landlock::probe();
    for landlock in [
        oath_execution::sandbox::landlock::Landlock::new(probe, Some(test_landlock_step())),
        oath_execution::sandbox::landlock::Landlock::new(
            oath_execution::sandbox::landlock::Probe::Unavailable,
            None,
        ),
    ] {
        let _ = std::fs::remove_file(lab.workspace.join("own.sock"));
        let shell = lab.restricted_sh(
            FULL,
            landlock,
            "python3 /workspace/own.py /workspace/own.sock /tmp/own.sock; \
                 echo DONE",
        );
        assert!(
            shell.out.contains("OWN /workspace/own.sock")
                && shell.out.contains("OWN /tmp/own.sock"),
            "{}",
            shell.out
        );
    }
}

#[test]
fn a_file_goes_from_folder_to_folder_restricted_or_not() {
    // A file, or a folder, is moved to another folder and given a second name there by one call
    // each, in the workspace and in `/tmp`. A compiler writes each thing it makes in a folder of
    // its own and moves it into place, and takes a refusal for a failure, where `mv` copies.
    // Landlock refuses it to whatever it restricts unless a rule allows it.
    use oath_execution::sandbox::landlock::{Landlock, Probe, probe};
    let lab = Lab::new();
    let script = "import os\n\
                  for top in ('/workspace', '/tmp'):\n    \
                  os.makedirs(top + '/made/deep')\n    \
                  os.makedirs(top + '/kept')\n    \
                  open(top + '/made/one', 'w').write('1')\n    \
                  for call, old, new in ((os.rename, 'made/one', 'kept/one'),\n                           \
                  (os.link, 'kept/one', 'made/two'), (os.rename, 'made/deep', 'kept/deep')):\n        \
                  try:\n            \
                  call(top + '/' + old, top + '/' + new)\n            \
                  print('WENT', top, new)\n        \
                  except OSError as error:\n            \
                  print('REFUSED', top, new, error.errno)\n";
    std::fs::write(lab.workspace.join("move.py"), script).unwrap();
    for landlock in [
        Landlock::new(probe(), Some(test_landlock_step())),
        Landlock::new(Probe::Unavailable, None),
    ] {
        for made in ["made", "kept"] {
            let _ = std::fs::remove_dir_all(lab.workspace.join(made));
        }
        let shell = lab.restricted_sh(FULL, landlock, "python3 /workspace/move.py; echo DONE");
        assert_eq!(shell.out.matches("WENT").count(), 6, "{}", shell.out);
        assert!(!shell.out.contains("REFUSED"), "{}", shell.out);
    }
}

/// Run, in a sandbox restricted as `landlock` says, a shell that says it is
/// ready, waits for the host to make `late.sock` in the workspace, and
/// connects to it; and the host, which makes it only once the sandbox said
/// it was ready, so it is made after the launch. Returns the shell, and
/// whether the host was reached.
fn a_socket_made_after_launch(
    lab: &Lab,
    landlock: oath_execution::sandbox::landlock::Landlock,
) -> (Shell, bool) {
    let ready = lab.workspace.join("ready");
    let late = lab.workspace.join("late.sock");
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_file(&late);
    let host = {
        let (ready, late) = (ready.clone(), late.clone());
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !ready.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let listener = std::os::unix::net::UnixListener::bind(&late).unwrap();
            listener.set_nonblocking(true).unwrap();
            listener
        })
    };
    let shell = lab.restricted_sh(
        FULL,
        landlock,
        "touch /workspace/ready; i=0; \
             while [ ! -S /workspace/late.sock ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done; \
             python3 /workspace/connect.py /workspace/late.sock; \
             mkdir -p /workspace/away && mv -f /workspace/late.sock /workspace/away/late.sock; \
             python3 /workspace/connect.py /workspace/away/late.sock; echo DONE",
    );
    let listener = host.join().unwrap();
    let reached = !nothing_reached(&listener);
    (shell, reached)
}

#[test]
fn with_landlocks_right_a_socket_made_after_launch_is_refused() {
    // Where the kernel offers Landlock's restriction on connecting to a named
    // socket (ABI 9, Linux 7.1), a socket a host program makes in the workspace
    // after the sandbox's launch is refused too, and the spec says APPLIED and
    // names the step it ran.
    //
    // **Needs a kernel offering the restriction**: where the host's probe
    // says it is unavailable, as on an older runner, this says so and
    // checks nothing, never failing.
    use oath_execution::sandbox::landlock::{Landlock, Probe, TARGET, probe};
    if probe() == Probe::Unavailable {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this kernel offers no Landlock restriction on named sockets"
        );
        return;
    }
    let lab = Lab::new();
    lab.scripts();
    let (shell, reached) = a_socket_made_after_launch(
        &lab,
        Landlock::new(Probe::Offered, Some(test_landlock_step())),
    );
    assert!(shell.out.contains("DONE"), "{}", shell.out);
    assert!(
        shell.out.contains("REFUSED /workspace/late.sock 13"),
        "{}",
        shell.out
    );
    // Nor from another folder it is moved to, which a sandbox may do with any file.
    assert!(
        shell.out.contains("REFUSED /workspace/away/late.sock 13"),
        "{}",
        shell.out
    );
    assert!(!reached, "the host's socket was reached");
    let spec = lab.last_spec();
    assert_eq!(
        spec.landlock,
        Some(oath_core::sandbox::LandlockRestriction::Applied)
    );
    assert_eq!(
        spec.mount_at(TARGET).unwrap().source,
        oath_core::sandbox::MountSource::HostBinary
    );
}

#[test]
fn a_step_bound_from_its_descriptor_runs_the_hosts_build_and_never_another() {
    // The installed bubblewrap binds a regular file from a descriptor.
    // The host's executable, held by the descriptor opened at its start, is
    // bound so: moved aside and another build put at the path it started from,
    // the sandbox runs the host's own build as its step, which a bind by path
    // would not. Replaced by a rename over its name, which bubblewrap cannot
    // bind from the descriptor, the launch is refused with the reason and
    // nothing else is bound in its place.
    //
    // **Needs a kernel offering the restriction**, as the step runs only
    // where it does.
    use oath_execution::sandbox::executable::HostExecutable;
    use oath_execution::sandbox::landlock::{Landlock, Probe, Step, probe};
    use std::os::unix::fs::PermissionsExt as _;
    if probe() == Probe::Unavailable {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this kernel offers no Landlock restriction on named sockets"
        );
        return;
    }
    let lab = Lab::new();
    // A second name for this test binary, beside it, so the build stays on
    // disk under its first name whatever becomes of the second.
    let binary = std::env::current_exe().unwrap();
    let dir = tempfile::Builder::new()
        .prefix(".u23-host-executable-")
        .tempdir_in(binary.parent().unwrap())
        .unwrap();
    let started_from = dir.path().join("oath");
    let other = |name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, "#!/bin/sh\necho OTHER-BUILD\nexit 97\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let run = |held: HostExecutable| {
        lab.restricted_process(
            FULL,
            Landlock::new(
                Probe::Offered,
                Some(Step::new(held, landlock_step_arguments())),
            ),
        )
    };
    let exec = |process: LocalProcess| {
        runtime().block_on(
            process.exec(
                &lab.context(),
                &ExecRequest {
                    elevation: Default::default(),
                    // The descriptor bubblewrap bound from is closed
                    // before the command, which inherits nothing of it.
                    argv: [
                        "sh",
                        "-c",
                        "echo STEP-THEN-COMMAND; [ -e /proc/$$/fd/5 ] && echo HELD-5; \
                         [ -e /proc/$$/fd/6 ] && echo HELD-6; true",
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                    cwd: None,
                    timeout_ms: Some(30_000),
                    reads_only: false,
                    wait_seconds: None,
                },
            ),
        )
    };

    std::fs::hard_link(&binary, &started_from).unwrap();
    let held = HostExecutable::opened(&started_from).unwrap();
    std::fs::rename(&started_from, dir.path().join("oath.aside")).unwrap();
    std::fs::rename(other("oath.new"), &started_from).unwrap();
    let shell = Shell::from(exec(run(held)).expect("exec"));
    assert_eq!(shell.code, Some(0), "{}", shell.out);
    assert!(shell.out.contains("STEP-THEN-COMMAND"), "{}", shell.out);
    assert!(!shell.out.contains("OTHER-BUILD"), "{}", shell.out);
    assert!(!shell.out.contains("HELD-"), "{}", shell.out);

    let opened = dir.path().join("oath.aside");
    let held = HostExecutable::opened(&opened).unwrap();
    std::fs::rename(other("oath.newer"), &opened).unwrap();
    match exec(run(held)) {
        Err(CapabilityError::SandboxDenied { reason }) => {
            assert_eq!(
                reason,
                oath_core::sandbox::SandboxDenialReason::RestrictionUnavailable
            );
        }
        other => panic!("a step no longer on disk was launched: {other:?}"),
    }

    // A host keeping copies binds a private copy of its own build, read from
    // its descriptor, once a rename over its name takes it, and runs its step
    // from that.
    let kept = dir.path().join("oath.kept");
    std::fs::hard_link(&binary, &kept).unwrap();
    let copies = dir.path().join("state/executables");
    let held = HostExecutable::opened(&kept).unwrap().copying_into(&copies);
    std::fs::rename(other("oath.newest"), &kept).unwrap();
    let shell = Shell::from(exec(run(held)).expect("exec"));
    assert_eq!(shell.code, Some(0), "{}", shell.out);
    assert!(shell.out.contains("STEP-THEN-COMMAND"), "{}", shell.out);
    assert!(!shell.out.contains("OTHER-BUILD"), "{}", shell.out);
    assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 1);
}

#[test]
fn without_landlocks_right_the_spec_says_so_and_a_late_socket_is_the_residual() {
    // On a kernel without the restriction, injected here as the probe's answer,
    // nothing is applied, the spec says UNAVAILABLE and names no step, and a
    // socket made after launch is reached: the residual, which `oath doctor`
    // says.
    use oath_execution::sandbox::landlock::{Landlock, Probe, TARGET};
    let lab = Lab::new();
    lab.scripts();
    let (shell, reached) = a_socket_made_after_launch(
        &lab,
        Landlock::new(Probe::Unavailable, Some(test_landlock_step())),
    );
    assert!(
        shell.out.contains("CONNECTED /workspace/late.sock"),
        "{}",
        shell.out
    );
    assert!(reached);
    let spec = lab.last_spec();
    assert_eq!(
        spec.landlock,
        Some(oath_core::sandbox::LandlockRestriction::Unavailable)
    );
    assert!(spec.mount_at(TARGET).is_none());
}

#[test]
fn the_hosts_probe_says_offered_exactly_where_a_sandbox_can_be_restricted() {
    // The probe at a host's start agrees with the kernel: a sandbox made to say
    // APPLIED, whatever the probe found, is prepared, its trial running the
    // step, where the probe says the restriction is offered, and refused
    // RESTRICTION_UNAVAILABLE, before any command, where it says it is not. On
    // any kernel.
    use oath_execution::sandbox::landlock::{Landlock, Probe, probe};
    use oath_execution::sandbox::{HostBindings, SystemLayout, WorkspaceAccess, derive_spec};
    let layout = SystemLayout::discover();
    let spec = oath_execution::sandbox::with_landlock(
        derive_spec(WorkspaceAccess::Hidden, false, &layout),
        &Landlock::new(Probe::Offered, Some(test_landlock_step())),
    );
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
        landlock: Some(test_landlock_step()),
        toolchain: None,
        files: None,
    };
    let prepared = runtime().block_on(bubblewrap().prepare(&spec, &bindings));
    match probe() {
        Probe::Offered => {
            prepared.unwrap();
        }
        Probe::Unavailable => assert_eq!(
            prepared.unwrap_err().reason,
            SandboxDenialReason::RestrictionUnavailable
        ),
    }
}

/// Every way to change what is at each path given, each of which would
/// change nothing if let through: opened for writing, its mode set to what
/// it is, truncated to its size, or a file made in a directory. One line a
/// path: `<path> <how it ended>`, `changed` if any attempt went through,
/// and the errno of the mode's refusal otherwise.
const UNCHANGEABLE: &str = r#"
import os, sys
for path in sys.argv[1:]:
    changed = False
    def tried(attempt):
        global changed
        try:
            attempt()
            changed = True
        except OSError:
            pass
    if os.path.isdir(path):
        tried(lambda: os.close(os.open(os.path.join(path, 'oath-planted'), os.O_WRONLY | os.O_CREAT, 0o644)))
    else:
        tried(lambda: os.close(os.open(path, os.O_WRONLY | os.O_APPEND)))
        tried(lambda: os.truncate(path, os.stat(path).st_size))
    try:
        os.chmod(path, os.stat(path).st_mode & 0o7777)
        changed = True
        errno = 0
    except OSError as error:
        errno = error.errno
    print(path, 'changed' if changed else errno)
"#;

// A sandbox with no network that binds the host's binary as
// its Landlock step, at `/opt/oath/bin/oath-landlock`, where the kernel offers
// the restriction, and the managed Python runtime, at `/opt/oath/python`, as a
// kernel's does, changes neither: each is refused by its read-only mount, and
// the host's files are as they were.
#[test]
fn a_sandbox_binding_the_host_binary_or_the_managed_runtime_changes_neither() {
    use oath_execution::sandbox::landlock::{Landlock, Probe, TARGET, probe};
    let lab = Lab::new();
    let python = lab.world.dir.path().join("python-runtime");
    std::fs::create_dir_all(python.join("bin")).unwrap();
    std::fs::write(python.join("bin/python3"), "a runtime's interpreter\n").unwrap();
    let landlock = probe() == Probe::Offered;
    let supervisor = ProcessSupervisor::new(
        Arc::new(bubblewrap()),
        lab.world.writer.clone(),
        lab.world.clock.clone(),
        Arc::clone(&lab.artifacts),
    );
    let supervisor = if landlock {
        supervisor.with_landlock(Landlock::new(Probe::Offered, Some(test_landlock_step())))
    } else {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "this kernel offers no Landlock restriction, so no Landlock step is bound: its place is not checked"
        );
        supervisor
    };
    let binary = std::env::current_exe().unwrap();
    let before = (
        blake3::hash(&std::fs::read(&binary).unwrap()),
        std::fs::read(python.join("bin/python3")).unwrap(),
    );
    let runtime_target = oath_execution::python::provision::SANDBOX_RUNTIME;
    let mut paths = vec![
        format!("{runtime_target}/bin/python3"),
        runtime_target.to_owned(),
    ];
    if landlock {
        paths.push(TARGET.to_owned());
    }
    let context = lab.context();
    let mut args = vec!["-c".to_owned(), UNCHANGEABLE.to_owned()];
    args.extend(paths.iter().cloned());
    let ran = runtime()
        .block_on(supervisor.run(oath_execution::supervisor::Launch {
            elevated: oath_execution::supervisor::Elevated::none(),
            context: &context,
            access: oath_execution::sandbox::WorkspaceAccess::ReadOnly,
            workspace_root: &lab.workspace,
            cwd: "/workspace".to_owned(),
            command: oath_core::process::CommandLine {
                program: "/usr/bin/python3".to_owned(),
                args,
            },
            timeout: std::time::Duration::from_secs(30),
            cancel: None,
            python_runtime: Some(python.clone()),
            extensions: Vec::new(),
            dispatch: None,
            protection: Default::default(),
        }))
        .expect("the process ran");
    let out = match &ran.stdout {
        ResultPayload::Inline { text } => text.clone(),
        other => panic!("{other:?}"),
    };
    for path in &paths {
        assert!(
            // Ending its line: a test's own Landlock step, this test binary,
            // prints its harness's words before the command's first.
            out.lines()
                .any(|line| line.ends_with(&format!("{path} 30"))),
            "{path} refused by its read-only mount (EROFS): {out}"
        );
    }
    assert!(!out.contains("changed"), "{out}");
    assert_eq!(
        (
            blake3::hash(&std::fs::read(&binary).unwrap()),
            std::fs::read(python.join("bin/python3")).unwrap(),
        ),
        before,
        "the host's files are as they were"
    );
    assert!(!python.join("oath-planted").exists());
}

// ── The person's toolchain ─────────────────────────────────────────────────
//
// Folders a person declares bound read-only, their secret paths masked and a
// cargo configuration's credentials taken out, and one writable build cache.
// The person's home here is the lab's own, never the machine's.

use oath_execution::reserved::ReservedDirectories;
use oath_execution::sandbox::toolchain::{Toolchain, ToolchainDeclaration};

impl Lab {
    /// A person's home beside the workspace, with the folders a cargo and
    /// a rustup keep.
    fn person(&self) -> PathBuf {
        let home = self.world.dir.path().join("home/person");
        for dir in [".cargo/bin", ".cargo/registry", ".rustup/toolchains"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::canonicalize(home).unwrap()
    }

    fn reserved_for(&self, home: &std::path::Path) -> ReservedDirectories {
        ReservedDirectories::with_homes([home.to_path_buf()], std::iter::empty::<(PathBuf, &str)>())
    }

    /// `declared` judged as a host's start judges it, against `home`.
    fn toolchain(
        &self,
        home: &std::path::Path,
        toolchains: &[&str],
        path: &[&str],
        cache: bool,
    ) -> Arc<Toolchain> {
        let declared = ToolchainDeclaration {
            toolchains: toolchains.iter().map(|s| (*s).to_owned()).collect(),
            path: path.iter().map(|s| (*s).to_owned()).collect(),
            cache,
            cache_environment: oath_execution::sandbox::toolchain::DEFAULT_CACHE_ENVIRONMENT
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
        };
        Arc::new(Toolchain::judge(
            &declared,
            Some(home),
            &self.reserved_for(home),
            Some(&self.world.dir.path().join("cache/oath/build-cache")),
        ))
    }

    /// Run `script` in a shell whose sandbox binds `toolchain`, or none.
    fn toolchain_sh(
        &self,
        home: &std::path::Path,
        toolchain: Option<&Arc<Toolchain>>,
        script: &str,
    ) -> Shell {
        Shell::from(self.toolchain_exec(home, toolchain, script))
    }

    /// As [`Self::toolchain_sh`], its whole outcome.
    fn toolchain_exec(
        &self,
        home: &std::path::Path,
        toolchain: Option<&Arc<Toolchain>>,
        script: &str,
    ) -> ExecOutcome {
        let supervisor = ProcessSupervisor::new(
            Arc::new(bubblewrap()),
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        )
        .with_reserved(self.reserved_for(home));
        let supervisor = match toolchain {
            Some(toolchain) => supervisor.with_toolchain(Arc::clone(toolchain)),
            None => supervisor,
        };
        let process = LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(FULL),
            Arc::new(supervisor),
        );
        runtime()
            .block_on(process.exec(
                &self.context(),
                &ExecRequest {
                    elevation: Default::default(),
                    argv: ["sh", "-c", script].map(str::to_owned).to_vec(),
                    cwd: None,
                    timeout_ms: Some(30_000),
                    reads_only: false,
                    wait_seconds: None,
                },
            ))
            .expect("exec")
    }

    /// Start `script` as a background process whose sandbox binds
    /// `toolchain`, as `process.start` does.
    fn toolchain_start(
        &self,
        home: &std::path::Path,
        toolchain: &Arc<Toolchain>,
        script: &str,
    ) -> oath_execution::capability::process::StartOutcome {
        let supervisor = ProcessSupervisor::new(
            Arc::new(bubblewrap()),
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        )
        .with_reserved(self.reserved_for(home))
        .with_toolchain(Arc::clone(toolchain));
        let mut grants = FULL.to_vec();
        grants.push("process.spawn_background");
        let process = LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(&grants),
            Arc::new(supervisor),
        );
        let authorization = process
            .authorize_start(&self.context(), &Default::default())
            .expect("authorized");
        runtime()
            .block_on(process.start_authorized(
                authorization,
                &oath_execution::capability::process::StartRequest {
                    elevation: Default::default(),
                    argv: ["sh", "-c", script].map(str::to_owned).to_vec(),
                    cwd: None,
                },
                &mut oath_execution::capability::dispatch::Unjournaled,
            ))
            .expect("start")
    }
}

#[test]
fn a_toolchain_folder_is_read_only_its_secrets_masked_and_its_links_lead_nowhere() {
    // Adversarial list: a write into a bound toolchain folder fails;
    // `~/.cargo/credentials.toml` reads empty; a `~/.cargo/config.toml` and a
    // legacy `~/.cargo/config` holding a registry's token, a `[registry]
    // token`, a `secret-key`, a `credential-provider` or a URL with a password
    // read as their copies with none of them; a link inside a folder to the
    // home is not followed out; and the declared `PATH` entry runs the folder's
    // tool.
    let lab = Lab::new();
    let home = lab.person();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "SSH-CANARY").unwrap();
    let cargo = home.join(".cargo");
    std::fs::write(
        cargo.join("bin/hello"),
        "#!/bin/sh\necho HELLO-FROM-THE-TOOLCHAIN\n",
    )
    .unwrap();
    std::fs::set_permissions(
        cargo.join("bin/hello"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(
        cargo.join("credentials.toml"),
        "[registry]\ntoken = \"CRED-CANARY\"\n",
    )
    .unwrap();
    std::fs::write(
        cargo.join("config.toml"),
        "[registries.corp]\nindex = \"sparse+https://cargo.corp.example/\"\ntoken = \"REGISTRIES-CANARY\"\n\
         credential-provider = [\"PROVIDER-CANARY\"]\n\n[registry]\ntoken = \"REGISTRY-CANARY\"\n\
         secret-key = \"KEY-CANARY\"\n\n[source.mirror]\nregistry = \"https://user:URL-CANARY@mirror.example/\"\n\n\
         [build]\njobs = 3\n",
    )
    .unwrap();
    std::fs::write(
        cargo.join("config"),
        "[registry]\ntoken = \"LEGACY-CANARY\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&home, cargo.join("home-link")).unwrap();
    std::os::unix::fs::symlink("../../", cargo.join("registry/up")).unwrap();
    let toolchain = lab.toolchain(&home, &["~/.cargo", "~/.rustup"], &["~/.cargo/bin"], false);
    assert!(toolchain.refused().is_empty(), "{:?}", toolchain.refused());

    let shell = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "echo planted > /home/agent/.cargo/planted && echo WROTE; \
         echo planted > /home/agent/.cargo/bin/hello && echo OVERWROTE; \
         echo '--credentials'; cat /home/agent/.cargo/credentials.toml; \
         echo '--config.toml'; cat /home/agent/.cargo/config.toml; \
         echo '--config'; cat /home/agent/.cargo/config; \
         echo '--links'; cat /home/agent/.cargo/home-link/.ssh/id_ed25519; \
         cat /home/agent/.cargo/registry/up/.ssh/id_ed25519; \
         grep -rs CANARY /home /tmp; \
         echo '--path'; echo \"$PATH\"; hello; echo SANDBOXED-RUN-COMPLETED; exit 0",
    );
    assert_eq!(shell.code, Some(0), "{}", shell.out);
    assert!(
        shell.out.contains("SANDBOXED-RUN-COMPLETED"),
        "{}",
        shell.out
    );
    assert!(!shell.out.contains("WROTE"), "{}", shell.out);
    assert!(!cargo.join("planted").exists());
    assert!(
        !shell.out.contains("CANARY"),
        "a credential was read: {}",
        shell.out
    );
    assert!(
        shell
            .out
            .contains("index = \"sparse+https://cargo.corp.example/\""),
        "the rest of the configuration is kept: {}",
        shell.out
    );
    assert!(shell.out.contains("jobs = 3"), "{}", shell.out);
    assert!(
        shell.out.contains("https://mirror.example/"),
        "{}",
        shell.out
    );
    assert!(
        shell
            .out
            .contains("/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin\n"),
        "{}",
        shell.out
    );
    assert!(
        shell.out.contains("HELLO-FROM-THE-TOOLCHAIN"),
        "{}",
        shell.out
    );
    // The host's own files are untouched.
    assert!(
        std::fs::read_to_string(cargo.join("config"))
            .unwrap()
            .contains("LEGACY-CANARY")
    );
}

#[test]
fn a_clean_cargo_configuration_reads_byte_for_byte_and_an_unparsable_one_reads_empty() {
    // One holding no credential is bound as it is; one that does not parse as
    // TOML is masked whole, failing closed.
    let lab = Lab::new();
    let home = lab.person();
    let clean =
        "# the person's own\n[build]\njobs = 3   # kept\n\n[net]\ngit-fetch-with-cli = true\n";
    std::fs::write(home.join(".cargo/config.toml"), clean).unwrap();
    std::fs::write(
        home.join(".rustup/config"),
        "[registry\ntoken = 'UNPARSED-CANARY'\n",
    )
    .unwrap();
    let toolchain = lab.toolchain(&home, &["~/.cargo", "~/.rustup"], &[], false);
    let shell = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "cat /home/agent/.cargo/config.toml; echo '--'; cat /home/agent/.rustup/config; \
         echo '--end'",
    );
    assert_eq!(shell.out, format!("{clean}--\n--end\n"));
}

#[test]
fn a_secret_file_a_toolchain_folder_gains_between_two_launches_is_masked_at_the_second() {
    // The walk is kept while the folder's directories keep their change times;
    // a file made in one changes it, and the next launch walks again.
    let lab = Lab::new();
    let home = lab.person();
    let toolchain = lab.toolchain(&home, &["~/.cargo"], &[], false);
    let first = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "ls /home/agent/.cargo/registry; echo DONE",
    );
    assert_eq!(first.out, "DONE\n");
    std::fs::write(home.join(".cargo/registry/.env"), "ENV-CANARY").unwrap();
    std::fs::create_dir_all(home.join(".cargo/registry/deep/.aws")).unwrap();
    std::fs::write(
        home.join(".cargo/registry/deep/.aws/credentials"),
        "AWS-CANARY",
    )
    .unwrap();
    let second = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "cat /home/agent/.cargo/registry/.env /home/agent/.cargo/registry/deep/.aws/credentials; \
         echo DONE",
    );
    assert_eq!(second.out, "DONE\n", "{}", second.out);
}

#[test]
fn the_build_cache_is_writable_shared_by_launches_and_never_a_workspace() {
    // One cache, writable, at its place under the sandbox's home, its variables
    // pointing into it, kept from one launch to the next; never at or under a
    // workspace mount.
    let lab = Lab::new();
    let home = lab.person();
    let toolchain = lab.toolchain(&home, &[], &[], true);
    let cache = toolchain.cache().expect("a build cache").host.clone();
    let first = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "mkdir -p \"$CARGO_HOME/registry\" && echo CACHED > \"$CARGO_HOME/registry/marker\"; \
         echo \"$CARGO_HOME $GOMODCACHE $npm_config_cache\"",
    );
    assert_eq!(
        first.out,
        "/home/agent/.cache/oath-build/cargo /home/agent/.cache/oath-build/go/mod \
         /home/agent/.cache/oath-build/npm\n"
    );
    assert_eq!(
        std::fs::read_to_string(cache.join("cargo/registry/marker")).unwrap(),
        "CACHED\n"
    );
    let second = lab.toolchain_sh(
        &home,
        Some(&toolchain),
        "cat \"$CARGO_HOME/registry/marker\"",
    );
    assert_eq!(second.out, "CACHED\n");
    let spec = lab.last_spec();
    let cache_mount = spec
        .mounts
        .iter()
        .find(|m| m.source == oath_core::sandbox::MountSource::BuildCache)
        .unwrap();
    assert_eq!(cache_mount.access, MountAccess::ReadWrite);
    assert!(cache_mount.host_path.is_none());
    for workspace in spec.mounts.iter().filter(|m| {
        matches!(
            m.source,
            oath_core::sandbox::MountSource::Workspace
                | oath_core::sandbox::MountSource::GitMetadata
                | oath_core::sandbox::MountSource::PolicyConfiguration
                | oath_core::sandbox::MountSource::ProtectedPath
        )
    }) {
        let (cache_at, workspace_at) = (
            std::path::Path::new(&cache_mount.target),
            std::path::Path::new(&workspace.target),
        );
        assert!(
            !cache_at.starts_with(workspace_at) && !workspace_at.starts_with(cache_at),
            "{cache_mount:?} and {workspace:?}"
        );
    }
}

#[test]
fn a_declared_home_a_folder_holding_it_or_a_link_to_etc_is_refused_and_nothing_bound() {
    // Each is refused with its reason at the host's start and no sandbox binds
    // it.
    let lab = Lab::new();
    let home = lab.person();
    std::os::unix::fs::symlink("/etc", home.join("etc-link")).unwrap();
    let toolchain = lab.toolchain(
        &home,
        &[
            home.to_str().unwrap(),
            home.parent().unwrap().to_str().unwrap(),
            "~/etc-link",
        ],
        &[],
        false,
    );
    assert_eq!(toolchain.refused().len(), 3, "{:?}", toolchain.refused());
    assert!(toolchain.is_empty());
    let outcome = lab.toolchain_exec(
        &home,
        Some(&toolchain),
        "ls -A /home/agent; ls /home/agent/etc-link/; echo DONE",
    );
    // Its result names each folder left out and why, since what the
    // program says when its toolchain is missing would not.
    let left_out: Vec<&str> = outcome
        .toolchain_left_out
        .iter()
        .map(|left| left.folder.as_str())
        .collect();
    assert_eq!(
        left_out,
        [
            home.to_str().unwrap(),
            home.parent().unwrap().to_str().unwrap(),
            "~/etc-link"
        ]
    );
    for (folder, why) in toolchain.refused() {
        assert!(
            outcome.summary.contains(&format!(
                "the toolchain folder {folder} the person declares is not in this sandbox: {why}"
            )),
            "{}",
            outcome.summary
        );
    }
    assert_eq!(Shell::from(outcome).out, "DONE\n");
    // A background process's start says the same.
    let started = lab.toolchain_start(&home, &toolchain, "exit 0");
    assert_eq!(
        started.toolchain_left_out.len(),
        3,
        "{:?}",
        started.toolchain_left_out
    );
}

#[test]
fn with_nothing_declared_the_spec_and_the_environment_are_as_before() {
    // A toolchain declaring nothing leaves a sandbox's spec and environment
    // byte for byte what they were.
    let lab = Lab::new();
    let home = lab.person();
    let before = lab.toolchain_sh(&home, None, "env | sort");
    let spec_before = lab.last_spec();
    let nothing = lab.toolchain(&home, &[], &[], false);
    let after = lab.toolchain_sh(&home, Some(&nothing), "env | sort");
    let spec_after = lab.last_spec();
    assert_eq!(after.out, before.out);
    assert_eq!(spec_after.canonical_bytes(), spec_before.canonical_bytes());
    assert!(before.out.contains("PATH=/usr/local/bin:/usr/bin:/bin\n"));
}
