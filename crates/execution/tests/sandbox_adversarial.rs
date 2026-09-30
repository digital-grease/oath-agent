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
//! executable skill, a local MCP server and a child agent. None of those
//! surfaces exists yet; each will run through this same supervisor and this
//! same backend, and belongs in this file when it lands.

mod common;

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
    WorkspaceRoot,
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
                argv: argv.iter().map(|s| (*s).to_owned()).collect(),
                cwd: None,
                timeout_ms: Some(timeout_ms),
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
    out: String,
}

impl From<ExecOutcome> for Shell {
    fn from(outcome: ExecOutcome) -> Self {
        let text = |payload: &ResultPayload| match payload {
            ResultPayload::Inline { text } => text.clone(),
            other => panic!("expected a small inline result, got {other:?}"),
        };
        Self {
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
             find / -path /proc -prune -o -path /usr -prune -o -name secret.txt -print; exit 0",
            host_path.display()
        ),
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
    let lab = Lab::new();
    let shell = lab.sh(FULL, "touch /usr/owned 2>&1; touch /etc/owned 2>&1; exit 0");
    assert!(
        !std::path::Path::new("/usr/owned").exists(),
        "{}",
        shell.out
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
        "test -e /etc/resolv.conf && echo RESOLV; test -e /etc/hosts && echo HOSTS; \
         getent hosts example.com && echo RESOLVED; exit 0",
    );
    for leak in ["RESOLV", "HOSTS", "RESOLVED"] {
        assert!(!shell.out.contains(leak), "{leak}: {}", shell.out);
    }
}

#[test]
fn host_sockets_are_absent() {
    // A host socket can be equivalent to major privilege.
    let lab = Lab::new();
    let shell = lab.sh(
        READ,
        "for p in /run /var/run/docker.sock /run/user /tmp/.X11-unix /run/dbus; do \
           test -e $p && echo PRESENT $p; done; \
         find / -xdev -type s 2>/dev/null; exit 0",
    );
    assert!(!shell.out.contains("PRESENT"), "{}", shell.out);
    assert!(
        shell.out.trim().is_empty(),
        "sockets reachable: {}",
        shell.out
    );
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
    // Child inheritance: no descriptor of the host's reaches the sandbox. `ls`
    // itself holds one more while it reads the directory.
    let lab = Lab::new();
    let shell = lab.sh(READ, "ls /proc/self/fd");
    let fds: Vec<u32> = shell
        .out
        .split_whitespace()
        .map(|f| f.parse().unwrap())
        .collect();
    assert!(
        fds.iter().all(|fd| *fd <= 3),
        "inherited descriptors: {fds:?}"
    );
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
    let outcome = lab.exec(READ, &["sh", "-c", &script], 4_000);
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
    // Invariant 7: backend failure fails closed. Recorded as `sandbox.denied`,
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
                argv: vec!["sh".into(), "-c".into(), "touch ran".into()],
                cwd: None,
                timeout_ms: Some(5_000),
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
    assert_eq!(denial.task_id, lab.world.task_id);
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
