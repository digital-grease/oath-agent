//! The host's own files and process, through the installed executable: the core
//! bound 0 and the host non-dumpable, in a daemon and in a command that is its
//! own host; the roots of its data, state and runtime directories made its
//! user's alone at its start, a root open to others tightened and said, and one
//! that is a link refused; and doctor saying an exposed root before any start,
//! changing nothing.
//!
//! The crash itself, a host ended by a failpoint leaving no core and
//! nothing for `coredumpctl`, is in the fault injection matrix
//! (`fault_matrix.rs`), whose binary has the failpoints.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A data directory, the person's configuration, state and runtime
/// directories, and a project, all of the test's own.
struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["repo", "config", "state", "run"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env_remove("OATH_FAILPOINT")
            .stdin(Stdio::null())
            .args(arguments);
        command
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.command(arguments).output().unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// A new session's id, the last line it prints: the host's log, which
    /// says what its start tightened, comes before it.
    fn session(&self) -> String {
        let repo = self.path("repo").display().to_string();
        self.succeed(&[
            "session",
            "new",
            "--objective",
            "work",
            "--workspace",
            &repo,
        ])
        .lines()
        .last()
        .unwrap()
        .trim()
        .to_owned()
    }

    /// A model script that runs `argv` once and then answers.
    fn script(&self, argv: &[&str]) -> String {
        let path = self.path("script.json");
        let arguments = serde_json::json!({ "argv": argv, "timeout_ms": 60_000 }).to_string();
        std::fs::write(
            &path,
            serde_json::json!({ "turns": [
                { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                  "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                              "arguments": arguments }] },
                { "kind": "RESPOND", "finish_reason": "STOP",
                  "items": [{ "kind": "ASSISTANT_TEXT", "text": "ran" }] }
            ]})
            .to_string(),
        )
        .unwrap();
        path.display().to_string()
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// The process `pid`'s core bound, soft and hard, from its `limits`.
fn core_bound(pid: u32) -> (String, String) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let line = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    (words[4].to_owned(), words[5].to_owned())
}

/// Whether `pid`'s descriptors are closed to another process of the same
/// user, as they are for a non-dumpable process, whose `/proc` entries the
/// kernel gives to root.
fn closed_to_its_user(pid: u32) -> bool {
    matches!(
        std::fs::read_dir(format!("/proc/{pid}/fd")),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
    ) && std::fs::read(format!("/proc/{pid}/environ")).is_err()
}

/// Poll `probe` for at most thirty seconds.
fn within(mut probe: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if probe() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// The pids of the processes whose command line is exactly `sleep <mark>`.
fn sleeping(mark: &str) -> Vec<u32> {
    let wanted = format!("sleep\0{mark}\0");
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let line = std::fs::read(entry.path().join("cmdline")).ok()?;
            (String::from_utf8_lossy(&line) == wanted).then_some(pid)
        })
        .collect()
}

/// A process the test started, ended with `SIGTERM` and waited for when
/// dropped, so a failed assertion leaves no daemon or host running after it.
struct Started(Option<Child>);

impl Started {
    fn id(&self) -> u32 {
        self.0.as_ref().map_or(0, Child::id)
    }

    /// The process, no longer ended on drop: the test waits for it itself.
    fn into_child(mut self) -> Child {
        self.0.take().unwrap()
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = rustix::process::kill_process(
                rustix::process::Pid::from_child(&child),
                rustix::process::Signal::TERM,
            );
            let _ = child.wait();
        }
    }
}

// A daemon, and a command that runs a turn as its own host, each hold a core
// bound of 0, soft and hard, set before anything else, and are non-dumpable, so
// no other process of the user reads their descriptors or their environment;
// and the turn's sandbox, launched from a non-dumpable host, runs its command,
// the filter and the descriptors it is handed mapped rather than opened through
// the host's `/proc`.
#[test]
fn a_daemon_and_an_in_process_host_hold_no_core_bound_and_are_not_dumpable() {
    let lab = Lab::new();
    // A daemon's start makes its state and runtime roots its user's alone
    // too.
    for root in ["state/oath", "run/oath"] {
        std::fs::create_dir_all(lab.path(root)).unwrap();
        std::fs::set_permissions(lab.path(root), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let socket = lab.path("daemon.sock");
    let repo = lab.path("repo").display().to_string();
    let script = lab.script(&["true"]);
    let daemon = Started(Some(
        lab.command(&[
            "--socket",
            socket.to_str().unwrap(),
            "daemon",
            "run",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap(),
    ));
    let pid = daemon.id();
    assert!(within(|| socket.exists()), "the daemon serves");
    for root in ["data", "state/oath", "run/oath"] {
        assert_eq!(mode(&lab.path(root)), 0o700, "the daemon's {root}");
    }
    assert_eq!(core_bound(pid), ("0".to_owned(), "0".to_owned()));
    assert!(closed_to_its_user(pid), "the daemon is not dumpable");
    drop(daemon);

    let session = lab.session();
    let mark = format!("{}.61", 4000 + std::process::id() % 1000);
    let script = lab.script(&["/bin/sh", "-c", &format!("exec sleep {mark}")]);
    let host = Started(Some(
        lab.command(&[
            "session",
            "prompt",
            &session,
            "go on",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    ));
    let pid = host.id();
    assert!(
        within(|| sleeping(&mark).len() == 1),
        "its sandbox runs the command"
    );
    assert_eq!(core_bound(pid), ("0".to_owned(), "0".to_owned()));
    assert!(
        closed_to_its_user(pid),
        "the in-process host is not dumpable"
    );
    // The sandboxed command is the sandbox's own process, dumpable again as
    // any program it runs is, under the sandbox's core bound of 0.
    let command = sleeping(&mark)[0];
    assert_eq!(core_bound(command), ("0".to_owned(), "0".to_owned()));
    for sleeper in sleeping(&mark) {
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(i32::try_from(sleeper).unwrap()).unwrap(),
            rustix::process::Signal::KILL,
        );
    }
    let output = host.into_child().wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// A host's start makes the roots of its data, state and runtime directories its
// user's alone: one not there is made 0700, and one open to others is
// tightened, the command saying so on standard error, never on its output; and
// nothing under them changes.
#[test]
fn a_hosts_start_makes_its_roots_its_users_alone_and_says_what_it_tightened() {
    let lab = Lab::new();
    for root in ["data", "state/oath", "run/oath"] {
        std::fs::create_dir_all(lab.path(root)).unwrap();
        std::fs::set_permissions(lab.path(root), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(lab.path("state/oath/kept"), "the person's").unwrap();
    let repo = lab.path("repo").display().to_string();
    let created = lab
        .command(&[
            "session",
            "new",
            "--objective",
            "work",
            "--workspace",
            &repo,
        ])
        .output()
        .unwrap();
    assert!(created.status.success());
    // The identity alone on standard output; what was tightened on
    // standard error, where a command's warnings go.
    let session = String::from_utf8_lossy(&created.stdout).trim().to_owned();
    assert!(session.starts_with("session_"), "{session}");
    let said = String::from_utf8_lossy(&created.stderr).into_owned();
    let script = lab.script(&["true"]);
    lab.succeed(&[
        "session",
        "prompt",
        &session,
        "go on",
        "--workspace",
        &repo,
        "--model-script",
        &script,
    ]);
    for root in ["data", "state/oath", "run/oath"] {
        assert_eq!(mode(&lab.path(root)), 0o700, "{root}");
    }
    for root in [
        "store's directory",
        "host's state directory",
        "host's runtime directory",
    ] {
        assert!(
            said.contains(&format!("{root} "))
                && said.contains("was open to other users (mode 0755)"),
            "{root}: {said}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(lab.path("state/oath/kept")).unwrap(),
        "the person's"
    );

    // A fresh data directory is made 0700 under the ordinary umask.
    let fresh = Lab::new();
    fresh.session();
    assert_eq!(mode(&fresh.path("data")), 0o700);
}

// A data directory that is a link is refused, and nothing is made through it.
#[test]
fn a_data_directory_that_is_a_link_is_refused_and_nothing_is_made_through_it() {
    let lab = Lab::new();
    let target = lab.path("elsewhere");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, lab.path("data")).unwrap();
    let repo = lab.path("repo").display().to_string();
    let output = lab
        .command(&[
            "session",
            "new",
            "--objective",
            "work",
            "--workspace",
            &repo,
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("is a link"), "{said}");
    assert!(
        std::fs::read_dir(&target).unwrap().next().is_none(),
        "nothing was made through it"
    );
}

// Doctor says a root open to others before any start, `data_directory_exposed`,
// information, and tightens nothing.
#[test]
fn doctor_says_a_root_open_to_others_and_tightens_nothing() {
    let lab = Lab::new();
    lab.session();
    for root in ["data", "state/oath"] {
        std::fs::create_dir_all(lab.path(root)).unwrap();
        std::fs::set_permissions(lab.path(root), std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    let output = lab.command(&["doctor", "--json"]).output().unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let exposed: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "data_directory_exposed")
        .collect();
    assert_eq!(exposed.len(), 2, "{report}");
    assert!(
        exposed.iter().all(|f| f["weight"] == "information"),
        "{report}"
    );
    assert_eq!(output.status.code(), Some(0), "information alone: {report}");
    assert_eq!(mode(&lab.path("data")), 0o750, "doctor tightens nothing");
    assert_eq!(mode(&lab.path("state/oath")), 0o750);

    // A data directory that is a link is no root doctor looks through: it
    // cannot look, and makes nothing there.
    let linked = Lab::new();
    let target = linked.path("elsewhere");
    std::fs::create_dir(&target).unwrap();
    std::fs::copy(lab.path("data/state.db"), target.join("state.db")).unwrap();
    std::os::unix::fs::symlink(&target, linked.path("data")).unwrap();
    let output = linked.command(&["doctor"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2), "it could not look");
    assert!(String::from_utf8_lossy(&output.stderr).contains("is a link"));
    assert!(
        !target.join("host.lock").exists(),
        "nothing was made through it"
    );
}
