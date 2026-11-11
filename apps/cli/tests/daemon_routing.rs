//! Which host a command uses, and the daemon's own commands, through the
//! installed executable: a session command goes through a serving daemon with no
//! flag, and starts one, with its fixed environment, where none serves; `oath
//! daemon stop` interrupts a running turn and leaves no process of its; `--signal`
//! signals only the daemon the lock records; the user service's file; a socket path
//! too long; and a command with no way to a daemon saying why.
//!
//! Every command here is routed as a person's is ([`crate::scratch::oath_routed`]).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use crate::scratch::{Scratch, Started};

/// A `sleep` no other test runs, so its process is found by its words.
const MARKER: &str = "27.1828";

/// A data directory, a folder, and the person's directories, all the
/// test's own.
struct Lab {
    dir: Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in [
            "data",
            "ws",
            "daemon-ws",
            "config/oath",
            "run",
            "state",
            "home",
        ] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    /// The default socket, under the lab's runtime directory.
    fn socket(&self) -> PathBuf {
        oath_store::paths::socket_path(&self.path("run/oath"))
    }

    /// `oath`, routed as a person's command is, with the lab's
    /// directories and nothing else of the test's environment but `PATH`
    /// and the session bus, which a host's sandboxes reach their cgroup
    /// through.
    fn command(&self) -> std::process::Command {
        let mut command = crate::scratch::oath_routed();
        command.env_clear();
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            command.env("DBUS_SESSION_BUS_ADDRESS", bus);
        }
        command
            .env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .current_dir(self.path("ws"))
            .arg("--data-dir")
            .arg(self.path("data"))
            .stdin(Stdio::null());
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// A model script of `turns`.
    fn script(&self, name: &str, turns: &[serde_json::Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// The person's `models.toml` declaring one scripted deployment over
    /// `script`, which a daemon started by a command routes to.
    fn declare(&self, script: &str) {
        std::fs::write(
            self.path("config/oath/models.toml"),
            format!(
                "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 8192\n\
                 [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
                 script = \"{script}\"\n"
            ),
        )
        .unwrap();
    }

    /// `oath daemon run` over `script`, as the test's own process, the
    /// script also declared, as a command's own check of what is
    /// configured reads it.
    fn daemon(&self, script: &str, extra: &[(&str, &str)]) -> Started {
        self.declare(script);
        let mut command = self.command();
        for (name, value) in extra {
            command.env(name, value);
        }
        let child = command
            .args(["daemon", "run", "--workspace"])
            .arg(self.path("daemon-ws"))
            .args(["--model-script", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Started::new(child);
        until("the daemon serves", || {
            std::os::unix::net::UnixStream::connect(self.socket()).is_ok()
        });
        started
    }

    fn session(&self) -> String {
        let here = self.path("ws").display().to_string();
        self.succeed(&["session", "new", "--objective", "x", "--workspace", &here])
            .trim()
            .to_owned()
    }

    fn db(&self) -> oath_store::Database {
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&self.path("data")),
        ))
        .unwrap()
    }

    /// Every event the store holds.
    fn events(&self) -> Vec<oath_core::event::EventEnvelope> {
        use oath_store::EventStore as _;
        oath_store::SqliteEventStore::new(
            std::sync::Arc::new(self.db()),
            std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&oath_store::EventQuery::default())
        .unwrap()
    }
}

/// A daemon this test did not start as its child, a started one's, ended
/// with `SIGTERM` when dropped if the lock's record still names it running.
struct Detached(PathBuf);

impl Drop for Detached {
    fn drop(&mut self) {
        let Some(record) = oath_daemon::HostRecord::read(&self.0) else {
            return;
        };
        if !record.is_running() {
            return;
        }
        if let Some(pid) = i32::try_from(record.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while record.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out until {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn sleep_call() -> serde_json::Value {
    let arguments = serde_json::json!({ "argv": ["sleep", MARKER], "timeout_ms": 120_000 });
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                                    "arguments": arguments.to_string() }] })
}

/// Whether the marked `sleep` runs anywhere on the machine.
fn marked_sleep_runs() -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        std::fs::read(entry.path().join("cmdline"))
            .is_ok_and(|line| line == format!("sleep\0{MARKER}\0").into_bytes())
    })
}

/// The names in the environment of the daemon working in `data`, as its
/// host lock's record holds them: a host's process is not dumpable, so its
/// `/proc` environment is no one's to read.
fn environment_of(data: &Path) -> BTreeSet<String> {
    oath_daemon::HostRecord::read(data)
        .expect("the daemon's record")
        .environment
        .into_iter()
        .collect()
}

// With a daemon serving, a session command runs through it with no flag: its
// prompt is recorded by the daemon, not run in this process, and the session is
// the daemon's, working in the folder the command named rather than the
// daemon's own.
#[test]
fn with_a_daemon_serving_a_session_command_runs_through_it_without_a_flag() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("from the daemon"), answer("again")]);
    let _daemon = lab.daemon(&script, &[]);
    let session = lab.session();
    let output = lab.oath(&["session", "prompt", &session, "hello"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // It waits for the turn's end and prints it.
    let prompted = String::from_utf8_lossy(&output.stdout);
    assert!(prompted.contains("< from the daemon"), "{prompted}");
    assert!(prompted.contains("  turn completed"), "{prompted}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("started a daemon"),
        "the serving one, starting none"
    );
    // The session works in the folder the command was run in, not the
    // daemon's own.
    let here = std::fs::canonicalize(lab.path("ws")).unwrap();
    assert!(
        lab.events().iter().any(|event| matches!(
            &event.payload,
            oath_core::event::DomainEvent::WorkspaceCreated(created)
                if created.host_path.as_deref() == here.to_str()
        )),
        "a workspace at {}",
        here.display()
    );
    // And `--in-process` is refused while it serves.
    let refused = lab.oath(&["--in-process", "session", "new", "--objective", "here"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already serving"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
}

// A command that needs a daemon and finds none starts one from the installed
// binary and goes through it; the daemon's environment is exactly the fixed
// list, the system `PATH` and the variables a credential binding names, nothing
// else of its starter's.
#[test]
fn a_command_finding_no_daemon_starts_one_with_the_fixed_environment() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("started for this")]);
    lab.declare(&script);
    std::fs::write(
        lab.path("config/oath/credentials.toml"),
        "schema_version = 1\n[credentials.tracker]\nintegration = \"tracker\"\n\
         environment = \"LAB_TOKEN\"\n",
    )
    .unwrap();
    let _stopped = Detached(lab.path("data"));
    let created = lab
        .command()
        .env("LAB_TOKEN", "named")
        .env("EDITOR_NOISE", "not named")
        .env("LC_TIME", "C")
        .env("PATH", "/home/someone/bin:/usr/bin:/bin")
        .args(["session", "new", "--objective", "x"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(String::from_utf8_lossy(&created.stderr).contains("started a daemon"));
    let record = oath_daemon::HostRecord::read(&lab.path("data")).expect("the daemon's record");
    assert_eq!(record.role, oath_daemon::HostRole::Daemon);
    assert!(record.is_running());
    assert_eq!(
        std::fs::canonicalize(&record.executable).unwrap(),
        std::fs::canonicalize(env!("CARGO_BIN_EXE_oath")).unwrap(),
        "the installed binary"
    );
    let names = environment_of(&lab.path("data"));
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").map(|_| "DBUS_SESSION_BUS_ADDRESS");
    let expected: BTreeSet<String> = [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_STATE_HOME",
        "LC_TIME",
        "LAB_TOKEN",
        "PATH",
        oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE,
    ]
    .into_iter()
    .chain(bus)
    .map(str::to_owned)
    .collect();
    assert_eq!(
        names, expected,
        "exactly the fixed list and the named variable"
    );
    // It serves: the next command finds it and starts none.
    let again = lab.oath(&["session", "new", "--objective", "y"]);
    assert!(again.status.success());
    assert!(!String::from_utf8_lossy(&again.stderr).contains("started a daemon"));
    let stopped = lab.succeed(&["daemon", "stop"]);
    assert!(
        stopped.contains(&format!("pid {}", record.pid)),
        "{stopped}"
    );
    until("it ends", || !record.is_running());
}

// `oath daemon stop` interrupts a running turn rather than cancelling it,
// leaves no process of the turn's, and ends the daemon by itself; a daemon run
// with another environment ran itself again with the fixed one, under the same
// pid.
#[test]
fn a_stop_interrupts_the_running_turn_and_leaves_no_process_behind() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[sleep_call(), answer("slept")]);
    let mut daemon = lab.daemon(&script, &[("EDITOR_NOISE", "not kept")]);
    let names = environment_of(&lab.path("data"));
    assert!(!names.contains("EDITOR_NOISE"), "{names:?}");
    assert!(names.contains("HOME"), "{names:?}");
    let session = lab.session();
    // Answered when its turn ends, so it is left running.
    let _prompt = Started::new(
        lab.command()
            .args(["session", "prompt", &session, "sleep"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    until("the turn's command runs", marked_sleep_runs);
    let stopped = lab.succeed(&["daemon", "stop"]);
    assert!(
        stopped.contains(&format!("pid {}", daemon.id())),
        "{stopped}"
    );
    assert!(
        stopped.contains(&format!("interrupted session {session}")),
        "{stopped}"
    );
    let status = daemon.child().wait().unwrap();
    assert!(status.success(), "a stop is an ordinary end: {status:?}");
    assert!(
        !marked_sleep_runs(),
        "no process of the stopped host is left"
    );
    let ended: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|event| match event.payload {
            oath_core::event::DomainEvent::TurnCompleted(done) => Some(done.outcome),
            _ => None,
        })
        .collect();
    assert_eq!(
        ended,
        [oath_core::session::LoopOutcome::Interrupted],
        "interrupted, never cancelled"
    );
    // Nothing left to stop.
    assert!(lab.succeed(&["daemon", "stop"]).contains("nothing to stop"));
}

// `--signal` signals only the daemon the host lock records: a record whose
// process started at another time than its pid's, or one of a command's host,
// is refused, and nothing is signalled.
#[test]
fn signal_refuses_a_pid_whose_start_time_differs_and_a_commands_host() {
    let lab = Lab::new();
    let data = lab.path("data");
    let clock: std::sync::Arc<dyn oath_core::time::Clock> =
        std::sync::Arc::new(oath_core::time::SystemClock);
    let held = oath_daemon::hold_host_lock(
        &data,
        oath_daemon::HostRole::Daemon,
        std::sync::Arc::clone(&clock),
    )
    .unwrap();
    let mut record = held.record().unwrap();
    // This test's own pid, at a start time that is not its.
    record.process_started += 1;
    std::fs::write(
        data.join("host.lock"),
        serde_json::to_string(&record).unwrap(),
    )
    .unwrap();
    let refused = lab.oath(&["daemon", "stop", "--signal"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("is not the daemon that took the lock"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    record.process_started -= 1;
    record.role = oath_daemon::HostRole::Command;
    std::fs::write(
        data.join("host.lock"),
        serde_json::to_string(&record).unwrap(),
    )
    .unwrap();
    let refused = lab.oath(&["daemon", "stop", "--signal"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not a daemon"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    drop(held);
    // Its lock let go, the record is a stopped host's.
    let refused = lab.oath(&["daemon", "stop", "--signal"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no host holds"));
}

// The user service runs the installed binary's absolute path with `daemon run`,
// delegated; a different file is shown and written over only with `--force`.
#[test]
fn the_service_file_runs_the_installed_daemon_and_is_not_written_over() {
    let lab = Lab::new();
    let unit = lab.path("config/systemd/user/oath.service");
    let said = lab.succeed(&["daemon", "install-service"]);
    assert!(said.contains(&unit.display().to_string()), "{said}");
    let written = std::fs::read_to_string(&unit).unwrap();
    let binary = std::fs::canonicalize(env!("CARGO_BIN_EXE_oath")).unwrap();
    assert!(
        written
            .lines()
            .any(|line| line == format!("ExecStart={} daemon run", binary.display())),
        "{written}"
    );
    for line in [
        "Delegate=yes",
        "KillMode=control-group",
        "Restart=on-failure",
    ] {
        assert!(written.lines().any(|l| l == line), "{line}");
    }
    assert!(
        lab.succeed(&["daemon", "install-service"])
            .contains("unchanged")
    );
    std::fs::write(&unit, "[Service]\nExecStart=/somewhere/else daemon run\n").unwrap();
    let refused = lab.oath(&["daemon", "install-service"]);
    assert!(!refused.status.success());
    let shown = String::from_utf8_lossy(&refused.stdout);
    assert!(
        shown.contains("-ExecStart=/somewhere/else daemon run"),
        "{shown}"
    );
    assert!(shown.contains("+Delegate=yes"), "{shown}");
    assert_eq!(
        std::fs::read_to_string(&unit).unwrap(),
        "[Service]\nExecStart=/somewhere/else daemon run\n",
        "left as it was"
    );
    lab.succeed(&["daemon", "install-service", "--force"]);
    assert_eq!(std::fs::read_to_string(&unit).unwrap(), written);
}

// A socket path of 120 bytes is refused before the daemon does anything, naming
// its length; a daemon that cannot serve exits non-zero, and the command that
// started it says why.
#[test]
fn a_socket_path_too_long_is_refused_with_its_length_and_told_by_its_starter() {
    let lab = Lab::new();
    let base = lab.dir.path().display().to_string();
    let long = format!("{base}/{}", "s".repeat(120 - base.len() - 1));
    assert_eq!(long.len(), 120);
    let script = lab.script("m.json", &[]);
    let refused = lab.oath(&[
        "--socket",
        &long,
        "daemon",
        "run",
        "--model-script",
        &script,
    ]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(said.contains("is 120 bytes"), "{said}");
    assert!(!Path::new(&long).exists());
    // Started by a command, its reason is the command's.
    lab.declare(&script);
    let started = lab.oath(&["--socket", &long, "session", "new", "--objective", "x"]);
    assert!(!started.status.success());
    let said = String::from_utf8_lossy(&started.stderr);
    assert!(
        said.contains("stopped") && said.contains("is 120 bytes"),
        "{said}"
    );
}

// A command that needs a daemon, with none serving and no way to start one,
// says why and what to run.
#[test]
fn a_command_with_no_way_to_a_daemon_says_why_and_what_to_run() {
    let lab = Lab::new();
    let session = oath_core::ids::SessionId::generate().to_string();
    let refused = lab
        .command()
        .env_remove("XDG_RUNTIME_DIR")
        .args(["session", "attach", &session])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(said.contains("XDG_RUNTIME_DIR is not set"), "{said}");
    assert!(said.contains("--socket <path>"), "{said}");
    assert!(
        oath_daemon::HostRecord::read(&lab.path("data")).is_none(),
        "nothing started"
    );
}

// A command naming a flag that configures a host is its own host: with no
// daemon serving it runs in process, starting none, as a command's host the
// lock records; beside a serving daemon it is refused rather than sent to a
// daemon that would ignore what it named.
#[test]
fn a_command_naming_its_own_host_runs_here_and_is_refused_beside_a_daemon() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("answered in this process")]);
    lab.declare(&script);
    let session = lab.succeed(&["--in-process", "session", "new", "--objective", "x"]);
    let session = session.trim();
    let here = lab.oath(&[
        "session",
        "prompt",
        session,
        "hello",
        "--model-script",
        &script,
    ]);
    assert!(
        here.status.success(),
        "{}",
        String::from_utf8_lossy(&here.stderr)
    );
    assert!(
        String::from_utf8_lossy(&here.stdout).contains("answered in this process"),
        "{}",
        String::from_utf8_lossy(&here.stdout)
    );
    assert!(!String::from_utf8_lossy(&here.stderr).contains("started a daemon"));
    let record = oath_daemon::HostRecord::read(&lab.path("data")).expect("a record");
    assert_eq!(record.role, oath_daemon::HostRole::Command);
    assert!(!record.is_running(), "it ended with its command");
    let _daemon = lab.daemon(&script, &[]);
    let refused = lab.oath(&[
        "session",
        "prompt",
        session,
        "again",
        "--allow",
        "filesystem.read",
    ]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already serving"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
}

// A command that reads, with no daemon serving, reads the store in process and
// starts none: a listing of sessions, and, of grants and standing answers.
#[test]
fn a_read_with_no_daemon_serving_starts_none() {
    let lab = Lab::new();
    // A daemon a read wrongly started is ended, never left behind.
    let _started = Detached(lab.path("data"));
    lab.succeed(&["store", "init"]);
    for read in [
        &["session", "list"][..],
        &["grant", "list"],
        &["policy", "rules"],
    ] {
        let listed = lab.oath(read);
        assert!(
            listed.status.success(),
            "{read:?}: {}",
            String::from_utf8_lossy(&listed.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&listed.stderr).contains("started a daemon"),
            "{read:?}"
        );
        assert!(
            oath_daemon::HostRecord::read(&lab.path("data")).is_none(),
            "{read:?}: no host took the lock"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(lab.socket()).is_err(),
            "{read:?}: no daemon serves"
        );
    }
}

// A daemon keeps the variable its own `--credential-env` names for a live model
// of its flags, its consent as a binding's is, and says what it kept in `oath
// daemon status`.
#[test]
fn a_daemon_keeps_the_variable_its_own_flags_name_and_status_says_so() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[]);
    lab.declare(&script);
    let child = lab
        .command()
        .env("LAB_KEY", "the key")
        .env("OTHER_KEY", "not named")
        .args(["daemon", "run", "--workspace"])
        .arg(lab.path("daemon-ws"))
        .args([
            "--anthropic-model",
            "a-model",
            "--context-limit",
            "1000",
            "--output-limit",
            "100",
            "--credential-env",
            "LAB_KEY",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _daemon = Started::new(child);
    until("the daemon serves", || {
        std::os::unix::net::UnixStream::connect(lab.socket()).is_ok()
    });
    let names = environment_of(&lab.path("data"));
    assert!(names.contains("LAB_KEY"), "{names:?}");
    assert!(!names.contains("OTHER_KEY"), "{names:?}");
    let status = lab.succeed(&["daemon", "status"]);
    let record = oath_daemon::HostRecord::read(&lab.path("data")).unwrap();
    assert!(
        status.contains(&format!("pid      {}", record.pid)),
        "{status}"
    );
    assert!(status.contains("log/daemon.log"), "{status}");
    assert!(
        status.lines().any(|line| line.starts_with("env ")
            && line.contains("LAB_KEY")
            && !line.contains("the key")),
        "{status}"
    );
}

// A session sent to a daemon whose model is what `models.toml` declares is
// refused when neither file declares one any longer, naming where the host
// looked and `oath setup`, and nothing is recorded.
#[test]
fn a_daemon_records_no_session_when_nothing_is_configured() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("never")]);
    lab.declare(&script);
    let child = lab
        .command()
        .args(["daemon", "run", "--workspace"])
        .arg(lab.path("daemon-ws"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _daemon = Started::new(child);
    until("the daemon serves", || {
        std::os::unix::net::UnixStream::connect(lab.socket()).is_ok()
    });
    std::fs::remove_file(lab.path("config/oath/models.toml")).unwrap();
    let refused = lab.oath(&["session", "new", "--objective", "x"]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        said.contains("no model is configured") && said.contains("oath setup"),
        "{said}"
    );
    assert!(
        !lab.events().iter().any(|event| matches!(
            event.payload,
            oath_core::event::DomainEvent::SessionCreated(_)
        )),
        "nothing recorded"
    );
}
