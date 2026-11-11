//! `oath python restart` through the installed executable: over a daemon, which
//! runs the session's kernel and restarts it, and on a command-line host, whose
//! kernels end with each command, so that only a clean restart has anything to
//! do there.

use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::kernel::KernelEndReason;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, SqliteEventStore};

/// A data directory, a project and the managed Python runtime.
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "repo", "run", "state", "config"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        // Provisioned once for every test that needs it, tests do (it needs
        // `uv`, and the network once).
        static SHARED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let shared = SHARED.get_or_init(|| {
            let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            data.join("python")
        });
        std::os::unix::fs::symlink(shared, dir.path().join("data/python")).unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            // Never the machine's state directory.
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(arguments)
            .output()
            .expect("run oath")
    }

    fn script(&self, name: &str, turns: &[serde_json::Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    fn session(&self) -> SessionId {
        succeed(
            self.oath(&[
                "session",
                "new",
                "--objective",
                "a kernel",
                "--workspace",
                &self.repo(),
            ]),
            "new",
        )
        .trim()
        .parse()
        .unwrap()
    }

    /// A prompt on a command-line host, over `turns` kept as `name`.
    fn prompt(&self, name: &str, session: SessionId, turns: &[serde_json::Value]) -> String {
        let script = self.script(name, turns);
        succeed(
            self.oath(&[
                "session",
                "prompt",
                &session.to_string(),
                "go on",
                "--workspace",
                &self.repo(),
                "--model-script",
                &script,
            ]),
            "prompt",
        )
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::new(
            Arc::new(Database::open(DatabaseConfig::new(self.path("data/state.db"))).unwrap()),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::default())
        .unwrap()
    }

    /// The observation of the last `python.execute` that completed.
    fn last_execution(&self) -> String {
        self.events()
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => {
                    let said = format!("{:?}", completed.observation);
                    said.contains("kernel kernel_").then_some(said)
                }
                _ => None,
            })
            .expect("an execution completed")
    }

    /// Serve the lab over `turns`, and wait until the daemon listens.
    fn daemon(&self, turns: &[serde_json::Value]) -> Daemon {
        let script = self.script("daemon.json", turns);
        let child = crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args(["daemon", "run", "--workspace", &self.repo()])
            .args(["--model-script", &script])
            .spawn()
            .unwrap();
        let daemon = Daemon(child);
        let socket = oath_store::paths::socket_path(&self.path("run/oath"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never served"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        daemon
    }
}

/// A daemon, stopped as a service manager stops it when dropped, so that its
/// kernel is ended and recorded before the test reads the store.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while self.0.try_wait().ok().flatten().is_none() {
            if std::time::Instant::now() > deadline {
                let _ = self.0.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = self.0.wait();
    }
}

fn python(code: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn succeed(output: Output, what: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn fail(output: Output, what: &str) -> String {
    assert!(!output.status.success(), "{what} succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn requested_ends(events: &[EventEnvelope]) -> Vec<oath_core::event::KernelEnded> {
    events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::KernelEnded(ended) if ended.reason == KernelEndReason::Requested => {
                Some(ended.clone())
            }
            _ => None,
        })
        .collect()
}

// Through the daemon that runs it, a person's restart ends the session's kernel
// `REQUESTED`, naming them, after saving its namespace, and the next execution
// starts a kernel restored from that save.
#[test]
fn a_restart_through_the_daemon_saves_ends_and_the_next_kernel_restores() {
    let lab = Lab::new();
    let session = lab.session();
    let daemon = lab.daemon(&[
        python("kept = 7"),
        answer("set"),
        python("kept * 6"),
        answer("done"),
    ]);
    let id = session.to_string();
    succeed(
        lab.oath(&["--daemon", "session", "prompt", &id, "set it"]),
        "the first prompt",
    );
    let restarted = succeed(
        lab.oath(&["--daemon", "python", "restart", &id]),
        "the restart",
    );
    assert!(
        restarted.contains("restarted kernel kernel_"),
        "{restarted}"
    );
    assert!(restarted.contains("name(s) kept"), "{restarted}");
    succeed(
        lab.oath(&["--daemon", "session", "prompt", &id, "use it"]),
        "the second prompt",
    );
    drop(daemon);

    let said = lab.last_execution();
    assert!(said.contains("result: 42"), "{said}");
    assert!(said.contains("restored from the last save"), "{said}");
    let ends = requested_ends(&lab.events());
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0].requested_by, Some(oath_core::principal::LOCAL_USER));
}

// On a command-line host no kernel outlives its command, so a plain restart
// answers that none is running, and a clean one sets the saved namespace aside
// for the next command's kernel, which restores nothing; a second clean one
// with nothing saved since is refused.
#[test]
fn a_clean_restart_works_on_a_command_line_host_and_a_plain_one_finds_no_kernel() {
    let lab = Lab::new();
    let session = lab.session();
    lab.prompt("set.json", session, &[python("kept = 7"), answer("set")]);
    let id = session.to_string();
    let repo = lab.repo();
    let restart = |clean: bool| {
        let mut arguments = vec!["python", "restart", &id, "--workspace", &repo];
        if clean {
            arguments.push("--clean");
        }
        lab.oath(&arguments)
    };

    let plain = succeed(restart(false), "a plain restart");
    assert!(plain.contains("no kernel is running"), "{plain}");
    let clean = succeed(restart(true), "a clean restart");
    assert!(clean.contains("no kernel is running"), "{clean}");
    assert!(clean.contains("set aside ksnapshot_"), "{clean}");
    let again = fail(restart(true), "a second clean restart");
    assert!(again.contains("set aside already"), "{again}");

    lab.prompt(
        "look.json",
        session,
        &[python("'kept' in dir()"), answer("looked")],
    );
    let said = lab.last_execution();
    assert!(said.contains("result: False"), "nothing restored: {said}");
    let events = lab.events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event_type.as_str() == "kernel.namespace.discarded")
            .count(),
        1
    );
    assert!(requested_ends(&events).is_empty(), "no kernel was running");
}

// `oath status` and `oath daemon status` list a serving daemon's live kernels,
// each with its session, beside the bounds `[python]` gives; once no host runs,
// none is live, whatever the store last recorded of a host that died.
#[test]
fn status_lists_a_serving_daemons_live_kernels_and_the_kernels_bounds() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("config/oath")).unwrap();
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[python]\nmax_kernels = 2\nidle_minutes = 45\n",
    )
    .unwrap();
    let session = lab.session();
    let daemon = lab.daemon(&[python("kept = 7"), answer("set")]);
    let id = session.to_string();
    succeed(
        lab.oath(&["--daemon", "session", "prompt", &id, "set it"]),
        "the prompt",
    );
    let kernel = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelStarted(started) => Some(started.kernel_id),
            _ => None,
        })
        .expect("a kernel started");
    let bounds = "at most 2 at once, each ended after 45 minutes unused";
    let status = succeed(lab.oath(&["status"]), "status");
    assert!(
        status.contains(&format!("kernels   1 live, {bounds}\n")),
        "{status}"
    );
    assert!(
        status.contains(&format!("          {kernel} of {session}, since ")),
        "{status}"
    );
    let daemon_status = succeed(lab.oath(&["daemon", "status"]), "daemon status");
    assert!(
        daemon_status.contains(&format!("kernels  1 live, {bounds}\n")),
        "{daemon_status}"
    );
    assert!(
        daemon_status.contains(&format!("         {kernel} of {session}, since ")),
        "{daemon_status}"
    );
    // Killed, it leaves its kernel recorded running, as a host's death
    // does; that is no live kernel.
    let killed = Command::new("kill")
        .args(["-KILL", &daemon.0.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    drop(daemon);
    let status = succeed(lab.oath(&["status"]), "status");
    assert!(
        status.contains(&format!(
            "kernels   none live: no host is running ({bounds})"
        )),
        "{status}"
    );
    assert!(!status.contains(&kernel.to_string()), "{status}");
}
