//! The installed executable as a client of its own daemon.
//!
//! `apps/cli/tests/detach_attach.rs` drives the shell in process; this drives
//! the binary a person actually types, which is the only way to check that the
//! subcommands, the flags and the socket agree with each other.
//!
//! One executable with subcommands, `daemon` among them. The design makes this
//! the default interactive shape: a client, a socket, and a host that outlives
//! the client.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};

/// A daemon running in its own process, with a socket and a data directory.
struct Running {
    dir: crate::scratch::Scratch,
    daemon: Child,
    by_default: bool,
}

impl Running {
    /// A daemon on an explicitly named socket.
    fn start() -> Self {
        Self::spawn(false)
    }

    /// A daemon on the socket the CLI resolves by default.
    ///
    /// The runtime directory is this test's own, so "the default socket" is a
    /// path no other test or machine shares.
    fn start_on_the_default_socket() -> Self {
        Self::spawn(true)
    }

    fn spawn(by_default: bool) -> Self {
        let dir = crate::scratch::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(dir.path().join("ws")).unwrap();
        std::fs::write(dir.path().join("m.json"), SCRIPT).unwrap();

        let mut command = crate::scratch::oath_command();
        command.env("XDG_RUNTIME_DIR", dir.path());
        command.arg("--data-dir").arg(dir.path().join("data"));
        if !by_default {
            command.arg("--socket").arg(dir.path().join("s"));
        }
        let started = Self {
            daemon: command
                .args(["daemon", "run", "--workspace"])
                .arg(dir.path().join("ws"))
                .args(["--model-script"])
                .arg(dir.path().join("m.json"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start the daemon"),
            dir,
            by_default,
        };

        // The socket appears when the daemon is listening, which is the only
        // signal a client has and the one it would use in real life.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if started.socket().exists() {
                return started;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("the daemon never bound its socket");
    }

    fn socket(&self) -> PathBuf {
        if self.by_default {
            self.dir.path().join("oath").join("oath.sock")
        } else {
            self.dir.path().join("s")
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// Run the executable as a client of this daemon.
    fn client(&self, arguments: &[&str]) -> Output {
        run(&self.data(), Some(&self.socket()), arguments)
    }

    /// Run the executable with no daemon flag at all.
    fn embedded(&self, arguments: &[&str]) -> Output {
        run(&self.data(), None, arguments)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

fn run(data: &Path, socket: Option<&Path>, arguments: &[&str]) -> Output {
    let mut command = crate::scratch::oath_command();
    command.arg("--data-dir").arg(data);
    if let Some(socket) = socket {
        command.arg("--socket").arg(socket);
    }
    command
        .args(arguments)
        .output()
        .expect("run the executable")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn succeed(output: Output, what: &str) -> String {
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {}",
        stdout(&output),
        String::from_utf8_lossy(&output.stderr)
    );
    stdout(&output)
}

const SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered through the daemon" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered again" }] }
  ]
}"#;

#[test]
fn the_executable_serves_and_uses_its_own_daemon() {
    let running = Running::start();

    let status = succeed(running.client(&["daemon", "status"]), "daemon status");
    // The version this build speaks, minor 1 `intent?`.
    let speaks = oath_protocol::envelope::ProtocolVersion::CURRENT;
    assert!(
        status.contains(&format!("protocol {}.{}", speaks.major, speaks.minor)),
        "{status}"
    );
    assert!(
        status.contains("EventReplay"),
        "the server says what it offers: {status}"
    );

    // Two sessions, because one host holding one session would make the
    // registry, the listing and per-session workers untestable.
    let first = succeed(
        running.client(&["session", "new", "--objective", "first"]),
        "session new",
    );
    let second = succeed(
        running.client(&["session", "new", "--objective", "second"]),
        "a second session new",
    );
    let first = first.trim();
    let second = second.trim();
    assert_ne!(first, second);

    succeed(
        running.client(&["session", "prompt", first, "say something"]),
        "session prompt",
    );

    // Read it back through the daemon, with no local database knowledge.
    let shown = succeed(running.client(&["session", "show", first]), "session show");
    assert!(shown.contains(first), "{shown}");
    assert!(shown.contains("objective first"), "{shown}");
    assert!(
        shown.contains("invocation(s)"),
        "the snapshot carries usage: {shown}"
    );

    // And the durable record is there for a process that was never a client.
    let events = succeed(
        running.embedded(&["events", "--session", first, "--limit", "50"]),
        "events",
    );
    assert!(events.contains("turn.completed"), "{events}");
    assert!(
        events.contains("session.assistant_message.completed"),
        "{events}"
    );
}

#[test]
fn an_embedded_write_is_refused_while_a_daemon_is_serving() {
    // Two hosts writing one session is two supervisors for one agent, and the
    // daemon's clients would be told about only half of it.
    let running = Running::start_on_the_default_socket();
    let refused = crate::scratch::oath_command()
        .env("XDG_RUNTIME_DIR", running.dir.path())
        .arg("--data-dir")
        .arg(running.data())
        .args(["session", "new", "--objective", "in this process"])
        .output()
        .expect("run the executable");

    assert!(
        !refused.status.success(),
        "an embedded write must not run beside a daemon serving the same state"
    );
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(
        message.contains("daemon is already serving"),
        "and it says why, and what to do instead: {message}"
    );

    // The same command through the daemon is fine, which is what the refusal
    // tells the person to do.
    let through = crate::scratch::oath_command()
        .env("XDG_RUNTIME_DIR", running.dir.path())
        .arg("--data-dir")
        .arg(running.data())
        .args([
            "--daemon",
            "session",
            "new",
            "--objective",
            "through the daemon",
        ])
        .output()
        .expect("run the executable");
    assert!(
        through.status.success(),
        "the daemon path works: {}",
        String::from_utf8_lossy(&through.stderr)
    );
}

#[test]
fn from_start_replays_history_rather_than_starting_at_the_snapshot() {
    // `--from-start` says "attach from the beginning of the session's history".
    // Sending no cursor asks the server for no replay at all, which renders as
    // the snapshot and nothing before it; the beginning is a cursor of its own.
    // The two are one line apart in the client and look identical until a
    // session has history to miss.
    let running = Running::start();
    let session = succeed(
        running.client(&["session", "new", "--objective", "have a past"]),
        "session new",
    );
    let session = session.trim();
    succeed(
        running.client(&["session", "prompt", session, "say something"]),
        "session prompt",
    );

    // Without the flag, and with no position saved from a previous attach, a
    // client asks for no replay and is put where the session is now.
    let latest = attach(
        &running,
        &["session", "attach", session],
        "starting from this snapshot",
    );
    assert!(
        latest.contains("starting from this snapshot"),
        "a first attach starts at the snapshot: {latest}"
    );
    // Sound without waiting: `replay_available` is false here, so the server
    // sets the delivery position to the snapshot's own cursor and catch-up has
    // nothing after it to send. Nothing is in flight to arrive late.
    assert!(
        !latest.contains("answered through the daemon"),
        "and is not sent the turn that happened before it: {latest}"
    );

    // With it, the same client is sent everything, including the answer given
    // while nothing was attached.
    let attached = attach(
        &running,
        &["session", "attach", "--from-start", session],
        "answered through the daemon",
    );
    assert!(
        attached.contains("history replayed"),
        "the whole session was asked for: {attached}"
    );
    assert!(
        attached.contains("answered through the daemon"),
        "and the answer from before the client existed came back: {attached}"
    );
}

/// Run an interactive attach until `until` is drawn, then ask it to quit.
///
/// Closing stdin immediately would race the replay this is meant to observe:
/// the shell's select drains events before reading input only when a frame is
/// already queued, so `:quit` wins the gap between the attach response and the
/// first replayed frame. Waiting a fixed two seconds would paper over that with
/// a wall-clock guess, which does not allow and which asserts on a number the
/// test cannot control. This waits for the thing itself, with a deadline that
/// only bounds a hang.
fn attach(running: &Running, arguments: &[&str], until: &str) -> String {
    let mut command = crate::scratch::oath_command();
    command.arg("--data-dir").arg(running.data());
    command.arg("--socket").arg(running.socket());
    let mut child = command
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the executable");

    // Read the child's own output until it has drawn what this call is waiting
    // for. A separate thread, because the read must not block the write below.
    let mut stdout = child.stdout.take().expect("stdout");
    let (found_tx, found_rx) = std::sync::mpsc::channel();
    let needle = until.to_owned();
    let reader = std::thread::spawn(move || {
        let mut seen = String::new();
        let mut byte = [0u8; 1];
        let mut announced = false;
        while std::io::Read::read(&mut stdout, &mut byte).unwrap_or(0) == 1 {
            seen.push(char::from(byte[0]));
            if !announced && seen.contains(&needle) {
                announced = true;
                let _ = found_tx.send(());
            }
        }
        seen
    });

    found_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("the shell never drew {until:?}"));
    let mut stdin = child.stdin.take().expect("stdin");
    let _ = stdin.write_all(b":quit\n");
    drop(stdin);

    let drawn = reader.join().expect("the reader thread finished");
    let status = child.wait().expect("the shell finished");
    assert!(status.success(), "session attach failed:\n{drawn}");
    drawn
}

#[test]
fn a_client_command_with_no_daemon_says_so() {
    let dir = crate::scratch::tempdir().expect("temp dir");
    std::fs::create_dir_all(dir.path().join("data")).unwrap();
    let output = run(
        &dir.path().join("data"),
        Some(&dir.path().join("nothing-here")),
        &["daemon", "status"],
    );
    let said = succeed(output, "daemon status with no daemon");
    assert!(
        said.contains("not running"),
        "asking whether a daemon is running is answered, not crashed: {said}"
    );

    let attach = run(
        &dir.path().join("data"),
        Some(&dir.path().join("nothing-here")),
        &[
            "session",
            "attach",
            "session_01a00000-0000-7000-8000-000000000000",
        ],
    );
    assert!(!attach.status.success());
    let mut stderr = std::io::stderr();
    let _ = stderr.flush();
    // A command that needs a daemon and finds none starts one at the socket it
    // names, and says why that one stopped: here, with no model to serve.
    assert!(
        String::from_utf8_lossy(&attach.stderr).contains("the daemon started for this stopped"),
        "and a client that cannot reach one says why: {}",
        String::from_utf8_lossy(&attach.stderr)
    );
}
