//! What a question's call sends, through the installed executable: `oath
//! session show` prints it beneath the question, behind the gutter, every
//! character no person can see written as its escape, bounded with a line
//! saying how much more and `oath approval show <approval>`; and `oath approval
//! show` prints it whole, read from the store or from the daemon serving it.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

/// A data directory, a project, and the person's own rule asking before
/// any command runs.
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "repo", "run", "state", "config/oath/policies"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn command(&self, socket: Option<&Path>, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null());
        if let Some(socket) = socket {
            command.arg("--socket").arg(socket);
        }
        command.args(arguments);
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command(None, arguments).output().expect("run oath")
    }

    /// A daemon serving this data directory on a socket of its own.
    fn daemon(&self, script: &str) -> Daemon {
        let socket = self.path("run/s");
        let child = self
            .command(
                Some(&socket),
                &[
                    "daemon",
                    "run",
                    "--workspace",
                    &self.repo(),
                    "--model-script",
                    script,
                ],
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon");
        // Held before it is waited for, so a daemon that never binds is
        // ended with the failed assertion.
        let daemon = Daemon { child, socket };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !daemon.socket.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never bound its socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        daemon
    }

    fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }
}

struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

/// The command a script's model asks to run: sixty words, one holding an
/// ANSI escape, a C1 control, a bidirectional override and a tag
/// character, so its pretty-printed arguments are longer than a question
/// shows.
fn argv() -> Vec<String> {
    let mut argv: Vec<String> = (1..=60).map(|i| format!("word{i}")).collect();
    argv[0] = "printf".to_owned();
    argv[1] = "a\u{1B}[2J\u{9B}31m\u{202E}gnp.exe\u{E0041}\nb".to_owned();
    argv
}

// `oath session show` prints what a waiting question's call sends, behind the
// gutter, escaped and bounded with the command that prints it whole; `oath
// approval show` prints it all, from the store and from a daemon alike; one the
// host does not hold is refused.
#[test]
fn a_question_shows_what_its_call_sends_and_approval_show_prints_it_whole() {
    let lab = Lab::new();
    let script = lab.path("exec.json");
    let exec = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": argv() }).to_string() }]
    });
    std::fs::write(&script, serde_json::json!({ "turns": [exec] }).to_string()).unwrap();
    let script = script.display().to_string();
    let repo = lab.repo();
    let session = succeed(
        lab.oath(&[
            "session",
            "new",
            "--objective",
            "run it",
            "--workspace",
            &repo,
        ]),
        "session new",
    )
    .trim()
    .to_owned();
    let waited = succeed(
        lab.oath(&[
            "session",
            "prompt",
            &session,
            "run it",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ]),
        "session prompt",
    );
    assert!(waited.contains("Waiting"), "{waited}");

    let shown = succeed(lab.oath(&["session", "show", &session]), "session show");
    let approval = shown
        .lines()
        .find_map(|line| line.strip_prefix("approval  "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no question: {shown}"))
        .to_owned();
    let gutter: Vec<&str> = shown.lines().filter(|l| l.starts_with("  │ ")).collect();
    assert!(shown.contains("\n  sends:\n"), "{shown}");
    assert_eq!(gutter.len(), 40, "{shown}");
    assert!(
        shown.contains("a\\u001b[2J\\u{9B}31m\\u{202E}gnp.exe\\u{E0041}\\nb"),
        "{shown}"
    );
    assert!(
        !shown
            .chars()
            .any(|c| c != '\n' && oath_core::text::is_revealed(c)),
        "{shown:?}"
    );
    let marker = shown
        .lines()
        .find(|l| l.contains("more line(s)"))
        .unwrap_or_else(|| panic!("no marker: {shown}"));
    assert!(
        marker.contains(&format!("`oath approval show {approval}`")),
        "{marker}"
    );

    // Whole, from the store.
    let whole = succeed(lab.oath(&["approval", "show", &approval]), "approval show");
    assert!(
        whole.starts_with(&format!("approval  {approval} process.exec")),
        "{whole}"
    );
    assert!(whole.contains("word60"), "{whole}");
    assert!(!whole.contains("more line(s)"), "{whole}");
    assert!(
        whole.contains("a\\u001b[2J\\u{9B}31m\\u{202E}gnp.exe\\u{E0041}\\nb"),
        "{whole}"
    );
    assert!(
        !whole
            .chars()
            .any(|c| c != '\n' && oath_core::text::is_revealed(c)),
        "{whole:?}"
    );
    let unknown = lab.oath(&[
        "approval",
        "show",
        "approval_0192f4a0-0000-7000-8000-000000000000",
    ]);
    assert!(!unknown.status.success());

    // Whole, from the daemon serving the same store; and the snapshot's
    // question there says what its call sends too.
    let daemon = lab.daemon(&script);
    let served = succeed(
        lab.command(Some(&daemon.socket), &["approval", "show", &approval])
            .output()
            .unwrap(),
        "approval show through the daemon",
    );
    assert_eq!(served, whole);
    let snapshot = succeed(
        lab.command(Some(&daemon.socket), &["session", "show", &session])
            .output()
            .unwrap(),
        "session show through the daemon",
    );
    assert!(snapshot.contains("\n  sends:\n"), "{snapshot}");
    assert!(
        snapshot.contains(&format!("`oath approval show {approval}`")),
        "{snapshot}"
    );
}
