//! Standing answers listed and withdrawn through the installed executable:
//! `oath policy rules` lists each rule that speaks for the person with where it
//! came from, `oath policy withdraw` withdraws a standing answer by its short
//! id and refuses a file's rule, saying how it is withdrawn, and `oath grant
//! list` lists the live grants, each revoked by its short id.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A data directory, a folder a session works in, and the person's
/// configuration holding one policy file, which asks before a process runs.
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "ws", "run", "state", "config/oath/policies"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
        let exec = serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                        "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }]
        });
        std::fs::write(
            dir.path().join("exec.json"),
            serde_json::json!({ "turns": [exec] }).to_string(),
        )
        .unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        std::fs::canonicalize(self.dir.path()).unwrap().join(sub)
    }

    fn command(&self, daemon: bool, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .current_dir(self.path("ws"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null());
        if daemon {
            command.arg("--socket").arg(self.path("run/s"));
        }
        command.args(arguments);
        command
    }

    fn oath(&self, daemon: bool, arguments: &[&str]) -> Output {
        self.command(daemon, arguments).output().expect("run oath")
    }

    fn succeed(&self, daemon: bool, arguments: &[&str]) -> String {
        let output = self.oath(daemon, arguments);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{arguments:?} failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        stdout
    }

    fn daemon(&self, script: &Path) -> crate::scratch::Started {
        let ws = self.path("ws").display().to_string();
        let daemon = crate::scratch::Started::new(
            self.command(
                true,
                &[
                    "daemon",
                    "run",
                    "--workspace",
                    &ws,
                    "--model-script",
                    &script.display().to_string(),
                ],
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon"),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.path("run/s").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never bound its socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        daemon
    }
}

fn short(id: &str) -> &str {
    &id[id.len() - oath_core::ids::SHORT_ID_DIGITS..]
}

/// The listing's line whose short id is `id`'s.
fn line_of<'a>(listing: &'a str, id: &str) -> Option<&'a str> {
    listing.lines().find(|line| line.starts_with(short(id)))
}

// A person's `policy` answer is listed with the approval it answered and its
// session, the policy file's rule with its file; the file's rule is refused a
// withdrawal naming how it is withdrawn; the answer is withdrawn by its short
// id and listed again only with `--all`, as withdrawn; the session's grants are
// listed, the default set's among them, and one is revoked by its short id;
// through a daemon the listing is the same.
#[test]
fn a_standing_answer_is_listed_with_its_origin_and_withdrawn_by_its_short_id() {
    let lab = Lab::new();
    let ws = lab.path("ws").display().to_string();
    let script = lab.path("exec.json").display().to_string();
    let session = lab.succeed(
        false,
        &[
            "session",
            "new",
            "--objective",
            "run it",
            "--workspace",
            &ws,
        ],
    );
    let session = session.trim().to_owned();
    let waited = lab.succeed(
        false,
        &[
            "session",
            "prompt",
            &session,
            "run it",
            "--workspace",
            &ws,
            "--model-script",
            &script,
        ],
    );
    assert!(waited.contains("Waiting"), "{waited}");
    let shown = lab.succeed(false, &["session", "show", &session]);
    let approval = shown
        .lines()
        .find_map(|line| line.strip_prefix("approval  "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no question: {shown}"))
        .to_owned();
    let answered = lab.succeed(false, &["approval", "resolve", short(&approval), "policy"]);
    let rule = answered
        .trim()
        .strip_prefix("rule      ")
        .unwrap_or_else(|| panic!("{answered}"))
        .to_owned();

    let listed = lab.succeed(false, &["policy", "rules"]);
    let mine = line_of(&listed, &rule).unwrap_or_else(|| panic!("{listed}"));
    assert!(mine.contains("allow"), "{mine}");
    assert!(mine.contains("process.exec on folder "), "{mine}");
    assert!(
        mine.contains(&format!("your answer to approval {}", short(&approval)))
            && mine.contains(&format!("in session {}", short(&session))),
        "{mine}"
    );
    let from_file = listed
        .lines()
        .find(|line| line.contains("ask.toml"))
        .unwrap_or_else(|| panic!("the file's rule: {listed}"));
    assert!(
        from_file.contains("edit the file to withdraw it"),
        "{from_file}"
    );
    let file_rule = from_file.split_whitespace().next().unwrap();
    let refused = lab.oath(false, &["policy", "withdraw", file_rule]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(said.contains("editing the file"), "{said}");

    let grants = lab.succeed(false, &["grant", "list", "--session", short(&session)]);
    let default = grants
        .lines()
        .find(|line| line.contains("from the default set"))
        .unwrap_or_else(|| panic!("{grants}"));
    assert!(
        default.contains(&format!("in session {}", short(&session))),
        "{default}"
    );
    let grant = default.split_whitespace().next().unwrap().to_owned();

    // Through a daemon, the listing is the same answer.
    let daemon = lab.daemon(&lab.path("exec.json"));
    let through = lab.succeed(true, &["policy", "rules"]);
    assert_eq!(through, listed);
    drop(daemon);

    let withdrawn = lab.succeed(false, &["policy", "withdraw", short(&rule)]);
    assert!(
        withdrawn.starts_with(&format!("withdrawn {}", short(&rule))),
        "{withdrawn}"
    );
    let after = lab.succeed(false, &["policy", "rules"]);
    assert!(line_of(&after, &rule).is_none(), "{after}");
    let every = lab.succeed(false, &["policy", "rules", "--all"]);
    assert!(
        line_of(&every, &rule).is_some_and(|line| line.contains("withdrawn ")),
        "{every}"
    );
    let again = lab.oath(false, &["policy", "withdraw", short(&rule)]);
    assert!(
        !again.status.success(),
        "a withdrawn rule names no rule in force"
    );

    let revoked = lab.succeed(
        false,
        &["grant", "revoke", &grant, "--reason", "not needed"],
    );
    assert!(revoked.contains("revoked"), "{revoked}");
    let left = lab.succeed(false, &["grant", "list"]);
    assert!(
        !left.lines().any(|line| line.starts_with(grant.as_str())),
        "{left}"
    );
}
