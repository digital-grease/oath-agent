//! An agent program from the command line, as its person deals with it: signed
//! in to, enabled knowing what that agrees to, seen at work, spoken to where its
//! host stopped, and signed out of.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::scratch::Started;

const OWN: &str = include_str!("../../../crates/runtime/tests/fixtures/stand_in_own.py");

struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    /// A project, and the stand-in configured by its command as `own`.
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::scratch::tempdir().unwrap();
        let at = |path: &str| dir.path().join(path);
        for sub in [
            "repo/src",
            "config/oath/integrations",
            "run",
            "state",
            "bin",
        ] {
            std::fs::create_dir_all(at(sub)).unwrap();
        }
        std::fs::write(at("repo/src/lib.rs"), "pub fn add() {}\n").unwrap();
        std::fs::write(at("bin/own"), OWN).unwrap();
        std::fs::set_permissions(at("bin/own"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            at("config/oath/integrations/own.toml"),
            format!(
                "schema_version = 1\nprotocol = \"program\"\nprogram = \"acp\"\ncommands = true\n\
                 command = [\"{}\", \"acp\"]\ndirectory = \"{}\"\n\
                 conversations = \".own/sessions\"\n[sign_in]\n",
                at("bin/own").display(),
                at("bin").display(),
            ),
        )
        .unwrap();
        Self { dir }
    }

    fn at(&self, path: &str) -> std::path::PathBuf {
        self.dir.path().join(path)
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.at("data"))
            .env("XDG_CONFIG_HOME", self.at("config"))
            .env("XDG_RUNTIME_DIR", self.at("run"))
            .env("XDG_STATE_HOME", self.at("state"))
            .stdin(Stdio::null())
            .args(arguments);
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{arguments:?} failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        stdout
    }

    fn script(&self, name: &str, turns: &[Value]) -> String {
        let path = self.at(name);
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    fn sign_in(&self, word: &str) -> Output {
        let mut child = self
            .command(&["agents", "sign-in", "own", "--store", "file"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{word}\n").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

fn delegate(objective: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "agents.delegate_program",
                    "arguments": json!({"program": "own", "role": "implementer",
                                        "objective": objective}).to_string() }]
    })
}

fn answer(text: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

/// The line of `text` that begins with `prefix`, without it.
fn line<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no {prefix:?} in:\n{text}"))
        .trim()
}

fn is_empty(folder: &Path) -> bool {
    std::fs::read_dir(folder).map_or(true, |mut entries| entries.next().is_none())
}

#[test]
fn a_program_is_signed_in_to_enabled_seen_at_work_spoken_to_and_signed_out_of() {
    let lab = Lab::new();
    // Refused, it says why and what was wrong is not kept.
    let refused = lab.sign_in("shut");
    assert!(!refused.status.success());
    let refused = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(refused.contains("did not sign in"), "{refused}");
    let signed = lab.sign_in("open");
    let said = String::from_utf8_lossy(&signed.stdout).into_owned();
    assert!(
        signed.status.success() && said.contains("Signed in to own (0.3)."),
        "{said}\n{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let nobody = lab.oath(&["agents", "sign-in", "nobody"]);
    let nobody = String::from_utf8_lossy(&nobody.stderr).into_owned();
    assert!(nobody.contains("those that are: own"), "{nobody}");

    // Before enabling it, a person is told what that agrees to.
    let listed = lab.succeed(&["extension", "list"]);
    for told in [
        "run by oath apart from the program where it asks oath to",
        "which could read it",
        "taken up again after a stop",
    ] {
        assert!(listed.contains(told), "{told:?} in:\n{listed}");
    }
    let id = line(&listed, "extension ").to_owned();
    let digest = listed
        .split_whitespace()
        .find(|word| word.starts_with("blake3:"))
        .expect("its digest")
        .trim_end_matches([',', ')', '('])
        .to_owned();
    lab.succeed(&["extension", "enable", &id, "--digest", &digest]);

    let repo = lab.at("repo").display().to_string();
    let session = lab
        .succeed(&[
            "session",
            "new",
            "--objective",
            "a note",
            "--workspace",
            &repo,
        ])
        .trim()
        .to_owned();
    let script = lab.script(
        "first.json",
        &[
            delegate("Write a note.\nDO write note.txt one\nDO wait"),
            answer("given"),
        ],
    );
    // Asked of its person the first time it is given a task.
    let run = ["--workspace", &repo, "--model-script", &script];
    let asked = lab.succeed(
        &[
            &["session", "prompt", &session, "have it written"],
            &run[..],
        ]
        .concat(),
    );
    let approval = asked
        .split_whitespace()
        .find(|word| word.starts_with("approval_"))
        .unwrap_or_else(|| panic!("a question: {asked}"))
        .trim_end_matches(['`', ',', ':', '.'])
        .to_owned();
    lab.succeed(&["approval", "resolve", &approval, "session"]);

    // At work beside its delegator's turn, seen from another terminal; and its
    // host killed there.
    let script = lab.script("second.json", &[answer("given")]);
    let run = ["--workspace", &repo, "--model-script", &script];
    let host = Started::new(
        lab.command(&[&["session", "resume", &session], &run[..]].concat())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let began = Instant::now();
    let at_work = loop {
        let listed = lab.succeed(&["agents", "list"]);
        if listed.contains("own …") && listed.contains("is at work") {
            break listed;
        }
        assert!(began.elapsed() < Duration::from_secs(60), "{listed}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(at_work.contains("Write a note."), "{at_work}");
    let task = line(&at_work, "program   ").to_owned();
    let short = &task[task.len() - 8..];
    drop(host);

    // What it is told takes it up again where it was, here, until it is done.
    let told = lab.succeed(
        &[
            &[
                "agents",
                "tell",
                short,
                "DO heard",
                "\nDO report The note is written.",
            ],
            &["--workspace", &repo][..],
        ]
        .concat(),
    );
    assert!(told.contains("taken up again with it"), "{told}");
    assert!(told.contains("The note is written."), "{told}");
    let shown = lab.succeed(&["agents", "show", short]);
    assert!(shown.contains(&session) && shown.contains(&task), "{shown}");
    let status = lab.succeed(&["session", "show", &session]);
    assert!(status.contains(&task), "{status}");
    let resumed = lab.succeed(&[&["session", "resume", &session], &run[..]].concat());
    assert!(resumed.contains("given"), "{resumed}");
    assert!(
        !lab.succeed(&["agents", "list"]).contains(&task),
        "its result was read"
    );

    // Nothing of what its runs were started from outlives them.
    let left: Vec<_> = std::fs::read_dir(lab.at("run/oath/programs"))
        .into_iter()
        .flatten()
        .filter(|entry| !is_empty(&entry.as_ref().unwrap().path()))
        .collect();
    assert!(left.is_empty(), "{left:?}");

    let out = lab.succeed(&["agents", "sign-out", "own"]);
    assert!(out.contains("Signed out of own here."), "{out}");
    let out = lab.succeed(&["agents", "sign-out", "own"]);
    assert!(out.contains("was not signed in"), "{out}");
}
