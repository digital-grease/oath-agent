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

    /// `arguments` of a daemon's client.
    fn asks(&self, arguments: &[&str]) -> String {
        let socket = self.at("run/s").display().to_string();
        self.succeed(&[&["--socket", &socket], arguments].concat())
    }

    /// Its program enabled, as its listing says it is configured.
    fn enable(&self) -> String {
        let listed = self.succeed(&["extension", "list"]);
        let id = line(&listed, "extension ").to_owned();
        let digest = listed
            .split_whitespace()
            .find(|word| word.starts_with("blake3:"))
            .expect("its digest")
            .trim_end_matches([',', ')', '('])
            .to_owned();
        self.succeed(&["extension", "enable", &id, "--digest", &digest]);
        listed
    }

    fn script(&self, name: &str, turns: &[Value]) -> String {
        let path = self.at(name);
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// Whether a worker's copy of the project holds `file`.
    fn has_written(&self, file: &str) -> bool {
        std::fs::read_dir(self.at("data/workspaces"))
            .into_iter()
            .flatten()
            .any(|view| view.unwrap().path().join(file).exists())
    }

    /// A daemon at work in `repo` by `script`, once it serves.
    fn serves(&self, repo: &str, script: &str) -> Started {
        let socket = self.at("run/s");
        let daemon = Started::new(
            self.command(&["--socket", &socket.display().to_string()])
                .args(["daemon", "run", "--workspace", repo])
                .args(["--model-script", script])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        self.until("the daemon never served", &|| {
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        daemon
    }

    fn until(&self, what: &str, done: &dyn Fn() -> bool) {
        let began = Instant::now();
        while !done() {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "{what}: {}",
                String::from_utf8_lossy(&self.oath(&["agents", "list"]).stdout)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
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

/// A browser of the person's, which goes where the page's vendor would send it.
const BROWSER: &str = r#"#!/usr/bin/python3
import sys, urllib.parse, urllib.request
page = urllib.parse.urlsplit(sys.argv[1])
assert page.netloc == "vendor.test", page
back = urllib.parse.parse_qs(page.query)["send_to"][0]
open(sys.argv[0] + ".shown", "wb").write(
    urllib.request.urlopen(back + "?code=open", timeout=20).read())
"#;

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

/// The approval `text` asks its person for.
fn an_approval(text: &str) -> &str {
    text.split_whitespace()
        .find(|word| word.starts_with("approval_"))
        .unwrap_or_else(|| panic!("a question: {text}"))
        .trim_end_matches(['`', ',', ':', '.'])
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
    // Doctor starts it and says how it stands.
    let doctor = lab.oath(&["doctor", "--environment", "--agents"]);
    let doctor = String::from_utf8_lossy(&doctor.stdout).into_owned();
    let stands = doctor
        .lines()
        .find(|line| line.contains("own") && line.contains("0.3"))
        .unwrap_or_else(|| panic!("{doctor}"));
    assert!(stands.contains("signed in"), "{stands}");
    let nobody = lab.oath(&["agents", "sign-in", "nobody"]);
    let nobody = String::from_utf8_lossy(&nobody.stderr).into_owned();
    assert!(nobody.contains("those that are: own"), "{nobody}");

    // Before enabling it, a person is told what that agrees to.
    let listed = lab.enable();
    for told in [
        "run by oath apart from the program where it asks oath to",
        "which could read it",
        "taken up again after a stop",
    ] {
        assert!(listed.contains(told), "{told:?} in:\n{listed}");
    }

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
    lab.succeed(&["approval", "resolve", an_approval(&asked), "session"]);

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
        // Far enough to have a conversation to take up: its first line is done.
        if listed.contains("is at work") && lab.has_written("note.txt") {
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
    assert!(out.contains("it ended the sign-in"), "{out}");
    let out = lab.succeed(&["agents", "sign-out", "own"]);
    assert!(out.contains("was not signed in"), "{out}");
}

// Set up by its questions, each answered as it is asked: what is not an answer is
// asked again, what is written is shown first, and it is enabled at the digest
// of the file shown.
#[test]
fn a_program_is_set_up_by_its_questions_and_enabled() {
    let lab = Lab::new();
    std::fs::remove_file(lab.at("config/oath/integrations/own.toml")).unwrap();
    let asked = |answers: &str, more: &[&str]| {
        let mut child = lab
            .command(&[&["agents", "add"], more].concat())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answers.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr),
        )
    };
    let program = lab.at("bin/own").display().to_string();
    let answers = [
        "2",                       // another that speaks the protocol
        "/nowhere/own acp",        // not there: asked again
        &format!("{program} acp"), // its command
        "",                        // the folder its file is in
        "y",                       // it signs its person in itself
        "Not A Name",              // asked again
        "helper",                  // its name
        "y",                       // commands
        "own.test",                // a host with no port: asked again
        "own.test:443",            // what it reaches
        "2",                       // a setting of the list
        "",                        // left as it is
        "3",                       // max_running
        "20",                      // too many: asked again
        "3",
        "",  // go on
        "y", // write it
        "n", // sign in later
        "y", // enable it
    ]
    .join("\n")
        + "\n";
    let (done, said) = asked(&answers, &[]);
    assert!(done, "{said}");
    for told in [
        "/nowhere/own is not there",
        "a name is lowercase letters",
        "max_running is now: 3",
        "oath agents sign-in helper",
        "helper is enabled",
    ] {
        assert!(said.contains(told), "{told:?} in:\n{said}");
    }
    let file = std::fs::read_to_string(lab.at("config/oath/integrations/helper.toml")).unwrap();
    let read: toml::Table = toml::from_str(&file).unwrap();
    assert_eq!(read["max_running"].as_integer(), Some(3), "{file}");
    assert_eq!(read["commands"].as_bool(), Some(true));
    assert!(read["sign_in"].as_table().unwrap().is_empty());
    assert_eq!(
        read["directory"].as_str(),
        Some(lab.at("bin").display().to_string().as_str())
    );
    let listed = lab.succeed(&["extension", "list"]);
    assert!(
        listed.contains("ENABLED") || listed.contains("Enabled"),
        "{listed}"
    );

    // The same by flags, asking nothing; one of the name there is not replaced
    // unasked, and a setting it does not have is refused by name.
    let command = format!("{program} acp");
    let flags = |name: &'static str, set: &'static str| {
        [
            "acp",
            "--name",
            name,
            "--command",
            &command,
            "--commands",
            "no",
            "--set",
            set,
            "--yes",
        ]
        .map(str::to_owned)
    };
    for (name, set, told) in [
        ("helper", "keep_days=7", "is not replaced"),
        ("other", "plan_share=5", "names no setting `plan_share`"),
        ("other", "keep_days=0", "--set keep_days"),
    ] {
        let given = flags(name, set);
        let given: Vec<&str> = given.iter().map(String::as_str).collect();
        let (done, said) = asked("", &given);
        assert!(!done && said.contains(told), "{told:?} in:\n{said}");
    }
    assert!(!lab.at("config/oath/integrations/other.toml").exists());
    let given = flags("other", "keep_days=7");
    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    let (done, said) = asked("", &given);
    assert!(done && said.contains("other is enabled"), "{said}");
}

// A program that signs its person in by a page: it is opened in their browser at
// their word, and what the browser is sent back to reaches the program in its
// sandbox, by the installed binary alone. Told no, it opens nothing.
#[test]
fn a_program_signs_its_person_in_by_a_page_in_their_browser() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    std::fs::create_dir(lab.at("theirs")).unwrap();
    std::fs::write(lab.at("theirs/xdg-open"), BROWSER).unwrap();
    std::fs::set_permissions(
        lab.at("theirs/xdg-open"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let path = format!(
        "{}:{}",
        lab.at("theirs").display(),
        std::env::var("PATH").unwrap()
    );
    let signs_in = |answer: &str| {
        let mut child = lab
            .command(&[
                "agents", "sign-in", "own", "--store", "file", "--method", "web",
            ])
            .env("PATH", &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut theirs = child.stdin.take().unwrap();
        theirs.write_all(answer.as_bytes()).unwrap();
        // Held open, as a terminal is.
        let ended = child.wait_with_output().unwrap();
        drop(theirs);
        ended
    };
    let refused = signs_in("n\n");
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(!refused.status.success(), "{said}");
    assert!(said.contains("the page did not sign you in"), "{said}");
    assert!(!lab.at("theirs/xdg-open.shown").exists());

    let signed = signs_in("y\n");
    let said = String::from_utf8_lossy(&signed.stdout).into_owned();
    assert!(
        signed.status.success() && said.contains("Signed in to own (0.3)."),
        "{said}\n{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    assert!(said.contains("asks for a page at vendor.test"), "{said}");
    assert_eq!(
        std::fs::read_to_string(lab.at("theirs/xdg-open.shown")).unwrap(),
        "You may close this."
    );
    // It ends its own sign-in when it is signed out of.
    let out = lab.succeed(&["agents", "sign-out", "own"]);
    assert!(out.contains("it ended the sign-in"), "{out}");
}

// Their browser is on another computer: they open the page there, and copy here
// the address it ended at, which does not open there.
#[test]
fn an_address_a_page_ended_at_elsewhere_is_passed_on_to_the_program() {
    use std::io::{BufRead as _, BufReader, Read as _};
    let lab = Lab::new();
    let mut child = lab
        .command(&[
            "agents",
            "sign-in",
            "own",
            "--store",
            "file",
            "--method",
            "asked",
            "--no-browser",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut shown = BufReader::new(child.stdout.take().unwrap());
    let page = loop {
        let mut line = String::new();
        assert!(shown.read_line(&mut line).unwrap() > 0, "no page was shown");
        if let Some(page) = line.trim().strip_prefix("https://vendor.test/in?send_to=") {
            break page.to_owned();
        }
    };
    let port = page
        .trim_start_matches("http%3A%2F%2Flocalhost%3A")
        .trim_end_matches("%2Fback");
    let mut theirs = child.stdin.take().unwrap();
    // What is no address of the page's is nothing to the program.
    writeln!(theirs, "open").unwrap();
    writeln!(theirs, "http://localhost:{port}/back?code=open").unwrap();
    let mut rest = String::new();
    shown.read_to_string(&mut rest).unwrap();
    let ended = child.wait_with_output().unwrap();
    drop(theirs);
    assert!(
        ended.status.success() && rest.contains("Signed in to own (0.3)."),
        "{rest}\n{}",
        String::from_utf8_lossy(&ended.stderr)
    );
    assert!(rest.contains("That address was passed on to it."), "{rest}");
}

// Through a daemon, from other terminals: what a program is doing is seen as it
// does it, it is spoken to as it works and hears it, and it is ended with what it
// changed kept.
#[test]
fn a_program_at_work_in_a_daemon_is_seen_spoken_to_and_ended() {
    let lab = Lab::new();
    assert!(lab.sign_in("open").status.success());
    lab.enable();
    let repo = lab.at("repo").display().to_string();
    let join = json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "agents.join",
                    "arguments": "{}" }]
    });
    let script = lab.script(
        "daemon.json",
        &[
            delegate("Write a note.\nDO write note.txt one\nDO wait"),
            join,
            answer("it was ended"),
        ],
    );
    let socket = lab.at("run/s");
    let _daemon = lab.serves(&repo, &script);
    let until = |what: &str, done: &dyn Fn() -> bool| lab.until(what, done);
    let session = lab
        .asks(&["session", "new", "--objective", "a note"])
        .trim()
        .to_owned();
    let asked = lab
        .command(&["--socket", &socket.display().to_string()])
        .args([
            "session",
            "prompt",
            &session,
            "have it written",
            "--no-wait",
        ])
        .output()
        .unwrap();
    let asked = String::from_utf8_lossy(&asked.stdout).into_owned();
    lab.asks(&["approval", "resolve", an_approval(&asked), "session"]);
    until(&format!("it never began in {session}"), &|| {
        lab.has_written("note.txt")
    });
    let listed = lab.asks(&["agents", "list"]);
    assert!(listed.contains("is at work"), "{listed}");
    let task = line(&listed, "program   ").to_owned();

    // Told while it works, it hears it in the conversation it is in.
    let told = lab.asks(&[
        "agents",
        "tell",
        &task,
        "And more.\nDO write more.txt two\nDO wait",
    ]);
    assert!(!told.contains("taken up again"), "{told}");
    until("it never heard it", &|| lab.has_written("more.txt"));
    let shown = lab.asks(&["agents", "show", &task]);
    assert!(shown.contains(&task), "{shown}");

    let ended = lab.asks(&["agents", "cancel", &task]);
    assert!(
        ended.contains("CANCELLED") && ended.contains("what it changed is kept"),
        "{ended}"
    );
    // The turn that waited for it hears so and goes on.
    until("its delegator never went on", &|| {
        lab.asks(&["events", "--session", &session, "--limit", "1000"])
            .contains("turn.completed")
    });
    let refused = lab.oath(&[
        "--socket",
        &socket.display().to_string(),
        "agents",
        "resume",
        &task,
    ]);
    let refused = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(refused.contains("has ended"), "{refused}");
}

// In an editor that shows sessions within one, an agent program is one: told of with the folder it works in, what it does
// shown in it, its person's words to it among that, and its own cancel ends it alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_program_is_a_session_within_its_givers_in_an_editor() {
    use crate::acp::{Editor, updates};
    let lab = Lab::new();
    assert!(lab.sign_in("open").status.success());
    lab.enable();
    let repo = lab.at("repo").display().to_string();
    let join = json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "agents.join",
                    "arguments": "{}" }]
    });
    let script = lab.script(
        "editor.json",
        &[
            delegate("Write a note.\nDO write note.txt one\nDO wait"),
            join,
            answer("it was ended"),
        ],
    );
    let _daemon = lab.serves(&repo, &script);
    let mut editor = Editor::start(&oath_protocol::transport::Endpoint::unix(lab.at("run/s")));
    editor
        .call(
            "initialize",
            json!({ "protocolVersion": 1,
                    "clientCapabilities": { "subagents": {}, "plan": {} } }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    let session = editor.open(&lab.at("repo")).await;
    let prompt =
        |text: &str| json!({ "sessionId": session, "prompt": [{ "type": "text", "text": text }] });
    let turn = editor
        .ask("session/prompt", prompt("have it written"))
        .await;
    let asked = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    assert_eq!(
        asked["params"]["sessionId"],
        session.as_str(),
        "whether there is to be one is its giver's: {asked}"
    );
    editor
        .send(json!({ "jsonrpc": "2.0", "id": asked["id"], "result": {
            "outcome": { "outcome": "selected", "optionId": "allow-session" } } }))
        .await;
    let announced = editor
        .until(|m| m["params"]["update"]["sessionUpdate"] == "subagent_update")
        .await;
    let update = &announced["params"]["update"];
    let program = update["sessionId"].as_str().unwrap().to_owned();
    assert!(program.starts_with("program_task_"), "{update}");
    assert_eq!(update["title"], "own: Write a note.");
    assert!(
        update["description"]
            .as_str()
            .unwrap()
            .starts_with("Write a note.\nDO"),
        "{update}"
    );
    let copy = update["cwd"].as_str().unwrap().to_owned();
    lab.until("it never wrote", &|| {
        Path::new(&copy).join("note.txt").exists()
    });
    // What it is told is shown in it as its person's words, whenever the command is answered.
    let tells = editor
        .ask(
            "session/prompt",
            prompt("/tell And more.\nDO write more.txt two\nDO wait"),
        )
        .await;
    let heard = editor
        .until(|m| {
            m["params"]["sessionId"] == program.as_str()
                && m["params"]["update"]["sessionUpdate"] == "user_message_chunk"
        })
        .await;
    assert!(heard.to_string().contains("more.txt"), "{heard}");
    let mut seen = Vec::new();
    let told = editor.answer(tells, &mut seen).await.unwrap();
    assert_eq!(told["stopReason"], "end_turn");
    lab.until("it never heard it", &|| {
        Path::new(&copy).join("more.txt").exists()
    });
    editor
        .send(json!({ "jsonrpc": "2.0", "method": "session/cancel",
                      "params": { "sessionId": program } }))
        .await;
    let ended = editor.answer(turn, &mut seen).await.unwrap();
    assert_eq!(ended["stopReason"], "end_turn", "its giver goes on");
    let state = updates(&seen, "subagent_update")
        .filter_map(|m| m["params"]["update"].get("state"))
        .last()
        .cloned();
    assert_eq!(
        state,
        Some(json!({ "state": "idle", "stopReason": "cancelled" }))
    );
    let its = |kind: &'static str| {
        updates(&seen, kind).any(|m| m["params"]["sessionId"] == program.as_str())
    };
    assert!(its("tool_call") || its("agent_message_chunk"), "{seen:?}");
    for call in updates(&seen, "tool_call").filter(|m| m["params"]["sessionId"] == session.as_str())
    {
        let name = call["params"]["update"]["name"].as_str();
        assert!(
            name.is_none_or(|name| name.starts_with("agents.")),
            "what the program does is its own: {call}"
        );
    }
    editor.close().await;
}
