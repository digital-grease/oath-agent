//! A change of their settings that an agent proposes, through the installed executable: shown and
//! answered in a shell as in a terminal, by a daemon that goes by it from then on, with no client's
//! yes applying what is its person's own to make, and nothing asked of nobody.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::client::Terminal;
use crate::daemon_log::{Lab, answer, until};
use crate::stub_providers::{Stub, Wire};

fn proposing(changes: serde_json::Value) -> serde_json::Value {
    let arguments =
        serde_json::json!({ "propose": { "changes": changes, "why": "you asked for it" } });
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "oath",
                                    "arguments": arguments.to_string() }] })
}

/// The same, of `propose` whole.
fn proposing_all(propose: serde_json::Value) -> serde_json::Value {
    let arguments = serde_json::json!({ "propose": propose });
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "oath",
                                    "arguments": arguments.to_string() }] })
}

/// A program of oath's a person is at, what it printed, and where it is typed to.
struct At {
    child: Child,
    typed: ChildStdin,
    printed: Arc<Mutex<String>>,
}

impl At {
    fn start(lab: &Lab, arguments: &[&str]) -> Self {
        let mut child = lab
            .command()
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (typed, out) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let printed = Arc::new(Mutex::new(String::new()));
        let kept = Arc::clone(&printed);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                kept.lock().unwrap().push_str(&format!("{line}\n"));
            }
        });
        Self {
            child,
            typed,
            printed,
        }
    }

    /// Type `line` and wait until `said` is printed after it: what was printed since.
    fn type_in(&mut self, line: &str, said: &str) -> String {
        let from = self.printed.lock().unwrap().len();
        writeln!(self.typed, "{line}").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let since = self.printed.lock().unwrap()[from..].to_owned();
            if since.contains(said) {
                return since;
            }
            assert!(
                Instant::now() < deadline,
                "`{line}` never said {said}, but:\n{since}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for At {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_change_is_shown_and_answered_in_a_shell_and_from_a_terminal() {
    let lab = Lab::new();
    let config = lab.path("config/oath/config.toml");
    let bell = serde_json::json!([{ "key": "notify.bell", "to": true }]);
    let more = serde_json::json!([{ "key": "notify.bell", "unset": true },
                                  { "key": "notify.command", "to": ["/bin/true"] }]);
    let script = lab.script("script.json", &[proposing(bell), answer("asked")]);
    lab.declare(&script);
    let _daemon = lab.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), None);
    let session = lab.session();
    let mut shell = At::start(&lab, &[&session]);

    // It is shown whole as it comes, and a yes there is to what stands there.
    let shown = shell.type_in("ring when you are done", "`:proposals yes 1` applies it");
    for line in [
        "Proposal 1, for every session from now on:",
        "  `notify.bell`: no -> yes",
        "Your agent's reason, in its words: \"you asked for it\"",
    ] {
        assert!(shown.lines().any(|one| one == line), "{line}\nin: {shown}");
    }
    assert!(!config.exists());
    // A scripted model starts over as a change is taken up: from here on, by this.
    lab.script("script.json", &[proposing(more), answer("asked again")]);
    shell.type_in(":proposals", "waits for your yes: `:proposals 1`");
    shell.type_in(
        ":proposals yes 1",
        "proposal 1 is applied: it holds from the next turn on",
    );
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .contains("bell = true")
    );
    assert!(lab.succeed(&["config", "show"]).contains("notify.bell"));
    assert!(
        !lab.succeed(&["status"]).contains("changed "),
        "nothing waits to be taken up"
    );

    // One with a part that names a program is by hand, whatever is said in a shell; and a terminal
    // with nobody at it applies nothing.
    let hand = shell.type_in("and run a program", "`:proposals no 2` lets it go");
    assert!(hand.contains("`oath proposal apply 2`"), "{hand}");
    assert!(!hand.contains("`:proposals yes 2`"), "{hand}");
    shell.type_in(":proposals yes 2", "yours to apply by hand");
    for asked in [&["status"][..], &["daemon", "status"]] {
        let said = lab.succeed(asked);
        assert!(
            said.contains("proposed  a change of your settings waits for you"),
            "{said}"
        );
    }
    let nobody = lab.oath(&["proposal", "apply", "2"]);
    assert!(!nobody.status.success());
    assert!(
        String::from_utf8_lossy(&nobody.stderr).contains("its input is no terminal"),
        "{nobody:?}"
    );
    assert!(
        lab.succeed(&["proposal"])
            .contains("yours to apply: `oath proposal apply 2`")
    );
    lab.succeed(&["proposal", "no", "2"]);
    until("the shell hears it", || {
        shell
            .printed
            .lock()
            .unwrap()
            .contains("proposal 2 is let go")
    });

    // Undone where it was said yes to, once what that puts back was shown.
    let undoing = shell.type_in(":proposals undo 1", "`:proposals yes 1` puts it back");
    assert!(
        undoing.contains("  `notify.bell`: true -> not set"),
        "{undoing}"
    );
    shell.type_in(":proposals yes 1", "proposal 1 is undone");
    assert!(!std::fs::read_to_string(&config).unwrap().contains("bell"));
    let all = lab.succeed(&["proposal", "list", "--all"]);
    assert!(
        all.contains("applied, and undone since") && all.contains("let go"),
        "{all}"
    );
    shell.type_in(":proposals maybe", "a number shows one");
}

// In an editor what its person types is the answer, and the editor is asked nothing: it may be set
// to allow whatever it is asked.
#[test]
fn a_change_is_answered_by_what_is_typed_in_an_editor_and_never_by_the_editor() {
    let lab = Lab::new();
    let config = lab.path("config/oath/config.toml");
    let theme = serde_json::json!([{ "key": "shell.theme", "to": "nord" }]);
    lab.declare(&lab.script("script.json", &[proposing(theme), answer("asked")]));
    let _daemon = lab.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), None);
    let mut editor = At::start(&lab, &["acp"]);
    let ask = |id: u32, method: &str, params: serde_json::Value| {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
    };
    editor.type_in(
        &ask(1, "initialize", serde_json::json!({ "protocolVersion": 1 })),
        "\"id\":1",
    );
    let folder = lab.path("ws").display().to_string();
    let opened = editor.type_in(
        &ask(
            2,
            "session/new",
            serde_json::json!({ "cwd": folder, "mcpServers": [] }),
        ),
        "\"id\":2",
    );
    let session = opened
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|line| line["id"] == 2)
        .and_then(|line| line["result"]["sessionId"].as_str().map(str::to_owned))
        .unwrap();
    let says = |id: u32, text: &str| {
        let words = serde_json::json!([{ "type": "text", "text": text }]);
        let params = serde_json::json!({ "sessionId": session, "prompt": words });
        ask(id, "session/prompt", params)
    };
    let told = editor.type_in(&says(3, "make it blue"), "\"stopReason\":\"end_turn\"");
    assert!(told.contains("`/proposals 1` shows it"), "{told}");
    // A yes to what nobody was shown here shows it.
    let shown = editor.type_in(&says(4, "/proposals yes 1"), "\"id\":4");
    assert!(shown.contains("`/proposals yes 1` applies it"), "{shown}");
    assert!(!config.exists());
    let done = editor.type_in(&says(5, "/proposals yes 1"), "\"id\":5");
    assert!(done.contains("proposal 1 is applied"), "{done}");
    assert!(std::fs::read_to_string(&config).unwrap().contains("nord"));
    let refused = editor.type_in(&says(6, "/proposals 1 2 3"), "\"id\":6");
    assert!(refused.contains("a number shows one"), "{refused}");
    let all = editor.printed.lock().unwrap().clone();
    assert!(!all.contains("session/request_permission"), "{all}");
}

// Where the editor shows its person a form, one that a yes applies is put to them by it, whole, once it
// is proposed: no editor answers one for them. One that is theirs to make by hand is only said.
#[test]
fn a_change_is_answered_by_a_form_in_an_editor_that_shows_one() {
    let lab = Lab::new();
    let config = lab.path("config/oath/config.toml");
    let theme = serde_json::json!([{ "key": "shell.theme", "to": "nord" }]);
    let runs = serde_json::json!([{ "key": "notify.command", "to": ["/bin/true"] }]);
    lab.declare(&lab.script("script.json", &[proposing(theme), answer("asked")]));
    let _daemon = lab.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), None);
    let mut editor = At::start(&lab, &["acp"]);
    let ask = |id: u32, method: &str, params: serde_json::Value| {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
    };
    let can = serde_json::json!({ "protocolVersion": 1,
                                  "clientCapabilities": { "elicitation": { "form": {} } } });
    editor.type_in(&ask(1, "initialize", can), "\"id\":1");
    let folder = lab.path("ws").display().to_string();
    let opens = serde_json::json!({ "cwd": folder, "mcpServers": [] });
    let opened = editor.type_in(&ask(2, "session/new", opens), "\"id\":2");
    let lines = |printed: &str| -> Vec<serde_json::Value> {
        printed
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    };
    let session = (lines(&opened).iter().find(|line| line["id"] == 2))
        .and_then(|line| line["result"]["sessionId"].as_str().map(str::to_owned))
        .unwrap();
    let says = |id: u32, text: &str| {
        let words = serde_json::json!([{ "type": "text", "text": text }]);
        let params = serde_json::json!({ "sessionId": session, "prompt": words });
        ask(id, "session/prompt", params)
    };
    let asked = editor.type_in(&says(3, "make it blue"), "elicitation/create");
    lab.script("script.json", &[proposing(runs), answer("asked again")]);
    let form = (lines(&asked).into_iter())
        .find(|line| line["method"] == "elicitation/create")
        .unwrap();
    let message = form["params"]["message"].as_str().unwrap();
    assert!(
        message.contains("  `shell.theme`: ") && message.contains("\"you asked for it\""),
        "{message}"
    );
    assert!(!config.exists());
    let result = serde_json::json!({ "action": "accept", "content": { "answer": "yes" } });
    let yes = serde_json::json!({ "jsonrpc": "2.0", "id": form["id"], "result": result });
    editor.type_in(&yes.to_string(), "proposal 1 is applied: it holds");
    assert!(std::fs::read_to_string(&config).unwrap().contains("nord"));

    let hand = editor.type_in(&says(4, "run a program"), "yours to make by hand");
    assert!(hand.contains("`/proposals 2` shows it"), "{hand}");
    assert!(!hand.contains("elicitation/create"), "{hand}");
    let waits = editor.type_in(&says(5, "/waiting"), "\"id\":5");
    assert!(waits.contains("`notify.command`"), "{waits}");
}

// A model server is set up by its person's own hand: the setting's name is typed, its key is asked for
// where nobody else reads and is kept where the binding says, and it is asked something at their word.
// The agent hears whether it answered; the key is in nothing that is printed, recorded or sent to a
// model.
#[test]
fn a_model_server_is_set_up_from_a_proposal_with_its_key_asked_apart() {
    const KEY: &str = "sk-made-up-for-this-test";
    let stub = Stub::start(
        Wire::ChatCompletions,
        serde_json::json!([{ "id": "qwen3" }]),
        Some(KEY),
        None,
    );
    let lab = Lab::new();
    lab.no_keyring.set(true);
    let server = serde_json::json!({ "why": "you run one", "entries": [
        { "kind": "credential", "name": "mine", "with": {
            "deployment": "mine", "keyring": { "service": "oath", "account": "mine" } } },
        { "kind": "model", "name": "qwen", "with": {
            "family": "qwen", "version": "3", "context_limit": 32000, "output_limit": 4096,
            "tools": true } },
        { "kind": "deployment", "name": "mine", "with": {
            "model": "qwen", "provider": "openai_compatible", "provider_model": "qwen3",
            "endpoint": stub.endpoint(Wire::ChatCompletions), "credential": "mine",
            "workloads": ["TITLE_GENERATION"] } }
    ] });
    let heard = serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": "good" }] });
    lab.declare(&lab.script(
        "script.json",
        &[proposing_all(server), answer("asked"), heard],
    ));
    let _daemon = lab.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), None);
    let session = lab.session();
    lab.succeed(&["session", "prompt", &session, "use my server too"]);

    let mut command = lab.command();
    command.args(["proposal", "apply", "1"]);
    let mut terminal = Terminal::open(command, 120, 50);
    terminal.wait_for(b"type `", 1);
    let shown = terminal.text();
    for said in [
        "A new deployment, `mine`:",
        "A new way to sign in, `mine`:",
        "Not checked:",
    ] {
        assert!(shown.contains(said), "{said}\nin: {shown}");
    }
    let key = shown
        .split("type `")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    terminal.type_in(format!("{key}\r").as_bytes());
    terminal.wait_for(b"shown nowhere", 1);
    terminal.type_in(format!("{KEY}\r").as_bytes());
    terminal.wait_for(b"[Y/n]", 1);
    terminal.type_in(b"\r");
    terminal.wait_for(b"answers:", 1);
    let (status, _) = terminal.wait();
    assert!(status.success());
    let said = terminal.text();
    assert!(!said.contains(KEY), "{said}");
    assert!(
        stub.seen()
            .iter()
            .any(|one| one.headers.iter().any(|(_, v)| v.contains(KEY)))
    );
    lab.succeed(&["session", "prompt", &session, "does it work?"]);
    use oath_store::EventStore as _;
    let data = oath_store::paths::database_path(&lab.path("data"));
    let db = Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(data)).unwrap());
    let upcasters = Arc::new(oath_core::event::UpcasterRegistry::builtin());
    let events = oath_store::SqliteEventStore::new(db, upcasters)
        .read(&oath_store::EventQuery::for_session(
            session.parse().unwrap(),
        ))
        .unwrap();
    let answered = events.iter().any(|event| {
        matches!(&event.payload, oath_core::event::DomainEvent::SettingChecked(checked)
            if checked.answered && checked.deployment == "mine")
    });
    assert!(answered, "{events:?}");
    assert!(!format!("{events:?}").contains(KEY));
}
