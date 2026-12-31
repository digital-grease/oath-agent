//! Answering from the client and the line shell through the installed
//! executable at a pseudo-terminal, a daemon serving it: an approval answered
//! from the questions panel by its letter and from the input box by `:a`, the
//! turn going on; a `policy` answer sent only after its second yes, its rule
//! then listed; a prompt typed while the approval waits held and sent once the
//! turn ends; a turn cancelled from the client; `oath approval resolve` with no
//! answer printing each answer's reach and changing nothing; and every command
//! the line shell offers read as a command, never sent as a prompt. The screens
//! are held by `oath-tui`'s `TestBackend` tests; this runs the whole path, the
//! daemon's reach and its answer included.

use crate::client::{ALTERNATE, Lab, Terminal};

/// A turn that runs a program, which the person's policy asks before;
/// then the agent's answer, and an answer to the next prompt.
fn exec_script() -> String {
    let exec = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }]
    });
    let said = |text: &str| {
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
        })
    };
    serde_json::json!({ "turns": [exec, said("it is built"), said("the docs are next")] })
        .to_string()
}

/// The client's lab, its model the script above and the person's policy
/// asking before a process runs.
fn lab() -> Lab {
    let lab = Lab::new();
    std::fs::write(lab.path("m.json"), exec_script()).unwrap();
    std::fs::create_dir_all(lab.path("config/oath/policies")).unwrap();
    std::fs::write(
        lab.path("config/oath/policies/ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"process.exec\"\n",
    )
    .unwrap();
    lab
}

/// The client opened in the lab's folder at `columns` by `rows`, its first
/// prompt sent and its approval waiting, the questions panel folded to its
/// line until Ctrl-Q opens it.
fn waiting(lab: &Lab, columns: u16, rows: u16) -> Terminal {
    let mut terminal = Terminal::open(lab.command(&[], true), columns, rows);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);
    terminal.type_in(b"build it\r");
    terminal.wait_for(b"question waiting", 1);
    terminal
}

// The approval is answered from the panel by its letter, the turn going on; what
// is typed while it waits is said to the turn, marked until it has read it, and
// one kept for the next turn is answered once this one ends.
#[test]
fn an_approval_answered_from_the_panel_lets_the_turn_go_on_with_what_was_said_meanwhile() {
    let lab = lab();
    crate::client::printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut terminal = waiting(&lab, 120, 40);
    terminal.type_in(b"not the lock file\r");
    terminal.wait_for(b"your agent reads this", 1);
    terminal.type_in(b":next and then the docs\r");
    // Ctrl-Q moves to the panel; `o` answers once.
    terminal.type_in(b"\x11o");
    terminal.wait_for(b"built", 1);
    terminal.wait_for(b"next", 1);
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    assert!(printed.contains("› not the lock file"), "{printed}");
    assert!(!printed.contains("your agent reads this"), "{printed}");
    assert!(printed.contains("› and then the docs"), "{printed}");
}

// `:a p` from the input box asks once more in the panel and sends nothing; the
// second `p` makes the standing rule, the turn going on, and `oath policy
// rules` lists it.
#[test]
fn a_policy_answer_is_made_only_after_its_second_yes() {
    let lab = lab();
    let _daemon = lab.daemon();
    let mut terminal = waiting(&lab, 80, 24);
    terminal.type_in(b":a p\r");
    terminal.wait_for(b"keeps", 1);
    let listed = lab.command(&["policy", "rules"], false).output().unwrap();
    assert!(
        !String::from_utf8_lossy(&listed.stdout).contains("your answer to approval"),
        "no rule before the second yes"
    );
    terminal.type_in(b"p");
    terminal.wait_for(b"built", 1);
    terminal.type_in(b":quit\r");
    let (status, _) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    let listed = lab.command(&["policy", "rules"], false).output().unwrap();
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed
            .lines()
            .any(|line| line.contains("allow") && line.contains("your answer to approval")),
        "{listed}"
    );
}

// `:cancel` from the client cancels the turn waiting on its approval, as `oath
// session cancel` does, the turn's end drawn.
#[test]
fn a_turn_is_cancelled_from_the_client() {
    let lab = lab();
    crate::client::printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut terminal = waiting(&lab, 80, 24);
    terminal.type_in(b":cancel\r");
    // The turn's end: its context's fill reaches the status bar, the cells
    // of its bar, which nothing in the bar drew before, written together.
    terminal.wait_for("━━━━━".as_bytes(), 1);
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    terminal.given_back(&after, true);
    // The turn's end in words, read from the transcript printed as the client
    // left, whole: a screen's bytes hold only the cells that changed.
    let printed = terminal.printed_after();
    assert!(
        printed.contains("turn cancelled: it was cancelled before it finished"),
        "{printed}"
    );
}

// In the line shell an approval is shown with each answer's reach; `oath
// approval resolve` with no answer prints the same and changes nothing; `:a p`
// sends nothing without `yes`; `:a d` denies it. Every command the line shell
// offers, from the one table, is read as a command and none is sent as a
// prompt; one mistyped is refused, and one the line shell does not offer says
// why.
#[test]
fn the_line_shell_answers_by_colon_a_and_sends_no_command_as_a_prompt() {
    let lab = lab();
    let _daemon = lab.daemon();
    let mut terminal = Terminal::open(lab.command(&["--plain"], true), 100, 30);
    terminal.wait_for(b"first prompt starts one", 1);
    terminal.type_in(b"build it\r");
    terminal.wait_for(b"policy    a standing rule for you", 1);
    let text = terminal.text();
    let at = text.find("oath approval resolve approval_").unwrap() + "oath approval resolve ".len();
    let approval = &text[at..at + "approval_".len() + 36];
    let shown = lab
        .command(&["approval", "resolve", approval], false)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&shown.stdout);
    assert!(shown.status.success(), "{said}");
    for answer in ["d  deny", "o  once", "t  task", "s  session", "p  policy"] {
        assert!(said.contains(answer), "{answer}: {said}");
    }
    assert!(said.contains("until this session ends"), "{said}");
    assert!(
        said.contains(&format!(
            "answer with `oath approval resolve {approval} <deny|once|task|session|policy>`"
        )),
        "{said}"
    );
    terminal.type_in(b":a p\r");
    terminal.wait_for(b"nothing sent yet", 1);
    terminal.type_in(b":a d\r");
    terminal.wait_for(b"refused", 1);
    // Every command the line shell offers but those that leave, answer,
    // pause, resume, cancel or invoke a prompt.
    for command in oath_protocol::CLIENT_COMMANDS.iter().filter(|c| {
        c.line_shell.yes()
            && !matches!(
                c.name,
                ":quit" | ":new" | ":a" | ":pause" | ":resume" | ":cancel"
            )
            && !c.name.starts_with('/')
    }) {
        terminal.type_in(format!("{}\r", command.example).as_bytes());
    }
    terminal.type_in(b":stauts\r");
    terminal.wait_for(b"no command :stauts", 1);
    terminal.type_in(b":edit\r");
    terminal.wait_for(b"is not offered here", 1);
    terminal.type_in(b":sessions now\r");
    terminal.wait_for(b"write `:sessions`", 1);
    terminal.type_in(b":quit\r");
    let (status, _) = terminal.wait();
    let text = terminal.text();
    assert!(status.success(), "{text}");
    assert!(text.contains(":status  the session's state"), "{text}");
    assert!(
        !text.contains("> :") && !text.contains("> /"),
        "a command was sent as a prompt:\n{text}"
    );
    assert!(!text.contains("nothing was sent)\r\n(write"), "{text}");
}

// `:new` leaves the session, going on, for a new one in the folder that the
// next prompt starts; `:pause` pauses it, `:status` says so, and `:resume`
// resumes it, each through the protocol's methods.
#[test]
fn new_leaves_for_a_new_session_and_pause_and_status_act_on_the_turn() {
    let lab = Lab::new();
    let _daemon = lab.daemon();
    let mut terminal = Terminal::open(lab.command(&["--plain"], true), 100, 30);
    terminal.wait_for(b"first prompt starts one", 1);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"the build is fixed", 1);
    terminal.type_in(b":new\r");
    terminal.wait_for(b"first prompt starts one", 2);
    terminal.type_in(b"and again\r");
    terminal.wait_for(b"answered again", 1);
    terminal.type_in(b":pause\r");
    terminal.wait_for(b"(pausing", 1);
    terminal.type_in(b":status\r");
    terminal.wait_for(b"PAUSED", 1);
    terminal.type_in(b":resume\r");
    // Asked again until the resume has reached the session.
    let deadline = std::time::Instant::now() + crate::client::PATIENCE;
    while crate::client::count(&terminal.seen(), b"ACTIVE") == 0 {
        assert!(std::time::Instant::now() < deadline, "{}", terminal.text());
        terminal.type_in(b":status\r");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    terminal.type_in(b":quit\r");
    let (status, _) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    let listed = lab.command(&["session", "list"], false).output().unwrap();
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(
        listed
            .lines()
            .filter(|line| line.contains("ACTIVE"))
            .count(),
        2,
        "{listed}"
    );
}
