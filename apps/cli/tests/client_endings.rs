//! A turn's end, the status bar, the bell and the terminal's title through
//! the installed executable at a pseudo-terminal, a daemon serving it: the
//! title's escapes seen, "waiting" while a question waits and "finished" after
//! the turn's end, the bell rung for each where `[notify] bell` asks and the
//! title given back on leaving; neither with `[shell] title = false` and no
//! bell; and the line shell showing a turn's end in its two lines and no raw
//! event name over a session's frames. The screens are held by `oath-tui`'s
//! `TestBackend` tests.

use std::io::Write as _;
use std::process::Stdio;

use crate::client::{ALTERNATE, Lab, Terminal, count};

/// The escape that sets the title, as the client writes it.
const TITLE: &[u8] = b"\x1b]2;oath \xe2\x80\xa6";
/// The terminal's own title kept, and given back.
const TITLE_PUSHED: &[u8] = b"\x1b[22;2t";
const TITLE_POPPED: &[u8] = b"\x1b[23;2t";

/// A turn that runs a program, then answers; and a second answer.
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
    serde_json::json!({ "turns": [exec, said("it is built"), said("again")] }).to_string()
}

/// The lab, its model the script above, `config` the person's
/// `config.toml`, and with `ask` the person's policy asking before a
/// process runs.
fn lab(config: &str, ask: bool) -> Lab {
    let lab = Lab::new();
    std::fs::write(lab.path("m.json"), exec_script()).unwrap();
    std::fs::write(lab.path("config/oath/config.toml"), config).unwrap();
    if ask {
        std::fs::create_dir_all(lab.path("config/oath/policies")).unwrap();
        std::fs::write(
            lab.path("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
    }
    lab
}

/// The bells rung: every BEL, less the one ending each title's escape.
fn bells(seen: &[u8]) -> usize {
    count(seen, b"\x07") - count(seen, b"\x1b]2;")
}

// The title says "waiting" while a question waits and "finished" after the
// turn's end until the next key, the bell rung for the question and for the
// turn's end, and the terminal's own title given back on leaving; the status
// bar says what the turn used.
#[test]
fn the_title_says_waiting_then_finished_and_the_bell_rings_for_each() {
    let lab = lab("schema_version = 1\n[notify]\nbell = true\n", true);
    let _daemon = lab.daemon();
    let mut terminal = Terminal::open(lab.command(&[], true), 120, 40);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(TITLE_PUSHED, 1);
    terminal.wait_for(b"first", 1);
    terminal.type_in(b"build it\r");
    terminal.wait_for(b"question waiting", 1);
    terminal.wait_for(b" waiting\x07", 1);
    let before = terminal.seen();
    assert!(count(&before, TITLE) > 0, "{}", terminal.text());
    assert!(
        bells(&before) >= 1,
        "the question rang: {}",
        terminal.text()
    );
    // Ctrl-Q moves to the panel; `o` answers once; the turn goes on.
    terminal.type_in(b"\x11o");
    terminal.wait_for(b"built", 1);
    terminal.wait_for(b" finished\x07", 1);
    terminal.wait_for(b"priced", 1);
    assert!(
        bells(&terminal.seen()) >= 2,
        "the turn's end rang: {}",
        terminal.text()
    );
    // The next key ends "finished".
    terminal.type_in(b":");
    terminal.wait_for(b" idle\x07", 1);
    terminal.type_in(b"quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    terminal.given_back(&after, true);
    assert!(
        count(&terminal.seen(), TITLE_POPPED) > 0,
        "the title given back"
    );

    // Opened again with its whole history replayed, the session's question
    // and turn's end ring nothing: only what happens live rings.
    let mut again = Terminal::open(lab.command(&["--from-start"], true), 120, 40);
    again.wait_for(ALTERNATE, 1);
    again.wait_for(b"built", 1);
    again.wait_for(b" idle\x07", 1);
    again.type_in(b":quit\r");
    let (status, _) = again.wait();
    assert!(status.success(), "{}", again.text());
    assert_eq!(bells(&again.seen()), 0, "a replay rang: {}", again.text());
}

// `[shell] title = false` leaves the title alone, and with no bell asked none
// rings.
#[test]
fn with_no_title_and_no_bell_neither_is_written() {
    let lab = lab("schema_version = 1\n[shell]\ntitle = false\n", false);
    let _daemon = lab.daemon();
    let mut terminal = Terminal::open(lab.command(&[], true), 80, 24);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);
    terminal.type_in(b"build it\r");
    terminal.wait_for(b"built", 1);
    terminal.type_in(b":quit\r");
    let (status, _) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    let seen = terminal.seen();
    assert_eq!(count(&seen, b"\x1b]2;"), 0, "no title: {}", terminal.text());
    assert_eq!(count(&seen, TITLE_PUSHED), 0);
    assert_eq!(count(&seen, b"\x07"), 0, "no bell");
}

// The line shell says a turn's end in its two lines, the outcome and what it
// used, "not priced" for a deployment with no price, never zero; and over the
// session's frames, a tool call among them, no raw dotted event name is shown.
#[test]
fn the_line_shell_says_a_turns_end_in_two_lines_and_no_raw_event_name() {
    // The bell asked for, but the output no terminal: none is written.
    let lab = lab("schema_version = 1\n[notify]\nbell = true\n", false);
    let _daemon = lab.daemon();
    let mut child = crate::scratch::Started::new(
        lab.command(&["--plain"], false)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .child()
        .stdin
        .take()
        .unwrap()
        .write_all(b"build it\n")
        .unwrap();
    let output = child.wait_with_output();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    let lines: Vec<&str> = stdout.lines().collect();
    let end = lines
        .iter()
        .position(|line| *line == "  turn completed")
        .unwrap_or_else(|| panic!("the turn's end: {stdout}"));
    let usage = lines.get(end + 1).copied().unwrap_or_default();
    assert!(
        usage.starts_with("  ") && usage.contains(" in, ") && usage.contains(" out, not priced"),
        "{stdout}"
    );
    assert!(!usage.contains("0.00"), "{stdout}");
    assert!(!stdout.contains('\u{7}'), "no bell into a pipe: {stdout:?}");
    for event in oath_protocol::event_name::PublicEvent::ALL {
        let name = event.as_str();
        assert!(
            !lines.iter().any(|line| line.contains(name)),
            "{name} shown raw: {stdout}"
        );
    }
}
