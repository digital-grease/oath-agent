//! A tool call as one block, folded to a line until it is opened (a first real
//! task's tool output scrolled past too fast to read).

use crossterm::event::{Event, KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use oath_protocol::event_name::PublicEvent;

use super::state::{Effect, Input, Kind};
use super::tests_input::{client, ctrl, key, said, screen, typed};

/// What `cargo test` came to: three lines, the first its status.
const FAILED_BUILD: &str = "cargo exited 101; 0 bytes stdout, 64 bytes stderr\n\
                            error[E0308]: mismatched types\n  --> src/lib.rs:2:5";

fn ran(state: &mut super::state::ClientState, operation: &str, argv: &[&str]) {
    let arguments = serde_json::json!({ "argv": argv });
    said(
        state,
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "operation_id": operation, "tool_name": "exec",
                            "arguments": { "text": arguments.to_string() } }),
    );
}

fn came_to(state: &mut super::state::ClientState, operation: &str, observation: &str) {
    said(
        state,
        PublicEvent::OperationCompleted,
        serde_json::json!({ "operation_id": operation,
                            "observation": { "text": observation } }),
    );
}

fn calls(state: &super::state::ClientState) -> usize {
    state
        .messages
        .iter()
        .filter(|message| message.kind == Kind::Tool)
        .count()
}

/// The screen's row whose text begins with `start`.
fn row_of(state: &super::state::ClientState, start: &str) -> Option<usize> {
    screen(state)
        .iter()
        .position(|line| line.starts_with(start))
}

// A call is one line saying what it does, behind the theme's mark of a
// call still running until it ends and then of how it ended, with what it
// came to in a few words after a dot; its end is said in it, never on a line of
// its own. Enter on it selected opens it to show all it returned, and Space
// folds it again.
#[test]
fn a_tool_call_is_one_line_saying_what_it_does_and_what_it_came_to_until_opened() {
    let mut state = client((100, 24), 0);
    state.update(Input::Shown(super::state::Shown::Line(
        "a note before the call".to_owned(),
    )));
    ran(&mut state, "op-1", &["cargo", "test"]);
    assert!(
        row_of(&state, "   … ran cargo test").is_some(),
        "{:?}",
        screen(&state)
    );
    came_to(&mut state, "op-1", FAILED_BUILD);
    let lines = screen(&state);
    assert!(
        lines
            .iter()
            .any(|line| line == "   ✗ ran cargo test · exit 101 · 2 lines"),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("mismatched")),
        "folded: {lines:?}"
    );
    assert_eq!(calls(&state), 1, "one block for the call and its end");

    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    let lines = screen(&state);
    assert!(
        lines
            .iter()
            .any(|line| line == "   ✗ ran cargo test · exit 101 · 2 lines"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "       error[E0308]: mismatched types"),
        "{lines:?}"
    );
    key(&mut state, KeyCode::Char(' '));
    assert!(
        !screen(&state)
            .iter()
            .any(|line| line.contains("mismatched")),
        "folded again"
    );
    // Enter on a message that is no call says what it opens.
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Enter);
    assert!(
        state
            .notice
            .as_ref()
            .is_some_and(|(notice, _)| notice.contains("select a tool call")),
        "{:?}",
        state.notice
    );
}

// Ctrl-O opens every call, wherever the focus is, and the calls after it
// arrive open; again, it folds every one, and those after it arrive folded.
#[test]
fn ctrl_o_opens_every_call_or_folds_every_one_and_those_after_it_arrive_so() {
    let mut state = client((100, 30), 0);
    ran(&mut state, "op-1", &["cargo", "build"]);
    came_to(&mut state, "op-1", "cargo succeeded\nCompiling a\nFinished");
    ran(&mut state, "op-2", &["cargo", "test"]);
    came_to(&mut state, "op-2", FAILED_BUILD);
    ctrl(&mut state, 'o');
    let lines = screen(&state);
    assert!(
        lines.iter().any(|line| line == "       Compiling a"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "       error[E0308]: mismatched types"),
        "{lines:?}"
    );
    ran(&mut state, "op-3", &["ls"]);
    came_to(&mut state, "op-3", "ls succeeded\nCargo.toml");
    assert!(
        screen(&state)
            .iter()
            .any(|line| line == "       Cargo.toml"),
        "arrives open"
    );
    ctrl(&mut state, 'o');
    let lines = screen(&state);
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("Compiling") || line.contains("Cargo.toml")),
        "{lines:?}"
    );
    ran(&mut state, "op-4", &["pwd"]);
    came_to(&mut state, "op-4", "pwd succeeded\n/srv/elsewhere");
    assert!(
        !screen(&state)
            .iter()
            .any(|line| line.contains("/srv/elsewhere")),
        "arrives folded"
    );
}

// A click on a call's line, its mark among it, opens it, and another
// folds it; its line stays where it was clicked.
#[test]
fn a_click_on_a_calls_line_opens_it_and_another_folds_it() {
    let mut state = client((100, 24), 0);
    ran(&mut state, "op-1", &["cargo", "test"]);
    came_to(&mut state, "op-1", FAILED_BUILD);
    let click = |state: &mut super::state::ClientState, row: usize| {
        state.update(Input::Terminal(Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 2,
            row: u16::try_from(row).unwrap(),
            modifiers: KeyModifiers::NONE,
        })))
    };
    let at = row_of(&state, "   ✗ ran cargo test").unwrap();
    click(&mut state, at);
    assert_eq!(row_of(&state, "   ✗ ran cargo test"), Some(at));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("mismatched"))
    );
    click(&mut state, at);
    assert_eq!(row_of(&state, "   ✗ ran cargo test"), Some(at));
    assert!(
        !screen(&state)
            .iter()
            .any(|line| line.contains("mismatched"))
    );
}

// Opening a call keeps its line where it stood, whatever it returned
// beneath it: the view no longer follows the transcript's end, and what
// arrives after is counted below.
#[test]
fn opening_a_long_call_keeps_its_line_where_it_stood() {
    let mut state = client((100, 24), 0);
    let long: String = (0..200).map(|n| format!("line {n}\n")).collect();
    ran(&mut state, "op-1", &["seq", "200"]);
    came_to(&mut state, "op-1", &format!("seq succeeded\n{long}"));
    let at = row_of(&state, "   ✓ ran seq 200").unwrap();
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Enter);
    assert_eq!(row_of(&state, "   ✓ ran seq 200"), Some(at));
    assert!(row_of(&state, "       line 0").is_some(), "opened");
    assert!(state.offset > 0, "the view stands above the end");
}

// A search finds what a folded call returned, and opens it to show the
// match.
#[test]
fn a_search_finds_what_a_folded_call_holds_and_opens_it_to_show_the_match() {
    let mut state = client((100, 24), 0);
    ran(&mut state, "op-1", &["cargo", "test"]);
    came_to(&mut state, "op-1", FAILED_BUILD);
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "mismatched");
    key(&mut state, KeyCode::Enter);
    assert!(
        screen(&state)
            .iter()
            .any(|line| line == "       error[E0308]: mismatched types"),
        "{:?}",
        screen(&state)
    );
}

// A call that failed says so with why, as the line shell does; a copy
// takes what the call does and all it came to, without its mark; and an
// end whose call this client never showed reads as the line shell's.
#[test]
fn a_failed_call_says_so_a_copy_takes_the_whole_and_an_unshown_calls_end_reads_as_before() {
    let mut state = client((100, 24), 0);
    ran(&mut state, "op-1", &["rm", "-rf", "build"]);
    said(
        &mut state,
        PublicEvent::OperationFailed,
        serde_json::json!({ "operation_id": "op-1", "status": "FAILED",
                            "error": "denied: process.exec" }),
    );
    assert!(
        row_of(
            &state,
            "   ✗ ran rm -rf build · failed: denied: process.exec"
        )
        .is_some(),
        "{:?}",
        screen(&state)
    );
    assert!(
        state
            .messages
            .iter()
            .filter_map(|message| message.fold.as_ref())
            .all(super::state::Fold::failed)
    );

    ran(&mut state, "op-2", &["cargo", "test"]);
    came_to(&mut state, "op-2", FAILED_BUILD);
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Char('y')),
        vec![Effect::Copy(format!("ran cargo test:\n{FAILED_BUILD}"))]
    );

    came_to(&mut state, "op-unseen", "it went fine");
    assert!(
        row_of(&state, "   ok: it went fine").is_some(),
        "{:?}",
        screen(&state)
    );
}

// A call's line names what it acted on after the verb and the word that joins
// them, drawn apart from the rest: a search's query, never the folder it
// searched when that is the folder itself.
#[test]
fn a_calls_line_names_what_it_acted_on_apart_from_its_verb() {
    let mut state = client((100, 24), 0);
    let arguments = serde_json::json!({ "query": "def add", "root": "." });
    said(
        &mut state,
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "operation_id": "op-1", "tool_name": "inspect.search",
                            "arguments": { "text": arguments.to_string() } }),
    );
    came_to(
        &mut state,
        "op-1",
        "1 hit(s) across 2 file(s)\nsrc/calc.py:1: def add(a, b):",
    );
    let at = row_of(
        &state,
        "   ✓ searched for \"def add\" · 1 hit across 2 files · 2 lines",
    )
    .unwrap_or_else(|| panic!("{:?}", screen(&state)));
    let message = state
        .messages
        .iter()
        .find(|message| message.kind == Kind::Tool)
        .unwrap();
    let target = message.text.find('"').unwrap();
    let target = message.text[..target].chars().count();
    assert_eq!(
        message.element_at(0, target),
        Some(crate::theme::Element::ToolTarget)
    );
    assert_eq!(message.element_at(0, target - 2), None, "the verb's");
    assert_eq!(
        message.element_at(0, 2),
        Some(crate::theme::Element::ToolDone),
        "its mark"
    );
    let _ = at;
}

// A command that runs shows the last lines it printed beneath it, folded or not, in place of those before; its end takes them
// away and folds it to its line, what it came to being all of them.
#[test]
fn a_running_command_shows_the_last_it_printed_until_it_ends() {
    let mut state = client((100, 24), 0);
    ran(&mut state, "op-1", &["cargo", "test"]);
    let prints = |state: &mut super::state::ClientState, text: &str| {
        said(
            state,
            PublicEvent::OperationOutput,
            serde_json::json!({ "operation_id": "op-1", "text": text }),
        );
    };
    let shows = |state: &super::state::ClientState, line: &str| {
        screen(state)
            .iter()
            .any(|row| row.trim_end().ends_with(line))
    };
    prints(&mut state, "one\ntwo\nthree\nfour\nfive\nsix");
    assert!(shows(&state, "six") && shows(&state, "two"));
    assert!(
        !shows(&state, "one"),
        "the last of them alone: {:?}",
        screen(&state)
    );
    prints(&mut state, "seven");
    assert!(shows(&state, "seven") && !shows(&state, "six"));
    // One that this client never showed is nobody's here.
    said(
        &mut state,
        PublicEvent::OperationOutput,
        serde_json::json!({ "operation_id": "op-2", "text": "elsewhere" }),
    );
    assert!(!shows(&state, "elsewhere"));
    // One line as long as a screen takes as few rows as the rest.
    prints(&mut state, &"x".repeat(1_500));
    let rows = screen(&state)
        .iter()
        .filter(|row| row.contains("xxx"))
        .count();
    assert_eq!(rows, 5, "{:?}", screen(&state));
    came_to(&mut state, "op-1", FAILED_BUILD);
    assert!(!shows(&state, "seven"), "{:?}", screen(&state));
    assert_eq!(calls(&state), 1);
}
