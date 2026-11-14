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

// A call is one line saying what it does, `running` until it ends and then
// what it came to, with how many lines it returned; its end is said in it,
// never on a line of its own. Enter on it selected opens it to show all it
// returned, and Space folds it again.
#[test]
fn a_tool_call_is_one_line_saying_what_it_does_and_what_it_came_to_until_opened() {
    let mut state = client((100, 24), 0);
    ran(&mut state, "op-1", &["cargo", "test"]);
    assert!(
        row_of(&state, "  ▸ ran cargo test: running").is_some(),
        "{:?}",
        screen(&state)
    );
    came_to(&mut state, "op-1", FAILED_BUILD);
    let lines = screen(&state);
    assert!(
        lines.iter().any(|line| line
            == "  ▸ ran cargo test: cargo exited 101; 0 bytes stdout, 64 bytes stderr (3 lines)"),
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
            .any(|line| line.starts_with("  ▾ ran cargo test: cargo exited 101")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "      error[E0308]: mismatched types"),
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
        lines.iter().any(|line| line == "      Compiling a"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "      error[E0308]: mismatched types"),
        "{lines:?}"
    );
    ran(&mut state, "op-3", &["ls"]);
    came_to(&mut state, "op-3", "ls succeeded\nCargo.toml");
    assert!(
        screen(&state).iter().any(|line| line == "      Cargo.toml"),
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

// A click on a call's line, its arrow among it, opens it, and another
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
    let at = row_of(&state, "  ▸ ran cargo test").unwrap();
    click(&mut state, at);
    assert_eq!(row_of(&state, "  ▾ ran cargo test"), Some(at));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("mismatched"))
    );
    click(&mut state, at);
    assert_eq!(row_of(&state, "  ▸ ran cargo test"), Some(at));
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
    let at = row_of(&state, "  ▸ ran seq 200").unwrap();
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Enter);
    assert_eq!(row_of(&state, "  ▾ ran seq 200"), Some(at));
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
            .any(|line| line == "      error[E0308]: mismatched types"),
        "{:?}",
        screen(&state)
    );
}

// A call that failed says so with why, as the line shell does; a copy
// takes what the call does and all it came to, without its arrow; and an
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
        row_of(&state, "  ▸ ran rm -rf build: failed: denied: process.exec").is_some(),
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
        row_of(&state, "  ok: it went fine").is_some(),
        "{:?}",
        screen(&state)
    );
}
