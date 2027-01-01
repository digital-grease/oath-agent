//! The client's screens, held as text lines in the tests and drawn into
//! Ratatui's `TestBackend`, and its state driven by recorded frames and keys
//! through its update function.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use oath_protocol::dto::SessionSnapshot;
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};

use super::layout::{FULL_LAYOUT, LEAST, TOO_SMALL};
use super::state::{ClientState, Effect, Focus, Input, Kind, Look, Shown};
use super::{EXIT_LINES, colour, exit_lines, wanted};

const SESSION: &str = "session_018f2c1e-0000-7000-8000-00004f2a1c9b";

fn session_id() -> oath_core::ids::SessionId {
    SESSION.parse().expect("a session's identity")
}

fn snapshot() -> SessionSnapshot {
    let now = oath_core::time::Timestamp::UNIX_EPOCH;
    SessionSnapshot {
        session: oath_protocol::dto::SessionSummary {
            title: None,
            session_id: session_id(),
            principal_id: oath_core::principal::LOCAL_USER,
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: now,
            updated_at: now,
            workspace: Some("/home/pat/project".to_owned()),
            objective: None,
            unreadable: None,
            held: None,
        },
        root_task: None,
        progress: None,
        active_tasks: Vec::new(),
        agents: Vec::new(),
        current_turn_id: None,
        turn_waits: None,
        turn_allocation: None,
        usage: oath_protocol::dto::UsageSummary::default(),
        pending_approvals: Vec::new(),
        pending_memory_questions: Vec::new(),
        unread_results: Vec::new(),
        program_tasks: Vec::new(),
        changesets: Vec::new(),
        route: None,
        route_pin: None,
        reasoning: None,
        unknown_operations: Vec::new(),
        processes: Vec::new(),
        pending_questions: Vec::new(),
        pending_sign_ins: Vec::new(),
        unaccepted_instructions: Vec::new(),
        untrusted_instructions: Vec::new(),
        editor_servers: Vec::new(),
        usage_before: None,
        context: None,
        held_back_tools: Vec::new(),
        continued_in: None,
        cursor: oath_protocol::cursor::EventCursor::BEGINNING,
        speed: None,
    }
}

fn frame(event: PublicEvent, data: serde_json::Value) -> EventFrame {
    EventFrame {
        protocol: 1,
        cursor: None,
        event,
        session_id: Some(session_id()),
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data,
    }
}

fn look(color: bool) -> Look {
    Look { color, mouse: true }
}

/// A client attached to the session, the snapshot's lines kept short.
fn attached(size: (u16, u16)) -> ClientState {
    let mut state = ClientState::new(size, look(true));
    state.update(Input::Shown(Shown::Line(
        "session …4f2a1c9b in /home/pat/project".to_owned(),
    )));
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned(), "task      none".to_owned()],
        snapshot: Box::new(snapshot()),
    }));
    state
}

fn said(state: &mut ClientState, event: PublicEvent, data: serde_json::Value) {
    state.update(Input::Shown(Shown::Frame(Box::new(frame(event, data)))));
}

fn note(state: &mut ClientState, text: &str) {
    state.update(Input::Shown(Shown::Line(text.to_owned())));
}

fn key(state: &mut ClientState, code: KeyCode) -> Vec<Effect> {
    key_with(state, code, KeyModifiers::NONE)
}

fn key_with(state: &mut ClientState, code: KeyCode, modifiers: KeyModifiers) -> Vec<Effect> {
    state.update(Input::Terminal(Event::Key(KeyEvent::new(code, modifiers))))
}

fn typed(state: &mut ClientState, text: &str) -> Vec<Effect> {
    let mut effects = Vec::new();
    for c in text.chars() {
        effects.extend(key(state, KeyCode::Char(c)));
    }
    effects
}

/// The screen `state` draws at its size, as lines of text.
fn screen(state: &ClientState) -> Vec<String> {
    let buffer = drawn(state);
    let area = buffer.area;
    (0..area.height)
        .map(|y| {
            (0..area.width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

fn drawn(state: &ClientState) -> ratatui::buffer::Buffer {
    let (columns, rows) = state.size;
    let mut terminal = Terminal::new(TestBackend::new(columns, rows)).expect("a test terminal");
    terminal
        .draw(|frame| super::draw::draw(frame, state))
        .expect("drawn");
    terminal.backend().buffer().clone()
}

/// The exchange every screen test draws.
fn exchange(state: &mut ClientState) {
    said(
        state,
        PublicEvent::UserMessageReceived,
        serde_json::json!({ "content": { "text": "fix the build" } }),
    );
    said(
        state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": "the build is fixed: a missing import in lib.rs" } }),
    );
}

// The full layout at 80 by 24, the transcript above the input box and the
// status bar, the panel an overlay only: a header naming the folder above the
// transcript, a column of margin either side of the transcript and the bar's
// words, a blank row between a prompt and its answer, the snapshot's listing of
// what the bar says left out, a quiet mark before a prompt and none before an
// answer, rounded borders, and the bar's parts apart by a dot, the folder the
// header's.
#[test]
fn the_screen_at_eighty_by_twenty_four_is_the_transcript_the_input_and_the_status_bar() {
    let mut state = attached((80, 24));
    exchange(&mut state);
    let mut expected = vec![
        " oath  /home/pat/project".to_owned(),
        " session …4f2a1c9b in /home/pat/project".to_owned(),
        String::new(),
        " › fix the build".to_owned(),
        String::new(),
        " the build is fixed: a missing import in lib.rs".to_owned(),
    ];
    expected.resize(20, String::new());
    expected.push(format!("╭ prompt {}╮", "─".repeat(70)));
    expected.push(format!("│{}│", " ".repeat(78)));
    expected.push(format!("╰{}╯", "─".repeat(78)));
    expected.push(" …4f2a1c9b · idle".to_owned());
    assert_eq!(screen(&state), expected);
}

// The questions panel is folded until the person opens it, so at 120 columns
// the transcript has every column but its margins; opened, the panel stands
// beside it, 40 columns wide (`tests_panel`).
#[test]
fn the_screen_at_one_hundred_and_twenty_by_forty_gives_the_transcript_every_column() {
    let mut state = attached((120, 40));
    exchange(&mut state);
    let lines = screen(&state);
    assert_eq!(lines.len(), 40);
    assert_eq!(lines[0], " oath  /home/pat/project");
    assert_eq!(lines[1], " session …4f2a1c9b in /home/pat/project");
    assert_eq!(lines[5], " the build is fixed: a missing import in lib.rs");
    assert_eq!(lines[35], "");
    assert_eq!(lines[36], format!("╭ prompt {}╮", "─".repeat(110)));
    assert_eq!(lines[39], " …4f2a1c9b · idle");
    assert_eq!(state.areas().transcript.width, 118);
    assert!(state.panel_area().is_none());
}

// At the least full size, 60 by 16, the full layout; one column or row less
// folds it, the input box one line and the status bar without the folder.
#[test]
fn the_layout_folds_below_its_least_full_size() {
    let mut state = attached(FULL_LAYOUT);
    exchange(&mut state);
    let lines = screen(&state);
    assert_eq!(lines[12], format!("╭ prompt {}╮", "─".repeat(50)));
    assert_eq!(lines[15], " …4f2a1c9b · idle");

    let mut folded = attached((FULL_LAYOUT.0 - 1, FULL_LAYOUT.1 - 1));
    exchange(&mut folded);
    let lines = screen(&folded);
    assert_eq!(lines.len(), 15);
    // No margin below the full layout: every column is the transcript's.
    assert_eq!(lines[2], "› fix the build");
    assert_eq!(lines[13], "›");
    assert_eq!(lines[14], "…4f2a1c9b · idle");
    // Either side short of the full layout folds it.
    for size in [(FULL_LAYOUT.0 - 1, 24), (80, FULL_LAYOUT.1 - 1)] {
        let areas = super::layout::areas(size);
        assert!(!areas.full && !areas.too_small, "{size:?}");
        assert_eq!(areas.input.height, 1, "{size:?}");
    }
    // And the panel stands beside the transcript only from 120 columns.
    assert!(super::layout::areas((119, 40)).panel.is_none());
    assert!(super::layout::areas((120, 40)).panel.is_some());
}

// Tab moves the focus between the input box, the transcript and the questions
// panel where it is shown; folded, as it is until the person opens it, it takes
// no focus at any width (`tests_panel` for the panel opened).
#[test]
fn the_focus_reaches_the_panel_only_where_it_stands() {
    for size in [(80, 24), (120, 40)] {
        let mut state = attached(size);
        key(&mut state, KeyCode::Tab);
        assert_eq!(state.focus, Focus::Transcript, "{size:?}");
        key(&mut state, KeyCode::Tab);
        assert_eq!(state.focus, Focus::Input, "{size:?}");
        key(&mut state, KeyCode::BackTab);
        assert_eq!(state.focus, Focus::Transcript, "{size:?}");
    }
}

// Below 40 by 10 the client says the terminal is too small and loses nothing:
// what arrives meanwhile is drawn at the next resize.
#[test]
fn below_the_least_size_the_client_says_so_and_loses_no_frame() {
    for size in [(LEAST.0 - 1, 24), (80, LEAST.1 - 1)] {
        assert_eq!(screen(&attached(size))[0], TOO_SMALL, "{size:?}");
    }
    assert_ne!(screen(&attached(LEAST))[0], TOO_SMALL);
    let mut state = attached((LEAST.0 - 1, LEAST.1 - 1));
    let lines = screen(&state);
    assert_eq!(lines[0], TOO_SMALL);
    assert!(lines[1..].iter().all(String::is_empty), "{lines:?}");
    exchange(&mut state);
    state.update(Input::Terminal(Event::Resize(80, 24)));
    let lines = screen(&state);
    assert_eq!(lines[3], " › fix the build");
    assert_eq!(lines[5], " the build is fixed: a missing import in lib.rs");
}

// A long transcript scrolls by page, row and wheel; what arrives while the view
// stands above the end is counted, not followed, and End goes back to
// following.
#[test]
fn a_long_transcript_scrolls_and_counts_what_arrives_below() {
    let mut state = attached((80, 24));
    for n in 0..100 {
        note(&mut state, &format!("line {n}"));
    }
    assert_eq!(screen(&state)[19], " line 99");
    key(&mut state, KeyCode::PageUp);
    let lines = screen(&state);
    // A page is the transcript's nineteen rows, below the header.
    assert_eq!(lines[19], " line 81");
    key_with(&mut state, KeyCode::Up, KeyModifiers::SHIFT);
    assert_eq!(screen(&state)[19], " line 80");
    state.update(Input::Terminal(Event::Mouse(MouseEvent {
        kind: MouseEventKind::ScrollUp,
        column: 10,
        row: 5,
        modifiers: KeyModifiers::NONE,
    })));
    assert_eq!(screen(&state)[19].trim_end(), " line 77");
    note(&mut state, "line 100");
    note(&mut state, "line 101");
    let lines = screen(&state);
    assert_eq!(state.new_below, 2);
    assert!(lines[19].starts_with(" line 77"), "{lines:?}");
    assert!(lines[19].ends_with(" 2 new below: End"), "{lines:?}");
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::End);
    let lines = screen(&state);
    assert_eq!(lines[19], " line 101");
    assert_eq!(state.new_below, 0);
    key(&mut state, KeyCode::Home);
    assert_eq!(screen(&state)[1], " session …4f2a1c9b in /home/pat/project");
}

// `/` searches the transcript as it is typed, ignoring case unless the search
// holds a capital; `n` and `N` walk the matches, each shown highlighted, and
// their count is in the status bar; Esc closes it.
#[test]
fn a_search_finds_ignoring_case_unless_it_holds_a_capital_and_walks_its_matches() {
    let mut state = attached((80, 24));
    for n in 0..60 {
        note(&mut state, &format!("entry {n}"));
    }
    note(&mut state, "The Build broke");
    note(&mut state, "the build passed");
    note(&mut state, "nothing here");
    key(&mut state, KeyCode::Tab);
    assert_eq!(state.focus, Focus::Transcript);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "build");
    let lines = screen(&state);
    assert_eq!(state.search.as_ref().unwrap().matches.len(), 2);
    assert!(lines[23].ends_with("/build  1 of 2"), "{}", lines[23]);
    key(&mut state, KeyCode::Enter);
    key(&mut state, KeyCode::Char('n'));
    assert!(screen(&state)[23].ends_with("2 of 2: n, N; Esc closes"));
    key(&mut state, KeyCode::Char('N'));
    assert!(screen(&state)[23].ends_with("1 of 2: n, N; Esc closes"));
    // The current match is drawn highlighted.
    let buffer = drawn(&state);
    let row = screen(&state)
        .iter()
        .position(|line| line == " The Build broke")
        .expect("the match is on screen");
    let cell = &buffer[(5, u16::try_from(row).unwrap())];
    assert_eq!(cell.bg, Color::Yellow);
    assert!(cell.modifier.contains(Modifier::BOLD));
    // A capital searches exactly.
    key(&mut state, KeyCode::Esc);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "Build");
    assert_eq!(state.search.as_ref().unwrap().matches.len(), 1);
    // Far back in the transcript, a match is scrolled to.
    key(&mut state, KeyCode::Esc);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "entry 3 ");
    assert!(state.search.as_ref().unwrap().matches.is_empty());
    key(&mut state, KeyCode::Backspace);
    let lines = screen(&state);
    assert!(lines.iter().any(|line| line == " entry 3"), "{lines:?}");
    key(&mut state, KeyCode::Esc);
    assert!(state.search.is_none());
    let status = &screen(&state)[23];
    assert!(status.starts_with(" …4f2a1c9b · idle "), "{status}");
    assert!(
        status.ends_with("Up, Down select; / search; y copy; Esc"),
        "{status}"
    );
}

// With the transcript focused, Up and Down select a message; `y` copies it
// whole as its plain text and `Y` the latest answer, by the terminal's
// clipboard escape, the status bar saying so; `:copy file` writes the same text
// to a file.
#[test]
fn a_selected_message_is_copied_whole_and_capital_y_copies_the_latest_answer() {
    let mut state = attached((80, 24));
    exchange(&mut state);
    note(&mut state, "a note after the answer");
    key(&mut state, KeyCode::Tab);
    assert!(key(&mut state, KeyCode::Char('y')).is_empty());
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Char('y')),
        vec![Effect::Copy(
            "the build is fixed: a missing import in lib.rs".to_owned()
        )]
    );
    // The answer's mark is the theme's, and no part of what it said.
    assert!(screen(&state)[23].contains("copied 46 characters"));
    // The selection is drawn reversed, from the transcript's margin.
    let buffer = drawn(&state);
    assert!(buffer[(1, 5)].modifier.contains(Modifier::REVERSED));
    key(&mut state, KeyCode::Down);
    assert_eq!(
        key(&mut state, KeyCode::Char('Y')),
        vec![Effect::Copy(
            "the build is fixed: a missing import in lib.rs".to_owned()
        )]
    );
    key(&mut state, KeyCode::Esc);
    assert_eq!(state.focus, Focus::Input);
    let effects = typed(&mut state, ":copy file");
    assert!(effects.is_empty());
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        vec![Effect::CopyToFile("a note after the answer".to_owned())]
    );
    // A click selects the message under it; one on the blank row between
    // two selects neither.
    state.update(Input::Terminal(Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 3,
        row: 4,
        modifiers: KeyModifiers::NONE,
    })));
    assert_eq!(state.messages[state.selected.unwrap()].kind, Kind::Note);
    state.update(Input::Terminal(Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: 3,
        row: 3,
        modifiers: KeyModifiers::NONE,
    })));
    assert_eq!(state.focus, Focus::Transcript);
    assert_eq!(state.messages[state.selected.unwrap()].kind, Kind::Prompt);
}

// `:copy file` writes the copy to a file of the person's own, `0600`, in the
// runtime directory.
#[test]
fn a_copy_to_a_file_is_the_persons_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    let path = super::copy_to_file(&runtime, "the text").unwrap();
    assert!(path.starts_with(&runtime));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "the text\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let mode = std::fs::metadata(&runtime).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    // A name already taken, a link planted there among them, is never
    // written through.
    let name = path.file_name().unwrap().to_str().unwrap();
    let (stem, written) = name.trim_end_matches(".txt").rsplit_once('-').unwrap();
    let next = runtime.join(format!(
        "{stem}-{}.txt",
        written.parse::<u64>().unwrap() + 1
    ));
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, "kept").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &next).unwrap();
    assert!(super::copy_to_file(&runtime, "again").is_err());
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept");
    assert_ne!(super::copy_to_file(&runtime, "again").unwrap(), path);
}

// A prompt typed in the input box is handed to the session loop whole as Enter
// is pressed, an empty one sending nothing; a paste joins the buffer whole,
// never sent by its own line breaks, the box showing its lines.
#[test]
fn enter_hands_the_session_loop_the_line_and_an_empty_one_sends_nothing() {
    let mut state = attached((80, 24));
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    typed(&mut state, "  ");
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    typed(&mut state, "fix it");
    state.update(Input::Terminal(Event::Paste(
        "\nand this\nand that".to_owned(),
    )));
    let lines = screen(&state);
    for (row, text) in [(19, "fix it"), (20, "and this"), (21, "and that")] {
        assert_eq!(lines[row], format!("│{text:<78}│"));
    }
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        vec![Effect::Send("fix it\nand this\nand that".to_owned())]
    );
    assert!(state.input.is_empty());
}

// `NO_COLOR` and `[shell] color = false` draw no colour, a selection and a
// match told apart by reversed and underlined text.
#[test]
fn no_colour_draws_no_colour() {
    assert!(colour(true, None));
    assert!(colour(true, Some(std::ffi::OsStr::new(""))));
    assert!(!colour(true, Some(std::ffi::OsStr::new("1"))));
    assert!(!colour(false, None));
    let mut state = ClientState::new((80, 24), look(false));
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned()],
        snapshot: Box::new(snapshot()),
    }));
    exchange(&mut state);
    said(
        &mut state,
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "tool_name": "fs.read" }),
    );
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "build");
    key(&mut state, KeyCode::Enter);
    let buffer = drawn(&state);
    for cell in &buffer.content {
        assert_eq!(cell.fg, Color::Reset, "{cell:?}");
        assert_eq!(cell.bg, Color::Reset, "{cell:?}");
    }
    let matched = screen(&state)
        .iter()
        .position(|line| line.starts_with(" › fix the build"))
        .unwrap();
    let cell = &buffer[(11, u16::try_from(matched).unwrap())];
    assert_eq!(cell.symbol(), "b");
    assert!(
        cell.modifier
            .contains(Modifier::REVERSED | Modifier::UNDERLINED)
    );
}

// The full-screen client only where both ends are a terminal, `TERM` names one
// that is not dumb, and `--plain` is not given; the line shell everywhere else.
#[test]
fn the_client_opens_only_on_a_terminal_that_is_not_dumb_and_not_plain() {
    let xterm = Some(std::ffi::OsStr::new("xterm-256color"));
    assert!(wanted(false, true, true, xterm));
    assert!(!wanted(true, true, true, xterm));
    assert!(!wanted(false, false, true, xterm));
    assert!(!wanted(false, true, false, xterm));
    assert!(!wanted(
        false,
        true,
        true,
        Some(std::ffi::OsStr::new("dumb"))
    ));
    assert!(!wanted(false, true, true, Some(std::ffi::OsStr::new(""))));
    assert!(!wanted(false, true, true, None));
}

// Leaving, the client prints its transcript's latest 2,000 lines at the
// terminal's width, headed by the session's short id and closed by the command
// that shows the rest; with `print_on_exit = false`, the closing line alone,
// after the line saying why the host ended the session loop where it did, which
// the transcript holds once.
#[test]
fn the_exit_print_keeps_the_latest_lines_within_its_bound_closed_by_session_show() {
    let mut state = attached((80, 24));
    for n in 0..EXIT_LINES + 10 {
        note(&mut state, &format!("line {n}"));
    }
    let lines = exit_lines(&state, 80, true);
    assert_eq!(lines.len(), EXIT_LINES + 2);
    assert_eq!(
        lines[0],
        "session …4f2a1c9b, the last 2000 lines of what this run showed:"
    );
    assert_eq!(lines[EXIT_LINES], format!("line {}", EXIT_LINES + 9));
    assert_eq!(
        lines[EXIT_LINES + 1],
        format!("for the rest: oath session show {SESSION}")
    );
    assert_eq!(
        exit_lines(&state, 80, false),
        vec![format!("for the rest: oath session show {SESSION}")]
    );
    // A short run is printed whole, wrapped at the terminal's width.
    let mut state = attached((80, 24));
    note(&mut state, &"word ".repeat(20));
    let lines = exit_lines(&state, 40, true);
    assert_eq!(lines[0], "session …4f2a1c9b, what this run showed:");
    assert_eq!(lines[1], "session …4f2a1c9b in /home/pat/project");
    assert_eq!(lines[2], "word word word word word word word word");
    assert_eq!(lines.len(), 6);
    let mut state = attached((80, 24));
    note(&mut state, "the build is fixed");
    state.update(Input::Shown(Shown::Ended(
        "(the host closed the connection)".to_owned(),
    )));
    assert_eq!(
        exit_lines(&state, 80, false),
        vec![
            "(the host closed the connection)".to_owned(),
            format!("for the rest: oath session show {SESSION}")
        ]
    );
    let printed = exit_lines(&state, 80, true);
    assert!(printed.iter().any(|line| line == "the build is fixed"));
    assert_eq!(
        printed
            .iter()
            .filter(|line| line.contains("host closed"))
            .count(),
        1,
        "{printed:?}"
    );
    // Before any session, nothing names one.
    let mut state = ClientState::new((80, 24), look(true));
    note(&mut state, "no session opened in /home/pat/project");
    assert_eq!(
        exit_lines(&state, 80, true),
        vec!["no session opened in /home/pat/project".to_owned()]
    );
}

// What a model, a tool or a server wrote reaches the screen with every
// character no person can see written as its escape, so no frame writes a
// control to the terminal.
#[test]
fn a_frame_reaches_the_screen_with_its_controls_written_as_escapes() {
    let mut state = attached((80, 24));
    said(
        &mut state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": "done\u{1b}]52;c;aGk=\u{7}\u{1b}[2J\u{202e}x" } }),
    );
    note(&mut state, "a\ttab\u{1b}[31m");
    let buffer = drawn(&state);
    for cell in &buffer.content {
        assert!(
            !cell
                .symbol()
                .chars()
                .any(|c| c.is_control() || c == '\u{202e}'),
            "{cell:?}"
        );
    }
    let lines = screen(&state);
    assert!(
        lines.contains(&" done\\u{1B}]52;c;aGk=\\u{7}\\u{1B}[2J\\u{202E}x".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&" a    tab\\u{1B}[31m".to_owned()),
        "{lines:?}"
    );
}

// A task held for its person and a daemon's changed configuration are drawn in
// the transcript as the line shell prints them.
#[test]
fn the_transcript_draws_a_held_task_and_a_changed_configuration() {
    let mut state = ClientState::new((100, 24), look(true));
    let held = oath_protocol::dto::HeldTask {
        task_id: "task_018f2c1e-0000-7000-8000-000000000001".parse().unwrap(),
        turn_id: "turn_018f2c1e-0000-7000-8000-000000000002".parse().unwrap(),
        reason: oath_protocol::dto::ContinuationHeldReason::DownTooLong,
        down_seconds: Some(11_520),
        in_a_row: 1,
        backup_taken_at: None,
    };
    let mut held_snapshot = snapshot();
    held_snapshot.session.held = Some(held.clone());
    let mut lines = Vec::new();
    {
        struct Kept<'a>(&'a mut Vec<String>);
        impl crate::Renderer for Kept<'_> {
            fn line(&mut self, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        crate::Renderer::snapshot(&mut Kept(&mut lines), &held_snapshot, false);
    }
    state.update(Input::Shown(Shown::Snapshot {
        lines,
        snapshot: Box::new(held_snapshot),
    }));
    said(
        &mut state,
        PublicEvent::TaskContinuationHeld,
        serde_json::to_value(&held).unwrap(),
    );
    said(
        &mut state,
        PublicEvent::DaemonConfigurationChanged,
        serde_json::json!({
            "files": [{ "path": "/home/pat/.config/oath/models.toml" }],
            "executable_replaced": true,
            "restart": "oath daemon restart applies it"
        }),
    );
    let shown = screen(&state).join("\n");
    let line = crate::render::held_line(&held);
    assert!(shown.contains(&format!("held      {line}")), "{shown}");
    assert!(shown.contains(&format!("  {line}")), "{shown}");
    assert!(
        shown.contains("changed since the daemon read it: /home/pat/.config/oath/models.toml"),
        "{shown}"
    );
}

// An answer's Markdown is drawn, not shown: its marks taken off, code, strong
// words and a heading in their elements, a list's item and a line of code
// wrapping beside their marker and gutter; and a copy takes the answer as the
// model wrote it.
#[test]
fn an_answers_markdown_is_drawn_and_a_copy_takes_it_as_written() {
    let mut state = attached((60, 24));
    let written = "# Fixed\nthe **build** in `lib.rs`\n\
                   - an item long enough to wrap onto a second row of the transcript\n\
                   ```\nlet a_line_of_code = long_enough(to, wrap, onto, a, second, row);\n```";
    said(
        &mut state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": written } }),
    );
    let lines = screen(&state);
    let at = lines
        .iter()
        .position(|line| line == " Fixed")
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(
        lines[at..at + 7],
        [
            " Fixed",
            " the build in lib.rs",
            "   • an item long enough to wrap onto a second row of the",
            "     transcript",
            "   │ let a_line_of_code = long_enough(to, wrap, onto, a,",
            "   │ second, row);",
            "",
        ],
        "{lines:#?}"
    );
    let buffer = drawn(&state);
    let y = |n: usize| u16::try_from(at + n).unwrap();
    assert!(
        buffer[(1, y(0))].modifier.contains(Modifier::BOLD),
        "heading"
    );
    assert!(
        buffer[(5, y(1))].modifier.contains(Modifier::BOLD),
        "strong"
    );
    assert_eq!(buffer[(14, y(1))].fg, Color::Cyan, "code");
    assert!(buffer[(3, y(5))].modifier.contains(Modifier::DIM), "gutter");
    assert_eq!(buffer[(5, y(5))].fg, Color::Yellow, "a block of code");
    key(&mut state, KeyCode::Tab);
    assert_eq!(
        key(&mut state, KeyCode::Char('Y')),
        vec![Effect::Copy(written.to_owned())]
    );
}

// The agent's answer is drawn as it streams, one block, replaced by the message
// it made once that arrives.
#[test]
fn a_streamed_answer_is_one_block_until_its_message_arrives() {
    let mut state = attached((80, 24));
    for text in ["the build", " is", " fixed"] {
        said(
            &mut state,
            PublicEvent::AgentOutputDelta,
            serde_json::json!({ "invocation_id": "invocation_1", "text": text }),
        );
    }
    let streaming: Vec<_> = state
        .messages
        .iter()
        .filter(|message| message.kind == Kind::Streaming)
        .collect();
    assert_eq!(streaming.len(), 1);
    assert_eq!(streaming[0].text, "the build is fixed");
    assert!(screen(&state).contains(&" the build is fixed".to_owned()));
    // Its call completes before its message is recorded: it is neither off the
    // screen nor out of what is printed on leaving in between.
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        serde_json::json!({ "invocation_id": "invocation_1", "finish_reason": "STOP" }),
    );
    assert!(screen(&state).contains(&" the build is fixed".to_owned()));
    assert!(super::exit_lines(&state, 80, true).contains(&"the build is fixed".to_owned()));
    said(
        &mut state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": "the build is fixed" } }),
    );
    assert_eq!(
        super::exit_lines(&state, 80, true)
            .join("\n")
            .matches("the build is fixed")
            .count(),
        1
    );
    assert!(state.messages.iter().all(|m| m.kind != Kind::Streaming));
    assert!(screen(&state).contains(&" the build is fixed".to_owned()));
    // A view above the end stays on what it showed as a stream grows and
    // goes, and a selection stays on its message.
    for n in 0..40 {
        note(&mut state, &format!("line {n}"));
    }
    said(
        &mut state,
        PublicEvent::AgentOutputDelta,
        serde_json::json!({ "invocation_id": "invocation_3", "text": "one\ntwo\nthree" }),
    );
    note(&mut state, "after the stream");
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    let selected = state.messages[state.selected.unwrap()].text.clone();
    assert_eq!(selected, "after the stream");
    key(&mut state, KeyCode::PageUp);
    let shown = screen(&state);
    said(
        &mut state,
        PublicEvent::AgentOutputDelta,
        serde_json::json!({ "invocation_id": "invocation_3", "text": "\nfour" }),
    );
    assert_eq!(screen(&state)[..18], shown[..18]);
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        serde_json::json!({ "invocation_id": "invocation_3" }),
    );
    assert_eq!(screen(&state)[..18], shown[..18]);
    assert_eq!(state.messages[state.selected.unwrap()].text, selected);
    // A call that ends with no message leaves its stream until the next thing
    // is shown.
    said(
        &mut state,
        PublicEvent::AgentOutputDelta,
        serde_json::json!({ "invocation_id": "invocation_2", "text": "partial" }),
    );
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        serde_json::json!({ "invocation_id": "invocation_2" }),
    );
    let streaming = |state: &super::state::ClientState| {
        let of = |m: &&super::state::Message| m.kind == Kind::Streaming;
        state.messages.iter().filter(of).count()
    };
    assert_eq!(streaming(&state), 1, "the one before it gone");
    note(&mut state, "what came next");
    assert_eq!(streaming(&state), 0);
}

/// What `state` shows, each message as its kind and its text as drawn.
fn shown_as(state: &super::state::ClientState) -> Vec<(Kind, String)> {
    let mut shown: Vec<(Kind, String)> = Vec::new();
    for row in state.rows(80) {
        if row.line > state.messages[row.message].text.lines().count() {
            continue;
        }
        let kind = state.messages[row.message].kind;
        match shown.last_mut() {
            Some((last, text)) if *last == kind && row.line > 0 => {
                text.push('\n');
                text.push_str(&row.text);
            }
            _ => shown.push((kind, row.text)),
        }
    }
    shown
}

// An answer its provider cut off and goes on with is one block: what the next
// call writes follows what the first had; and where that call fails, what the
// first had stays for another to go on with.
#[test]
fn an_answer_gone_on_with_streams_on_in_the_same_block() {
    let mut state = attached((80, 24));
    let written = |state: &mut super::state::ClientState, call: &str, text: &str| {
        said(
            state,
            PublicEvent::AgentOutputDelta,
            serde_json::json!({ "invocation_id": call, "text": text }),
        );
    };
    let ended = |state: &mut super::state::ClientState, body: serde_json::Value| {
        said(state, PublicEvent::InferenceInvocationCompleted, body);
    };
    let streaming = |state: &super::state::ClientState| -> Vec<String> {
        state
            .messages
            .iter()
            .filter(|message| message.kind == Kind::Streaming)
            .map(|message| message.text.clone())
            .collect()
    };
    written(&mut state, "a", "one ");
    ended(
        &mut state,
        serde_json::json!({ "invocation_id": "a", "finish_reason": "LENGTH", "goes_on": true }),
    );
    assert_eq!(streaming(&state).len(), 1, "it stays while more is awaited");
    written(&mut state, "b", "lost");
    ended(
        &mut state,
        serde_json::json!({ "invocation_id": "b", "finish_reason": "ERROR" }),
    );
    written(&mut state, "c", "two");
    assert_eq!(streaming(&state), ["one two"]);
    ended(
        &mut state,
        serde_json::json!({ "invocation_id": "c", "finish_reason": "STOP" }),
    );
    assert_eq!(streaming(&state), ["one two"], "until its message is there");
    said(
        &mut state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": "one two" } }),
    );
    assert!(streaming(&state).is_empty());
}

// What the agent writes for the person as it works stands as it was written,
// its record taking its place; its reasoning shows its last lines as it comes
// and folds to one once its call ends, opened by Ctrl-O; and what the client
// prints as it leaves holds none of its reasoning.
#[test]
fn what_an_agent_says_as_it_works_is_shown_apart_from_its_answer() {
    let mut state = attached((80, 40));
    let thinks = |state: &mut super::state::ClientState, said_as: &str, text: &str| {
        said(
            state,
            PublicEvent::AgentThinkingDelta,
            serde_json::json!({ "invocation_id": "a", "said": said_as, "text": text }),
        );
    };
    for n in 1..=8 {
        thinks(&mut state, "REASONING", &format!("weighing {n}\n"));
    }
    thinks(&mut state, "PROGRESS", "Reading the ");
    thinks(&mut state, "PROGRESS", "parser first.");
    let shown = shown_as(&state);
    let thought = &shown
        .iter()
        .find(|(kind, _)| *kind == Kind::Thinking)
        .unwrap()
        .1;
    assert!(!thought.contains("weighing 2") && thought.contains("weighing 8"));
    assert!(shown.contains(&(Kind::Progress, "Reading the parser first.".to_owned())));
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        serde_json::json!({ "invocation_id": "a", "finish_reason": "TOOL_CALL" }),
    );
    said(
        &mut state,
        PublicEvent::AssistantProgressRecorded,
        serde_json::json!({ "invocation_id": "a",
                            "content": { "text": "Reading the parser first." } }),
    );
    let shown = shown_as(&state);
    assert_eq!(
        shown
            .iter()
            .filter(|(kind, _)| *kind == Kind::Progress)
            .count(),
        1,
        "once: {shown:?}"
    );
    assert!(shown.contains(&(Kind::Thinking, "  thought · 8 lines".to_owned())));
    super::tests_input::ctrl(&mut state, 'o');
    let opened = shown_as(&state);
    assert!(opened.iter().any(|(_, text)| text.contains("weighing 1")));
    let left = super::exit_lines(&state, 80, true).join("\n");
    assert!(left.contains("Reading the parser first."), "{left}");
    assert!(!left.contains("weighing"), "{left}");
}

// Wide characters are measured by their display width, so a line of them wraps
// where the terminal would.
#[test]
fn wide_characters_wrap_by_their_display_width() {
    assert_eq!(
        super::state::wrap("日本語のテキスト", 6),
        vec![
            (0, "日本語".to_owned()),
            (3, "のテキ".to_owned()),
            (6, "スト".to_owned())
        ]
    );
    assert_eq!(
        super::state::wrap("one two three", 8),
        vec![(0, "one two ".to_owned()), (8, "three".to_owned())]
    );
    // A row is broken after its last space, never inside a word that fits
    // on the next.
    assert_eq!(
        super::state::wrap("one two three", 10),
        vec![(0, "one two ".to_owned()), (8, "three".to_owned())]
    );
    assert_eq!(
        super::state::wrap("unbroken", 5),
        vec![(0, "unbro".to_owned()), (5, "ken".to_owned())]
    );
    assert_eq!(super::state::wrap("", 8), vec![(0, String::new())]);
}
