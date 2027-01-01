//! The client's input: its box, its history, its keys and opening a
//! changed file, driven through the state's update function and drawn into
//! Ratatui's `TestBackend`, the screens held as text lines in the tests.

use std::os::unix::fs::PermissionsExt as _;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::editor;
use super::history;
use super::input::InputBox;
use super::keys::{self, Action, Chord, Dispatched, KEY_BINDINGS, Place};
use super::state::{AGAIN_TICKS, Change, ClientState, Effect, Focus, Input, Look, Offer, Shown};

const SESSION: &str = "session_018f2c1e-0000-7000-8000-00004f2a1c9b";

pub(super) fn snapshot(running: bool) -> oath_protocol::dto::SessionSnapshot {
    let now = oath_core::time::Timestamp::UNIX_EPOCH;
    oath_protocol::dto::SessionSnapshot {
        session: oath_protocol::dto::SessionSummary {
            title: None,
            session_id: SESSION.parse().unwrap(),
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
        current_turn_id: running.then(oath_core::ids::TurnId::generate),
        turn_waits: running.then_some(false),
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
        session_id: Some(SESSION.parse().unwrap()),
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data,
    }
}

/// A client attached to the session, its history keeping `limit`.
pub(super) fn client(size: (u16, u16), limit: usize) -> ClientState {
    let mut state = ClientState::new(
        size,
        Look {
            color: false,
            mouse: true,
        },
    )
    .with_history(Vec::new(), limit);
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned()],
        snapshot: Box::new(snapshot(false)),
    }));
    state
}

pub(super) fn said(state: &mut ClientState, event: PublicEvent, data: serde_json::Value) {
    state.update(Input::Shown(Shown::Frame(Box::new(frame(event, data)))));
}

pub(super) fn press(
    state: &mut ClientState,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> Vec<Effect> {
    state.update(Input::Terminal(Event::Key(KeyEvent::new(code, modifiers))))
}

pub(super) fn key(state: &mut ClientState, code: KeyCode) -> Vec<Effect> {
    press(state, code, KeyModifiers::NONE)
}

pub(super) fn ctrl(state: &mut ClientState, c: char) -> Vec<Effect> {
    press(state, KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn alt(state: &mut ClientState, code: KeyCode) -> Vec<Effect> {
    press(state, code, KeyModifiers::ALT)
}

pub(super) fn typed(state: &mut ClientState, text: &str) {
    for c in text.chars() {
        assert!(key(state, KeyCode::Char(c)).is_empty());
    }
}

/// The lines handed to the session loop among `effects`.
fn sends(effects: &[Effect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(line) => Some(line.clone()),
            _ => None,
        })
        .collect()
}

pub(super) fn screen(state: &ClientState) -> Vec<String> {
    let (columns, rows) = state.size;
    let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
    terminal
        .draw(|frame| super::draw::draw(frame, state))
        .unwrap();
    let buffer = terminal.backend().buffer().clone();
    (0..rows)
        .map(|y| {
            (0..columns)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

fn cursor(state: &ClientState) -> (u16, u16) {
    let (columns, rows) = state.size;
    let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
    terminal
        .draw(|frame| super::draw::draw(frame, state))
        .unwrap();
    let at = terminal.get_cursor_position().unwrap();
    (at.x, at.y)
}

// A bracketed paste of ten lines goes into the box whole, its lines shown, and
// Enter sends one prompt holding all ten; a paste's line breaks, however the
// terminal wrote them, are the buffer's.
#[test]
fn a_pasted_block_of_ten_lines_is_one_prompt_holding_all_ten() {
    let mut state = client((80, 40), 0);
    let block: Vec<String> = (1..=10).map(|n| format!("line {n}")).collect();
    let pasted = block.join("\r\n");
    assert!(
        state
            .update(Input::Terminal(Event::Paste(pasted)))
            .is_empty()
    );
    // Forty rows: a box of a third of the screen holds eleven rows of text,
    // so all ten show.
    let lines = screen(&state);
    assert_eq!(lines[27], format!("╭ prompt {}╮", "─".repeat(70)));
    for (n, row) in (28..38).enumerate() {
        assert_eq!(lines[row], format!("│line {:<73}│", n + 1));
    }
    let effects = key(&mut state, KeyCode::Enter);
    assert_eq!(sends(&effects), vec![block.join("\n")]);
    assert!(state.input.is_empty());
}

// Alt-Enter and Ctrl-J add a line, Enter sends every line at once; a line
// ending in a backslash continues instead of sending.
#[test]
fn alt_enter_and_ctrl_j_add_a_line_and_enter_sends_all_of_them() {
    let mut state = client((80, 24), 0);
    typed(&mut state, "first");
    assert!(alt(&mut state, KeyCode::Enter).is_empty());
    typed(&mut state, "second");
    assert!(ctrl(&mut state, 'j').is_empty());
    typed(&mut state, "third \\");
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    typed(&mut state, "fourth");
    let lines = screen(&state);
    assert_eq!(lines[17], format!("╭ prompt {}╮", "─".repeat(70)));
    assert_eq!(lines[21], format!("│{:<78}│", "fourth"));
    assert_eq!(
        sends(&key(&mut state, KeyCode::Enter)),
        vec!["first\nsecond\nthird \nfourth".to_owned()]
    );
}

// The box edits as a line editor does over several lines: the arrows by display
// column, Home and End, Ctrl-A and Ctrl-E, Ctrl-W, Ctrl-U and Ctrl-K, Alt-B and
// Alt-F by words, a wide character measured by its display width; Alt with a
// character types nothing.
#[test]
fn the_input_box_edits_as_a_line_editor_over_several_lines() {
    let mut state = client((80, 24), 0);
    typed(&mut state, "fix the 日本 build");
    alt(&mut state, KeyCode::Char('b'));
    alt(&mut state, KeyCode::Char('b'));
    typed(&mut state, "new ");
    assert_eq!(state.input.text(), "fix the new 日本 build");
    alt(&mut state, KeyCode::Char('f'));
    assert_eq!(state.input.cursor(), 14);
    // The cursor drawn past the wide characters' four columns.
    assert_eq!(cursor(&state), (1 + 16, 21));
    ctrl(&mut state, 'w');
    assert_eq!(state.input.text(), "fix the new  build");
    ctrl(&mut state, 'a');
    key(&mut state, KeyCode::Right);
    ctrl(&mut state, 'k');
    assert_eq!(state.input.text(), "f");
    ctrl(&mut state, 'e');
    typed(&mut state, "irst");
    ctrl(&mut state, 'j');
    typed(&mut state, "second line");
    ctrl(&mut state, 'u');
    typed(&mut state, "2nd");
    key(&mut state, KeyCode::Up);
    assert_eq!(state.input.cursor(), 3);
    key(&mut state, KeyCode::End);
    key(&mut state, KeyCode::Backspace);
    key(&mut state, KeyCode::Home);
    key(&mut state, KeyCode::Delete);
    assert_eq!(state.input.text(), "irs\n2nd");
    key(&mut state, KeyCode::Down);
    assert_eq!(state.input.cursor(), 4);
    alt(&mut state, KeyCode::Char('x'));
    press(&mut state, KeyCode::Char('x'), KeyModifiers::CONTROL);
    assert_eq!(state.input.text(), "irs\n2nd");
    // A pending Ctrl-X is the status bar's to say; the next key stands
    // alone.
    assert!(screen(&state)[23].contains("Ctrl-X: Ctrl-E"));
    key(&mut state, KeyCode::Char('!'));
    assert_eq!(state.input.text(), "irs\n!2nd");
    assert!(state.pending.is_none());
    // A bound key after an unfinished Ctrl-X is its own binding.
    ctrl(&mut state, 'x');
    ctrl(&mut state, 'a');
    assert_eq!(state.input.cursor(), 4);
    // Nothing to delete at either end deletes nothing.
    ctrl(&mut state, 'u');
    ctrl(&mut state, 'u');
    key(&mut state, KeyCode::Backspace);
    state.input.clear();
    key(&mut state, KeyCode::Backspace);
    key(&mut state, KeyCode::Delete);
    assert!(state.input.is_empty());

    // The buffer's own rules, apart from the keys.
    let mut buffer = InputBox::new();
    buffer.set("ab\ncdef");
    buffer.line_start();
    buffer.right();
    buffer.right();
    assert!(buffer.up());
    assert_eq!(buffer.cursor(), 2);
    assert!(!buffer.up());
    buffer.line_end();
    buffer.delete_to_end();
    assert_eq!(buffer.text(), "abcdef");
    buffer.set("one two");
    buffer.delete_word();
    assert_eq!(buffer.text(), "one ");
}

// The box is three rows high and grows with its buffer to a third of the
// screen, scrolled to keep the cursor's row shown; a wide character wraps by
// its display width; below the full layout it is one line, the cursor's row
// behind `> `.
#[test]
fn the_input_box_grows_to_a_third_of_the_screen_and_folds_to_one_line() {
    let mut state = client((60, 24), 0);
    for n in 0..12 {
        if n > 0 {
            ctrl(&mut state, 'j');
        }
        typed(&mut state, &format!("row {n}"));
    }
    let lines = screen(&state);
    // A third of twenty-four rows: eight, its border's two among them.
    assert_eq!(lines[15], format!("╭ prompt {}╮", "─".repeat(50)));
    assert_eq!(lines[16], format!("│{:<58}│", "row 6"));
    assert_eq!(lines[21], format!("│{:<58}│", "row 11"));
    assert_eq!(cursor(&state), (7, 21));
    let mut wide = client((60, 24), 0);
    typed(&mut wide, &"日".repeat(30));
    let lines = screen(&wide);
    // A wide character's second column reads as a space.
    assert_eq!(lines[20], format!("│{}│", "日 ".repeat(29)));
    assert_eq!(lines[21], format!("│日 {:<56}│", ""));
    // A row filled to the box's width puts the cursor on the next.
    let mut full = client((80, 24), 0);
    typed(&mut full, &"x".repeat(78));
    assert_eq!(cursor(&full), (1, 21));
    assert_eq!(screen(&full)[20], format!("│{}│", "x".repeat(78)));
    let mut folded = client((59, 15), 0);
    typed(&mut folded, "one");
    ctrl(&mut folded, 'j');
    typed(&mut folded, "two");
    assert_eq!(screen(&folded)[13], "› two");
    assert_eq!(cursor(&folded), (5, 13));
}

// A frame arriving while a person types changes the transcript and never the
// input box: its buffer and its cursor stay.
#[test]
fn a_frame_arriving_while_a_person_types_leaves_the_buffer_and_cursor_as_they_were() {
    let mut state = client((80, 24), 0);
    typed(&mut state, "half a prompt");
    alt(&mut state, KeyCode::Char('b'));
    let (text, at, drawn) = (state.input.text(), state.input.cursor(), cursor(&state));
    said(
        &mut state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": "an answer meanwhile" } }),
    );
    state.update(Input::Shown(Shown::Line("a notice meanwhile".to_owned())));
    assert_eq!(state.input.text(), text);
    assert_eq!(state.input.cursor(), at);
    assert_eq!(cursor(&state), drawn);
    assert!(
        screen(&state)
            .iter()
            .any(|line| line == " an answer meanwhile")
    );
}

// Every prompt and command sent is kept; Up on the box's first line walks back
// through them and Down on its last forward, past the latest to what was being
// typed; the history keeps its bound.
#[test]
fn up_on_the_first_line_and_down_on_the_last_walk_the_history() {
    let mut state = client((80, 24), 3);
    for prompt in ["one", "two\nlines", ":sessions", "four"] {
        state.input.set(prompt);
        let effects = key(&mut state, KeyCode::Enter);
        assert!(effects.contains(&Effect::Remember(prompt.to_owned())));
    }
    assert_eq!(state.history, vec!["two\nlines", ":sessions", "four"]);
    typed(&mut state, "draft");
    key(&mut state, KeyCode::Up);
    assert_eq!(state.input.text(), "four");
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Up);
    assert_eq!(state.input.text(), "two\nlines");
    // Up again moves within the entry's lines, then stays at the oldest.
    key(&mut state, KeyCode::Up);
    assert_eq!(state.input.cursor(), 3);
    key(&mut state, KeyCode::Up);
    assert_eq!(state.input.text(), "two\nlines");
    key(&mut state, KeyCode::Down);
    assert_eq!(state.input.text(), ":sessions");
    key(&mut state, KeyCode::Down);
    assert_eq!(state.input.text(), "four");
    key(&mut state, KeyCode::Down);
    assert_eq!(state.input.text(), "draft");
    // A history handed over keeps the latest within the bound.
    let kept =
        client((80, 24), 2).with_history(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()], 2);
    assert_eq!(kept.history, vec!["b", "c"]);
    // None kept with a limit of 0.
    let mut none = client((80, 24), 0);
    typed(&mut none, "kept nowhere");
    let effects = key(&mut none, KeyCode::Enter);
    assert!(!effects.iter().any(|e| matches!(e, Effect::Remember(_))));
    assert!(none.history.is_empty());
    key(&mut none, KeyCode::Up);
    assert!(none.input.is_empty());
}

// Ctrl-R searches the history in an overlay, newest first, ignoring case unless
// the search holds a capital; Ctrl-R and Up go older, Enter puts the match in
// the box without sending it, Esc closes.
#[test]
fn ctrl_r_finds_a_prompt_sent_before_and_enter_takes_it_without_sending() {
    let mut state = client((80, 24), 100).with_history(
        vec![
            "fix the build".to_owned(),
            "explain Build.rs".to_owned(),
            "run the tests".to_owned(),
        ],
        100,
    );
    assert!(ctrl(&mut state, 'r').is_empty());
    typed(&mut state, "build");
    let lines = screen(&state);
    assert!(
        lines[12].starts_with(" ╭ history: build  1 of 2"),
        "{lines:?}"
    );
    // Over the transcript, within its margins.
    assert_eq!(lines[13], format!(" │{:<76}│", "explain Build.rs"));
    assert_eq!(lines[14], format!(" │{:<76}│", "fix the build"));
    ctrl(&mut state, 'r');
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    assert_eq!(state.input.text(), "fix the build");
    assert!(state.recall.is_none());
    state.input.clear();
    ctrl(&mut state, 'r');
    typed(&mut state, "Build");
    assert_eq!(state.recalled(), vec![1]);
    key(&mut state, KeyCode::Esc);
    assert!(state.recall.is_none() && state.input.is_empty());
    // An entry is drawn with nothing a person cannot see.
    let mut hidden = client((80, 24), 10).with_history(vec!["clear\u{1b}[2J".to_owned()], 10);
    ctrl(&mut hidden, 'r');
    assert_eq!(screen(&hidden)[13], format!(" │{:<76}│", "clear\\u{1B}[2J"));
}

// The history's file is the person's alone, `0600` in a directory `0700`; a
// file or directory another could read, or a link, is neither read nor written;
// it keeps prompts of several lines whole, the latest within its bound, and
// `:history clear` empties it.
#[test]
fn the_history_file_is_the_persons_alone_bounded_and_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state/oath").join(history::FILE_NAME);
    assert!(history::load(&path, 10).unwrap().is_empty());
    for entry in ["one", "two\nlines", "three"] {
        history::append(&path, entry).unwrap();
    }
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(
        history::load(&path, 10).unwrap(),
        vec!["one", "two\nlines", "three"]
    );
    // Past its bound the file is written again with the latest alone.
    assert_eq!(
        history::load(&path, 2).unwrap(),
        vec!["two\nlines", "three"]
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
    assert_eq!(mode(&path), 0o600);
    // A prompt past the entry bound is sent and not kept.
    history::append(&path, &"x".repeat(history::ENTRY_BYTES + 1)).unwrap();
    assert_eq!(history::load(&path, 10).unwrap().len(), 2);
    history::clear(&path).unwrap();
    assert!(history::load(&path, 10).unwrap().is_empty());
    // A file others could read is not read and not written.
    history::append(&path, "mine").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        history::load(&path, 10),
        Err(history::HistoryError::Exposed(_))
    ));
    assert!(history::append(&path, "more").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Nor in a directory others could read.
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(matches!(
        history::load(&path, 10),
        Err(history::HistoryError::Exposed(_))
    ));
    assert!(history::append(&path, "more").is_err());
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // A file grown past the bound is read from its latest lines.
    let mut grown = String::new();
    while grown.len() as u64 <= history::READ_BYTES {
        grown.push_str("\"an old prompt of a fair length, kept long ago\"\n");
    }
    grown.push_str("\"the newest\"\n");
    std::fs::write(&path, grown).unwrap();
    let latest = history::load(&path, 10).unwrap();
    assert_eq!(latest.last().map(String::as_str), Some("the newest"));
    assert_eq!(latest.len(), 10);
    // A link planted in its place is never followed.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, "\"kept\"\n").unwrap();
    // The person's own and theirs alone, so only the link is refused.
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(history::load(&path, 10).is_err());
    assert!(history::append(&path, "through").is_err());
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "\"kept\"\n");
}

// `:history clear` empties the history, in memory and in its file, and is
// itself not kept.
#[test]
fn history_clear_empties_the_history_and_is_not_kept() {
    let mut state = client((80, 24), 10).with_history(vec!["old".to_owned()], 10);
    typed(&mut state, ":history clear");
    assert_eq!(key(&mut state, KeyCode::Enter), vec![Effect::ForgetHistory]);
    assert!(state.history.is_empty());
}

// `oath_tui::KEY_BINDINGS` is the one list of keys: the dispatcher finds every
// binding's every chord there, in each place it names, and nothing else; no
// chord is bound twice where it acts; each binding's keys are what its chords
// are named; and `guide/shell.md`'s table of keys is the table, row for row.
#[test]
fn the_dispatcher_the_key_table_and_the_guide_hold_one_list() {
    let places = [Place::Input, Place::Transcript, Place::Panel];
    for binding in KEY_BINDINGS {
        assert_eq!(binding.keys, keys::chords_named(binding), "{binding:?}");
        for place in binding.places {
            let at: &[Place] = if *place == Place::Everywhere {
                &places
            } else {
                std::slice::from_ref(place)
            };
            for here in at {
                for sequence in binding.chords {
                    let mut pending = None;
                    let mut came = Dispatched::Unbound;
                    for chord in *sequence {
                        let event = KeyEvent::new(chord.code, chord.modifiers);
                        came = keys::dispatch(pending, &event, *here);
                        if let Dispatched::Prefix(first) = came {
                            pending = Some(first);
                        }
                    }
                    assert_eq!(
                        came,
                        Dispatched::Action(binding.action),
                        "{binding:?} {here:?}"
                    );
                }
            }
        }
    }
    // One action per chord in each place.
    for here in places {
        let mut seen: Vec<(Vec<Chord>, Action)> = Vec::new();
        for binding in KEY_BINDINGS.iter().filter(|b| {
            b.places
                .iter()
                .any(|p| *p == Place::Everywhere || *p == here)
        }) {
            for sequence in binding.chords {
                assert!(
                    !seen.iter().any(|(s, _)| s.as_slice() == *sequence),
                    "{sequence:?} bound twice in {here:?}"
                );
                seen.push((sequence.to_vec(), binding.action));
            }
        }
    }
    // A capital as the terminal reports it, Shift held, is its binding's,
    // and a control letter in either case is the same key.
    assert_eq!(
        keys::dispatch(
            None,
            &KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT),
            Place::Transcript
        ),
        Dispatched::Action(Action::CopyAnswer)
    );
    assert_eq!(
        keys::dispatch(
            None,
            &KeyEvent::new(
                KeyCode::Char('C'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT
            ),
            Place::Input
        ),
        Dispatched::Action(Action::Interrupt)
    );
    // None is Ctrl-B, `tmux`'s prefix.
    assert!(
        KEY_BINDINGS
            .iter()
            .flat_map(|b| b.chords.iter().flat_map(|s| s.iter()))
            .all(|chord| *chord != Chord::ctrl('b'))
    );
    // A key no binding names is nothing, and a character is the prompt's.
    assert_eq!(
        keys::dispatch(None, &KeyEvent::from(KeyCode::Char('q')), Place::Transcript),
        Dispatched::Unbound
    );
    // The guide's table, row for row.
    let guide =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guide/shell.md"))
            .unwrap();
    let section = &guide[guide.find("## Keys").expect("the guide's keys")..];
    let rows: Vec<&str> = section
        .lines()
        .skip_while(|line| !line.starts_with("|---"))
        .skip(1)
        .take_while(|line| line.starts_with('|'))
        .collect();
    let table: Vec<String> = KEY_BINDINGS
        .iter()
        .map(|b| format!("| {} | {} | {} |", b.keys, b.where_words(), b.help))
        .collect();
    assert_eq!(rows, table);
}

// F1 anywhere, `?` with the transcript or the panel focused and `:help` show
// every key in an overlay, Esc closing it; `?` in the input box is a character
// of the prompt.
#[test]
fn f1_question_mark_and_help_show_every_key_and_question_mark_types_in_the_box() {
    let mut state = client((120, 40), 0);
    typed(&mut state, "why?");
    assert_eq!(state.input.text(), "why?");
    assert!(state.help.is_none());
    key(&mut state, KeyCode::F(1));
    let lines = screen(&state);
    assert!(lines[1].starts_with(" ╭ keys "), "{lines:?}");
    assert_eq!(
        lines[4],
        format!(
            " │{:<116}│",
            "F1                 show the keys; Esc closes (everywhere)"
        )
    );
    assert_eq!(
        lines[5],
        format!(
            " │{:<116}│",
            "?                  show the keys; in the input box it is a character of the prompt (the \
             transcript, the panel)"
        )
    );
    // Scrolled a page, its end shows.
    key(&mut state, KeyCode::PageDown);
    let lines = screen(&state);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("open the file the selected tool call")),
        "{lines:?}"
    );
    // Keys reach the overlay alone while it is open.
    typed(&mut state, "x");
    assert_eq!(state.input.text(), "why?");
    key(&mut state, KeyCode::Esc);
    assert!(state.help.is_none());
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Char('?'));
    assert!(state.help.is_some());
    key(&mut state, KeyCode::Char('?'));
    assert!(state.help.is_none());
    // The panel folded, Tab goes on from the transcript to the input box,
    // where `?` is the prompt's.
    key(&mut state, KeyCode::Tab);
    assert_eq!(state.focus, Focus::Input);
    ctrl(&mut state, 'u');
    typed(&mut state, ":help");
    assert!(sends(&key(&mut state, KeyCode::Enter)).is_empty());
    assert!(state.help.is_some());
    // Every binding is in it.
    let shown = ClientState::help_lines(1000);
    for binding in KEY_BINDINGS {
        let line = format!(
            "{:<18} {} ({})",
            binding.keys.replace('`', ""),
            binding.help.replace('`', ""),
            binding.where_words()
        );
        assert!(shown.contains(&line), "{line}");
    }
}

// Ctrl-C clears a buffer with text; on an empty one with a turn running it asks
// the turn to cancel, as `:cancel` does; a second within two seconds is the
// person's "really" and leaves; past two seconds it cancels again. With no turn
// running: Ctrl-C twice is the way out, the first saying so; and a key between
// the two makes the second a first again.
#[test]
fn ctrl_c_clears_then_cancels_then_a_second_within_two_seconds_leaves() {
    let mut idle = client((80, 24), 10);
    assert!(ctrl(&mut idle, 'c').is_empty());
    assert!(
        screen(&idle)[23].contains("Ctrl-C again within two seconds leaves"),
        "{}",
        screen(&idle)[23]
    );
    assert_eq!(ctrl(&mut idle, 'c'), vec![Effect::Send(":quit".to_owned())]);
    let mut between = client((80, 24), 10);
    ctrl(&mut between, 'c');
    typed(&mut between, "x");
    assert!(ctrl(&mut between, 'c').is_empty(), "cleared");
    assert!(ctrl(&mut between, 'c').is_empty(), "a first again");
    assert_eq!(
        ctrl(&mut between, 'c'),
        vec![Effect::Send(":quit".to_owned())]
    );
    let mut state = client((80, 24), 10);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    typed(&mut state, "a prompt half typed");
    assert!(ctrl(&mut state, 'c').is_empty());
    assert!(state.input.is_empty());
    assert_eq!(
        ctrl(&mut state, 'c'),
        vec![Effect::Send(":cancel".to_owned())]
    );
    assert!(screen(&state)[23].contains("cancelling the turn"));
    for _ in 0..AGAIN_TICKS {
        state.update(Input::Tick);
    }
    assert_eq!(
        ctrl(&mut state, 'c'),
        vec![Effect::Send(":quit".to_owned())]
    );
    // Past two seconds a Ctrl-C is a first again.
    let mut later = client((80, 24), 10);
    said(&mut later, PublicEvent::TurnStarted, serde_json::json!({}));
    ctrl(&mut later, 'c');
    for _ in 0..=AGAIN_TICKS {
        later.update(Input::Tick);
    }
    assert_eq!(
        ctrl(&mut later, 'c'),
        vec![Effect::Send(":cancel".to_owned())]
    );
    // A second within two seconds leaves however soon the turn ended.
    said(
        &mut later,
        PublicEvent::TurnCompleted,
        serde_json::json!({}),
    );
    assert_eq!(
        ctrl(&mut later, 'c'),
        vec![Effect::Send(":quit".to_owned())]
    );
    for _ in 0..=AGAIN_TICKS {
        later.update(Input::Tick);
    }
    assert!(
        ctrl(&mut later, 'c').is_empty(),
        "a first again, past two seconds"
    );
    // A session attached mid-turn is running.
    let mut attached = ClientState::new(
        (80, 24),
        Look {
            color: false,
            mouse: true,
        },
    );
    attached.update(Input::Shown(Shown::Snapshot {
        lines: Vec::new(),
        snapshot: Box::new(snapshot(true)),
    }));
    assert_eq!(
        ctrl(&mut attached, 'c'),
        vec![Effect::Send(":cancel".to_owned())]
    );
}

// Ctrl-D is no key of the client, on an empty prompt or not, anywhere; Ctrl-C
// twice is the way out by a key, and `:quit`; Ctrl-Z suspends.
#[test]
fn ctrl_d_leaves_nothing_and_ctrl_z_suspends() {
    let mut state = client((80, 24), 10);
    typed(&mut state, "not yet");
    assert!(ctrl(&mut state, 'd').is_empty());
    assert_eq!(state.input.text(), "not yet");
    state.input.clear();
    assert!(ctrl(&mut state, 'd').is_empty());
    assert_eq!(ctrl(&mut state, 'z'), vec![Effect::Suspend]);
    key(&mut state, KeyCode::Tab);
    assert!(ctrl(&mut state, 'd').is_empty());
    assert!(
        !ClientState::help_lines(1000)
            .iter()
            .any(|line| line.starts_with("Ctrl-D")),
        "the keys list no Ctrl-D"
    );
}

// `:edit` and Ctrl-X Ctrl-E compose in the person's editor, the box's text the
// file's; what the editor saved is sent once and kept, an empty file sends
// nothing, and a failure sends nothing and says why.
#[test]
fn a_prompt_composed_in_the_editor_is_sent_once_and_an_empty_one_nothing() {
    let mut state = client((80, 24), 10);
    typed(&mut state, "draft");
    ctrl(&mut state, 'x');
    assert_eq!(
        ctrl(&mut state, 'e'),
        vec![Effect::Compose("draft".to_owned())]
    );
    let effects = state.update(Input::Composed(Ok(Some("composed\nwhole".to_owned()))));
    assert_eq!(sends(&effects), vec!["composed\nwhole".to_owned()]);
    assert!(effects.contains(&Effect::Remember("composed\nwhole".to_owned())));
    assert!(state.input.is_empty());
    typed(&mut state, ":edit");
    let effects = key(&mut state, KeyCode::Enter);
    assert!(effects.contains(&Effect::Compose(String::new())));
    assert!(sends(&effects).is_empty());
    assert!(state.update(Input::Composed(Ok(None))).is_empty());
    assert!(screen(&state)[23].contains("nothing sent"));
    typed(&mut state, "kept");
    assert!(
        state
            .update(Input::Composed(Err(
                "nothing sent: the editor ended".to_owned()
            )))
            .is_empty()
    );
    assert_eq!(state.input.text(), "kept");
}

// The composed file is the person's alone, made new in a directory `0700`; what
// was saved is read once, its last line break dropped, an empty or blank file
// sending nothing, one past the bound nothing; the file is removed either way.
#[test]
fn a_composed_file_is_the_persons_alone_and_removed_once_read() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run/oath");
    let path = editor::compose_file(&runtime, "the buffer").unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&runtime), 0o700);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "the buffer");
    std::fs::write(&path, "saved\nwhole\n").unwrap();
    assert_eq!(editor::composed(&path), Ok(Some("saved\nwhole".to_owned())));
    assert!(!path.exists());
    let blank = editor::compose_file(&runtime, " \n").unwrap();
    assert_eq!(editor::composed(&blank), Ok(None));
    assert!(!blank.exists());
    let large = editor::compose_file(&runtime, "").unwrap();
    let too_long = usize::try_from(editor::COMPOSED_BYTES).unwrap() + 1;
    std::fs::write(&large, "x".repeat(too_long)).unwrap();
    assert!(editor::composed(&large).is_err());
    assert!(!large.exists());
    // A name planted where the next file is made is never written through.
    let made = editor::compose_file(&runtime, "").unwrap();
    let name = made.file_name().unwrap().to_str().unwrap().to_owned();
    let (stem, n) = name.trim_end_matches(".txt").rsplit_once('-').unwrap();
    let planted = runtime.join(format!("{stem}-{}.txt", n.parse::<u64>().unwrap() + 1));
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, "kept").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();
    assert!(editor::compose_file(&runtime, "through").is_err());
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept");
    let _ = editor::composed(&made);
    // A link planted in its place is never read through.
    let linked = editor::compose_file(&runtime, "").unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "not yours to send").unwrap();
    std::fs::remove_file(&linked).unwrap();
    std::os::unix::fs::symlink(&secret, &linked).unwrap();
    assert!(editor::composed(&linked).is_err());
}

// The editor a file opens in is `[shell] open` with `{path}` and `{line}`
// filled, run without a shell, one naming no `{path}` refused; else `$VISUAL`,
// else `$EDITOR`, else `vi`, with `+{line} {path}`; a blank one is not set.
#[test]
fn a_file_opens_in_shell_open_else_visual_else_editor_else_vi() {
    let file = std::path::Path::new("/home/pat/project/src/lib.rs");
    let os = |s: &str| std::ffi::OsString::from(s);
    let open = vec![
        "code".to_owned(),
        "--goto".to_owned(),
        "{path}:{line}".to_owned(),
    ];
    assert_eq!(
        editor::open_command(Some(&open), None, None, file, 12),
        Ok(vec![
            os("code"),
            os("--goto"),
            os("/home/pat/project/src/lib.rs:12")
        ])
    );
    assert!(editor::open_command(Some(&["nvim".to_owned()]), None, None, file, 12).is_err());
    let (visual, named) = (os("nvim -p"), os("nano"));
    assert_eq!(
        editor::open_command(None, Some(&visual), Some(&named), file, 12),
        Ok(vec![
            os("nvim"),
            os("-p"),
            os("+12"),
            file.as_os_str().to_owned()
        ])
    );
    assert_eq!(
        editor::open_command(None, Some(&os("  ")), Some(&named), file, 3),
        Ok(vec![os("nano"), os("+3"), file.as_os_str().to_owned()])
    );
    assert_eq!(
        editor::open_command(None, None, None, file, 1),
        Ok(vec![os("vi"), os("+1"), file.as_os_str().to_owned()])
    );
    assert_eq!(editor::editor(None, Some(&named)), vec![os("nano")]);
}

// A path is the session's folder joined with the path the call named, links
// followed, and refused when it resolves outside the folder, by `..`, by an
// absolute path or by a link out; a session in no folder opens nothing.
#[test]
fn a_path_resolving_outside_the_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("project");
    std::fs::create_dir_all(folder.join("src")).unwrap();
    std::fs::write(folder.join("src/lib.rs"), "fn main() {}\n").unwrap();
    std::fs::write(dir.path().join("outside.txt"), "not the session's").unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside.txt"), folder.join("out")).unwrap();
    let root = folder.to_str().unwrap();
    let inside = editor::resolve_in(Some(root), "src/lib.rs").unwrap();
    assert_eq!(
        inside,
        std::fs::canonicalize(folder.join("src/lib.rs")).unwrap()
    );
    for outside in [
        "../outside.txt",
        "src/../../outside.txt",
        "out",
        dir.path().join("outside.txt").to_str().unwrap(),
    ] {
        let refused = editor::resolve_in(Some(root), outside).unwrap_err();
        assert!(
            refused.contains("outside the session's folder"),
            "{refused}"
        );
    }
    assert!(editor::resolve_in(Some(root), "missing.rs").is_err());
    assert!(editor::resolve_in(None, "src/lib.rs").is_err());
}

/// A turn that patches `src/lib.rs` from line 12, its operation completed.
fn patched(state: &mut ClientState, operation: &str, path: &str, line: u64) {
    let arguments = serde_json::json!({ "path": path, "operations": [
        { "op": "INSERT", "before_line": line, "content": "y" },
        { "op": "REPLACE_RANGE", "first_line": line + 3, "last_line": line + 4, "content": "x" },
    ] });
    said(
        state,
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "operation_id": operation, "tool_name": "patch",
                            "arguments": { "text": arguments.to_string() } }),
    );
    said(
        state,
        PublicEvent::OperationCompleted,
        serde_json::json!({ "operation_id": operation,
                            "observation": { "text": format!("patched {path}") } }),
    );
}

// A tool call that changed a file names it with its first changed line, its end
// said on its own line; `o` on it opens it at that line; `:changes` lists the
// turn's changed files numbered for `:open <n>`, and `:open <path>:<line>`
// names one; the next turn's are its own.
#[test]
fn a_changed_file_is_named_at_its_first_line_and_opened_by_o_changes_and_open() {
    let mut state = client((80, 24), 0);
    state.update(Input::Shown(Shown::Line(
        "a note before the turn".to_owned(),
    )));
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    patched(&mut state, "op-1", "src/lib.rs", 12);
    patched(&mut state, "op-2", "README.md", 1);
    let lines = screen(&state);
    assert!(
        lines.iter().any(|line| line == "   ✓ edited src/lib.rs:12"),
        "{lines:?}"
    );
    assert_eq!(
        state.changes,
        vec![
            Change {
                path: "src/lib.rs".to_owned(),
                line: 12
            },
            Change {
                path: "README.md".to_owned(),
                line: 1
            }
        ]
    );
    let opened = |path: &str, line: u32| Effect::Open {
        folder: Some("/home/pat/project".to_owned()),
        path: path.to_owned(),
        line,
    };
    // `o` on the call's message, one above the end.
    key(&mut state, KeyCode::Tab);
    for _ in 0..2 {
        key(&mut state, KeyCode::Up);
    }
    assert_eq!(
        key(&mut state, KeyCode::Char('o')),
        vec![opened("src/lib.rs", 12)]
    );
    key(&mut state, KeyCode::Up);
    assert!(key(&mut state, KeyCode::Char('o')).is_empty());
    key(&mut state, KeyCode::Esc);
    typed(&mut state, ":changes");
    assert!(sends(&key(&mut state, KeyCode::Enter)).is_empty());
    let lines = screen(&state);
    assert!(
        lines.iter().any(|line| line == "   1  src/lib.rs:12"),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line == "   2  README.md:1"),
        "{lines:?}"
    );
    for (typed_in, wanted) in [
        (":open 2", Some(opened("README.md", 1))),
        (":open src/main.rs:40", Some(opened("src/main.rs", 40))),
        (":open notes.md", Some(opened("notes.md", 1))),
        (":open notes.md:0", Some(opened("notes.md", 1))),
        (":open 3", None),
    ] {
        typed(&mut state, typed_in);
        let effects = key(&mut state, KeyCode::Enter);
        assert!(sends(&effects).is_empty(), "{typed_in}");
        let opens: Vec<&Effect> = effects
            .iter()
            .filter(|e| matches!(e, Effect::Open { .. }))
            .collect();
        assert_eq!(opens.first().copied(), wanted.as_ref(), "{typed_in}");
    }
    // `:open` alone offers the turn's changed files to pick, the choice opened
    // as `:open <n>`.
    typed(&mut state, ":open");
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    let labels: Vec<&str> = state
        .picker
        .as_ref()
        .expect("a picker")
        .choices
        .items
        .iter()
        .map(|choice| choice.label.as_str())
        .collect();
    assert_eq!(labels, ["src/lib.rs:12", "README.md:1"]);
    key(&mut state, KeyCode::Down);
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        vec![opened("README.md", 1)]
    );
    assert!(state.picker.is_none());
    // A command that is not `:open` is sent.
    typed(&mut state, ":opening");
    assert_eq!(sends(&key(&mut state, KeyCode::Enter)), vec![":opening"]);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(state.changes.is_empty());
}

// The file a patch changes is read from its call: the least line its operations
// name, 1 for a file made whole, a renamed file at its new name; a deleted
// file, another tool and arguments kept as an artifact name none.
#[test]
fn a_patch_names_its_file_and_its_first_changed_line() {
    let call = |tool: &str, arguments: serde_json::Value| {
        frame(
            PublicEvent::ToolCallRequested,
            serde_json::json!({ "tool_name": tool,
                                "arguments": { "text": arguments.to_string() } }),
        )
    };
    let changed = |frame: &EventFrame| crate::render::changed_file(frame);
    assert_eq!(
        changed(&call(
            "patch",
            serde_json::json!({ "path": "a.rs", "operations": [{ "op": "CREATE_FILE", "content": "x" }] })
        )),
        Some(("a.rs".to_owned(), 1))
    );
    assert_eq!(
        changed(&call(
            "patch",
            serde_json::json!({ "path": "a.rs", "operations": [{ "op": "RENAME", "to": "b.rs" }] })
        )),
        Some(("b.rs".to_owned(), 1))
    );
    assert_eq!(
        changed(&call(
            "patch",
            serde_json::json!({ "path": "a.rs", "operations": [{ "op": "DELETE_FILE" }] })
        )),
        None
    );
    assert_eq!(
        changed(&call(
            "exec",
            serde_json::json!({ "path": "a.rs", "operations": [] })
        )),
        None
    );
    let kept = frame(
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "tool_name": "patch",
                            "arguments": { "artifact_id": "a", "preview": "{" } }),
    );
    assert_eq!(changed(&kept), None);
}

// A character no person can see in a paste, a terminal's escape among them, is
// drawn in the box as its escape, the cursor past what is drawn, and sent as it
// was; a notice is drawn the same way, whatever it quotes.
#[test]
fn a_pasted_control_is_drawn_as_its_escape_and_sent_as_it_was() {
    let mut state = client((80, 24), 0);
    state.update(Input::Terminal(Event::Paste("a\u{1b}[2Jb".to_owned())));
    let lines = screen(&state);
    assert_eq!(lines[21], format!("│{:<78}│", "a\\u{1B}[2Jb"));
    assert_eq!(cursor(&state), (1 + 11, 21));
    let buffer = {
        let (columns, rows) = state.size;
        let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
        terminal
            .draw(|frame| super::draw::draw(frame, &state))
            .unwrap();
        terminal.backend().buffer().clone()
    };
    assert!(
        buffer
            .content()
            .iter()
            .all(|cell| !cell.symbol().chars().any(char::is_control)),
        "a control reached a cell"
    );
    assert_eq!(
        sends(&key(&mut state, KeyCode::Enter)),
        vec!["a\u{1b}[2Jb".to_owned()]
    );
    state.update(Input::Said("named\u{1b}]52;c;x\u{7}".to_owned()));
    assert!(screen(&state)[23].contains("named\\u{1B}]52;c;x\\u{7}"));
}

// `:reasoning` alone offers every level and the host's default to pick from,
// the level now marked; what is typed narrows them; the one picked is sent as
// `:reasoning <level>`, and a click on one picks it too; Esc closes it, sending
// nothing.
#[test]
fn reasoning_alone_offers_each_level_to_pick_and_sends_the_one_picked() {
    let mut state = client((100, 30), 10);
    state.reasoning = Some("medium".to_owned());
    typed(&mut state, ":reasoning");
    assert!(sends(&key(&mut state, KeyCode::Enter)).is_empty());
    let picker = state.picker.clone().expect("a picker");
    let labels: Vec<&str> = picker
        .choices
        .items
        .iter()
        .map(|c| c.label.as_str())
        .collect();
    assert_eq!(
        labels,
        [
            "off", "minimal", "low", "medium", "high", "xhigh", "max", "default"
        ]
    );
    assert_eq!(picker.chosen().unwrap().label, "medium", "the level now");
    assert!(screen(&state).iter().any(|line| line.contains("● medium")));
    typed(&mut state, "hi");
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        vec![Effect::Send(":reasoning high".to_owned())]
    );
    assert!(state.picker.is_none());
    // `:effort` is its other name; Esc sends nothing.
    typed(&mut state, ":effort");
    key(&mut state, KeyCode::Enter);
    assert!(state.picker.is_some());
    assert!(key(&mut state, KeyCode::Esc).is_empty());
    assert!(state.picker.is_none());
    // A click on an option picks it.
    typed(&mut state, ":reasoning");
    key(&mut state, KeyCode::Enter);
    let area = state.picker_area().unwrap();
    let max = u16::try_from(
        state
            .picker
            .as_ref()
            .unwrap()
            .choices
            .items
            .iter()
            .position(|choice| choice.label == "max")
            .unwrap(),
    )
    .unwrap();
    let clicked = state.update(Input::Terminal(crossterm::event::Event::Mouse(
        crossterm::event::MouseEvent {
            kind: crossterm::event::MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column: area.x + 3,
            row: area.y + 1 + max,
            modifiers: KeyModifiers::NONE,
        },
    )));
    assert_eq!(clicked, vec![Effect::Send(":reasoning max".to_owned())]);
}

// A pasted path is an offer: it stays in the message as pasted, Tab takes it out and attaches
// the file, and anything else pasted, or a file that is not there, offers nothing.
#[test]
fn a_pasted_path_is_attached_only_by_tab() {
    let mut state = client((80, 24), 5);
    typed(&mut state, "what is in ");
    let pasted = "/home/pat/customers.xlsx";
    let asked = state.update(Input::Terminal(Event::Paste(pasted.to_owned())));
    assert_eq!(asked, [Effect::Offer(pasted.to_owned())]);
    let offer = Offer {
        written: pasted.to_owned(),
        what: "customers.xlsx, 2.0 MB".to_owned(),
    };
    state.update(Input::Offered(offer.clone()));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("prompt: Tab attaches customers.xlsx, 2.0 MB")),
        "{:?}",
        screen(&state)
    );
    assert_eq!(
        sends(&key(&mut state, KeyCode::Tab)),
        [format!(":attach {pasted}")]
    );
    assert_eq!(state.input.text(), "what is in ");
    assert_eq!(state.focus, Focus::Input);
    // Sent as it is, the offer is gone, and Tab moves the focus as ever.
    state.update(Input::Shown(Shown::WithNext(vec!["customers.xlsx".into()])));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("prompt, with customers.xlsx"))
    );
    state.update(Input::Terminal(Event::Paste(pasted.to_owned())));
    state.update(Input::Offered(offer.clone()));
    assert_eq!(
        sends(&key(&mut state, KeyCode::Enter)),
        [format!("what is in {pasted}")]
    );
    assert!(state.offer.is_none());
    key(&mut state, KeyCode::Tab);
    assert_eq!(state.focus, Focus::Transcript);
    key(&mut state, KeyCode::Esc);
    // What was pasted is gone by the time the answer comes: nothing is offered.
    state.update(Input::Offered(offer));
    assert!(state.offer.is_none());
    // The clipboard's picture, by its key.
    assert_eq!(sends(&ctrl(&mut state, 'v')), [":attach"]);
    state.update(Input::Terminal(Event::Paste(String::new())));
    assert_eq!(sends(&key(&mut state, KeyCode::Tab)), [":attach"]);
}

// A file's password is typed where a message is, unseen and in no history, and the message
// being typed comes back after it.
#[test]
fn a_password_is_typed_unseen_and_kept_in_no_history() {
    let mut state = client((80, 24), 5);
    typed(&mut state, "half a message");
    let asks = |state: &mut ClientState, hidden| {
        state.update(Input::Shown(Shown::Asks { hidden }));
    };
    asks(&mut state, true);
    typed(&mut state, "hunter2 ");
    let shown = screen(&state).join("\n");
    assert!(shown.contains("its password, not shown"), "{shown}");
    assert!(shown.contains("•••••••") && !shown.contains("hunter"));
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        [Effect::Send("hunter2 ".into())]
    );
    assert_eq!(state.input.text(), "half a message");
    assert!(state.history.is_empty());
    // Esc leaves the file out.
    asks(&mut state, false);
    typed(&mut state, "y");
    assert_eq!(key(&mut state, KeyCode::Esc), [Effect::Send(String::new())]);
    assert_eq!(state.input.text(), "half a message");
    // A message not sent since its file was not attached is in the box again.
    key(&mut state, KeyCode::Enter);
    state.update(Input::Shown(Shown::Unsent("half a message".into())));
    assert_eq!(state.input.text(), "half a message");
}
