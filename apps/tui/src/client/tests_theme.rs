//! The client in its theme: every style drawn the theme's, its marks, labels,
//! spinner and banner, and `:theme`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use crossterm::event::{Event, KeyCode};
use oath_protocol::event_name::PublicEvent;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

use super::state::{ClientState, Effect, Focus, Input, Kind, Look, Shown};
use super::tests_input::{ctrl, key, said, snapshot, typed};
use super::themed::{Chosen, ThemeSettings};
use crate::theme::{Catalog, Depth, Element, Found, Origin};

const QUESTION: &str = "question_018f2c1e-0000-7000-8000-0000e5f6a7b8";

fn found(name: &str, text: &str) -> Found {
    Found {
        name: name.to_owned(),
        origin: Origin::Person(PathBuf::from(format!(
            "/home/me/.config/oath/themes/{name}.toml"
        ))),
        text: Ok(text.to_owned()),
    }
}

fn settings(themes: Vec<Found>, name: &str, depth: Option<Depth>) -> ThemeSettings {
    ThemeSettings {
        catalog: Arc::new(Catalog::new(themes, Vec::new())),
        name: name.to_owned(),
        chosen: Chosen::Config,
        depth,
        banner: true,
        animate: true,
        reload: None,
        notes: Vec::new(),
    }
}

/// A client of `size` in `settings`' theme, attached to the session.
fn client_in(size: (u16, u16), settings: &ThemeSettings) -> ClientState {
    let mut state = ClientState::new(
        size,
        Look {
            color: settings.depth.is_some(),
            mouse: true,
        },
    )
    .with_theme(settings);
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned()],
        snapshot: Box::new(snapshot(false)),
    }));
    state
}

fn drawn(state: &ClientState) -> ratatui::buffer::Buffer {
    let (columns, rows) = state.size;
    let mut terminal = Terminal::new(TestBackend::new(columns, rows)).unwrap();
    terminal
        .draw(|frame| super::draw::draw(frame, state))
        .unwrap();
    terminal.backend().buffer().clone()
}

fn screen(state: &ClientState) -> Vec<String> {
    let buffer = drawn(state);
    (0..buffer.area.height)
        .map(|y| {
            (0..buffer.area.width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect()
}

fn prompt(state: &mut ClientState, text: &str) {
    said(
        state,
        PublicEvent::UserMessageReceived,
        serde_json::json!({ "content": { "text": text } }),
    );
}

fn answer(state: &mut ClientState, text: &str) {
    said(
        state,
        PublicEvent::AssistantMessageCompleted,
        serde_json::json!({ "content": { "text": text } }),
    );
}

fn call(state: &mut ClientState, operation: &str, argv: &[&str], came_to: Option<&str>) {
    let arguments = serde_json::json!({ "argv": argv });
    said(
        state,
        PublicEvent::ToolCallRequested,
        serde_json::json!({ "operation_id": operation, "tool_name": "exec",
                            "arguments": { "text": arguments.to_string() } }),
    );
    if let Some(came_to) = came_to {
        said(
            state,
            PublicEvent::OperationCompleted,
            serde_json::json!({ "operation_id": operation, "observation": { "text": came_to } }),
        );
    }
}

fn turn_end(state: &mut ClientState, outcome: &str, percent: u64) {
    said(
        state,
        PublicEvent::TurnCompleted,
        serde_json::json!({ "turn_id": "turn_x", "status": "COMPLETED", "outcome": outcome,
            "usage": { "input_tokens": 1, "output_tokens": 1, "priced": "UNPRICED",
                       "invocations": 1,
                       "context": { "input_tokens": percent * 2_000, "context_limit": 200_000 } } }),
    );
}

fn used(state: &mut ClientState) {
    said(
        state,
        PublicEvent::InferenceInvocationCompleted,
        serde_json::json!({ "invocation_id": "invocation_9", "finish_reason": "STOP",
            "usage": { "input_tokens": 1200, "output_tokens": 10, "cost_micros": null,
                       "provider_reported": true, "priced": "UNPRICED" } }),
    );
}

fn question(state: &mut ClientState) {
    said(
        state,
        PublicEvent::PersonQuestionAsked,
        serde_json::json!({ "question_id": QUESTION, "question": "which branch?" }),
    );
}

/// A theme giving every element a foreground and a background of its own,
/// a spinner, a label, a rail, an input mark and a banner, so each element
/// is seen where it is drawn.
fn sentinel_theme() -> String {
    let mut text = String::from(
        "[marks]\nrail = \"┆\"\ninput = \"› \"\n[labels]\nanswer = \"ANSWER\"\nwelcome = \"WELCOME\"\n\
         [spinner]\nfaces = [\"(o)\"]\n[[banner]]\ntext = \"BANNER\"\n\
         [layout]\nstatus = [\"session\", \"folder\", \"turn\", \"usage\", \"fill\"]\n[style]\n",
    );
    for (at, element) in Element::ALL.iter().enumerate() {
        text.push_str(&format!(
            "{} = {{ fg = \"ansi:{}\", bg = \"ansi:{}\", dim = false }}\n",
            element.name(),
            16 + at,
            100 + at
        ));
    }
    text
}

fn sentinel(colour: Color) -> Option<Element> {
    let Color::Indexed(index) = colour else {
        return None;
    };
    let index = usize::from(index);
    Element::ALL
        .get(
            index
                .checked_sub(16)
                .filter(|at| *at < 84)
                .unwrap_or(usize::MAX),
        )
        .or_else(|| Element::ALL.get(index.checked_sub(100).unwrap_or(usize::MAX)))
        .copied()
}

// Every cell is drawn in a colour the theme gave an element or the terminal's
// own, and every element is drawn somewhere, so no style is drawn outside the
// theme and no element draws nothing.
#[test]
fn every_colour_drawn_is_an_elements_and_every_element_is_drawn() {
    let theme = settings(
        vec![found("sentinel", &sentinel_theme())],
        "sentinel",
        Some(Depth::TwoFiftySix),
    );
    let mut seen = BTreeSet::new();
    let mut look = |state: &ClientState| {
        let buffer = drawn(state);
        for cell in buffer.content() {
            for colour in [cell.fg, cell.bg] {
                if colour == Color::Reset {
                    continue;
                }
                let element = sentinel(colour);
                assert!(
                    element.is_some(),
                    "{colour:?} is no element's: {:?}",
                    screen(state)
                );
                seen.extend(element);
            }
        }
    };

    // The transcript's every kind, a running call, the spinner, a search
    // and a selection, the fill at a warning, and output below the view.
    let mut state = client_in((120, 40), &theme);
    state.update(Input::Shown(Shown::Line(
        "a note of the shell's".to_owned(),
    )));
    prompt(&mut state, "fix the build");
    // An answer's every kind of Markdown, so each of its elements is drawn.
    answer(
        &mut state,
        "it is **fixed**, `lib.rs` *now*, see [the log](https://example.com)\n# What changed\n\
         ```rust\nfn main() {}\n```",
    );
    call(
        &mut state,
        "op-1",
        &["cargo", "test"],
        Some("cargo succeeded\nrunning 3 tests\nok"),
    );
    call(&mut state, "op-2", &["rm", "x"], None);
    said(
        &mut state,
        PublicEvent::OperationFailed,
        serde_json::json!({ "operation_id": "op-2", "status": "FAILED", "error": "denied" }),
    );
    turn_end(&mut state, "TURN_COMPLETE", 85);
    turn_end(&mut state, "FAILED", 85);
    said(
        &mut state,
        PublicEvent::DaemonConfigurationChanged,
        serde_json::json!({ "files": [{ "path": "/home/pat/.config/oath/models.toml" }],
                            "executable_replaced": false, "restart": "oath daemon restart applies it" }),
    );
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    call(&mut state, "op-3", &["cargo", "build"], None);
    said(
        &mut state,
        PublicEvent::AgentOutputDelta,
        serde_json::json!({ "invocation_id": "invocation_1", "text": "streaming words" }),
    );
    for (what, text) in [("PROGRESS", "reading it"), ("REASONING", "which file")] {
        said(
            &mut state,
            PublicEvent::AgentThinkingDelta,
            serde_json::json!({ "invocation_id": "invocation_1", "said": what, "text": text }),
        );
    }
    ctrl(&mut state, 'o');
    look(&state);
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "it");
    key(&mut state, KeyCode::Enter);
    key(&mut state, KeyCode::Up);
    look(&state);
    for n in 0..60 {
        crate::client::tests_input::said(
            &mut state,
            PublicEvent::DaemonConfigurationChanged,
            serde_json::json!({ "files": [{ "path": format!("/f{n}") }],
                                "executable_replaced": false, "restart": "restart" }),
        );
    }
    key(&mut state, KeyCode::PageUp);
    said(
        &mut state,
        PublicEvent::DaemonConfigurationChanged,
        serde_json::json!({ "files": [{ "path": "/new" }], "executable_replaced": false,
                            "restart": "restart" }),
    );
    look(&state);

    // A question waiting, folded, a prompt held, the fill at an alarm.
    let mut state = client_in((120, 40), &theme);
    turn_end(&mut state, "TURN_COMPLETE", 97);
    question(&mut state);
    typed(&mut state, "and then");
    key(&mut state, KeyCode::Enter);
    look(&state);
    // The panel open, its answer picked.
    ctrl(&mut state, 'q');
    key(&mut state, KeyCode::Down);
    look(&state);

    // Usage, an ordinary fill, and words typed.
    let mut state = client_in((120, 40), &theme);
    used(&mut state);
    turn_end(&mut state, "TURN_COMPLETE", 10);
    typed(&mut state, "a draft");
    look(&state);

    // The popups: the keys, the history's search, a command's output with
    // a match.
    let mut state = client_in((120, 40), &theme);
    key(&mut state, KeyCode::F(1));
    look(&state);
    let mut state =
        client_in((120, 40), &theme).with_history(vec!["one".to_owned(), "two".to_owned()], 10);
    ctrl(&mut state, 'r');
    look(&state);
    let mut state = client_in((120, 40), &theme);
    state.update(Input::Shown(Shown::Overlay {
        title: "status".to_owned(),
        lines: vec!["first".to_owned(), "second".to_owned()],
    }));
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "sec");
    key(&mut state, KeyCode::Enter);
    look(&state);

    let missing: Vec<&str> = Element::ALL
        .iter()
        .filter(|element| !seen.contains(element))
        .map(|element| element.name())
        .collect();
    assert!(missing.is_empty(), "never drawn: {missing:?}");
}

// The prompt mark is the theme's, and a copy takes the prompt alone.
#[test]
fn a_prompt_is_drawn_behind_the_themes_mark_and_copied_without_it() {
    let theme = settings(
        vec![found("slate", "[marks]\nprompt = \"◇ \"\n")],
        "slate",
        Some(Depth::Sixteen),
    );
    let mut state = client_in((80, 24), &theme);
    prompt(&mut state, "fix the build");
    assert!(
        screen(&state).iter().any(|line| line == " ◇ fix the build"),
        "{:?}",
        screen(&state)
    );
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Char('y')),
        vec![Effect::Copy("fix the build".to_owned())]
    );
    // A search for the prompt's words finds them; the default draws `› `.
    let mut plain = client_in((80, 24), &ThemeSettings::built_in(true));
    prompt(&mut plain, "fix the build");
    assert!(screen(&plain).iter().any(|line| line == " › fix the build"));
}

// An answer's label is a line above it, never selected apart, searched or
// copied; the rail stands in what a call returned.
#[test]
fn an_answers_label_stands_above_it_and_the_rail_beside_what_a_call_returned() {
    let theme = settings(
        vec![found(
            "slate",
            "[labels]\nanswer = \" ◆ SLATE \"\n[marks]\nrail = \"┆\"\ncall_done = \"+\"\n",
        )],
        "slate",
        Some(Depth::Sixteen),
    );
    let mut state = client_in((80, 24), &theme);
    answer(&mut state, "it is fixed");
    call(
        &mut state,
        "op-1",
        &["cargo", "test"],
        Some("cargo succeeded\nrunning 3 tests"),
    );
    let lines = screen(&state);
    let at = lines
        .iter()
        .position(|line| line == "  ◆ SLATE")
        .expect("the label");
    assert_eq!(lines[at + 1], " it is fixed");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("   + ran cargo test")),
        "{lines:?}"
    );
    ctrl(&mut state, 'o');
    let lines = screen(&state);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("   + ran cargo test")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line == "     ┆ running 3 tests"),
        "{lines:?}"
    );
    // A search for the label's words finds nothing.
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "SLATE");
    key(&mut state, KeyCode::Enter);
    assert!(state.search.as_ref().is_some_and(|s| s.matches.is_empty()));
    key(&mut state, KeyCode::Esc);
    // The answer copied is its text alone.
    key(&mut state, KeyCode::Up);
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Char('y')),
        vec![Effect::Copy("it is fixed".to_owned())]
    );
}

// The banner is the transcript's first rows when the client opens, dropped
// whole where it does not fit, never selected, searched or printed on exit, and
// hidden by `[shell] banner = false`.
#[test]
fn the_banner_opens_the_transcript_whole_or_not_at_all_and_is_never_printed() {
    let text = "[labels]\nwelcome = \"good evening\"\ngoodbye = \"good night\"\n\
                [[banner]]\ntext = \"  LANTERN   ::   THE NIGHT SHIFT\"\n\
                [[banner]]\ntext = \"  a second line, lower\"\n";
    let theme = settings(vec![found("slate", text)], "slate", Some(Depth::TrueColour));
    let mut state = client_in((80, 24), &theme);
    let lines = screen(&state);
    // Below the header, the transcript's first rows.
    assert_eq!(lines[1], "   LANTERN   ::   THE NIGHT SHIFT");
    assert_eq!(lines[2], "   a second line, lower");
    assert_eq!(lines[3], " good evening");
    prompt(&mut state, "go");
    key(&mut state, KeyCode::Tab);
    for _ in 0..10 {
        key(&mut state, KeyCode::Up);
    }
    assert_ne!(state.selected, Some(0), "the banner is never selected");
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "LANTERN");
    key(&mut state, KeyCode::Enter);
    assert!(state.search.as_ref().is_some_and(|s| s.matches.is_empty()));
    let printed = super::exit_lines(&state, 80, true);
    assert!(
        !printed.iter().any(|line| line.contains("LANTERN")),
        "{printed:?}"
    );
    assert_eq!(printed.last().map(String::as_str), Some("good night"));

    // Narrower than its widest line, it is dropped whole.
    let narrow = client_in((30, 24), &theme);
    assert!(
        !screen(&narrow)
            .iter()
            .any(|line| line.contains("second line"))
    );

    let mut hidden = theme.clone();
    hidden.banner = false;
    let state = client_in((80, 24), &hidden);
    assert!(state.messages.iter().all(|m| m.kind != Kind::Banner));
}

// The spinner turns while a turn runs and nothing waits on the person, padded
// so the words after it never move, its verb after oath's words; never in the
// default, while a question waits, or with `[shell] animate = false`.
#[test]
fn the_spinner_turns_only_while_a_turn_runs_and_nothing_waits() {
    let text = "[spinner]\nfaces = [\"(o)\", \"(//)\"]\nverbs = [\"sharpening pencils\"]\n";
    let theme = settings(vec![found("slate", text)], "slate", Some(Depth::Sixteen));
    let status = |state: &ClientState| screen(state).last().cloned().unwrap_or_default();
    let mut state = client_in((120, 24), &theme);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    let first = status(&state);
    assert!(first.contains("(o)  running"), "{first}");
    assert!(first.contains(": sharpening pencils"), "{first}");
    state.update(Input::Tick);
    let second = status(&state);
    assert!(second.contains("(//) running"), "{second}");
    assert_eq!(
        first.find("running"),
        second.find("running"),
        "the words stay"
    );
    question(&mut state);
    assert!(
        !status(&state).contains("(o)") && !status(&state).contains("(//)"),
        "{}",
        status(&state)
    );

    let mut still = theme.clone();
    still.animate = false;
    let mut state = client_in((120, 24), &still);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(!status(&state).contains("(o)"), "{}", status(&state));

    let mut plain = client_in((120, 24), &ThemeSettings::built_in(true));
    said(&mut plain, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(
        status(&plain).contains("…4f2a1c9b · running"),
        "{}",
        status(&plain)
    );
}

// A bar that names the folder, short of room, leaves out the cost first, then
// the folder.
#[test]
fn short_of_room_a_bar_naming_the_folder_drops_the_cost_then_the_folder() {
    let text = "[layout]\nstatus = [\"session\", \"folder\", \"turn\", \"usage\", \"fill\"]\n";
    let theme = settings(vec![found("roomy", text)], "roomy", Some(Depth::Sixteen));
    let status = |state: &ClientState| screen(state).last().cloned().unwrap_or_default();
    let mut state = client_in((100, 24), &theme);
    used(&mut state);
    assert!(
        status(&state).ends_with("/home/pat/project · idle · 1.2k in 10 out · not priced"),
        "{}",
        status(&state)
    );
    state.update(Input::Terminal(Event::Resize(60, 24)));
    assert_eq!(
        status(&state),
        " …4f2a1c9b · /home/pat/project · idle · 1.2k in 10 out"
    );
    state.update(Input::Terminal(Event::Resize(50, 24)));
    assert_eq!(status(&state), "…4f2a1c9b · idle · 1.2k in 10 out");
}

// A layout orders the bar's parts, and a part it leaves out comes back while it
// warns.
#[test]
fn a_layout_orders_the_bar_and_a_part_that_warns_comes_back() {
    let text = "[layout]\nstatus = [\"usage\", \"session\"]\n";
    let theme = settings(vec![found("terse", text)], "terse", Some(Depth::Sixteen));
    let status = |state: &ClientState| screen(state).last().cloned().unwrap_or_default();
    let mut state = client_in((120, 24), &theme);
    used(&mut state);
    turn_end(&mut state, "TURN_COMPLETE", 10);
    let line = status(&state);
    assert!(line.trim_start().starts_with("1.2k in"), "{line}");
    assert!(line.find("1.2k in") < line.find("…4f2a1c9b"), "{line}");
    assert!(!line.contains("idle") && !line.contains("ctx"), "{line}");
    turn_end(&mut state, "TURN_COMPLETE", 85);
    assert!(status(&state).contains("ctx 85%"), "{}", status(&state));
    question(&mut state);
    assert!(
        status(&state).contains("waiting on you"),
        "{}",
        status(&state)
    );
}

// A chosen theme that cannot be used is not used; the client opens in the
// default and says why, naming the file, line and key, and never refuses to
// open.
#[test]
fn a_chosen_theme_that_cannot_be_used_opens_the_client_in_the_default_saying_why() {
    let theme = settings(
        vec![found(
            "close",
            "[style]\n\nquestions = { fg = \"#303030\", bg = \"#323232\" }\n",
        )],
        "close",
        Some(Depth::TwoFiftySix),
    );
    let state = client_in((120, 24), &theme);
    assert_eq!(state.theme.theme().name, "default");
    let shown = screen(&state).join("\n");
    assert!(
        shown.contains("the theme close is not used, and the client opened in the default"),
        "{shown}"
    );
    assert!(shown.contains("close.toml:3:1: style.questions"), "{shown}");
    let missing = client_in(
        (120, 24),
        &settings(Vec::new(), "nowhere", Some(Depth::Sixteen)),
    );
    assert!(screen(&missing).join("\n").contains("oath theme list"));
}

// `:theme` lists the themes, the one in use marked; `:theme <name>` switches
// this client alone and says so; one that cannot be used leaves the screen as
// it was.
#[test]
fn theme_lists_switches_this_client_and_refuses_what_cannot_be_used() {
    let theme = settings(
        vec![
            found(
                "dusk",
                "description = \"evening\"\n[marks]\nprompt = \"◇ \"\n",
            ),
            found("bad", "[style]\npanel = { fg = \"blue\", bg = \"blue\" }\n"),
            found("Upper", ""),
        ],
        "default",
        Some(Depth::Sixteen),
    );
    let mut state = client_in((120, 40), &theme);
    prompt(&mut state, "fix it");
    // `:theme` alone offers every theme to pick, the one in use marked, a
    // person's own saying so, and a file refused said in the transcript, since
    // the picker cannot offer it.
    typed(&mut state, ":theme");
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    let picker = state.picker.clone().expect("a picker");
    let named = |label: &str| {
        picker
            .choices
            .items
            .iter()
            .find(|choice| choice.label == label)
            .cloned()
            .unwrap_or_else(|| panic!("{label}: {:?}", picker.choices))
    };
    assert!(named("default").current);
    assert_eq!(named("dusk").detail, "evening  (yours)");
    assert_eq!(named("dusk").line, ":theme dusk");
    let refused = &state.messages.last().unwrap().text;
    assert!(
        refused.contains("Upper.toml") && refused.contains("named as no theme"),
        "{refused}"
    );
    // Moving through it shows each theme; Esc puts the one in use back.
    key(&mut state, KeyCode::End);
    let last = picker.choices.items.last().unwrap().label.clone();
    assert_eq!(state.theme.theme().name, last);
    key(&mut state, KeyCode::Esc);
    assert!(state.picker.is_none());
    assert_eq!(state.theme.theme().name, "default");
    assert_eq!(state.themes.chosen, Chosen::Config, "as it was");
    // Enter keeps the one picked, as `:theme <name>` does, and the choice is
    // no prompt kept in the history.
    typed(&mut state, ":theme");
    key(&mut state, KeyCode::Enter);
    typed(&mut state, "dusk");
    key(&mut state, KeyCode::Enter);
    assert_eq!(state.theme.theme().name, "dusk");
    assert_eq!(state.themes.chosen, Chosen::Switched);
    assert!(!state.history.iter().any(|entry| entry == ":theme dusk"));
    typed(&mut state, ":theme default");
    key(&mut state, KeyCode::Enter);
    // Every name listed is one `:theme <name>` takes.
    typed(&mut state, ":theme dusk");
    key(&mut state, KeyCode::Enter);
    assert_eq!(state.theme.theme().name, "dusk");
    assert_eq!(state.themes.chosen, Chosen::Switched);
    assert!(screen(&state).iter().any(|line| line == " ◇ fix it"));
    assert!(
        state.notice.as_ref().is_some_and(
            |(n, _)| n.contains("for this client") && n.contains("[shell] theme = \"dusk\"")
        ),
        "{:?}",
        state.notice
    );
    let before = screen(&state);
    typed(&mut state, ":theme bad");
    key(&mut state, KeyCode::Enter);
    assert_eq!(state.theme.theme().name, "dusk");
    let refusal = &state.messages.last().unwrap().text;
    assert!(
        refusal.contains("the theme bad is not used; the client stays in dusk"),
        "{refusal}"
    );
    assert_eq!(&screen(&state)[..3], &before[..3]);
    // A name that is no theme's is never echoed.
    typed(&mut state, ":theme \u{1b}[2J");
    key(&mut state, KeyCode::Enter);
    assert!(
        state
            .messages
            .last()
            .unwrap()
            .text
            .contains("a theme of that name")
    );
}

// `:theme reload` asks the loop to read the themes again, and a theme in use
// that now fails is kept, saying why.
#[test]
fn theme_reload_reads_again_and_keeps_a_theme_that_now_fails() {
    let theme = settings(
        vec![found("dusk", "[marks]\nprompt = \"◇ \"\n")],
        "dusk",
        Some(Depth::Sixteen),
    );
    let mut state = client_in((120, 40), &theme);
    typed(&mut state, ":theme reload");
    assert_eq!(key(&mut state, KeyCode::Enter), vec![Effect::ReloadThemes]);
    let changed = Catalog::new(
        vec![found("dusk", "[marks]\nprompt = \"» \"\n")],
        Vec::new(),
    );
    state.update(Input::Themes(Arc::new(changed)));
    assert_eq!(state.theme.theme().marks.prompt, "» ");
    let broken = Catalog::new(vec![found("dusk", "[marks]\nprompt = 3\n")], Vec::new());
    state.update(Input::Themes(Arc::new(broken)));
    assert_eq!(state.theme.theme().marks.prompt, "» ");
    assert!(
        state
            .messages
            .last()
            .unwrap()
            .text
            .contains("now cannot be used")
    );
}

// With `border = "none"` the borders are spaces, so nothing moves, and the
// focused pane's title is still told apart.
#[test]
fn borders_of_none_keep_their_cells_and_the_focused_title_stands_out() {
    let theme = settings(
        vec![found("bare", "[marks]\nborder = \"none\"\n")],
        "bare",
        Some(Depth::Sixteen),
    );
    let state = client_in((80, 24), &theme);
    let plain = client_in((80, 24), &ThemeSettings::built_in(true));
    let (bare, lined) = (screen(&state), screen(&plain));
    assert_eq!(bare.len(), lined.len());
    let input_top = lined
        .iter()
        .position(|line| line.contains(" prompt "))
        .unwrap();
    assert!(bare[input_top].contains(" prompt"), "{bare:?}");
    assert!(
        !bare
            .iter()
            .any(|line| line.contains('─') || line.contains('│')),
        "{bare:?}"
    );
    assert_eq!(state.focus, Focus::Input);
    // The default tells the focused pane by its title drawn in full, the
    // others a step down.
    let buffer = drawn(&state);
    let y = u16::try_from(input_top).unwrap();
    let x = u16::try_from(
        bare[input_top][..bare[input_top].find("prompt").unwrap()]
            .chars()
            .count(),
    )
    .unwrap();
    let dim = ratatui::style::Modifier::DIM;
    assert!(!buffer[(x, y)].modifier.contains(dim), "focused");
    let mut away = state;
    key(&mut away, KeyCode::Tab);
    assert_ne!(away.focus, Focus::Input);
    assert!(drawn(&away)[(x, y)].modifier.contains(dim), "not focused");
}

// With no colour, `mono`'s styles, the theme's marks kept.
#[test]
fn no_colour_draws_monos_styles_with_the_themes_marks() {
    let theme = settings(
        vec![found(
            "slate",
            "[palette]\nhot = \"#FF0000\"\n[style]\nprompt = \"hot\"\n[marks]\nprompt = \"◇ \"\n",
        )],
        "slate",
        None,
    );
    let mut state = client_in((80, 24), &theme);
    prompt(&mut state, "fix the build");
    let buffer = drawn(&state);
    assert!(
        buffer
            .content()
            .iter()
            .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset)
    );
    assert!(screen(&state).iter().any(|line| line == " ◇ fix the build"));
}

// A theme's `base` paints every cell the client draws, overlays among them.
#[test]
fn the_canvas_is_painted_in_every_cell_overlays_among_them() {
    let theme = settings(Vec::new(), "nord", Some(Depth::TrueColour));
    let mut state = client_in((80, 24), &theme);
    key(&mut state, KeyCode::F(1));
    let buffer = drawn(&state);
    let canvas = Color::Rgb(0x2E, 0x34, 0x40);
    let bar = Color::Rgb(0x3B, 0x42, 0x52);
    assert!(
        buffer.content().iter().all(|cell| cell.bg == canvas
            || cell.bg == bar
            || cell.modifier.contains(ratatui::style::Modifier::REVERSED)),
        "a cell left unpainted"
    );
}
