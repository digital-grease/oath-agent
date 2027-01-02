//! The questions panel, answering in place, the held prompt, the overlays
//! and the one list of commands, driven through the state's update function and
//! drawn into Ratatui's `TestBackend`, the screens held as text lines in the
//! tests.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use oath_protocol::dto::{ApprovalAnswer, ApprovalReach, ReachLifetime};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::state::{ClientState, Effect, Focus, Input, Look, Shown};

const SESSION: &str = "session_018f2c1e-0000-7000-8000-00004f2a1c9b";
const APPROVAL: &str = "approval_018f2c1e-0000-7000-8000-0000a1b2c3d4";
const QUESTION: &str = "question_018f2c1e-0000-7000-8000-0000e5f6a7b8";

fn snapshot() -> oath_protocol::dto::SessionSnapshot {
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
        session_id: Some(SESSION.parse().unwrap()),
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data,
    }
}

fn client(size: (u16, u16)) -> ClientState {
    let mut state = ClientState::new(
        size,
        Look {
            color: false,
            mouse: true,
        },
    )
    .with_history(Vec::new(), 10);
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned()],
        snapshot: Box::new(snapshot()),
    }));
    state
}

fn said(state: &mut ClientState, event: PublicEvent, data: serde_json::Value) -> Vec<Effect> {
    state.update(Input::Shown(Shown::Frame(Box::new(frame(event, data)))))
}

fn key(state: &mut ClientState, code: KeyCode) -> Vec<Effect> {
    state.update(Input::Terminal(Event::Key(KeyEvent::new(
        code,
        KeyModifiers::NONE,
    ))))
}

fn ctrl(state: &mut ClientState, c: char) -> Vec<Effect> {
    state.update(Input::Terminal(Event::Key(KeyEvent::new(
        KeyCode::Char(c),
        KeyModifiers::CONTROL,
    ))))
}

fn typed(state: &mut ClientState, text: &str) {
    for c in text.chars() {
        key(state, KeyCode::Char(c));
    }
}

fn enter(state: &mut ClientState, text: &str) -> Vec<String> {
    typed(state, text);
    sends(&key(state, KeyCode::Enter))
}

fn sends(effects: &[Effect]) -> Vec<String> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(line) => Some(line.clone()),
            _ => None,
        })
        .collect()
}

fn screen(state: &ClientState) -> Vec<String> {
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

/// Each answer's reach as the host gives it: the three grants over the
/// workspace asked about, the standing rule over the root it was made from.
fn reach(answers: &[ApprovalAnswer]) -> serde_json::Value {
    let reach: Vec<ApprovalReach> = answers
        .iter()
        .map(|answer| {
            let lasts = ReachLifetime::of(*answer);
            ApprovalReach {
                answer: *answer,
                lasts,
                resource: lasts.map(|lasts| {
                    if lasts == ReachLifetime::Standing {
                        "workspace root".to_owned()
                    } else {
                        "workspace view".to_owned()
                    }
                }),
            }
        })
        .collect();
    serde_json::to_value(reach).unwrap()
}

const EVERY: [ApprovalAnswer; 5] = [
    ApprovalAnswer::Denied,
    ApprovalAnswer::AllowedOnce,
    ApprovalAnswer::AllowedTask,
    ApprovalAnswer::AllowedSession,
    ApprovalAnswer::AllowedPolicy,
];

fn asked(state: &mut ClientState, answers: Option<&[ApprovalAnswer]>) {
    let mut data = serde_json::json!({
        "approval_id": APPROVAL,
        "capability": "process.exec",
        "resource": "workspace view",
        "reason": "build the crate",
    });
    if let Some(answers) = answers {
        data["reach"] = reach(answers);
    }
    said(state, PublicEvent::ApprovalRequested, data);
}

fn question(state: &mut ClientState) {
    said(
        state,
        PublicEvent::PersonQuestionAsked,
        serde_json::json!({ "question_id": QUESTION, "question": "which branch?" }),
    );
}

fn panel_lines(state: &ClientState) -> Vec<String> {
    screen(state)
        .into_iter()
        .map(|line| line.chars().skip(80).collect::<String>())
        .collect()
}

// The panel is folded until the person opens it, a line at the transcript's
// foot saying how many wait, and a question arriving neither opens it nor takes
// the focus, the status bar counting it; opened, at 120 by 40 it stands beside
// the transcript, every pending question in it oldest first, the selected one
// opened with each answer and its reach, a standing rule's its own scope; Esc,
// or Ctrl-Q again, folds it.
#[test]
fn the_panel_stands_beside_the_transcript_at_one_hundred_and_twenty_by_forty() {
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    question(&mut state);
    assert_eq!(
        state.focus,
        Focus::Input,
        "a question never takes the focus"
    );
    assert!(state.panel_area().is_none(), "nor opens the panel");
    let lines = screen(&state);
    assert_eq!(
        lines[35], "  ▸ 2 questions waiting: Ctrl-Q or a click opens the questions",
        "{lines:?}"
    );
    assert!(
        !lines[1].contains('│'),
        "the transcript has every column: {lines:?}"
    );
    assert_eq!(
        state.areas().transcript.height,
        34,
        "the line has a row of its own, hiding none of the transcript's"
    );
    assert!(lines[39].ends_with("2 waiting: Ctrl-Q"), "{lines:?}");
    ctrl(&mut state, 'q');
    assert_eq!(state.focus, Focus::Panel);
    let panel = panel_lines(&state);
    // Below the header, the panel's first row is its title.
    assert_eq!(panel[0], "");
    assert_eq!(
        panel[1..13],
        [
            "│ ▾ questions: 2 waiting; Esc folds",
            "│? process.exec: build the crate",
            "│(…a1b2c3d4)",
            "│  d  deny",
            "│  o  once     this call only:",
            "│process.exec on workspace view",
            "│  t  task     process.exec on",
            "│workspace view until this task ends",
            "│  s  session  process.exec on",
            "│workspace view until this session ends",
            "│  p  policy   a standing rule for you:",
            "│process.exec on workspace root, in",
        ]
    );
    assert!(
        panel
            .iter()
            .any(|line| line == "│  d o t s p to answer, Enter for all"),
        "{panel:?}"
    );
    assert!(
        panel
            .iter()
            .any(|line| line == "│? which branch? (…e5f6a7b8)"),
        "{panel:?}"
    );
    // Opened, Tab goes on from it and comes back to it; Esc folds it and
    // gives the focus back.
    key(&mut state, KeyCode::Tab);
    assert_eq!(state.focus, Focus::Input);
    key(&mut state, KeyCode::Tab);
    key(&mut state, KeyCode::Tab);
    assert_eq!(state.focus, Focus::Panel);
    key(&mut state, KeyCode::Esc);
    assert_eq!(state.focus, Focus::Input);
    assert!(state.panel_area().is_none());
    ctrl(&mut state, 'q');
    assert_eq!(state.focus, Focus::Panel);
    // Ctrl-Q again folds it.
    ctrl(&mut state, 'q');
    assert!(state.panel_area().is_none());
    assert_eq!(state.focus, Focus::Input);
}

// At 80 by 24 the panel is folded to a line at the transcript's foot while a
// question waits, the focus where it was; Ctrl-Q opens it as an overlay over
// the transcript's foot and moves to it, Esc folds it, and it folds once none
// waits.
#[test]
fn the_panel_is_an_overlay_at_eighty_by_twenty_four_that_opens_and_closes() {
    let mut state = client((80, 24));
    assert!(state.panel_area().is_none());
    asked(&mut state, Some(&EVERY));
    assert_eq!(state.focus, Focus::Input);
    assert!(state.panel_area().is_none(), "folded");
    assert!(
        screen(&state)
            .iter()
            .any(|line| line == "  ▸ 1 question waiting: Ctrl-Q or a click opens the questions"),
        "{:?}",
        screen(&state)
    );
    ctrl(&mut state, 'q');
    let lines = screen(&state);
    let top = lines
        .iter()
        .position(|line| line.starts_with(" ╭ ▾ questions: 1 waiting"))
        .expect("the overlay's border");
    assert_eq!(
        lines[top..top + 8],
        [
            " ╭ ▾ questions: 1 waiting; Esc folds ─────────────────────────────────────────╮",
            " │? process.exec: build the crate (…a1b2c3d4)                                 │",
            " │  d  deny                                                                   │",
            " │  o  once     this call only: process.exec on workspace view                │",
            " │  t  task     process.exec on workspace view until this task ends           │",
            " │  s  session  process.exec on workspace view until this session ends        │",
            " │  p  policy   a standing rule for you: process.exec on workspace root, in   │",
            " │every session, until you withdraw it                                        │",
        ]
    );
    // Esc in it folds it; Ctrl-Q opens it again and moves to it.
    assert_eq!(state.focus, Focus::Panel);
    key(&mut state, KeyCode::Esc);
    assert!(state.panel_area().is_none());
    assert_eq!(state.focus, Focus::Input);
    ctrl(&mut state, 'q');
    assert!(state.panel_area().is_some());
    // The host's end of it closes it, the focus given back.
    said(
        &mut state,
        PublicEvent::ApprovalGranted,
        serde_json::json!({ "approval_id": APPROVAL, "resolution": "ALLOWED_ONCE" }),
    );
    assert!(state.panel_area().is_none());
    assert_eq!(state.focus, Focus::Input);
    assert!(!screen(&state).iter().any(|line| line.contains("questions")));
}

// Each of the five answers is given from the panel by its letter, by the arrows
// and Enter, and by `:a` from the input box, each sent as the `:a` the session
// loop answers through `approval.resolve`, naming the approval whole; a policy
// answer is sent only after its second yes, with `yes`.
#[test]
fn each_answer_is_given_by_its_letter_by_the_arrows_and_by_colon_a() {
    for (answer, letter) in [
        (ApprovalAnswer::Denied, 'd'),
        (ApprovalAnswer::AllowedOnce, 'o'),
        (ApprovalAnswer::AllowedTask, 't'),
        (ApprovalAnswer::AllowedSession, 's'),
    ] {
        let wanted = vec![format!(":a {APPROVAL} {letter}")];
        // By its letter.
        let mut state = client((120, 40));
        asked(&mut state, Some(&EVERY));
        ctrl(&mut state, 'q');
        assert_eq!(sends(&key(&mut state, KeyCode::Char(letter))), wanted);
        assert_eq!(
            state
                .questions
                .approval(APPROVAL.parse().unwrap())
                .unwrap()
                .sent,
            Some(answer)
        );
        // By the arrows and Enter.
        let mut state = client((120, 40));
        asked(&mut state, Some(&EVERY));
        ctrl(&mut state, 'q');
        let at = EVERY.iter().position(|a| *a == answer).unwrap();
        for _ in 0..=at {
            key(&mut state, KeyCode::Down);
        }
        assert_eq!(state.panel.answer, Some(answer));
        assert_eq!(sends(&key(&mut state, KeyCode::Enter)), wanted);
        // By `:a`, the oldest and by its short id.
        let mut state = client((120, 40));
        asked(&mut state, Some(&EVERY));
        assert_eq!(enter(&mut state, &format!(":a {letter}")), wanted);
        let mut state = client((120, 40));
        asked(&mut state, Some(&EVERY));
        assert_eq!(enter(&mut state, &format!(":a a1b2c3d4 {letter}")), wanted);
    }
    // A policy answer: asked again in the panel, sent on the second `p`.
    let policy = vec![format!(":a {APPROVAL} p yes")];
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    ctrl(&mut state, 'q');
    assert!(sends(&key(&mut state, KeyCode::Char('p'))).is_empty());
    assert!(
        panel_lines(&state)
            .iter()
            .any(|line| line.contains("a standing rule for you: `p` again")),
        "{:?}",
        panel_lines(&state)
    );
    // Esc withdraws the second question, the approval still unanswered.
    key(&mut state, KeyCode::Esc);
    assert_eq!(state.panel.confirm, None);
    assert!(sends(&key(&mut state, KeyCode::Char('p'))).is_empty());
    assert_eq!(sends(&key(&mut state, KeyCode::Char('p'))), policy);
    // From the input box too: asked again in the panel, then sent.
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    assert!(enter(&mut state, ":a p").is_empty());
    assert_eq!(state.focus, Focus::Panel);
    assert_eq!(sends(&key(&mut state, KeyCode::Char('p'))), policy);
    // Typed with its yes, the person's second yes is the word.
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    assert_eq!(enter(&mut state, ":a p yes"), policy);
}

// The answers offered are those whose reach the host gave: a question it gave
// none for offers `deny` alone, whatever is pressed or typed; one asked for a
// secret's value offers what the host would take.
#[test]
fn an_answer_whose_reach_was_not_given_is_never_sent() {
    let mut state = client((120, 40));
    asked(&mut state, None);
    ctrl(&mut state, 'q');
    for letter in ['o', 't', 's', 'p'] {
        assert!(
            sends(&key(&mut state, KeyCode::Char(letter))).is_empty(),
            "{letter}"
        );
        assert!(
            sends(&key(&mut state, KeyCode::Char(letter))).is_empty(),
            "{letter}"
        );
    }
    key(&mut state, KeyCode::Esc);
    for typed in [":a o", ":a p yes", ":a t"] {
        assert!(enter(&mut state, typed).is_empty(), "{typed}");
    }
    assert_eq!(enter(&mut state, ":a d"), vec![format!(":a {APPROVAL} d")]);
    let mut state = client((120, 40));
    asked(
        &mut state,
        Some(&[ApprovalAnswer::Denied, ApprovalAnswer::AllowedOnce]),
    );
    ctrl(&mut state, 'q');
    assert!(sends(&key(&mut state, KeyCode::Char('s'))).is_empty());
    assert_eq!(
        sends(&key(&mut state, KeyCode::Char('o'))),
        vec![format!(":a {APPROVAL} o")]
    );
}

// A click on an answer gives it, a policy answer asked again; a click on a
// question selects it.
#[test]
fn a_click_on_an_answer_gives_it() {
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    let click = |state: &mut ClientState, row: u16| {
        state.update(Input::Terminal(Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 100,
            row,
            modifiers: KeyModifiers::NONE,
        })))
    };
    // Folded, a click on its line opens it; on its title, folds it.
    let bar = state.panel_bar().expect("folded").0;
    assert!(sends(&click(&mut state, bar.y)).is_empty());
    assert!(state.panel_area().is_some(), "opened by a click");
    // Its title is the panel's first row, below the header.
    assert!(sends(&click(&mut state, 1)).is_empty());
    assert!(
        state.panel_area().is_none(),
        "folded by a click on its title"
    );
    ctrl(&mut state, 'q');
    // The panel's rows below its title: the question, then `deny` and
    // `once` after the question's second row.
    assert!(sends(&click(&mut state, 2)).is_empty());
    assert_eq!(state.focus, Focus::Panel);
    assert_eq!(
        sends(&click(&mut state, 5)),
        vec![format!(":a {APPROVAL} o")]
    );
    let mut state = client((120, 40));
    asked(&mut state, Some(&EVERY));
    ctrl(&mut state, 'q');
    assert!(sends(&click(&mut state, 11)).is_empty());
    assert_eq!(state.panel.confirm, Some(APPROVAL.parse().unwrap()));
}

// A prompt typed while the agent's question waits is held, shown above the input
// box, never sent as the answer, and sent once the turn has ended and nothing
// waits; a second is kept in the box; `:drop` discards the held one. An approval
// is never answered by words, so they are said to the turn that waits for one.
#[test]
fn a_prompt_typed_while_a_question_waits_is_held_then_sent_when_the_turn_ends() {
    let mut state = client((80, 24));
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    question(&mut state);
    assert!(enter(&mut state, "and then the docs").is_empty());
    assert_eq!(state.held.as_deref(), Some("and then the docs"));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("held until the turn ends: and then the docs")),
        "{:?}",
        screen(&state)
    );
    assert!(enter(&mut state, "and a second").is_empty());
    assert_eq!(state.input.text(), "and a second");
    // The approval answered and ended: the turn has not ended, so still
    // held.
    said(
        &mut state,
        PublicEvent::PersonQuestionAnswered,
        serde_json::json!({ "question_id": QUESTION, "answer": "main" }),
    );
    assert!(state.held.is_some());
    // A turn waiting is no turn's end.
    assert!(
        sends(&said(
            &mut state,
            PublicEvent::TurnCompleted,
            serde_json::json!({ "outcome": "WAITING" })
        ))
        .is_empty()
    );
    assert_eq!(
        sends(&said(
            &mut state,
            PublicEvent::TurnCompleted,
            serde_json::json!({ "outcome": "TURN_COMPLETE" })
        )),
        vec!["and then the docs".to_owned()]
    );
    assert!(state.held.is_none());
    // `:drop` discards one, which is never sent.
    let mut state = client((80, 24));
    question(&mut state);
    assert!(enter(&mut state, "never sent").is_empty());
    assert!(enter(&mut state, ":drop").is_empty());
    assert!(state.held.is_none());
    said(
        &mut state,
        PublicEvent::PersonQuestionAnswered,
        serde_json::json!({ "question_id": QUESTION, "answer": "main" }),
    );
    assert!(
        sends(&said(
            &mut state,
            PublicEvent::TurnCompleted,
            serde_json::json!({ "outcome": "POLICY_BLOCKED" })
        ))
        .is_empty()
    );
    // With nothing waiting, a prompt is sent as before; and so it is while an
    // approval waits.
    assert_eq!(enter(&mut state, "go on"), vec!["go on".to_owned()]);
    asked(&mut state, Some(&EVERY));
    assert_eq!(
        enter(&mut state, "not the lock file"),
        ["not the lock file"]
    );
    assert!(state.held.is_none());
    // One kept for the next turn is held as any is while the question waits.
    question(&mut state);
    assert!(enter(&mut state, ":next and the docs").is_empty());
    assert_eq!(state.held.as_deref(), Some(":next and the docs"));
}

// Words said to a turn at work are the person's, marked until the agent has read them; the mark
// alone then goes.
#[test]
fn what_is_said_to_a_turn_is_marked_until_its_agent_has_read_it() {
    let mut state = client((80, 24));
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    let words =
        |now: bool| serde_json::json!({ "content": { "text": "and its docs" }, "now": now });
    let shown = |state: &ClientState| screen(state).join("\n");
    said(&mut state, PublicEvent::TurnMessageReceived, words(false));
    assert!(shown(&state).contains("and its docs"));
    assert!(shown(&state).contains("reads this when what it is doing is done"));
    said(
        &mut state,
        PublicEvent::TurnMessageHeard,
        serde_json::json!({ "messages": [] }),
    );
    assert!(shown(&state).contains("and its docs"));
    assert!(!shown(&state).contains("reads this"), "{}", shown(&state));
    said(&mut state, PublicEvent::TurnMessageReceived, words(true));
    assert!(shown(&state).contains("your agent stops to read this"));
}

// Words that were taken back are marked no more, what was said beside them is, and it is said that no
// answer comes to them.
#[test]
fn words_that_were_taken_back_wait_to_be_read_no_more() {
    let mut state = client((80, 24));
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    for (id, text) in [("event_1", "and its docs"), ("event_2", "and its tests")] {
        let words = serde_json::json!({ "content": { "text": text }, "message_id": id });
        said(&mut state, PublicEvent::TurnMessageReceived, words);
    }
    let shown = |state: &ClientState| screen(state).join("\n");
    assert_eq!(
        shown(&state).matches("your agent reads this when").count(),
        2
    );
    let back = serde_json::json!({ "message": "event_1" });
    said(&mut state, PublicEvent::TurnMessageWithdrawn, back);
    let now = shown(&state);
    assert_eq!(
        now.matches("your agent reads this when").count(),
        1,
        "{now}"
    );
    assert!(now.contains("you took back what you said"), "{now}");
}

// What is a prompt is told as the session loop tells it, by the one table: a
// line beginning with `:` and no letter is a prompt, held while a question
// waits as any prompt is, never sent to be taken as a new one; and a prompt
// composed in the person's editor is held as one typed is, a second kept in the
// box.
#[test]
fn a_prompt_is_held_while_a_question_waits_however_it_begins_or_wherever_it_was_composed() {
    let mut state = client((80, 24));
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    question(&mut state);
    assert!(enter(&mut state, ":) and the docs").is_empty());
    assert_eq!(state.held.as_deref(), Some(":) and the docs"));
    assert!(enter(&mut state, ":drop").is_empty());
    assert!(state.held.is_none());
    // A command the table names is still a command, never held.
    assert_eq!(enter(&mut state, ":status"), vec![":status".to_owned()]);
    assert!(state.held.is_none());

    let composed = state.update(Input::Composed(Ok(Some(
        "composed\nin the editor".to_owned(),
    ))));
    assert!(sends(&composed).is_empty(), "{composed:?}");
    assert_eq!(state.held.as_deref(), Some("composed\nin the editor"));
    assert!(state.input.is_empty());
    let second = state.update(Input::Composed(Ok(Some("a second".to_owned()))));
    assert!(sends(&second).is_empty(), "{second:?}");
    assert_eq!(state.input.text(), "a second");
    said(
        &mut state,
        PublicEvent::PersonQuestionAnswered,
        serde_json::json!({ "question_id": QUESTION, "answer": "main" }),
    );
    assert_eq!(
        sends(&said(
            &mut state,
            PublicEvent::TurnCompleted,
            serde_json::json!({ "outcome": "TURN_COMPLETE" })
        )),
        vec!["composed\nin the editor".to_owned()]
    );
}

// The agent's question is never answered by a prompt typed before the person
// chose it: that prompt is held; Enter on it in the panel turns the input box
// to its answer, labelled with it, the next Enter sending it by `:answer`, and
// Esc turns it back to a prompt. `d` says that they would rather not.
#[test]
fn the_agents_question_is_answered_only_once_the_person_chose_it() {
    let mut state = client((120, 40));
    question(&mut state);
    ctrl(&mut state, 'q');
    assert_eq!(
        sends(&key(&mut state, KeyCode::Char('d'))),
        vec![format!(":decline {QUESTION}")]
    );
    key(&mut state, KeyCode::Esc);
    assert!(enter(&mut state, "main").is_empty(), "held, not the answer");
    assert_eq!(state.held.as_deref(), Some("main"));
    assert!(enter(&mut state, ":drop").is_empty());
    ctrl(&mut state, 'q');
    assert!(key(&mut state, KeyCode::Enter).is_empty());
    assert_eq!(state.focus, Focus::Input);
    assert_eq!(state.answering, Some(QUESTION.parse().unwrap()));
    assert!(
        screen(&state)
            .iter()
            .any(|line| line.contains("your answer to: which branch?; Esc for a prompt")),
        "{:?}",
        screen(&state)
    );
    // Esc: a prompt again, held while the question waits.
    key(&mut state, KeyCode::Esc);
    assert_eq!(state.answering, None);
    assert!(enter(&mut state, "release").is_empty());
    assert!(enter(&mut state, ":drop").is_empty());
    ctrl(&mut state, 'q');
    key(&mut state, KeyCode::Enter);
    assert_eq!(
        enter(&mut state, "the release branch"),
        vec![format!(":answer {QUESTION} the release branch")]
    );
    assert_eq!(state.answering, None);
}

// A sign-in is answered as `:signin` and `:decline` answer it, Enter beginning
// it and `d` declining it.
#[test]
fn a_sign_in_is_begun_by_enter_and_declined_by_d() {
    let integration = "extension_018f2c1e-0000-7000-8000-000011112222";
    let mut state = client((120, 40));
    said(
        &mut state,
        PublicEvent::IntegrationSignInRequested,
        serde_json::json!({ "integration_id": integration, "tool": "issues" }),
    );
    ctrl(&mut state, 'q');
    assert!(
        panel_lines(&state)
            .iter()
            .any(|line| line.contains("sign in to")),
        "{:?}",
        panel_lines(&state)
    );
    assert_eq!(
        sends(&key(&mut state, KeyCode::Enter)),
        vec![format!(":signin {integration}")]
    );
    assert_eq!(
        sends(&key(&mut state, KeyCode::Char('d'))),
        vec![format!(":decline {integration}")]
    );
    said(
        &mut state,
        PublicEvent::IntegrationSignInDeclined,
        serde_json::json!({ "integration_id": integration }),
    );
    assert!(state.questions.items.is_empty());
}

// Enter on an approval in the panel asks for it whole, and an overlay holds
// what a command showed, scrolled and searched as the transcript is, taking
// every key until Esc closes it.
#[test]
fn an_approval_whole_and_a_commands_lines_open_an_overlay() {
    let mut state = client((80, 24));
    asked(&mut state, Some(&EVERY));
    ctrl(&mut state, 'q');
    assert_eq!(
        sends(&key(&mut state, KeyCode::Enter)),
        vec![format!(":show approval {APPROVAL}")]
    );
    // The overlay over a client whose focus is the input box, where a key
    // not taken would type.
    let mut state = client((80, 24));
    let lines: Vec<String> = (0..60).map(|n| format!("line {n}")).collect();
    state.update(Input::Shown(Shown::Overlay {
        title: "approval …a1b2c3d4".to_owned(),
        lines,
    }));
    let shown = screen(&state);
    assert!(
        shown[1].starts_with(" ╭ approval …a1b2c3d4; Esc closes, / searches"),
        "{shown:?}"
    );
    // Over the transcript, within its margins.
    assert_eq!(shown[2], format!(" │{:<76}│", "line 0"));
    key(&mut state, KeyCode::PageDown);
    assert!(
        screen(&state)[2].starts_with(" │line 1"),
        "{:?}",
        screen(&state)
    );
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "line 42");
    key(&mut state, KeyCode::Enter);
    assert_eq!(state.overlay.as_ref().unwrap().top, 42);
    // Every key is the overlay's: nothing typed reaches the box.
    typed(&mut state, "x");
    assert!(state.input.is_empty());
    key(&mut state, KeyCode::Esc);
    key(&mut state, KeyCode::Esc);
    assert!(state.overlay.is_none());
}

// `:help` lists every command the client parses beside every key; the client's
// parser is held to the one table: each command it offers and the line shell
// does not is the client's own, kept from the session loop, and each it shares
// is handed to the loop as typed, `:a` excepted, which the client answers as
// its panel does.
#[test]
fn help_lists_every_command_and_the_clients_parser_is_held_to_the_table() {
    let shown = ClientState::help_lines(1000);
    for command in oath_protocol::CLIENT_COMMANDS {
        let listed = shown.iter().any(|line| {
            line.starts_with(command.name) && line.contains(&command.help.replace('`', ""))
        });
        assert_eq!(listed, command.client.yes(), "{}", command.name);
    }
    for command in oath_protocol::CLIENT_COMMANDS
        .iter()
        .filter(|c| c.client.yes())
    {
        let mut state = client((80, 24));
        let sent = enter(&mut state, command.example);
        if command.line_shell.yes() {
            // Shared, and the client's to show or answer itself: `:help`
            // opens its overlay of keys and commands, `:a` answers as its
            // panel does (held by the tests above).
            if matches!(command.name, ":a" | ":help") {
                continue;
            }
            assert_eq!(sent, vec![command.example.to_owned()], "{}", command.name);
        } else {
            assert!(
                !sent.iter().any(|line| line == command.example),
                "{} reached the session loop",
                command.name
            );
        }
    }
}

// What the host relays, a question's reason and a command's lines, reaches the
// panel and an overlay with every character no person can see written as its
// escape; and once the last question leaves, the focus is the input box's
// again.
#[test]
fn the_panel_and_an_overlay_draw_no_control_and_the_focus_comes_back() {
    let mut state = client((120, 40));
    said(
        &mut state,
        PublicEvent::ApprovalRequested,
        serde_json::json!({
            "approval_id": APPROVAL,
            "capability": "process.exec",
            "resource": "workspace \u{1b}]52;c;aGk=\u{7}",
            "reason": "build \u{1b}[2J\u{202e}it",
            "reach": reach(&EVERY),
        }),
    );
    for (_, row) in state.panel_rows(39) {
        assert!(
            !row.contains('\u{1b}') && !row.contains('\u{202e}'),
            "{row}"
        );
    }
    state.update(Input::Shown(Shown::Overlay {
        title: "status".to_owned(),
        lines: vec!["a model said \u{1b}[2J".to_owned()],
    }));
    let overlay = state.overlay.clone().unwrap();
    assert_eq!(overlay.lines, ["a model said \\u{1B}[2J"]);
    key(&mut state, KeyCode::Esc);
    ctrl(&mut state, 'q');
    assert_eq!(state.focus, Focus::Panel);
    said(
        &mut state,
        PublicEvent::ApprovalCancelled,
        serde_json::json!({ "approval_id": APPROVAL }),
    );
    assert_eq!(state.focus, Focus::Input, "nothing left to answer");
}

/// The client after the person types `typed`, the session loop driven as
/// the client drives it, through its renderer and its input, against a
/// host whose snapshot is pinned to `pin` and whose `model.list` answers
/// `listed`: what the loop shows is drawn until a line holding `until`
/// is, and then the person leaves. With what the client handed the loop.
async fn client_shows(
    typed: &str,
    pin: Option<oath_protocol::dto::RouteTarget>,
    listed: crate::test_host::Answer,
    until: &str,
) -> (ClientState, Vec<String>) {
    let mut snapshot = crate::test_host::snapshot();
    snapshot.route_pin = pin.map(|target| oath_protocol::dto::RoutePinSummary {
        target,
        set_by: oath_core::principal::LOCAL_USER,
        set_at: oath_core::time::Timestamp::UNIX_EPOCH,
    });
    let (_host, client, events) = crate::test_host::serve(move |method| match method {
        oath_protocol::Method::SessionAttach => Some(crate::test_host::attached(snapshot.clone())),
        oath_protocol::Method::ModelList => Some(listed.clone()),
        _ => None,
    })
    .await;
    let (shown_tx, mut shown_rx) = tokio::sync::mpsc::unbounded_channel();
    let (sent_tx, sent_rx) = tokio::sync::mpsc::unbounded_channel();
    let session = crate::Shell::new(client, crate::test_host::SESSION.parse().unwrap());
    let running = tokio::spawn(async move {
        let mut renderer = super::output::ClientRenderer::new(shown_tx, true);
        session
            .run_from(
                events,
                super::output::ClientInput::new(sent_rx),
                &mut renderer,
                None,
            )
            .await
    });
    let mut state = ClientState::new(
        (110, 30),
        Look {
            color: false,
            mouse: true,
        },
    )
    .with_history(Vec::new(), 10);
    let mut next = async || {
        tokio::time::timeout(std::time::Duration::from_secs(30), shown_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("{until:?} was not shown"))
            .expect("the session loop is still running")
    };
    // The session as the loop attached to it, and then the person's line.
    loop {
        let shown = next().await;
        let attached = matches!(shown, Shown::Snapshot { .. });
        state.update(Input::Shown(shown));
        if attached {
            break;
        }
    }
    let handed = enter(&mut state, typed);
    for line in &handed {
        sent_tx.send(line.clone()).unwrap();
    }
    loop {
        let shown = next().await;
        let done = matches!(&shown, Shown::Line(text) if text.contains(until))
            || matches!(&shown, Shown::Choose(choices) if choices.title.contains(until));
        state.update(Input::Shown(shown));
        if done {
            break;
        }
    }
    drop(sent_tx);
    running.await.unwrap().unwrap();
    (state, handed)
}

fn model(name: &str, family: &str, version: &str) -> oath_protocol::command::ModelEntry {
    oath_protocol::command::ModelEntry {
        reasoning: Vec::new(),
        speeds: Vec::new(),
        providers: Vec::new(),
        name: name.to_owned(),
        family: family.to_owned(),
        version: version.to_owned(),
    }
}

fn listed(models: Vec<oath_protocol::command::ModelEntry>) -> crate::test_host::Answer {
    Ok(oath_protocol::Response::ModelList(
        oath_protocol::command::ModelListResult {
            default_reasoning: None,
            models,
        },
    ))
}

// The client hands `:pin` with no model named to the session loop, which asks
// the host's `model.list`, and the models it lists are offered to pick from,
// each with its family and version, the one the session's snapshot is pinned to
// marked, and letting routing choose again; the one picked is pinned as `:pin
// <name>` pins it.
#[tokio::test]
async fn pin_alone_offers_the_models_the_host_gives_to_pick_from() {
    let (mut state, handed) = client_shows(
        ":pin",
        Some(oath_protocol::dto::RouteTarget::Model {
            name: "local-qwen".to_owned(),
        }),
        listed(vec![
            model("box", "llama", "3.1"),
            model("local-qwen", "qwen", "3"),
        ]),
        "models",
    )
    .await;
    assert_eq!(handed, [":pin"]);
    assert!(state.overlay.is_none(), "{:?}", state.overlay);
    let lines = screen(&state);
    for row in [
        "  box         llama 3.1",
        "● local-qwen  qwen 3",
        "  unpin       let routing choose again",
    ] {
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with(&format!(" │{row}"))),
            "{row}: {lines:#?}"
        );
    }
    key(&mut state, KeyCode::Up);
    assert_eq!(
        key(&mut state, KeyCode::Enter),
        vec![Effect::Send(":pin box".to_owned())]
    );
    assert!(state.picker.is_none());
}

// In the client, `:pin` alone against a host that lists no model says so
// plainly in the transcript, offering nothing to pin.
#[tokio::test]
async fn pin_alone_draws_that_the_host_lists_no_model_to_pin_to() {
    let (state, handed) = client_shows(":pin", None, listed(Vec::new()), "lists no model").await;
    assert_eq!(handed, [":pin"]);
    assert!(state.overlay.is_none(), "{:?}", state.overlay);
    let lines = screen(&state);
    assert!(
        lines.iter().any(|line| line
            == " (the host lists no model a session can be pinned to: `models.toml` declares the \
                models it routes to)"),
        "{lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with("Models") || line.contains("holds this session")),
        "{lines:#?}"
    );
}

// `guide/shell.md`'s table of commands is the one table, row for row: each
// command as typed, the clients that offer it, and its help, so a command's
// words changed in one and not the other fail here.
#[test]
fn the_guides_table_of_commands_is_the_one_table() {
    let guide =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guide/shell.md"))
            .unwrap();
    let section = &guide[guide.find("## Commands").expect("the guide's commands")..];
    let rows: Vec<&str> = section
        .lines()
        .skip_while(|line| !line.starts_with("|---"))
        .skip(1)
        .take_while(|line| line.starts_with('|'))
        .collect();
    let table: Vec<String> = oath_protocol::CLIENT_COMMANDS
        .iter()
        .map(|command| {
            let typed = if command.arguments.is_empty() {
                command.name.to_owned()
            } else {
                format!("{} {}", command.name, command.arguments)
            };
            let shells = match (command.line_shell.yes(), command.client.yes()) {
                (true, true) => Some("both shells"),
                (false, true) => Some("the full-screen client"),
                (true, false) => Some("the line shell"),
                (false, false) => None,
            };
            let place = match (shells, command.editor.yes()) {
                (Some(shells), true) => format!("{shells}, the editor"),
                (Some(shells), false) => shells.to_owned(),
                (None, _) => "the editor".to_owned(),
            };
            format!(
                "| `{}` | {place} | {} |",
                typed.replace('|', "\\|"),
                command.help
            )
        })
        .collect();
    assert_eq!(rows, table);
}

// A view of what a program prints stays at its end as more comes, and where its person has looked
// further up, where they are; a line not finished yet is written again; and closing it is how
// whoever asks for more knows that nobody reads.
#[test]
fn a_view_of_a_program_follows_it_until_its_person_looks_up_or_closes_it() {
    use std::sync::Arc;

    let mut state = client((80, 24));
    let more = |lines: std::ops::Range<u32>, unfinished: Option<&str>, open| {
        Input::Shown(Shown::Followed(Box::new(crate::kept::Followed {
            number: 1,
            title: "npm run dev".to_owned(),
            lines: lines.map(|at| format!("line {at}")).collect(),
            unfinished: unfinished.map(str::to_owned),
            open,
        })))
    };
    let open = Arc::new(());
    let held = Arc::downgrade(&open);
    state.update(more(0..100, Some("compil"), Some(open)));
    let rows = state.overlay_rows();
    let top = |state: &ClientState| state.overlay.as_ref().unwrap().top;
    assert_eq!(top(&state), 101 - rows);
    state.update(more(100..110, None, None));
    let overlay = state.overlay.as_ref().unwrap();
    assert_eq!(overlay.lines.len(), 110);
    assert!(!overlay.lines.iter().any(|line| line.contains("compil")));
    assert_eq!(top(&state), 110 - rows);

    key(&mut state, KeyCode::Up);
    state.update(more(110..120, None, None));
    assert_eq!(top(&state), 109 - rows);
    key(&mut state, KeyCode::End);
    state.update(more(120..130, None, None));
    assert_eq!(top(&state), 130 - rows);

    // What is found stays in sight as more comes.
    key(&mut state, KeyCode::Char('/'));
    typed(&mut state, "line 7");
    key(&mut state, KeyCode::Enter);
    assert_eq!(top(&state), 7);
    state.update(more(130..130, Some("so far"), None));
    assert_eq!(top(&state), 7);
    key(&mut state, KeyCode::Esc);
    state.update(more(130..130, None, None));

    // What another following was still to say is not its, its program's own among them.
    let other = crate::kept::Followed {
        number: 0,
        title: String::new(),
        lines: vec!["not this one's".to_owned()],
        unfinished: None,
        open: None,
    };
    state.update(Input::Shown(Shown::Followed(Box::new(other))));
    assert_eq!(state.overlay.as_ref().unwrap().lines.len(), 130);

    assert_eq!(held.strong_count(), 1);
    key(&mut state, KeyCode::Esc);
    assert_eq!(held.strong_count(), 0);
    state.update(more(130..131, None, None));
    assert!(state.overlay.is_none());
}

// A line that types to a program is in no history, wherever a history is kept.
#[test]
fn what_is_typed_to_a_program_is_not_remembered() {
    let mut state = client((80, 24));
    for (line, kept) in [(":processes type hunter22", false), (":processes", true)] {
        typed(&mut state, line);
        let effects = key(&mut state, KeyCode::Enter);
        let remembers = effects.iter().any(|one| matches!(one, Effect::Remember(_)));
        assert_eq!(remembers, kept, "{line}");
    }
}
