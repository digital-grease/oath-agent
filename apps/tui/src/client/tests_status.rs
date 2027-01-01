//! The status bar, the transcript's turn ends and calls, the bell and the
//! title, driven through the state's update function and drawn into Ratatui's
//! `TestBackend`, the screens held as text lines in the tests.

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use oath_protocol::envelope::EventFrame;
use oath_protocol::event_name::PublicEvent;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};

use super::state::{ClientState, Effect, Input, Kind, Look, Shown};
use super::status::{FILL_ALARM, FILL_WARN};
use crate::render::Wanted;

const SESSION: &str = "session_018f2c1e-0000-7000-8000-00004f2a1c9b";
const APPROVAL: &str = "approval_018f2c1e-0000-7000-8000-0000a1b2c3d4";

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
        route: Some(oath_protocol::dto::CurrentRoute {
            model: "box".to_owned(),
            provider: oath_protocol::dto::RouteProvider::OpenaiCompatible,
        }),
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
        cursor: oath_protocol::cursor::EventCursor::from_global_seq(
            oath_core::event::GlobalSeq::new(10),
        ),
        speed: None,
    }
}

fn frame_at(event: PublicEvent, data: serde_json::Value, at: Option<u64>) -> EventFrame {
    EventFrame {
        protocol: 1,
        cursor: at.map(|seq| {
            oath_protocol::cursor::EventCursor::from_global_seq(oath_core::event::GlobalSeq::new(
                seq,
            ))
        }),
        event,
        session_id: Some(SESSION.parse().unwrap()),
        turn_id: None,
        agent_id: None,
        recorded_at: None,
        data,
    }
}

fn client(size: (u16, u16), color: bool) -> ClientState {
    let mut state = ClientState::new(size, Look { color, mouse: true });
    state.update(Input::Shown(Shown::Snapshot {
        lines: vec!["status    Active".to_owned()],
        snapshot: Box::new(snapshot()),
    }));
    state
}

fn said(state: &mut ClientState, event: PublicEvent, data: serde_json::Value) -> Vec<Effect> {
    said_at(state, event, data, None)
}

fn said_at(
    state: &mut ClientState,
    event: PublicEvent,
    data: serde_json::Value,
    at: Option<u64>,
) -> Vec<Effect> {
    state.update(Input::Shown(Shown::Frame(Box::new(frame_at(
        event, data, at,
    )))))
}

fn ticks(state: &mut ClientState, n: u64) {
    for _ in 0..n {
        state.update(Input::Tick);
    }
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

fn status_line(state: &ClientState) -> String {
    screen(state).pop().unwrap_or_default()
}

fn invocation(finish: &str, class: Option<&str>, usage: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({
        "invocation_id": "invocation_018f2c1e-0000-7000-8000-000000000001",
        "finish_reason": finish,
        "usage": usage,
    });
    if let Some(class) = class {
        body["error_class"] = class.into();
    }
    body
}

fn used(input: u64, output: u64, cost: Option<u64>, priced: &str) -> serde_json::Value {
    serde_json::json!({
        "input_tokens": input,
        "output_tokens": output,
        "cost_micros": cost,
        "provider_reported": true,
        "priced": priced,
    })
}

fn ended(outcome: &str, usage: Option<serde_json::Value>) -> serde_json::Value {
    let mut body =
        serde_json::json!({ "turn_id": "turn_x", "status": "COMPLETED", "outcome": outcome });
    if let Some(usage) = usage {
        body["usage"] = usage;
    }
    body
}

// A turn that waits for a provider's limit says what for and how much longer,
// counting down, and is running again once it has passed; and the transcript
// says it as it begins, and what a deployment does without.
#[test]
fn a_wait_for_a_providers_limit_counts_down_in_the_status_bar() {
    let mut state = client((100, 24), false);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    let began = oath_core::time::Timestamp::UNIX_EPOCH;
    let mut waiting = frame_at(
        PublicEvent::InferenceWaiting,
        serde_json::json!({
            "deployment": "opus", "error_class": "RATE_LIMIT",
            "until": began.saturating_add(std::time::Duration::from_secs(40)),
        }),
        None,
    );
    waiting.recorded_at = Some(began);
    state.update(Input::Shown(Shown::Frame(Box::new(waiting))));
    assert_eq!(
        status_line(&state),
        " …4f2a1c9b · waiting 40s for the rate limit of opus"
    );
    ticks(&mut state, 40);
    assert_eq!(
        status_line(&state),
        " …4f2a1c9b · waiting 30s for the rate limit of opus"
    );
    ticks(&mut state, 120);
    assert_eq!(status_line(&state), " …4f2a1c9b · running 40s on box");
    said(
        &mut state,
        PublicEvent::InferenceNoted,
        serde_json::json!({ "deployment": "opus", "note": "REASONING_NOT_CARRIED" }),
    );
    let shown = screen(&state).join("\n");
    assert!(
        shown.contains("waiting 40s for the rate limit of opus"),
        "{shown}"
    );
    assert!(shown.contains("oath model probe opus"), "{shown}");
}

// The status bar says the turn's state in each of its states, as screens at 100
// by 24.
#[test]
fn the_status_bar_says_the_turns_state_in_each_state() {
    let mut state = client((100, 24), false);
    assert_eq!(status_line(&state), " …4f2a1c9b · idle");

    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    ticks(&mut state, 50);
    assert_eq!(status_line(&state), " …4f2a1c9b · running 12s on box");

    // A failed call while the turn runs: retrying, its class and attempt.
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("ERROR", Some("RATE_LIMIT"), used(0, 0, None, "UNPRICED")),
    );
    assert_eq!(
        status_line(&state),
        " …4f2a1c9b · retrying (rate limit, attempt 2)"
    );
    // One that answers ends the retry, its usage counted.
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(12_300, 1_100, None, "UNPRICED")),
    );
    assert_eq!(
        status_line(&state),
        " …4f2a1c9b · running 12s on box · 12.3k in 1.1k out · not priced"
    );

    // Cancelling, after Ctrl-C on an empty input box.
    state.update(Input::Terminal(Event::Key(KeyEvent::new(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
    ))));
    assert!(
        status_line(&state).contains(" · cancelling · "),
        "{}",
        status_line(&state)
    );

    // Waiting on the person, with the count; the right side keeps 10a's.
    said(
        &mut state,
        PublicEvent::ApprovalRequested,
        serde_json::json!({
            "approval_id": APPROVAL,
            "capability": "process.exec",
            "resource": "workspace view",
            "reason": "build",
        }),
    );
    // The cancel's notice gone, the right side shows the count.
    ticks(&mut state, super::state::NOTICE_TICKS);
    let waiting = status_line(&state);
    assert!(waiting.contains(" · waiting on you (1) · "), "{waiting}");
    assert!(waiting.ends_with("1 waiting: Ctrl-Q"), "{waiting}");
    said(
        &mut state,
        PublicEvent::ApprovalDenied,
        serde_json::json!({ "approval_id": APPROVAL }),
    );

    // Paused, then held, each said; a turn's start ends the hold.
    said(
        &mut state,
        PublicEvent::TurnCompleted,
        ended("CANCELLED", None),
    );
    said(
        &mut state,
        PublicEvent::SessionPaused,
        serde_json::json!({}),
    );
    assert!(status_line(&state).ends_with(" · paused · 12.3k in 1.1k out · not priced"));
    said(
        &mut state,
        PublicEvent::SessionResumed,
        serde_json::json!({}),
    );
    said(
        &mut state,
        PublicEvent::TaskContinuationHeld,
        serde_json::json!({
            "task_id": "task_018f2c1e-0000-7000-8000-000000000002",
            "turn_id": "turn_018f2c1e-0000-7000-8000-000000000003",
            "reason": "DOWN_TOO_LONG",
            "down_seconds": 7200,
            "in_a_row": 1,
        }),
    );
    assert!(
        status_line(&state).contains(" · held: "),
        "{}",
        status_line(&state)
    );
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(
        !status_line(&state).contains("held"),
        "{}",
        status_line(&state)
    );
}

// An unpriced deployment is "not priced", never zero, and a plan's "plan"; a
// call replayed from before the snapshot is in its usage already and is not
// counted again.
#[test]
fn the_sessions_usage_is_not_priced_never_zero_and_a_plans_is_plan() {
    let mut state = client((100, 24), false);
    // A call that failed with no answer adds nothing, its price neither.
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("ERROR", Some("NETWORK"), used(0, 0, None, "UNPRICED")),
        Some(11),
    );
    assert!(
        status_line(&state).ends_with(" · idle"),
        "{}",
        status_line(&state)
    );
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(100, 10, Some(0), "PLAN")),
        Some(11),
    );
    assert!(status_line(&state).ends_with("idle · 100 in 10 out · ChatGPT plan"));
    // Replayed, at or before the snapshot's position: not counted twice.
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(5_000, 10, None, "UNPRICED")),
        Some(9),
    );
    assert!(status_line(&state).ends_with("idle · 100 in 10 out · ChatGPT plan"));
    // A priced call beside the plan's: priced, its cost; then one with no
    // price leaves the whole with none, never a partial sum.
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(100, 10, Some(1_500_000), "PRICED")),
        Some(12),
    );
    assert!(
        status_line(&state).ends_with("idle · 200 in 20 out · 1.50"),
        "{}",
        status_line(&state)
    );
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(100, 10, None, "UNPRICED")),
        Some(13),
    );
    let unpriced = status_line(&state);
    assert!(
        unpriced.ends_with("idle · 300 in 30 out · not priced"),
        "{unpriced}"
    );
    assert!(!unpriced.contains("0.00"), "{unpriced}");
    // A priced call after it does not make the whole priced.
    said_at(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(100, 10, Some(9), "PRICED")),
        Some(14),
    );
    assert!(
        status_line(&state).ends_with("not priced"),
        "{}",
        status_line(&state)
    );

    // A snapshot whose total has no price says so.
    let mut snapshot = snapshot();
    snapshot.usage = oath_protocol::dto::UsageSummary {
        input_tokens: 1_000,
        output_tokens: 100,
        reasoning_tokens: 0,
        cost_micros: Some(5),
        provider_reported: true,
        invocations: 2,
        priced: Some(oath_protocol::dto::Priced::Unpriced),
        ..oath_protocol::dto::UsageSummary::default()
    };
    let mut attached = ClientState::new(
        (100, 24),
        Look {
            color: false,
            mouse: true,
        },
    );
    attached.update(Input::Shown(Shown::Snapshot {
        lines: Vec::new(),
        snapshot: Box::new(snapshot),
    }));
    assert!(status_line(&attached).ends_with("idle · 1k in 100 out · not priced"));
}

// The default bar leaves the folder to the header; below the full layout, where
// no header is drawn, it leaves out the cost (`tests_theme` for a bar naming
// the folder, short of room).
#[test]
fn the_default_bar_leaves_the_folder_to_the_header_and_folded_the_cost() {
    let mut state = client((100, 24), false);
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(100, 10, None, "UNPRICED")),
    );
    assert_eq!(
        status_line(&state),
        " …4f2a1c9b · idle · 100 in 10 out · not priced"
    );
    // The header names the folder, and the model the snapshot's route holds.
    let header = &screen(&state)[0];
    assert!(header.starts_with(" oath  /home/pat/project "), "{header}");
    assert!(header.ends_with(" box"), "{header}");
    state.update(Input::Terminal(Event::Resize(50, 24)));
    // No margin below the full layout: every column is the bar's.
    assert_eq!(status_line(&state), "…4f2a1c9b · idle · 100 in 10 out");
    assert!(!screen(&state)[0].contains("oath  "), "no header folded");
}

// The header names the folder under the person's home behind `~`, and at its
// right the model the route holds and the reasoning level the turns prefer,
// from the snapshot and then from each reading the session loop makes as they
// may change; the bar's running words name the same model.
#[test]
fn the_header_names_the_folder_and_the_model_and_level_as_they_change() {
    let mut state = ClientState::new(
        (100, 24),
        Look {
            color: false,
            mouse: true,
        },
    )
    .with_home(Some("/home/pat".to_owned()));
    let mut snapshot = snapshot();
    snapshot.reasoning = Some(oath_protocol::dto::ReasoningSummary {
        level: oath_protocol::dto::ReasoningEffort::Medium,
        source: oath_protocol::dto::ReasoningSource::Host,
        set_by: None,
        set_at: None,
    });
    state.update(Input::Shown(Shown::Snapshot {
        lines: Vec::new(),
        snapshot: Box::new(snapshot),
    }));
    let header = |state: &ClientState| screen(state)[0].clone();
    assert!(
        header(&state).starts_with(" oath  ~/project "),
        "{}",
        header(&state)
    );
    assert!(
        header(&state).ends_with(" box · medium"),
        "{}",
        header(&state)
    );
    state.update(Input::Shown(Shown::Heading {
        model: Some("claude-sonnet-5-5".to_owned()),
        reasoning: Some("high".to_owned()),
    }));
    assert!(
        header(&state).ends_with(" claude-sonnet-5-5 · high"),
        "{}",
        header(&state)
    );
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(
        status_line(&state).contains("running 0s on claude-sonnet-5-5"),
        "{}",
        status_line(&state)
    );
    // A reading that names no route keeps the model the header had.
    state.update(Input::Shown(Shown::Heading {
        model: None,
        reasoning: Some("low".to_owned()),
    }));
    assert!(
        header(&state).ends_with(" claude-sonnet-5-5 · low"),
        "{}",
        header(&state)
    );
}

// The context's fill as a percentage and a bar, drawn as a warning from 80% and
// an alarm from 95%, in colour and without.
#[test]
fn the_fills_colour_changes_at_eighty_and_ninety_five_percent() {
    let fill_cells = |state: &ClientState| {
        let buffer = drawn(state);
        let y = buffer.area.height - 1;
        let line: String = (0..buffer.area.width)
            .map(|x| buffer[(x, y)].symbol().to_owned())
            .collect();
        let at = line
            .find("ctx")
            .map(|byte| line[..byte].chars().count())
            .expect("a fill");
        buffer[(u16::try_from(at).unwrap(), y)].clone()
    };
    for (color, percent, fg, bold, underlined) in [
        (true, FILL_WARN - 1, Color::Reset, false, false),
        (true, FILL_WARN, Color::Yellow, false, false),
        (true, FILL_ALARM - 1, Color::Yellow, false, false),
        (true, FILL_ALARM, Color::Red, true, false),
        (false, FILL_WARN - 1, Color::Reset, false, false),
        (false, FILL_WARN, Color::Reset, true, false),
        (false, FILL_ALARM, Color::Reset, true, true),
    ] {
        let mut state = client((100, 24), color);
        said(
            &mut state,
            PublicEvent::TurnCompleted,
            ended(
                "TURN_COMPLETE",
                Some(serde_json::json!({
                    "input_tokens": 1, "output_tokens": 1, "priced": "UNPRICED", "invocations": 1,
                    "context": { "input_tokens": percent * 2_000, "context_limit": 200_000 },
                })),
            ),
        );
        let line = status_line(&state);
        assert!(line.contains(&format!("ctx {percent}% ")), "{line}");
        let cell = fill_cells(&state);
        assert_eq!(cell.fg, fg, "{color} {percent}: {line}");
        assert_eq!(
            cell.modifier.contains(Modifier::BOLD),
            bold,
            "{color} {percent}"
        );
        assert_eq!(
            cell.modifier.contains(Modifier::UNDERLINED),
            underlined,
            "{color} {percent}"
        );
    }
    let mut state = client((100, 24), false);
    said(
        &mut state,
        PublicEvent::TurnCompleted,
        ended(
            "TURN_COMPLETE",
            Some(serde_json::json!({
                "input_tokens": 1, "output_tokens": 1, "priced": "UNPRICED", "invocations": 1,
                "context": { "input_tokens": 68_000, "context_limit": 200_000 },
            })),
        ),
    );
    // A thin bar of ten cells, those the context filled drawn in full and
    // the rest a step down, without colour as with it.
    assert!(
        status_line(&state).ends_with("ctx 34% ━━━━━━━━━━"),
        "{}",
        status_line(&state)
    );
    let buffer = drawn(&state);
    let y = buffer.area.height - 1;
    let line: String = (0..buffer.area.width)
        .map(|x| buffer[(x, y)].symbol().to_owned())
        .collect();
    let bar = u16::try_from(
        line.find('━')
            .map(|byte| line[..byte].chars().count())
            .unwrap(),
    )
    .unwrap();
    for cell in 0..10 {
        let drawn = &buffer[(bar + cell, y)];
        assert_eq!(
            drawn.modifier.contains(Modifier::DIM),
            cell >= 4,
            "cell {cell}"
        );
    }
}

// A change the daemon reports puts "restart to apply" at the bar's right until
// the client is restarted.
#[test]
fn a_change_the_daemon_reports_says_restart_to_apply_until_restarted() {
    let mut state = client((100, 24), false);
    said(
        &mut state,
        PublicEvent::DaemonConfigurationChanged,
        serde_json::json!({ "files": [], "executable_replaced": true }),
    );
    assert!(status_line(&state).ends_with("restart to apply"));
    ticks(&mut state, 100);
    assert!(
        status_line(&state).ends_with("restart to apply"),
        "it stays"
    );
}

// A changed file asks for a reload and no restart, until the daemon says it was taken up.
#[test]
fn a_changed_file_says_reload_to_apply_until_it_is_taken_up() {
    let mut state = client((100, 24), false);
    let mut told = |taken: bool| {
        said(
            &mut state,
            PublicEvent::DaemonConfigurationChanged,
            serde_json::json!({ "files": [{ "path": "/home/pat/.config/oath/config.toml" }],
                                "restart": "how", "taken": taken }),
        );
        (status_line(&state), screen(&state).join("\n"))
    };
    let (line, shown) = told(false);
    assert!(line.ends_with("reload to apply"), "{line}");
    assert!(
        shown.contains("changed since the daemon read it"),
        "{shown}"
    );
    let (line, shown) = told(true);
    assert!(!line.contains("to apply"), "{line}");
    assert!(shown.contains("settings taken up: /home/pat"), "{shown}");
}

// A call that failed is drawn as failed, with its class, never as a completion;
// a call that answered is said by its answer; a failed turn's end is an error
// block, on one line with what it used; no raw dotted name is drawn.
#[test]
fn a_failed_call_is_drawn_failed_and_no_raw_name_is_drawn() {
    let mut state = client((100, 24), true);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("ERROR", Some("NETWORK"), used(0, 0, None, "UNPRICED")),
    );
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, used(10, 1, None, "UNPRICED")),
    );
    said(
        &mut state,
        PublicEvent::TaskStateUpdated,
        serde_json::json!({ "status": "RUNNING" }),
    );
    said(
        &mut state,
        PublicEvent::Unrecognised("memory.promoted".to_owned()),
        serde_json::json!({}),
    );
    said(
        &mut state,
        PublicEvent::TurnCompleted,
        serde_json::json!({
            "turn_id": "turn_x", "status": "FAILED", "outcome": "FAILED",
            "ending": { "detail": "the provider failed on box (127.0.0.1): connection refused" },
            "usage": { "input_tokens": 10, "output_tokens": 1, "priced": "UNPRICED", "invocations": 2 },
        }),
    );
    let texts: Vec<&str> = state.messages.iter().map(|m| m.text.as_str()).collect();
    assert!(
        texts.contains(&"  a model call failed: network"),
        "{texts:?}"
    );
    assert_eq!(
        texts.iter().filter(|t| t.contains("call")).count(),
        1,
        "the call that answered is not a line: {texts:?}"
    );
    let end = state.messages.last().unwrap();
    assert_eq!(end.kind, Kind::Failure);
    assert_eq!(
        end.text,
        "  turn failed: the provider failed on box (127.0.0.1): connection refused · 10 in · 1 out"
    );
    for line in screen(&state) {
        for name in [
            "turn.started",
            "task.state.updated",
            "memory.promoted",
            "inference.",
        ] {
            assert!(!line.contains(name), "{line}");
        }
    }
}

// A question arriving and a turn's end ring the bell where `[notify] bell`
// asks, and never where it does not; the title says "waiting" while a question
// waits and "finished" after a turn's end until the next key.
#[test]
fn the_bell_rings_once_for_each_and_the_title_says_waiting_then_finished() {
    let mut quiet = client((100, 24), false);
    assert!(
        quiet
            .update(Input::Shown(Shown::Wanted(Wanted::Question)))
            .is_empty()
    );
    let mut state = client((100, 24), false).with_bell(true);
    assert_eq!(
        state.update(Input::Shown(Shown::Wanted(Wanted::Question))),
        [Effect::Bell]
    );
    let title = |state: &ClientState| {
        super::status::title(
            state.session_label().as_deref(),
            state.questions.hold_up(),
            state.status.finished,
            state.turn_running,
        )
    };
    said(
        &mut state,
        PublicEvent::ApprovalRequested,
        serde_json::json!({
            "approval_id": APPROVAL, "capability": "process.exec",
            "resource": "workspace view", "reason": "build",
        }),
    );
    assert_eq!(title(&state), "oath …4f2a1c9b waiting");
    said(
        &mut state,
        PublicEvent::ApprovalGranted,
        serde_json::json!({ "approval_id": APPROVAL, "resolution": "ONCE" }),
    );
    said(
        &mut state,
        PublicEvent::TurnCompleted,
        ended("TURN_COMPLETE", None),
    );
    assert_eq!(
        state.update(Input::Shown(Shown::Wanted(Wanted::TurnEnded))),
        [Effect::Bell]
    );
    assert_eq!(title(&state), "oath …4f2a1c9b finished");
    state.update(Input::Terminal(Event::Key(KeyEvent::new(
        KeyCode::Char('x'),
        KeyModifiers::NONE,
    ))));
    assert_eq!(title(&state), "oath …4f2a1c9b idle");
    // A title's escape holds nothing that could end it early.
    assert_eq!(
        super::status::title_escape("a\u{7}b\u{1b}]0;c"),
        "\u{1b}]2;ab]0;c\u{7}"
    );
}

fn key(state: &mut ClientState, code: KeyCode, modifiers: KeyModifiers) -> Vec<Effect> {
    state.update(Input::Terminal(Event::Key(KeyEvent::new(code, modifiers))))
}

// `:cancel` typed asks the running turn to cancel as Ctrl-C on an empty box
// does, and the status bar says "cancelling" until the turn ends, whichever
// asked; a Ctrl-C after a typed `:cancel` cancels again rather than leaving,
// the "really" being a second Ctrl-C's alone; a cancel before a turn is not
// that turn's.
#[test]
fn a_typed_cancel_shows_cancelling_as_ctrl_c_does_until_the_turn_ends() {
    let mut state = client((100, 24), false);
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    for c in ":cancel".chars() {
        key(&mut state, KeyCode::Char(c), KeyModifiers::NONE);
    }
    assert_eq!(
        key(&mut state, KeyCode::Enter, KeyModifiers::NONE),
        [Effect::Send(":cancel".to_owned())]
    );
    assert!(
        status_line(&state).contains(" · cancelling"),
        "{}",
        status_line(&state)
    );
    assert_eq!(
        key(&mut state, KeyCode::Char('c'), KeyModifiers::CONTROL),
        [Effect::Send(":cancel".to_owned())]
    );
    said(
        &mut state,
        PublicEvent::TurnCompleted,
        ended("CANCELLED", None),
    );
    // The cancel's notice gone, the bar's left side says the turn ended.
    ticks(&mut state, super::state::NOTICE_TICKS);
    assert!(
        status_line(&state).ends_with(" · idle"),
        "{}",
        status_line(&state)
    );
    // The next turn is running, not cancelling.
    said(&mut state, PublicEvent::TurnStarted, serde_json::json!({}));
    assert!(
        status_line(&state).contains(" · running"),
        "{}",
        status_line(&state)
    );
}

// On a provider that caches, the bar's input counts every token sent, fresh,
// read from the cache and written to it, as the turn's own line does, so the
// two never disagree; a snapshot's total the same, its cached figures being its
// own.
#[test]
fn the_bars_input_counts_what_a_cache_read_and_wrote_as_the_turns_line_does() {
    let mut state = client((100, 24), false);
    let mut usage = used(117, 4, None, "UNPRICED");
    usage["cached_input_tokens"] = 0.into();
    usage["cache_write_tokens"] = 9_800.into();
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, usage),
    );
    assert!(
        status_line(&state).ends_with("idle · 9.9k in 4 out · not priced"),
        "{}",
        status_line(&state)
    );
    let mut usage = used(10, 2, None, "UNPRICED");
    usage["cached_input_tokens"] = 9_800.into();
    usage["cache_write_tokens"] = serde_json::Value::Null;
    said(
        &mut state,
        PublicEvent::InferenceInvocationCompleted,
        invocation("STOP", None, usage),
    );
    assert!(
        status_line(&state).ends_with("idle · 19.7k in 6 out · not priced"),
        "{}",
        status_line(&state)
    );

    let mut snapshot = snapshot();
    snapshot.usage = oath_protocol::dto::UsageSummary {
        input_tokens: 127,
        output_tokens: 6,
        cached_input_tokens: 9_800,
        cache_write_tokens: 9_800,
        invocations: 2,
        provider_reported: true,
        priced: Some(oath_protocol::dto::Priced::Unpriced),
        ..oath_protocol::dto::UsageSummary::default()
    };
    assert_eq!(snapshot.usage.sent_tokens(), 19_727);
    let mut attached = ClientState::new(
        (100, 24),
        Look {
            color: false,
            mouse: true,
        },
    );
    attached.update(Input::Shown(Shown::Snapshot {
        lines: Vec::new(),
        snapshot: Box::new(snapshot),
    }));
    assert!(
        status_line(&attached).ends_with("idle · 19.7k in 6 out · not priced"),
        "{}",
        status_line(&attached)
    );
}
