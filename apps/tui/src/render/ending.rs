//! A turn's end in the person's words: why it ended and what it used.
//!
//! Two lines, the same wherever a turn's end is shown: the line shell, the
//! full-screen client, `oath session prompt` in process and through a
//! daemon.
//!
//! ```text
//!   turn failed: the provider failed on box (127.0.0.1): connection refused; is the server running? oath model probe box
//!   12.3k in, 1.1k out, not priced, context 34% of 200k
//! ```
//!
//! The first says the outcome and why, every outcome but a completed one
//! with a reason: the ending's words where the host gave them, and for a
//! turn recorded before the host gave any, words of the outcome's own. The
//! second says the turn's tokens, its cost, "not priced" for a turn with no
//! price, never a cost of zero, or "plan" for one its account's plan
//! covered, and the context's fill against the route's window. Every word
//! the host gave is revealed: no control reaches the terminal.

use oath_core::text::reveal;
use oath_protocol::dto::{Priced, TurnEndingSummary, TurnOutcome, TurnUsageSummary};
use oath_protocol::envelope::EventFrame;

/// A turn's end as `turn.completed`'s frame says it: its two lines, or
/// `None` for a frame whose outcome cannot be read.
#[must_use]
pub fn turn_end_frame_lines(frame: &EventFrame) -> Option<Vec<String>> {
    let outcome: TurnOutcome = serde_json::from_value(frame.data.get("outcome")?.clone()).ok()?;
    let ending: Option<TurnEndingSummary> = frame
        .data
        .get("ending")
        .and_then(|ending| serde_json::from_value(ending.clone()).ok());
    let usage: Option<TurnUsageSummary> = frame
        .data
        .get("usage")
        .and_then(|usage| serde_json::from_value(usage.clone()).ok());
    Some(turn_end_lines(outcome, ending.as_ref(), usage.as_ref()))
}

/// A turn's end: the outcome and why, then what it used, each indented as
/// the transcript's lines are; the second only where the turn says what it
/// used.
#[must_use]
pub fn turn_end_lines(
    outcome: TurnOutcome,
    ending: Option<&TurnEndingSummary>,
    usage: Option<&TurnUsageSummary>,
) -> Vec<String> {
    let mut lines = vec![format!(
        "  {}",
        outcome_line(outcome, ending.map(|e| e.detail.as_str()))
    )];
    if let Some(usage) = usage {
        lines.push(format!("  {}", usage_line(usage)));
    }
    lines
}

/// A turn's end on one line, for the full-screen client: `done`, or the
/// outcome and why, and what the turn used, `·` between them, its context's
/// fill left to the status bar. `None` for a frame whose outcome cannot be read.
///
/// ```text
///   done · 10.3k in · 146 out
///   turn failed: the provider failed on box …: connection refused · 1.2k in · 0 out
/// ```
#[must_use]
pub fn turn_end_brief(frame: &EventFrame) -> Option<String> {
    let outcome: TurnOutcome = serde_json::from_value(frame.data.get("outcome")?.clone()).ok()?;
    let ending: Option<TurnEndingSummary> = frame
        .data
        .get("ending")
        .and_then(|ending| serde_json::from_value(ending.clone()).ok());
    let usage: Option<TurnUsageSummary> = frame
        .data
        .get("usage")
        .and_then(|usage| serde_json::from_value(usage.clone()).ok());
    let mut parts = vec![match outcome {
        TurnOutcome::TurnComplete => "done".to_owned(),
        TurnOutcome::TaskComplete => "done: the task is done".to_owned(),
        other => outcome_line(other, ending.as_ref().map(|e| e.detail.as_str())),
    }];
    if let Some(usage) = usage.filter(|usage| usage.invocations > 0) {
        let sent = usage
            .input_tokens
            .saturating_add(usage.cached_input_tokens.unwrap_or(0))
            .saturating_add(usage.cache_write_tokens.unwrap_or(0));
        parts.push(format!("{} in", tokens(sent)));
        parts.push(format!("{} out", tokens(usage.output_tokens)));
        match (usage.priced, usage.cost_micros) {
            (Priced::Priced, Some(micros)) => parts.push(format!("cost {}", cost(micros))),
            (Priced::Plan, _) => parts.push("ChatGPT plan".to_owned()),
            _ => {}
        }
    }
    Some(format!("  {}", parts.join(" · ")))
}

/// The outcome and why, in the person's words.
#[must_use]
pub fn outcome_line(outcome: TurnOutcome, detail: Option<&str>) -> String {
    let (said, otherwise) = match outcome {
        TurnOutcome::TurnComplete => return "turn completed".to_owned(),
        TurnOutcome::TaskComplete => return "turn completed: the task is done".to_owned(),
        TurnOutcome::Waiting => ("turn waits", "it waits for something outside it"),
        TurnOutcome::Cancelled => ("turn cancelled", "it was cancelled before it finished"),
        TurnOutcome::Failed => (
            "turn failed",
            "it could not go on, and its host recorded no reason",
        ),
        TurnOutcome::BudgetExhausted => ("turn stopped", "a budget it runs within ran out"),
        TurnOutcome::PolicyBlocked => (
            "turn blocked",
            "policy refused a call it could not go on without",
        ),
        TurnOutcome::Refused => ("turn refused", "the model declined to answer"),
        TurnOutcome::Interrupted => ("turn interrupted", "its host stopped while it ran"),
    };
    let why = detail
        .map(str::trim)
        .filter(|detail| !detail.is_empty())
        .unwrap_or(otherwise);
    format!("{said}: {}", reveal(why).replace('\n', " "))
}

/// What a turn used, on one line.
#[must_use]
pub fn usage_line(usage: &TurnUsageSummary) -> String {
    if usage.invocations == 0 {
        return "no model call".to_owned();
    }
    let sent = usage
        .input_tokens
        .saturating_add(usage.cached_input_tokens.unwrap_or(0))
        .saturating_add(usage.cache_write_tokens.unwrap_or(0));
    let mut line = format!("{} in", tokens(sent));
    if let Some(cached) = usage.cached_input_tokens.filter(|n| *n > 0) {
        line.push_str(&format!(" ({} cached)", tokens(cached)));
    }
    line.push_str(&format!(", {} out", tokens(usage.output_tokens)));
    if let Some(thinking) = usage.thinking_tokens.filter(|n| *n > 0) {
        line.push_str(&format!(" ({} thinking)", tokens(thinking)));
    }
    if let Some(reasoning) = usage.reasoning_tokens.filter(|n| *n > 0) {
        line.push_str(&format!(" ({} reasoning)", tokens(reasoning)));
    }
    line.push_str(", ");
    line.push_str(&price_words(usage.priced, usage.cost_micros));
    if let Some(fill) = &usage.context {
        line.push_str(&format!(
            ", context {}% of {}",
            percent(fill.input_tokens, fill.context_limit),
            tokens(fill.context_limit)
        ));
    }
    line
}

/// Whether a usage has a price, and its cost: "not priced", never a cost
/// of zero, for one with no price, and "plan" for one its account's plan
/// covered, whose remaining window no record this build keeps names.
#[must_use]
pub fn price_words(priced: Priced, cost_micros: Option<u64>) -> String {
    match (priced, cost_micros) {
        (Priced::Priced, Some(micros)) => format!("cost {}", cost(micros)),
        (Priced::Plan, _) => "using your ChatGPT plan; manage usage at \
                              https://chatgpt.com/settings/usage"
            .to_owned(),
        // A cost absent where one is priced is not a cost of zero either.
        (Priced::Unpriced | Priced::Priced, _) => "not priced".to_owned(),
    }
}

/// A count of tokens, short: `950`, `12.3k`, `1.2M`.
#[must_use]
pub fn tokens(count: u64) -> String {
    match count {
        0..1_000 => count.to_string(),
        1_000..1_000_000 => short(count, 1_000, "k"),
        _ => short(count, 1_000_000, "M"),
    }
}

/// `count` in `unit`s with one decimal, the decimal left out when it is
/// zero: `200k`, not `200.0k`.
fn short(count: u64, unit: u64, suffix: &str) -> String {
    let tenths = count.saturating_mul(10) / unit;
    if tenths.is_multiple_of(10) {
        format!("{}{suffix}", tenths / 10)
    } else {
        format!("{}.{}{suffix}", tenths / 10, tenths % 10)
    }
}

/// A cost in micro-units as the whole units the deployment's prices were
/// declared in, to the last micro-unit that is not zero and at least two
/// places: `0.012345`, `1.50`, `0.00`.
#[must_use]
pub fn cost(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let mut part = format!("{:06}", micros % 1_000_000);
    while part.len() > 2 && part.ends_with('0') {
        part.pop();
    }
    format!("{whole}.{part}")
}

/// `part` as a whole percentage of `whole`, 0 for an empty whole.
#[must_use]
pub fn percent(part: u64, whole: u64) -> u64 {
    u64::try_from(u128::from(part) * 100 / u128::from(whole.max(1))).unwrap_or(u64::MAX)
}

/// A provider error class in words: `RATE_LIMIT` as `rate limit`.
#[must_use]
pub fn class_words(class: oath_protocol::dto::ProviderErrorClass) -> String {
    serde_json::to_value(class)
        .ok()
        .and_then(|value| value.as_str().map(|s| s.to_lowercase().replace('_', " ")))
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_protocol::dto::ContextFillSummary;

    fn usage(priced: Priced, cost_micros: Option<u64>) -> TurnUsageSummary {
        TurnUsageSummary {
            input_tokens: 12_300,
            output_tokens: 1_100,
            reasoning_tokens: None,
            thinking_tokens: None,
            cached_input_tokens: None,
            cache_write_tokens: None,
            cost_micros,
            priced,
            invocations: 2,
            context: Some(ContextFillSummary {
                input_tokens: 68_000,
                context_limit: 200_000,
            }),
        }
    }

    fn ended(outcome: &str, detail: Option<&str>, usage: &TurnUsageSummary) -> EventFrame {
        let mut data = serde_json::json!({
            "turn_id": "turn_x", "status": "COMPLETED", "outcome": outcome,
            "usage": serde_json::to_value(usage).unwrap(),
        });
        if let Some(detail) = detail {
            data["ending"] = serde_json::json!({ "detail": detail, "attempts": [] });
        }
        crate::render::tests::frame(oath_protocol::event_name::PublicEvent::TurnCompleted, data)
    }

    // The full-screen client says a turn's end on one line, `done` or the
    // outcome and why, and what it used apart by dots, its cost where it has
    // one and "plan" where a plan covered it, its context's fill left to the
    // status bar.
    #[test]
    fn a_turns_end_reads_on_one_line_in_the_full_screen_client() {
        assert_eq!(
            turn_end_brief(&ended(
                "TURN_COMPLETE",
                None,
                &usage(Priced::Unpriced, None)
            )),
            Some("  done · 12.3k in · 1.1k out".to_owned())
        );
        assert_eq!(
            turn_end_brief(&ended(
                "TURN_COMPLETE",
                None,
                &usage(Priced::Priced, Some(1_500_000))
            )),
            Some("  done · 12.3k in · 1.1k out · cost 1.50".to_owned())
        );
        assert_eq!(
            turn_end_brief(&ended("TURN_COMPLETE", None, &usage(Priced::Plan, None))),
            Some("  done · 12.3k in · 1.1k out · ChatGPT plan".to_owned())
        );
        assert_eq!(
            turn_end_brief(&ended(
                "FAILED",
                Some("connection refused"),
                &usage(Priced::Unpriced, None)
            )),
            Some("  turn failed: connection refused · 12.3k in · 1.1k out".to_owned())
        );
    }

    // Own example, word for word.
    #[test]
    fn a_turns_end_reads_as_two_lines() {
        let ending = TurnEndingSummary {
            bound: None,
            detail: "the provider failed on box (127.0.0.1): connection refused; is the server \
                     running? oath model probe box"
                .to_owned(),
            attempts: Vec::new(),
            host_last_alive_at: None,
        };
        assert_eq!(
            turn_end_lines(
                TurnOutcome::Failed,
                Some(&ending),
                Some(&usage(Priced::Unpriced, None))
            ),
            [
                "  turn failed: the provider failed on box (127.0.0.1): connection refused; is \
                 the server running? oath model probe box",
                "  12.3k in, 1.1k out, not priced, context 34% of 200k",
            ]
        );
    }

    // Every outcome but a completed one says why, the host's words where it
    // gave them and the outcome's own where it gave none.
    #[test]
    fn every_outcome_is_said_with_a_reason() {
        for outcome in [
            TurnOutcome::Waiting,
            TurnOutcome::Cancelled,
            TurnOutcome::Failed,
            TurnOutcome::BudgetExhausted,
            TurnOutcome::PolicyBlocked,
            TurnOutcome::Refused,
            TurnOutcome::Interrupted,
        ] {
            let bare = outcome_line(outcome, None);
            let (said, why) = bare.split_once(": ").expect("a reason after the outcome");
            assert!(said.starts_with("turn ") && !why.is_empty(), "{bare}");
            assert_eq!(
                outcome_line(outcome, Some("the host's own words"))
                    .split_once(": ")
                    .map(|s| s.1),
                Some("the host's own words")
            );
            assert_eq!(
                outcome_line(outcome, Some("  ")),
                bare,
                "empty words are none"
            );
        }
        assert_eq!(
            outcome_line(TurnOutcome::TurnComplete, None),
            "turn completed"
        );
        assert!(outcome_line(TurnOutcome::TaskComplete, None).starts_with("turn completed"));
        // A host's words reach the terminal with no control.
        let shown = outcome_line(TurnOutcome::Failed, Some("bad\u{1b}[2Jwords\nsecond"));
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
    }

    // An unpriced deployment is "not priced", never zero; a plan's is "plan".
    #[test]
    fn an_unpriced_turn_is_not_priced_never_zero_and_a_plans_is_plan() {
        let unpriced = usage_line(&usage(Priced::Unpriced, None));
        assert!(unpriced.contains("not priced"), "{unpriced}");
        assert!(
            !unpriced.contains("0.00") && !unpriced.contains("cost"),
            "{unpriced}"
        );
        let plan = usage_line(&usage(Priced::Plan, None));
        assert!(plan.contains("plan"), "{plan}");
        assert!(
            !plan.contains("not priced") && !plan.contains("cost"),
            "{plan}"
        );
        let priced = usage_line(&usage(Priced::Priced, Some(12_345)));
        assert!(priced.contains("cost 0.012345"), "{priced}");
        // A priced usage whose cost is absent claims no cost of zero.
        assert_eq!(price_words(Priced::Priced, None), "not priced");
        assert_eq!(price_words(Priced::Priced, Some(0)), "cost 0.00");
    }

    // The line shell shows no raw dotted event name, a frame no words describe
    // not at all; `describe` keeps the name for `:verbose` and `--json`.
    #[test]
    fn the_line_shell_shows_no_raw_event_name_for_any_event() {
        use crate::render::Renderer as _;
        let mut out = Vec::new();
        {
            let mut renderer = crate::render::LineRenderer::new(&mut out);
            for event in oath_protocol::event_name::PublicEvent::ALL {
                renderer.event(&EventFrame {
                    protocol: 1,
                    cursor: None,
                    event: event.clone(),
                    session_id: None,
                    turn_id: None,
                    agent_id: None,
                    recorded_at: None,
                    data: serde_json::json!({}),
                });
            }
        }
        let shown = String::from_utf8(out).unwrap();
        for event in oath_protocol::event_name::PublicEvent::ALL {
            assert!(
                !shown.contains(event.as_str()),
                "{} shown: {shown}",
                event.as_str()
            );
        }
        let unknown = EventFrame {
            protocol: 1,
            cursor: None,
            event: oath_protocol::event_name::PublicEvent::Unrecognised("memory.promoted".into()),
            session_id: None,
            turn_id: None,
            agent_id: None,
            recorded_at: None,
            data: serde_json::json!({}),
        };
        assert_eq!(crate::render::words(&unknown), None);
        assert!(crate::render::describe(&unknown).contains("memory.promoted"));
    }

    // The bell rings where `[notify] bell` asks and never otherwise; a question
    // and the root's turn's end want the person, a child's turn's end does not.
    #[test]
    fn the_bell_rings_only_where_asked_and_a_childs_end_wants_no_one() {
        use crate::render::{Renderer as _, Wanted, wanted};
        let mut quiet = Vec::new();
        crate::render::LineRenderer::new(&mut quiet).wants_person(Wanted::Question);
        assert!(quiet.is_empty());
        let mut rung = Vec::new();
        crate::render::LineRenderer::new(&mut rung)
            .with_bell(true)
            .wants_person(Wanted::TurnEnded);
        assert_eq!(rung, b"\x07");
        let root = oath_core::ids::AgentId::generate();
        let frame = |event, agent| EventFrame {
            protocol: 1,
            cursor: None,
            event,
            session_id: None,
            turn_id: None,
            agent_id: agent,
            recorded_at: None,
            data: serde_json::json!({}),
        };
        use oath_protocol::event_name::PublicEvent as E;
        assert_eq!(
            wanted(&frame(E::TurnCompleted, Some(root)), Some(root)),
            Some(Wanted::TurnEnded)
        );
        assert_eq!(
            wanted(
                &frame(E::TurnCompleted, Some(oath_core::ids::AgentId::generate())),
                Some(root)
            ),
            None
        );
        assert_eq!(
            wanted(&frame(E::ApprovalRequested, None), Some(root)),
            Some(Wanted::Question)
        );
        assert_eq!(
            wanted(&frame(E::PersonQuestionAsked, None), Some(root)),
            Some(Wanted::Question)
        );
        assert_eq!(wanted(&frame(E::TurnStarted, Some(root)), Some(root)), None);
    }

    #[test]
    fn counts_and_costs_are_short_and_never_rounded_to_a_wrong_unit() {
        assert_eq!(tokens(950), "950");
        assert_eq!(tokens(12_345), "12.3k");
        assert_eq!(tokens(200_000), "200k");
        assert_eq!(tokens(1_250_000), "1.2M");
        assert_eq!(cost(1_500_000), "1.50");
        assert_eq!(cost(7), "0.000007");
        assert_eq!(percent(1, 0), 100);
        assert_eq!(percent(68_000, 200_000), 34);
        let mut cached = usage(Priced::Unpriced, None);
        cached.cached_input_tokens = Some(10_000);
        cached.reasoning_tokens = Some(300);
        cached.thinking_tokens = Some(700);
        assert_eq!(
            usage_line(&cached),
            "22.3k in (10k cached), 1.1k out (700 thinking) (300 reasoning), not priced, context 34% of 200k"
        );
        let mut none = usage(Priced::Unpriced, None);
        none.invocations = 0;
        assert_eq!(usage_line(&none), "no model call");
    }
}
