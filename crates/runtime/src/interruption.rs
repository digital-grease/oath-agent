//! A task its host's death interrupted, and what the turn that continues it
//! is told.
//!
//! A turn a host found running at start was ended `INTERRUPTED` by its
//! recovery, and its calls settled. The task continues in a new turn, whose
//! trigger is the `recovery.completed` of the recovery that interrupted it:
//! a daemon starts that turn once it serves, unless the task's turns have
//! been interrupted [`AUTOMATIC_LIMIT`] times in a row, and a person's
//! `session resume` starts it in any case.
//!
//! The new turn is told, by a notice the host writes from the records, that
//! the turn before it stopped with its host and what each of that turn's
//! calls came to. Each call is also answered in the turn's history by the
//! event that settled it, as every ended call is.
//!
//! A daemon continues a task by itself only when, beside the count, its host
//! was down for under [`CONTINUE_WITHIN`]: from the last sign of life the
//! interruption recorded (`TurnEnding.host_last_alive_at`) to the continuing
//! daemon's start ([`Interruption::continuation`]). A task it does not continue
//! it records once as `task.continuation.held`, which the listing, the snapshot
//! and `oath status` read back ([`held_now`]) while nothing has moved the task
//! since.

use oath_cognition::context::FragmentSource;
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::TaskContinuationHeld;
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{EventId, OperationId, SessionId, TaskId, TurnId};
use oath_core::operation::OperationStatus;
use oath_core::session::{ContinuationHeldReason, LoopOutcome, SessionStatus, TurnStatus};
use oath_core::time::Timestamp;
use oath_store::Database;
use oath_store::artifact::ArtifactStore;
use oath_store::repository::operation as operation_repo;

use crate::error::RuntimeResult;

/// How many times in a row a task's turns may be interrupted before a daemon
/// stops continuing it by itself, and it waits for a person's `session
/// resume`.
///
/// **Provisional.** One interruption is the case the milestone exists for,
/// two can be a coincidence, and a third in a row is a pattern: a turn that
/// kills its host must not make every start kill it again.
pub const AUTOMATIC_LIMIT: u32 = 3;

/// How long a task's host may have been down for a daemon to continue the
/// task by itself: from the last sign of life of the host that ran the
/// interrupted turn to the continuing daemon's start. At this or longer the
/// task waits for its person's `session resume`, who is told why.
///
/// **Provisional**, a number chosen for it: an hour is a restart, a reboot or a
/// short outage, after which the person's intent is still the task's; past it
/// they may have moved on, and decide.
pub const CONTINUE_WITHIN: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// A task waiting to be continued after its host's death interrupted its
/// latest turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interruption {
    /// The task.
    pub task_id: TaskId,
    /// Its latest turn, the one interrupted last.
    pub turn_id: TurnId,
    /// How many of its turns, latest last, were interrupted in a row.
    pub in_a_row: u32,
    /// What the continuing turn is triggered by: the recovery that
    /// interrupted the latest.
    pub trigger: EventId,
    /// The latest interruption's own `turn.completed`, which a hold is
    /// caused by.
    pub ended_by: EventId,
    /// The last sign of life of the host that ran the latest turn, as the
    /// interruption recorded it; `None` for one recorded, or by a host that
    /// could read none.
    pub host_last_alive_at: Option<Timestamp>,
    /// What the interrupted turns were answering, which the continuing turn
    /// answers too.
    pub instruction: String,
}

/// Whether a daemon starting continues an interrupted task by itself, or
/// holds it for its person, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continuation {
    /// Continued by the daemon, in a new turn.
    ByItself,
    /// Left for the person's `session resume`.
    Held {
        /// Why.
        reason: ContinuationHeldReason,
        /// From the host's last sign of life to the daemon's start, where
        /// one was recorded.
        down_seconds: Option<u64>,
    },
}

impl Interruption {
    /// What a daemon starting at `started` does with it: continues it by itself
    /// when its turns were interrupted fewer than [`AUTOMATIC_LIMIT`] times in
    /// a row and its host was down for under [`CONTINUE_WITHIN`], measured from
    /// the interruption's recorded time and not from the recovery's, since an
    /// in-process command may have recovered the store long before; and holds
    /// it otherwise. One whose time was never recorded is held as down too
    /// long, its time unknown: the reading that waits.
    #[must_use]
    pub fn continuation(&self, started: Timestamp) -> Continuation {
        rule(self.in_a_row, self.host_last_alive_at, started)
    }

    /// The record of its hold, as `task.continuation.held` carries it.
    #[must_use]
    pub const fn held(
        &self,
        reason: ContinuationHeldReason,
        down_seconds: Option<u64>,
    ) -> TaskContinuationHeld {
        TaskContinuationHeld {
            task_id: self.task_id,
            turn_id: self.turn_id,
            reason,
            down_seconds,
            in_a_row: self.in_a_row,
        }
    }
}

/// What a daemon starting at `started` does with a task whose latest turns
/// `run` interrupted in a row, latest last ([`interrupted_run`]): the rule
/// of [`Interruption::continuation`], read from the run's own records, for
/// a session whose task cannot be judged an [`Interruption`] yet, its child
/// still waiting on the interrupted root. A run of none is held.
#[must_use]
pub fn continuation_of(run: &[&EventEnvelope], started: Timestamp) -> Continuation {
    let alive = run.last().and_then(|event| match &event.payload {
        DomainEvent::TurnCompleted(ended) => ended
            .ending
            .as_ref()
            .and_then(|ending| ending.host_last_alive_at),
        _ => None,
    });
    rule(
        u32::try_from(run.len()).unwrap_or(u32::MAX).max(1),
        alive,
        started,
    )
}

/// The rule itself: below [`AUTOMATIC_LIMIT`] in a row and down for under
/// [`CONTINUE_WITHIN`], or held, and why.
fn rule(in_a_row: u32, alive: Option<Timestamp>, started: Timestamp) -> Continuation {
    let down = alive.map(|alive| started.saturating_duration_since(alive));
    let down_seconds = down.map(|down| down.as_secs());
    if in_a_row >= AUTOMATIC_LIMIT {
        return Continuation::Held {
            reason: ContinuationHeldReason::InterruptedRepeatedly,
            down_seconds,
        };
    }
    match down {
        Some(down) if down < CONTINUE_WITHIN => Continuation::ByItself,
        _ => Continuation::Held {
            reason: ContinuationHeldReason::DownTooLong,
            down_seconds,
        },
    }
}

/// The hold a session's task is under now, if a daemon held it and nothing
/// has moved it: the latest `task.continuation.held` on the session's stream,
/// while the session is active and its root's latest turn is still the one the
/// hold names, ended. What the listing, the snapshot and `oath status` show; a
/// person's `session resume`, which starts a new turn, ends it.
///
/// # Errors
///
/// Returns the store's error.
pub fn held_now(
    db: &Database,
    events: &dyn oath_store::EventStore,
    session_id: SessionId,
) -> RuntimeResult<Option<TaskContinuationHeld>> {
    use oath_store::repository::session as session_repo;
    let reader = db.reader()?;
    let Some(session) = session_repo::get(&reader, session_id)? else {
        return Ok(None);
    };
    if session.status != SessionStatus::Active {
        return Ok(None);
    }
    let Some(held) = latest_hold(events, session_id)? else {
        return Ok(None);
    };
    let latest_root = session_repo::list_turns(&reader, session_id)?
        .into_iter()
        .rfind(|turn| {
            turn.agent_id
                .is_none_or(|agent| agent == turn.root_agent_id)
        });
    Ok(latest_root
        .filter(|turn| turn.id == held.turn_id && turn.status == TurnStatus::Failed)
        .map(|_| held))
}

/// The latest `task.continuation.held` on `session_id`'s stream.
fn latest_hold(
    events: &dyn oath_store::EventStore,
    session_id: SessionId,
) -> RuntimeResult<Option<TaskContinuationHeld>> {
    Ok(events
        .read(&oath_store::EventQuery {
            session_id: Some(session_id),
            event_type: oath_core::event::EventType::new(HELD_EVENT).ok(),
            ..oath_store::EventQuery::default()
        })?
        .into_iter()
        .rev()
        .find_map(|event| match event.payload {
            DomainEvent::TaskContinuationHeld(held) => Some(held),
            _ => None,
        }))
}

/// `task.continuation.held`'s durable identifier.
const HELD_EVENT: &str = "task.continuation.held";

/// Whether `session_id`'s stream already records a hold of `turn_id`: a
/// task is held once, however many daemons start while it waits.
///
/// # Errors
///
/// Returns the store's error.
pub fn already_held(
    events: &dyn oath_store::EventStore,
    session_id: SessionId,
    turn_id: TurnId,
) -> RuntimeResult<bool> {
    Ok(latest_hold(events, session_id)?.is_some_and(|held| held.turn_id == turn_id))
}

/// The longest target named for a call, in characters.
///
/// **Provisional.** Enough for a path or a short command line, which is what
/// a reader needs to recognise the call; a longer one is cut with an
/// ellipsis rather than left out.
const TARGET_CHARS: usize = 160;

/// The most calls the notice lists, the rest counted.
///
/// **Provisional.** A turn rarely makes more before its host stops, and the
/// notice is anchor context, which no budget drops: it must stay small.
const NOTICE_CALLS: usize = 20;

/// What a call acted on, as its arguments named it: a path, a command line,
/// an agent, a process or a change set ("its target as the tool call named
/// it"). `None` for a call whose arguments name none of these.
#[must_use]
pub fn target_of(arguments: &serde_json::Value) -> Option<String> {
    let text = |key: &str| arguments.get(key).and_then(serde_json::Value::as_str);
    let target = if let Some(program) = text("program") {
        let args: Vec<&str> = arguments
            .get("args")
            .and_then(serde_json::Value::as_array)
            .map(|args| args.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        std::iter::once(program)
            .chain(args)
            .collect::<Vec<_>>()
            .join(" ")
    } else if let Some(path) = ["path", "to"].into_iter().find_map(text) {
        // A path is shortened from its middle, its file's name whole, as a
        // refusal's is. A name the model chose is no filesystem's, bounded by
        // nothing, and may have no `/` at all, so what is left past the bound
        // is cut from its start, keeping its end: the target is never longer
        // than the bound, whatever the arguments held.
        let shortened = oath_core::text::shorten_path(path, TARGET_CHARS);
        let length = shortened.chars().count();
        if length <= TARGET_CHARS {
            return Some(shortened);
        }
        let kept: String = shortened
            .chars()
            .skip(length - (TARGET_CHARS - 1))
            .collect();
        return Some(format!("…{kept}"));
    } else {
        ["agent_id", "process_id", "changeset_id"]
            .into_iter()
            .find_map(text)?
            .to_owned()
    };
    Some(match target.char_indices().nth(TARGET_CHARS) {
        Some((end, _)) => format!("{}…", &target[..end]),
        None => target,
    })
}

/// A call as a reader recognises it: its tool, and its target if it named
/// one.
#[must_use]
pub fn described(tool: &str, target: Option<&str>) -> String {
    match target {
        Some(target) => format!("{tool} ({target})"),
        None => tool.to_owned(),
    }
}

/// The turns of an agent's task that ended `INTERRUPTED` in a row, latest
/// last, read from `events`, the session's ledger: the run a continuation
/// follows, empty if the task's latest turn ended any other way.
#[must_use]
pub fn interrupted_run(events: &[EventEnvelope], task: TaskId) -> Vec<&EventEnvelope> {
    let endings: Vec<&EventEnvelope> = events
        .iter()
        .filter(|event| {
            event.task_id == Some(task) && matches!(event.payload, DomainEvent::TurnCompleted(_))
        })
        .collect();
    let mut run: Vec<&EventEnvelope> = endings
        .iter()
        .rev()
        .take_while(|event| {
            matches!(
                &event.payload,
                DomainEvent::TurnCompleted(done) if done.outcome == LoopOutcome::Interrupted
            )
        })
        .copied()
        .collect();
    run.reverse();
    run
}

/// The notice a turn continuing an interrupted task begins: that the turns
/// before it stopped with their host, and what each of their calls came to,
/// from the records. `None` when `run` is empty.
///
/// A task-state fragment at P2: it is the task's own state, written by the
/// host, never a person's instruction, and no budget drops it, so it
/// survives compaction for the whole turn.
///
/// # Errors
///
/// Returns the store's error.
pub fn notice(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    events: &[EventEnvelope],
    task: TaskId,
    run: &[&EventEnvelope],
) -> RuntimeResult<Option<FragmentSource>> {
    let turns: Vec<TurnId> = run
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnCompleted(done) => Some(done.turn_id),
            _ => None,
        })
        .collect();
    if turns.is_empty() {
        return Ok(None);
    }
    let mut text = if turns.len() == 1 {
        "Your previous turn on this task was interrupted: its host stopped while it was \
         running, and this turn continues the task on a new host. Nothing it was doing was \
         run again."
            .to_owned()
    } else {
        format!(
            "Your last {} turns on this task were each interrupted: their host stopped while \
             they were running, and this turn continues the task on a new host. Nothing they \
             were doing was run again.",
            turns.len()
        )
    };
    let reader = db.reader()?;
    let mut calls: Vec<(OperationId, String)> = Vec::new();
    for event in events {
        if let DomainEvent::ToolCallRequested(requested) = &event.payload
            && event.turn_id.is_some_and(|turn| turns.contains(&turn))
        {
            // Read back from the artifact a call's arguments were held in
            // when too large to be inline, as recovery's reason and a
            // person's listing read them: those are the calls, a long patch or
            // command, whose target matters most.
            let arguments: Option<serde_json::Value> = match &requested.arguments {
                oath_core::event::ContentRef::Inline { text, .. } => {
                    serde_json::from_str(text).ok()
                }
                oath_core::event::ContentRef::Artifact { artifact_id, .. } => artifacts
                    .get(*artifact_id)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
            };
            let target = arguments.as_ref().and_then(target_of);
            calls.push((
                requested.operation_id,
                described(&requested.tool_name, target.as_deref()),
            ));
        }
    }
    if !calls.is_empty() {
        text.push_str("\nWhat its calls came to:");
        for (operation_id, call) in calls.iter().take(NOTICE_CALLS) {
            let Some(operation) = operation_repo::get(&reader, *operation_id)? else {
                continue;
            };
            let came_to = match operation.status {
                OperationStatus::Completed => "COMPLETED".to_owned(),
                OperationStatus::Cancelled => "CANCELLED: it never ran".to_owned(),
                OperationStatus::Unknown => "UNKNOWN: it may have taken effect before the host \
                                             stopped; the host could not confirm the result, so \
                                             it did not retry it. Check before doing it again."
                    .to_owned(),
                OperationStatus::Failed => format!(
                    "FAILED: {}",
                    operation
                        .error
                        .as_deref()
                        .unwrap_or("it did not take effect")
                ),
                other => format!("{other:?}"),
            };
            text.push_str(&format!("\n- {call}: {came_to}"));
        }
        if calls.len() > NOTICE_CALLS {
            text.push_str(&format!("\n- and {} more", calls.len() - NOTICE_CALLS));
        }
    }
    Ok(Some(
        FragmentSource::full(
            FragmentKind::TaskState,
            SemanticRole::TaskState,
            ContextAuthority::ActiveTaskState,
            ContextPriority::Anchors,
            format!("task:{task}/interruption"),
            text,
        )
        .stable(),
    ))
}

/// The event that triggers the turn continuing `interrupted`: the
/// `recovery.completed` of the recovery that interrupted it, found on the
/// system stream as the completion caused by the `recovery.started` the
/// interruption was caused by. The interruption's own event if that completion
/// is not in the ledger.
///
/// # Errors
///
/// Returns the store's error.
pub fn trigger(
    events: &dyn oath_store::EventStore,
    interrupted: &EventEnvelope,
) -> RuntimeResult<EventId> {
    let Some(started) = interrupted.causation_id else {
        return Ok(interrupted.id);
    };
    Ok(events
        .read(&oath_store::EventQuery {
            caused_by: Some(started),
            ..oath_store::EventQuery::default()
        })?
        .into_iter()
        .find(|event| matches!(event.payload, DomainEvent::RecoveryCompleted(_)))
        .map_or(interrupted.id, |completed| completed.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_calls_target_is_what_its_arguments_named() {
        assert_eq!(
            target_of(&serde_json::json!({ "path": "src/lib.rs", "content": "x" })),
            Some("src/lib.rs".to_owned())
        );
        assert_eq!(
            target_of(&serde_json::json!({ "program": "git", "args": ["push", "origin"] })),
            Some("git push origin".to_owned())
        );
        assert_eq!(target_of(&serde_json::json!({ "query": "x" })), None);
        let long = "a".repeat(400);
        let cut = target_of(&serde_json::json!({ "program": long })).unwrap();
        assert_eq!(cut.chars().count(), TARGET_CHARS + 1);
        assert!(cut.ends_with('…'));
        // A long path keeps its file's name, shortened from its middle within
        // the bound.
        let deep = format!("{}/notes.txt", "d/".repeat(200));
        let cut = target_of(&serde_json::json!({ "path": deep })).unwrap();
        assert!(cut.ends_with("/notes.txt") && cut.contains('…'), "{cut}");
        assert!(cut.chars().count() <= TARGET_CHARS, "{cut}");
        assert_eq!(described("exec", Some("ls")), "exec (ls)");
    }

    // A path the model chose is bounded by nothing, so a target is never longer
    // than its bound, whether the path has no `/` or a last component longer
    // than the bound, its end kept: the reason recovery records for the call
    // holds it, and a reason past the event's bounds would stop the host from
    // starting again.
    #[test]
    fn a_calls_target_is_bounded_whatever_path_the_model_named() {
        let bare = "A".repeat(70_000);
        let named = format!("src/{}.rs", "B".repeat(70_000));
        for (key, path) in [("path", &bare), ("to", &named)] {
            let target = target_of(&serde_json::json!({ key: path })).unwrap();
            assert!(target.chars().count() <= TARGET_CHARS, "{key}");
            assert!(target.starts_with('…'), "{target}");
        }
        let target = target_of(&serde_json::json!({ "path": named })).unwrap();
        assert!(target.ends_with("BBB.rs"), "{target}");
        assert_eq!(described("memory.note", None), "memory.note");
    }

    // A daemon continues an interrupted task by itself only below three in a
    // row and with its host down for under an hour, measured from the recorded
    // last sign of life; an hour or more, or no time recorded, holds it; a
    // clock that went back reads as no time down.
    #[test]
    fn a_task_is_continued_by_itself_only_within_the_hour_and_below_the_count() {
        let at = |seconds: i64| {
            Timestamp::from_unix_nanos(
                1_800_000_000_000_000_000 + i128::from(seconds) * 1_000_000_000,
            )
            .unwrap()
        };
        let down = |in_a_row: u32, alive: Option<i64>, started: i64| {
            rule(in_a_row, alive.map(at), at(started))
        };
        let held = |reason, down_seconds| Continuation::Held {
            reason,
            down_seconds,
        };
        let within = i64::try_from(CONTINUE_WITHIN.as_secs()).unwrap();
        assert_eq!(down(1, Some(0), within - 1), Continuation::ByItself);
        assert_eq!(down(2, Some(0), 0), Continuation::ByItself);
        assert_eq!(
            down(1, Some(0), within),
            held(ContinuationHeldReason::DownTooLong, Some(3600))
        );
        assert_eq!(
            down(1, Some(0), 3 * 3600 + 12 * 60),
            held(ContinuationHeldReason::DownTooLong, Some(11_520))
        );
        assert_eq!(
            down(1, None, 0),
            held(ContinuationHeldReason::DownTooLong, None)
        );
        assert_eq!(
            down(AUTOMATIC_LIMIT, Some(0), 5),
            held(ContinuationHeldReason::InterruptedRepeatedly, Some(5))
        );
        assert_eq!(down(1, Some(30), 0), Continuation::ByItself);
    }
}
