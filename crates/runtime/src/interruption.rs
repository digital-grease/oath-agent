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
//!
//! A task whose latest interrupted turn began before the latest
//! `store.restored` is held `RESTORED`, before the count and the hour are read:
//! a restore is its person going back on purpose, and what the turn acted on
//! has moved since the backup. "Before" is the ledger's order
//! ([`restored_before`]), never a clock's, so the clocks of the machine that
//! took the backup and the one that restored it decide nothing.

use oath_cognition::context::FragmentSource;
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::TaskContinuationHeld;
use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq};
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
    /// interruption recorded it; `None` for one recorded before interruptions
    /// recorded it, or by a host that could read none.
    pub host_last_alive_at: Option<Timestamp>,
    /// When the backup was taken that the store was restored from, where
    /// the latest turn began before the latest `store.restored`
    /// ([`restored_before`]); `None` otherwise.
    pub restored_from: Option<Timestamp>,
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
    /// long, its time unknown: the reading that waits. One whose latest turn
    /// began before the store was restored is held `RESTORED`, whatever the
    /// count and the hour.
    #[must_use]
    pub fn continuation(&self, started: Timestamp) -> Continuation {
        rule(
            self.in_a_row,
            self.host_last_alive_at,
            started,
            self.restored_from.is_some(),
        )
    }

    /// The record of its hold, as `task.continuation.held` carries it: the
    /// backup's time beside a `RESTORED` hold alone.
    #[must_use]
    pub fn held(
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
            backup_taken_at: self
                .restored_from
                .filter(|_| reason == ContinuationHeldReason::Restored),
        }
    }
}

/// The latest `store.restored` in the ledger: its position and when the
/// backup it put in place was taken. `None` for a store no restore put in
/// place.
///
/// # Errors
///
/// Returns the store's error.
pub fn latest_restore(
    events: &dyn oath_store::EventStore,
) -> RuntimeResult<Option<(GlobalSeq, Timestamp)>> {
    Ok(events
        .read(&oath_store::EventQuery {
            stream: Some(oath_core::event::StreamRef::system()),
            event_type: oath_core::event::EventType::new(RESTORED_EVENT).ok(),
            ..oath_store::EventQuery::default()
        })?
        .into_iter()
        .rev()
        .find_map(|event| match event.payload {
            DomainEvent::StoreRestored(restored) => {
                Some((event.global_seq, restored.backup_taken_at))
            }
            _ => None,
        }))
}

/// `store.restored`'s durable identifier.
const RESTORED_EVENT: &str = "store.restored";

/// When the backup was taken that the store was restored from, if `turn`
/// was last set going before `restore`, the latest `store.restored`
/// ([`latest_restore`]): its latest `turn.started` or `turn.resumed` in
/// `events`, its session's ledger, at an earlier position. The ledger's order,
/// not a clock's: every event a restored store holds precedes the restore's,
/// whatever the two machines' clocks said, and every turn begun after the
/// restore follows it. A turn the restored store held waiting and its person
/// let go on after the restore, by an answer or `oath session resume`, was set
/// going again by its `turn.resumed` after it, and is work after the restore as
/// a turn begun after it is. A turn whose start the ledger does not show is
/// judged as begun before, the reading that waits for the person. `None` where
/// no restore was recorded, or the turn was set going after it.
#[must_use]
pub fn restored_before(
    events: &[EventEnvelope],
    turn: TurnId,
    restore: Option<(GlobalSeq, Timestamp)>,
) -> Option<Timestamp> {
    let (restored_at, taken_at) = restore?;
    let went_on = events.iter().rev().find_map(|event| match &event.payload {
        DomainEvent::TurnStarted(started) if started.turn_id == turn => Some(event.global_seq),
        DomainEvent::TurnResumed(resumed) if resumed.turn_id == turn => Some(event.global_seq),
        _ => None,
    });
    went_on
        .is_none_or(|went_on| went_on < restored_at)
        .then_some(taken_at)
}

/// What a daemon starting at `started` does with a task whose latest turns
/// `run` interrupted in a row, latest last ([`interrupted_run`]): the rule
/// of [`Interruption::continuation`], read from the run's own records, for
/// a session whose task cannot be judged an [`Interruption`] yet, its child
/// still waiting on the interrupted root. A run of none is held.
/// `restored` is whether the run's latest turn began before the store was
/// restored ([`restored_before`]).
#[must_use]
pub fn continuation_of(run: &[&EventEnvelope], started: Timestamp, restored: bool) -> Continuation {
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
        restored,
    )
}

/// The rule itself: held `RESTORED` where its latest turn began before the
/// store was restored, judged first; else below [`AUTOMATIC_LIMIT`] in a row
/// and down for under [`CONTINUE_WITHIN`], or held, and why.
fn rule(
    in_a_row: u32,
    alive: Option<Timestamp>,
    started: Timestamp,
    restored: bool,
) -> Continuation {
    let down = alive.map(|alive| started.saturating_duration_since(alive));
    let down_seconds = down.map(|down| down.as_secs());
    if restored {
        return Continuation::Held {
            reason: ContinuationHeldReason::Restored,
            down_seconds,
        };
    }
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

/// What a daemon starting at `started` does with a turn that waits for an agent
/// program its host's stop left paused: the same rule, for `stops` in a row, a
/// host last alive at `alive`, and a turn that began before the store was
/// restored or not.
#[must_use]
pub(crate) fn of_programs(
    stops: u32,
    alive: Option<Timestamp>,
    started: Timestamp,
    restored: bool,
) -> Continuation {
    rule(stops, alive, started, restored)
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
    // One that waits for an agent program is held while that program is still
    // where its host's stop left it.
    let programs_wait = || -> RuntimeResult<bool> {
        Ok(
            oath_store::repository::program_task::for_session(&reader, session_id)?
                .iter()
                .any(|task| {
                    task.ended_at.is_none()
                        && task.pause.is_some_and(|pause| {
                            pause.reason
                                == oath_core::program_agent::ProgramPauseReason::HostStopped
                        })
                }),
        )
    };
    Ok(match latest_root {
        Some(turn) if turn.id == held.turn_id => match turn.status {
            TurnStatus::Failed => Some(held),
            TurnStatus::Waiting if programs_wait()? => Some(held),
            _ => None,
        },
        _ => None,
    })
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

/// Whether `session_id`'s latest hold already records `held`: the same
/// turn, held for the same reason and, for a `RESTORED` hold, from the same
/// backup. A task is held once, however many daemons start while it waits; its
/// time down, which each start measures again, is not compared. A hold for a
/// new reason is recorded, so a task held before the backup was taken and then
/// restored is held `RESTORED` naming the backup, and one restored again from
/// another backup names that one.
///
/// # Errors
///
/// Returns the store's error.
pub fn already_held(
    events: &dyn oath_store::EventStore,
    session_id: SessionId,
    held: &TaskContinuationHeld,
) -> RuntimeResult<bool> {
    Ok(latest_hold(events, session_id)?.is_some_and(|latest| same_hold(&latest, held)))
}

/// Whether `latest` already records `held` ([`already_held`]).
fn same_hold(latest: &TaskContinuationHeld, held: &TaskContinuationHeld) -> bool {
    latest.turn_id == held.turn_id
        && latest.reason == held.reason
        && latest.backup_taken_at == held.backup_taken_at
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
            rule(in_a_row, alive.map(at), at(started), false)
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

    // A task whose latest turn began before the store was restored is held
    // `RESTORED`, before the count and the hour: within a minute of its host's
    // last sign of life, below the count, and at three in a row alike, its time
    // down still recorded where known.
    #[test]
    fn a_task_restored_mid_turn_is_held_before_the_count_and_the_hour() {
        let at = |seconds: i64| {
            Timestamp::from_unix_nanos(
                1_800_000_000_000_000_000 + i128::from(seconds) * 1_000_000_000,
            )
            .unwrap()
        };
        let held = |down_seconds| Continuation::Held {
            reason: ContinuationHeldReason::Restored,
            down_seconds,
        };
        assert_eq!(rule(1, Some(at(0)), at(30), true), held(Some(30)));
        assert_eq!(rule(1, None, at(30), true), held(None));
        assert_eq!(
            rule(AUTOMATIC_LIMIT, Some(at(0)), at(5), true),
            held(Some(5))
        );
        assert_eq!(rule(1, Some(at(0)), at(30), false), Continuation::ByItself);
    }

    // "before the restore" is the ledger's order. A turn that began at a
    // position before the latest `store.restored` was restored though its clock
    // read a day after the backup was taken; one that began after it was not
    // though its clock read a day before; one whose start the ledger does not
    // show is judged as before; and with no restore recorded, nothing is.
    #[test]
    fn a_turn_is_restored_by_the_ledgers_order_whatever_the_clocks_said() {
        use oath_core::event::{StreamRef, TurnStarted};
        let session = SessionId::generate();
        let started = |seq: u64, turn: TurnId, at: Timestamp| EventEnvelope {
            id: EventId::generate(),
            global_seq: GlobalSeq::new(seq),
            stream: StreamRef::turn(turn),
            stream_seq: oath_core::event::StreamSeq::new(1),
            event_type: oath_core::event::EventType::new("turn.started").unwrap(),
            schema_version: oath_core::event::SchemaVersion::V1,
            occurred_at: at,
            recorded_at: at,
            principal_id: None,
            session_id: Some(session),
            turn_id: Some(turn),
            task_id: None,
            agent_id: None,
            workspace_id: None,
            causation_id: None,
            correlation_id: None,
            payload: DomainEvent::TurnStarted(TurnStarted {
                turn_id: turn,
                trigger_event_id: EventId::generate(),
                intent: None,
                budget_id: None,
            }),
            artifact_refs: Vec::new(),
            sensitivity: oath_core::sensitivity::Sensitivity::Normal,
        };
        let at = |days: i128| {
            Timestamp::from_unix_nanos(1_800_000_000_000_000_000 + days * 86_400_000_000_000)
                .unwrap()
        };
        let (before, after, unseen) = (TurnId::generate(), TurnId::generate(), TurnId::generate());
        let events = vec![started(10, before, at(1)), started(30, after, at(-1))];
        let restore = Some((GlobalSeq::new(20), at(0)));
        assert_eq!(restored_before(&events, before, restore), Some(at(0)));
        assert_eq!(restored_before(&events, after, restore), None);
        assert_eq!(restored_before(&events, unseen, restore), Some(at(0)));
        assert_eq!(restored_before(&events, before, None), None);
        assert_eq!(restored_before(&events, unseen, None), None);

        // A turn begun before the restore that its person set going again after
        // it, its `turn.resumed` later in the ledger, is work after the
        // restore; one resumed before it was not.
        let resumed = |seq: u64, turn: TurnId| EventEnvelope {
            global_seq: GlobalSeq::new(seq),
            event_type: oath_core::event::EventType::new("turn.resumed").unwrap(),
            payload: DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id: turn }),
            ..started(seq, turn, at(2))
        };
        let (again, earlier) = (TurnId::generate(), TurnId::generate());
        let events = vec![
            started(10, again, at(0)),
            started(11, earlier, at(0)),
            resumed(15, earlier),
            resumed(25, again),
        ];
        assert_eq!(restored_before(&events, again, restore), None);
        assert_eq!(restored_before(&events, earlier, restore), Some(at(0)));
    }

    // A hold is recorded once for its turn, its reason and its backup, its time
    // down, measured again at each start, not compared; a new reason, or a
    // restore from another backup, is recorded again.
    #[test]
    fn a_hold_is_recorded_again_only_for_another_turn_reason_or_backup() {
        let at = |seconds: i64| {
            Timestamp::from_unix_nanos(
                1_800_000_000_000_000_000 + i128::from(seconds) * 1_000_000_000,
            )
            .unwrap()
        };
        let held = TaskContinuationHeld {
            task_id: TaskId::generate(),
            turn_id: TurnId::generate(),
            reason: ContinuationHeldReason::DownTooLong,
            down_seconds: Some(7_200),
            in_a_row: 1,
            backup_taken_at: None,
        };
        let later = TaskContinuationHeld {
            down_seconds: Some(9_000),
            ..held.clone()
        };
        assert!(same_hold(&held, &later), "its time down is not compared");
        let another = TaskContinuationHeld {
            turn_id: TurnId::generate(),
            ..held.clone()
        };
        assert!(!same_hold(&held, &another));
        let repeatedly = TaskContinuationHeld {
            reason: ContinuationHeldReason::InterruptedRepeatedly,
            ..held.clone()
        };
        assert!(!same_hold(&held, &repeatedly));
        let restored = TaskContinuationHeld {
            reason: ContinuationHeldReason::Restored,
            backup_taken_at: Some(at(0)),
            ..held.clone()
        };
        assert!(!same_hold(&held, &restored));
        assert!(same_hold(&restored, &restored.clone()));
        let from_another = TaskContinuationHeld {
            backup_taken_at: Some(at(60)),
            ..restored.clone()
        };
        assert!(!same_hold(&restored, &from_another));
    }
}
