//! How long an agent program has worked on its task, read from what is recorded.
//!
//! Its worker counts as it goes and records the sum at each stop. Where there is
//! no such sum, for a run under way or one whose host died, it is read from the
//! records: when the run began, and when it waited.

use oath_core::Timestamp;
use oath_core::agent::MessageType;
use oath_core::program_agent::ProgramTask;
use oath_store::repository::{agent_message, approval, process};
use oath_store::{Database, StoreResult};

/// How long the program of `task` has worked in all, in milliseconds, its run
/// under way counted from its start to `alive`, less each stretch it waited
/// for a person or for its delegator in: what its host would have recorded,
/// had it lived to.
pub(crate) fn worked_until(
    db: &Database,
    task: &ProgramTask,
    alive: Timestamp,
) -> StoreResult<u64> {
    let reader = &db.reader()?;
    let Some(process_id) = task.process_id else {
        return Ok(task.worked_ms);
    };
    let Some(began) = process::get(reader, process_id)?.map(|process| process.started_at) else {
        return Ok(task.worked_ms);
    };
    let mut waits: Vec<(Timestamp, Timestamp)> = approval::list_for_task(reader, task.task_id)?
        .into_iter()
        .map(|asked| (asked.created_at, asked.resolved_at.unwrap_or(alive)))
        .collect();
    for asked in agent_message::with_program_task(reader, task.id)? {
        // Its own, which its delegator answers.
        if asked.from_agent_id.is_none() && asked.r#type == MessageType::Question {
            let answered = agent_message::answers_to(reader, asked.id)?;
            let until = answered.first().map_or(alive, |answer| answer.created_at);
            waits.push((asked.created_at, until));
        }
    }
    Ok(task
        .worked_ms
        .saturating_add(worked_between(began, alive, waits)))
}

/// How long there is from `began` to `ended` outside every one of `waits`, in
/// milliseconds, each a stretch from one time to another, in any order and
/// however they overlap.
fn worked_between(
    began: Timestamp,
    ended: Timestamp,
    mut waits: Vec<(Timestamp, Timestamp)>,
) -> u64 {
    waits.sort_unstable();
    let mut worked = std::time::Duration::ZERO;
    let mut at = began;
    for (from, until) in waits {
        worked += from.min(ended).saturating_duration_since(at);
        at = at.max(until);
    }
    worked += ended.saturating_duration_since(at);
    u64::try_from(worked.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::worked_between;
    use oath_core::Timestamp;
    use std::time::Duration;

    // A program's time is what it worked: what it waited for others in is taken
    // off once, however its waits overlap and whatever is still unanswered.
    #[test]
    fn a_programs_time_is_what_it_did_not_wait() {
        let at = |seconds| Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(seconds));
        for (waits, worked) in [
            (vec![], 100),
            (vec![(20, 30)], 90),
            (vec![(40, 60), (20, 50)], 60),
            (vec![(20, 80), (30, 40)], 40),
            (vec![(90, 100), (150, 160)], 90),
            (vec![(0, 5), (0, 100)], 0),
        ] {
            let waits = waits.into_iter().map(|(a, b)| (at(a), at(b))).collect();
            assert_eq!(worked_between(at(0), at(100), waits), worked * 1000);
        }
    }
}
