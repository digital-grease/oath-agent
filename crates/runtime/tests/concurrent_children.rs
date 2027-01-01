//! Children running at once: while their parent waits on its join, a task's
//! children run concurrently up to its running slots, more are queued in
//! admission order, a delegation that names no budget gets a share of what is
//! left, and siblings running at once reserve against each other so their
//! parent's turn is never overrun.
//!
//! The scripted model answers in the order the host asks, and children
//! running at once are asked in an interleaved order, so every ask a child
//! makes here is answered the same way: it runs something that takes a
//! moment, until its two model calls are spent. Whichever child an answer
//! reaches, it is the right one.

use std::sync::Arc;

use oath_core::agent::{AgentInstance, AgentResultStatus};
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{SeededIds, SessionId};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, budget, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(11))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn host(
        &self,
        turns: &[serde_json::Value],
        limit: impl FnOnce(&mut oath_runtime::budget::TurnLimits),
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"));
        config.held.take(|held| limit(&mut held.limits));
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn children(&self, session_id: SessionId) -> Vec<AgentInstance> {
        let reader = self.db.reader().unwrap();
        let root = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap();
        let mut children = agent::list_children(&reader, root).unwrap();
        children.sort_by_key(|c| c.created_at);
        children
    }
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

/// An implementer given `calls` model calls, or a share when `None`.
fn delegate(calls: Option<u64>) -> serde_json::Value {
    let mut arguments =
        serde_json::json!({ "profile": "implementer", "objective": "wait a moment" });
    if let Some(calls) = calls {
        arguments["budget"] = serde_json::json!({ "max_calls": calls });
    }
    call("agents.delegate", arguments)
}

fn join() -> serde_json::Value {
    call("agents.join", serde_json::json!({}))
}

/// What every ask of every child is answered with: run something that
/// takes a moment. A child given two model calls makes two such asks and
/// ends when its budget is spent.
fn wait_a_moment() -> [serde_json::Value; 2] {
    let wait = || {
        call(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", "sleep 0.3"], "timeout_ms": 10_000 }),
        )
    };
    [wait(), wait()]
}

/// Where each of the session's children started and ended, in ledger order.
fn starts_and_ends(lab: &Lab, session_id: SessionId) -> Vec<(bool, oath_core::ids::AgentId)> {
    lab.events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::AgentStarted(s) => Some((true, s.agent_id)),
            DomainEvent::AgentEnded(e) => Some((false, e.agent_id)),
            _ => None,
        })
        .collect()
}

// Children admitted together run at once while their parent waits: each starts
// before any of them ends.
#[tokio::test]
async fn children_admitted_together_run_at_once() {
    let lab = Lab::new();
    let mut turns = vec![
        delegate(Some(2)),
        delegate(Some(2)),
        delegate(Some(2)),
        join(),
    ];
    for _ in 0..3 {
        turns.extend(wait_a_moment());
    }
    turns.push(answer("all three waited"));
    let host = lab.host(&turns, |_| {});
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "wait three times", Cancellation::new())
        .await
        .unwrap();
    let order = starts_and_ends(&lab, session_id);
    let first_end = order.iter().position(|(start, _)| !start).unwrap();
    let starts_before: usize = order[..first_end]
        .iter()
        .filter(|(start, _)| *start)
        .count();
    assert_eq!(
        starts_before, 3,
        "all three started before one ended: {order:?}"
    );
    assert_eq!(lab.children(session_id).len(), 3);
}

// At most three of a task's children run at once; a fourth admitted with them
// is queued, and starts as soon as one of the three ends, while the other two
// still run. The first is given one call and the next two three, so the first
// ends well before the others.
#[tokio::test]
async fn a_fourth_child_is_queued_and_starts_as_soon_as_one_of_three_ends() {
    let lab = Lab::new();
    let mut turns = vec![
        delegate(Some(1)),
        delegate(Some(3)),
        delegate(Some(3)),
        delegate(Some(2)),
        join(),
    ];
    for _ in 0..5 {
        turns.extend(wait_a_moment());
    }
    turns.push(answer("all four waited"));
    let host = lab.host(&turns, |limits| limits.resources.max_calls = Some(24));
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "wait four times", Cancellation::new())
        .await
        .unwrap();
    let children = lab.children(session_id);
    assert_eq!(children.len(), 4);
    let order = starts_and_ends(&lab, session_id);
    let at = |start: bool, agent: oath_core::ids::AgentId| {
        order
            .iter()
            .position(|(s, a)| *s == start && *a == agent)
            .unwrap_or_else(|| panic!("{start} {agent}: {order:?}"))
    };
    let fourth_starts = at(true, children[3].id);
    let first_end = order.iter().position(|(start, _)| !start).unwrap();
    assert!(
        first_end < fourth_starts,
        "the fourth waited for a slot: {order:?}"
    );
    let first_three_started = order[..first_end]
        .iter()
        .filter(|(start, _)| *start)
        .count();
    assert_eq!(first_three_started, 3, "{order:?}");
    // It took the first free slot: the two longer siblings were still running.
    assert!(fourth_starts < at(false, children[1].id), "{order:?}");
    assert!(fourth_starts < at(false, children[2].id), "{order:?}");
}

// A delegation that names no budget is given a share of what its parent's turn
// has left, divided by the task's three running slots, not all of it.
#[tokio::test]
async fn a_delegation_without_a_budget_is_given_a_share_of_what_is_left() {
    let lab = Lab::new();
    let mut turns = vec![delegate(None), join()];
    turns.extend(wait_a_moment());
    turns.push(answer("done"));
    let host = lab.host(&turns, |limits| limits.resources.max_calls = Some(10));
    let session_id = host.create_session("share").await.unwrap();
    host.prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    let child = &lab.children(session_id)[0];
    let given = budget::get(&lab.db.reader().unwrap(), child.budget_id.unwrap())
        .unwrap()
        .unwrap();
    // Ten, less the delegating call: nine left, a third of it.
    assert_eq!(given.limits.max_calls, Some(3));
}

// A root turn's children are carved from the allocation the turn was admitted
// with, not from the host's limits now. A turn admitted with eleven model calls
// asks its person, and a restarted host that bounds no call takes the answer;
// the turn then delegates naming no budget, and its child is given a third of
// what the turn has left, eleven less its two calls, not a share of no limit.
#[tokio::test]
async fn a_resumed_turns_child_is_carved_from_the_turns_own_allocation() {
    let lab = Lab::new();
    let ask = call(
        "person.ask",
        serde_json::json!({ "question": "Which branch?", "choices": ["main", "dev"] }),
    );
    let first = lab.host(&[ask], |limits| limits.resources.max_calls = Some(11));
    let session_id = first.create_session("carve").await.unwrap();
    let waited = first
        .prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    let question_id = waited.waiting_on_question.expect("it waits on its person");
    drop(first);

    let mut turns = vec![delegate(None), join()];
    turns.extend(wait_a_moment());
    turns.push(answer("done"));
    let restarted = lab.host(&turns, |_| {});
    let person = session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .principal_id;
    restarted
        .answer_question(person, question_id, "dev")
        .unwrap();
    restarted
        .resume(session_id, Cancellation::new())
        .await
        .unwrap();
    let child = &lab.children(session_id)[0];
    let given = budget::get(&lab.db.reader().unwrap(), child.budget_id.unwrap())
        .unwrap()
        .unwrap();
    // Eleven, less the question's call and the delegating one: nine left,
    // a third of it.
    assert_eq!(given.limits.max_calls, Some(3));
}

// A root's children are carved from the limits its own turn runs within, the
// host's now, never those stored with its session. A session begun on a host
// that bounded a turn to two model calls delegates, on a host that bounds none,
// after spending three, where carving from what it stored would leave nothing
// to give; its child, naming no budget, is given a share of no limit, none; and
// the session's record, and its bounds on children, stay as they were stored.
#[tokio::test]
async fn a_roots_children_are_carved_from_the_hosts_limits_now_not_those_its_session_stored() {
    let lab = Lab::new();
    let before = lab.host(&[answer("unreached")], |limits| {
        limits.resources.max_calls = Some(2);
    });
    let session_id = before.create_session("carve").await.unwrap();
    drop(before);
    let root_budget = || {
        let reader = lab.db.reader().unwrap();
        let root = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap();
        let id = agent::get_agent(&reader, root)
            .unwrap()
            .unwrap()
            .budget_id
            .unwrap();
        budget::get(&reader, id).unwrap().unwrap().limits
    };
    let stored = root_budget();
    assert_eq!(stored.max_calls, Some(2), "stored with the session");

    let read = || call("inspect.file", serde_json::json!({ "path": "src/lib.rs" }));
    let mut turns = vec![read(), read(), delegate(None), join()];
    turns.extend(wait_a_moment());
    turns.push(answer("done"));
    let after = lab.host(&turns, |limits| {
        *limits = oath_runtime::budget::TurnLimits::default();
    });
    after
        .prompt(session_id, "delegate", Cancellation::new())
        .await
        .unwrap();
    let children = lab.children(session_id);
    assert_eq!(children.len(), 1, "admitted past the two calls it stored");
    let given = budget::get(&lab.db.reader().unwrap(), children[0].budget_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(given.limits.max_calls, None, "a share of no limit");
    assert_eq!(given.limits.max_tool_calls, None);
    assert_eq!(
        root_budget(),
        stored,
        "the session's record is not rewritten"
    );
}

// Siblings that start together reserve against each other, so a sibling whose
// share is already held by those started before it is capped at nothing, does
// not start, and ends saying why; the turn is never overrun.
#[tokio::test]
async fn siblings_reserve_against_each_other_and_one_left_nothing_does_not_start() {
    let lab = Lab::new();
    let mut turns = vec![
        delegate(Some(2)),
        delegate(Some(2)),
        delegate(Some(2)),
        join(),
    ];
    turns.extend(wait_a_moment());
    turns.push(answer("one ran"));
    // Six: three delegations and the join leave two, which the first child
    // to start, given two, holds whole.
    let host = lab.host(&turns, |limits| limits.resources.max_calls = Some(6));
    let session_id = host.create_session("reserve").await.unwrap();
    let _ = host
        .prompt(session_id, "delegate three", Cancellation::new())
        .await;
    let children = lab.children(session_id);
    assert_eq!(children.len(), 3);
    let events = lab.events(session_id);
    let invoked = |child: oath_core::ids::AgentId| {
        events
            .iter()
            .filter(|e| {
                e.agent_id == Some(child) && e.event_type.as_str() == "inference.invocation.started"
            })
            .count()
    };
    let ran: Vec<_> = children.iter().filter(|c| invoked(c.id) > 0).collect();
    assert_eq!(ran.len(), 1, "only the first to start had anything left");
    let total: usize = children.iter().map(|c| invoked(c.id)).sum();
    assert!(total <= 2, "never more than the turn had left: {total}");
    for child in children.iter().filter(|c| invoked(c.id) == 0) {
        let result = agent::result_for_agent(&lab.db.reader().unwrap(), child.id)
            .unwrap()
            .unwrap();
        assert_eq!(result.status, AgentResultStatus::Failed);
        assert!(
            result.summary.contains("exhausted before it began"),
            "{}",
            result.summary
        );
    }
}

// A join that shows more than two children shows each as one line, its status,
// the start of its summary, its change sets and its result's artifact; and the
// parent's later turns carry each child's result as its own `AGENT_RESULT`
// fragment, at the earlier-turn standing.
#[tokio::test]
async fn a_join_of_three_is_compact_and_later_turns_carry_each_result_apart() {
    let lab = Lab::new();
    let mut turns = vec![
        delegate(Some(2)),
        delegate(Some(2)),
        delegate(Some(2)),
        join(),
    ];
    for _ in 0..3 {
        turns.extend(wait_a_moment());
    }
    turns.push(answer("all three waited"));
    turns.push(answer("they each ran out of calls"));
    let host = lab.host(&turns, |_| {});
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "wait three times", Cancellation::new())
        .await
        .unwrap();
    let children = lab.children(session_id);
    assert_eq!(children.len(), 3);

    let events = lab.events(session_id);
    let joined = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "agents.join" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .unwrap();
    let shown = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) if c.operation_id == joined => {
                Some(format!("{:?}", c.observation))
            }
            _ => None,
        })
        .unwrap();
    let shown = shown.replace("\\n", "\n");
    let lines: Vec<&str> = shown
        .lines()
        .filter(|l| l.contains("child agent "))
        .collect();
    assert_eq!(lines.len(), 3, "{shown}");
    for (line, child) in lines.iter().zip(&children) {
        assert!(line.contains(&child.id.to_string()), "{line}");
        assert!(
            line.contains("whole result: artifact "),
            "one line each: {line}"
        );
    }
    assert!(
        !shown.contains("  whole result"),
        "nothing on a line of its own: {shown}"
    );

    // A later turn carries each result apart.
    host.prompt(session_id, "what did they find?", Cancellation::new())
        .await
        .unwrap();
    let events = lab.events(session_id);
    let root = lab.children(session_id)[0].lineage.parent_agent_id.unwrap();
    let last = events
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(c) if e.agent_id == Some(root) => {
                Some(c.context_manifest_id)
            }
            _ => None,
        })
        .unwrap();
    let manifest = oath_store::repository::inference::get_manifest(&lab.db.reader().unwrap(), last)
        .unwrap()
        .unwrap();
    let carried: Vec<_> = manifest
        .selected_fragments
        .iter()
        .filter(|f| f.kind == oath_core::context::FragmentKind::AgentResult)
        .collect();
    for child in &children {
        let one = carried
            .iter()
            .find(|f| f.source_ref.ends_with(&format!("child {}", child.id)))
            .unwrap_or_else(|| panic!("{} carried: {carried:?}", child.id));
        assert_eq!(
            one.priority,
            Some(oath_core::context::ContextPriority::RecentTail)
        );
    }
}

// Siblings may each be given as many tokens as a budget can name where their
// parent's are unlimited, and what they hold together saturates rather than
// overflowing the charge.
#[tokio::test]
async fn siblings_given_the_largest_token_budgets_do_not_overflow_the_charge() {
    let lab = Lab::new();
    let huge = || {
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "implementer", "objective": "wait a moment",
                                "budget": { "max_calls": 2,
                                            "max_input_tokens": 9_223_372_036_854_775_807_u64 } }),
        )
    };
    let mut turns = vec![huge(), huge(), huge(), join()];
    for _ in 0..3 {
        turns.extend(wait_a_moment());
    }
    turns.push(answer("all three waited"));
    let host = lab.host(&turns, |_| {});
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "wait three times", Cancellation::new())
        .await
        .expect("the charge saturates");
    assert_eq!(lab.children(session_id).len(), 3);
}

// A join of six children, each concluding at length, shows every one, its
// status and where its whole result is, within its bounded observation, and is
// never cut.
#[tokio::test]
async fn a_join_of_six_shows_every_child_and_is_never_cut() {
    let lab = Lab::new();
    let long = format!(
        "{} END",
        "the code is sound and the tests pass. ".repeat(60)
    );
    let mut turns = Vec::new();
    for _ in 0..6 {
        turns.push(call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "review",
                                "budget": { "max_calls": 1 } }),
        ));
    }
    turns.push(join());
    for _ in 0..6 {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "STRUCTURED_OUTPUT", "value": {
                "summary": long, "findings": [], "unresolved": [] } }]
        }));
    }
    turns.push(answer("all six reviewed"));
    let host = lab.host(&turns, |limits| limits.resources.max_calls = Some(24));
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "review six times", Cancellation::new())
        .await
        .unwrap();
    let children = lab.children(session_id);
    assert_eq!(children.len(), 6);
    let joined = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationCompleted(c) => Some(format!("{:?}", c.observation)),
            _ => None,
        })
        .into_iter()
        .chain(
            lab.events(session_id)
                .into_iter()
                .filter_map(|e| match e.payload {
                    DomainEvent::OperationCompleted(c) => Some(format!("{:?}", c.observation)),
                    _ => None,
                }),
        )
        .find(|o| o.contains("results of: "))
        .expect("the join");
    assert!(!joined.contains("truncated"), "never cut: {joined}");
    for child in &children {
        assert!(
            joined.contains(&format!("child agent {} ended", child.id)),
            "{joined}"
        );
    }
    assert_eq!(
        joined.matches("whole result: artifact ").count(),
        6,
        "{joined}"
    );
}

// Two results are shown in full only when they fit; two that would not, each
// with many findings, are shown a line each, both still there and nothing cut.
#[tokio::test]
async fn two_results_that_would_not_fit_in_full_are_shown_a_line_each() {
    let lab = Lab::new();
    let findings: Vec<serde_json::Value> = (0..30)
        .map(|n| {
            serde_json::json!({ "claim": format!("finding {n}: the parser accepts this input and keeps going"),
                                "epistemic_type": "INFERENCE", "evidence": [] })
        })
        .collect();
    let mut turns = Vec::new();
    for _ in 0..2 {
        turns.push(call(
            "agents.delegate",
            serde_json::json!({ "profile": "explorer", "objective": "review",
                                "budget": { "max_calls": 1 } }),
        ));
    }
    turns.push(join());
    for _ in 0..2 {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "STRUCTURED_OUTPUT", "value": {
                "summary": "many findings", "findings": findings, "unresolved": [] } }]
        }));
    }
    turns.push(answer("both reviewed"));
    let host = lab.host(&turns, |_| {});
    let session_id = host.create_session("fan out").await.unwrap();
    host.prompt(session_id, "review twice", Cancellation::new())
        .await
        .unwrap();
    let children = lab.children(session_id);
    let joined = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::OperationCompleted(c) => Some(format!("{:?}", c.observation)),
            _ => None,
        })
        .find(|o| o.contains("results of: "))
        .expect("the join");
    assert!(!joined.contains("truncated"), "never cut: {joined}");
    assert!(
        !joined.contains("finding 29"),
        "a line each, not in full: {joined}"
    );
    for child in &children {
        assert!(
            joined.contains(&format!("child agent {} ended", child.id)),
            "{joined}"
        );
    }
    assert_eq!(
        joined.matches("whole result: artifact ").count(),
        2,
        "{joined}"
    );
}
