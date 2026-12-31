//! The mining queries, over one session's records.
//!
//! Each query is typed host code, not a query language. It reads identities,
//! kinds, counts and times, and groups by what the host already derives
//! without showing it: an argument fingerprint, a read set, a normalized
//! claim. A [`Detected`] subject names what it grouped by only so the host
//! can digest it into a finding's identity; nothing in it is kept, and a
//! finding names its subject by that digest alone.
//!
//! Pure, with no store access: the host gathers the records, the child
//! evidence and the memories later contradicted, and decides nothing here
//! but whether a threshold was crossed.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::context::FragmentKind;
use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, EventId, MemoryId};
use oath_core::mining::{MAX_FINDING_EVENTS, MiningQuery};
use oath_core::time::Timestamp;

use crate::metrics::ChildEvidence;
use crate::trace::SourceRecords;

/// The tool whose call reads one file.
const FILE_READ_TOOL: &str = "inspect.file";

/// What a query found in one session, before the host gives it an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// The query.
    pub query: MiningQuery,
    /// What it grouped by, for the finding's digest only: never kept.
    pub subject: String,
    /// How many it counted.
    pub count: u32,
    /// The events it rests on, at most [`MAX_FINDING_EVENTS`].
    pub event_ids: Vec<EventId>,
    /// When the event that crossed the threshold happened.
    pub at: Timestamp,
}

/// One session's evidence, as the host gathered it.
#[derive(Debug, Clone, Copy)]
pub struct SessionEvidence<'a> {
    /// Its records.
    pub records: &'a SourceRecords,
    /// Its child agents' work.
    pub children: &'a [ChildEvidence],
    /// Each memory it recalled that was contradicted, superseded or
    /// retracted afterwards, and when.
    pub later_contradicted: &'a BTreeMap<MemoryId, Timestamp>,
}

/// Every query's findings in one session, in the order of [`MiningQuery::ALL`].
#[must_use]
pub fn detect(evidence: &SessionEvidence<'_>) -> Vec<Detected> {
    let events = &evidence.records.events;
    let mut out = Vec::new();
    out.extend(repeated_file_reads(evidence.records));
    out.extend(grouped(
        MiningQuery::RepeatedToolErrors,
        events,
        |e| match &e.payload {
            DomainEvent::OperationFailed(_) => e.turn_id.map(|t| t.to_string()),
            _ => None,
        },
    ));
    out.extend(recalled_then_contradicted(evidence));
    out.extend(tool_output_dominates(evidence.records));
    out.extend(unused_child_results(evidence));
    out.extend(route_changes(events));
    out.extend(grouped(MiningQuery::RepeatedDenial, events, |e| {
        match &e.payload {
            DomainEvent::CapabilityDenied(denied) => Some(denied.capability.to_string()),
            _ => None,
        }
    }));
    out.extend(siblings(evidence));
    out.extend(child_results_unused(evidence));
    out
}

/// Group `events` by `key`, a finding for each group reaching `query`'s
/// threshold, crossed at its threshold-th event.
fn grouped(
    query: MiningQuery,
    events: &[EventEnvelope],
    key: impl Fn(&EventEnvelope) -> Option<String>,
) -> Vec<Detected> {
    let mut groups: BTreeMap<String, Vec<&EventEnvelope>> = BTreeMap::new();
    for envelope in events {
        if let Some(k) = key(envelope) {
            groups.entry(k).or_default().push(envelope);
        }
    }
    groups
        .into_iter()
        .filter_map(|(subject, members)| found(query, subject, &members))
        .collect()
}

/// A finding over `members`, in order, if there are enough of them.
fn found(query: MiningQuery, subject: String, members: &[&EventEnvelope]) -> Option<Detected> {
    let threshold = query.threshold() as usize;
    if members.len() < threshold {
        return None;
    }
    Some(Detected {
        query,
        subject,
        count: u32::try_from(members.len()).unwrap_or(u32::MAX),
        event_ids: members
            .iter()
            .take(MAX_FINDING_EVENTS)
            .map(|e| e.id)
            .collect(),
        at: members[threshold - 1].occurred_at,
    })
}

/// One task read the same file, by the same arguments' fingerprint, more
/// than five times.
fn repeated_file_reads(records: &SourceRecords) -> Vec<Detected> {
    grouped(
        MiningQuery::RepeatedFileRead,
        &records.events,
        |e| match &e.payload {
            DomainEvent::ToolCallRequested(call) if call.tool_name == FILE_READ_TOOL => {
                let fingerprint = records.argument_fingerprints.get(&call.operation_id)?;
                Some(format!(
                    "{} {fingerprint}",
                    e.task_id.map(|t| t.to_string()).unwrap_or_default()
                ))
            }
            _ => None,
        },
    )
}

/// A memory recalled before it was contradicted, superseded or retracted.
fn recalled_then_contradicted(evidence: &SessionEvidence<'_>) -> Vec<Detected> {
    let mut recalls: BTreeMap<MemoryId, Vec<&EventEnvelope>> = BTreeMap::new();
    for envelope in &evidence.records.events {
        if let DomainEvent::MemoryRecalled(recalled) = &envelope.payload {
            for memory in &recalled.selected {
                if evidence
                    .later_contradicted
                    .get(memory)
                    .is_some_and(|at| *at > envelope.occurred_at)
                {
                    recalls.entry(*memory).or_default().push(envelope);
                }
            }
        }
    }
    recalls
        .into_iter()
        .filter_map(|(memory, members)| {
            found(
                MiningQuery::RecalledThenContradicted,
                memory.to_string(),
                &members,
            )
        })
        .collect()
}

/// A compiled context more than half of whose tokens were tool output.
fn tool_output_dominates(records: &SourceRecords) -> Vec<Detected> {
    let mut out = Vec::new();
    for envelope in &records.events {
        let DomainEvent::ContextCompiled(compiled) = &envelope.payload else {
            continue;
        };
        let Some(manifest) = records.manifests.get(&compiled.context_manifest_id) else {
            continue;
        };
        let total: u64 = manifest
            .selected_fragments
            .iter()
            .map(|f| f.token_cost)
            .sum();
        let tool: u64 = manifest
            .selected_fragments
            .iter()
            .filter(|f| f.kind == FragmentKind::ToolObservation)
            .map(|f| f.token_cost)
            .sum();
        if total == 0 || tool.saturating_mul(2) <= total {
            continue;
        }
        // In percent, rounded up, so more than half is at least 51.
        let percent = (tool.saturating_mul(100)).div_ceil(total);
        out.push(Detected {
            query: MiningQuery::ToolOutputDominatesContext,
            subject: compiled.context_manifest_id.to_string(),
            count: u32::try_from(percent).unwrap_or(100),
            event_ids: vec![envelope.id],
            at: envelope.occurred_at,
        });
    }
    out
}

/// The events that admitted each agent, where the session recorded one.
fn admissions(records: &SourceRecords) -> BTreeMap<AgentId, &EventEnvelope> {
    records
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::AgentAdmitted(admitted) => Some((admitted.agent_id, e)),
            _ => None,
        })
        .collect()
}

/// A finding over the admissions of `agents`.
fn about_agents(
    query: MiningQuery,
    subject: String,
    count: u32,
    agents: &[AgentId],
    admitted: &BTreeMap<AgentId, &EventEnvelope>,
) -> Option<Detected> {
    let members: Vec<&EventEnvelope> = agents
        .iter()
        .filter_map(|a| admitted.get(a).copied())
        .collect();
    let last = members.iter().map(|e| e.occurred_at).max()?;
    (count >= query.threshold()).then(|| Detected {
        query,
        subject,
        count,
        event_ids: members.iter().map(|e| e.id).collect(),
        at: last,
    })
}

/// A parent that left three or more of its children's results unused.
fn unused_child_results(evidence: &SessionEvidence<'_>) -> Vec<Detected> {
    let admitted = admissions(evidence.records);
    let mut by_parent: BTreeMap<AgentId, Vec<AgentId>> = BTreeMap::new();
    for child in evidence.children {
        if let (Some(agent), Some(parent), Some(false)) =
            (child.agent_id, child.parent, child.result_reached_parent)
        {
            by_parent.entry(parent).or_default().push(agent);
        }
    }
    by_parent
        .into_iter()
        .filter_map(|(parent, unused)| {
            about_agents(
                MiningQuery::UnusedChildResults,
                parent.to_string(),
                u32::try_from(unused.len()).unwrap_or(u32::MAX),
                &unused,
                &admitted,
            )
        })
        .collect()
}

/// A turn whose route changed more than twice.
fn route_changes(events: &[EventEnvelope]) -> Vec<Detected> {
    let mut by_turn: BTreeMap<String, Vec<&EventEnvelope>> = BTreeMap::new();
    for envelope in events {
        if let (DomainEvent::RouteSelected(_), Some(turn)) = (&envelope.payload, envelope.turn_id) {
            by_turn.entry(turn.to_string()).or_default().push(envelope);
        }
    }
    let mut out = Vec::new();
    for (turn, selections) in by_turn {
        let mut changes = Vec::new();
        for pair in selections.windows(2) {
            let deployment = |e: &EventEnvelope| match &e.payload {
                DomainEvent::RouteSelected(route) => Some(route.selected_deployment_id),
                _ => None,
            };
            if deployment(pair[0]) != deployment(pair[1]) {
                changes.push(pair[1]);
            }
        }
        out.extend(found(MiningQuery::RouteChanges, turn, &changes));
    }
    out
}

/// Two siblings that ran the same search, read the same files or claimed
/// the same finding.
fn siblings(evidence: &SessionEvidence<'_>) -> Vec<Detected> {
    let admitted = admissions(evidence.records);
    let children: Vec<&ChildEvidence> = evidence
        .children
        .iter()
        .filter(|c| c.agent_id.is_some() && c.parent.is_some())
        .collect();
    let mut out = Vec::new();
    for query in [
        MiningQuery::SiblingSameSearch,
        MiningQuery::SiblingSameFiles,
        MiningQuery::SiblingSameHypothesis,
    ] {
        for (i, a) in children.iter().enumerate() {
            for b in &children[i + 1..] {
                if a.parent != b.parent {
                    continue;
                }
                let shared = |x: &BTreeSet<String>, y: &BTreeSet<String>| x.intersection(y).count();
                let count = match query {
                    MiningQuery::SiblingSameSearch => shared(&a.searches, &b.searches),
                    MiningQuery::SiblingSameFiles => shared(&a.reads, &b.reads),
                    _ => shared(&a.claims, &b.claims),
                };
                let (Some(x), Some(y)) = (a.agent_id, b.agent_id) else {
                    continue;
                };
                out.extend(about_agents(
                    query,
                    format!("{x} {y}"),
                    u32::try_from(count).unwrap_or(u32::MAX),
                    &[x, y],
                    &admitted,
                ));
            }
        }
    }
    out
}

/// A child's result that never reached its parent.
fn child_results_unused(evidence: &SessionEvidence<'_>) -> Vec<Detected> {
    let admitted = admissions(evidence.records);
    evidence
        .children
        .iter()
        .filter_map(
            |child| match (child.agent_id, child.result_reached_parent) {
                (Some(agent), Some(false)) => about_agents(
                    MiningQuery::ChildResultUnused,
                    agent.to_string(),
                    1,
                    &[agent],
                    &admitted,
                ),
                _ => None,
            },
        )
        .collect()
}

/// The queries whose findings recur: on at least [`RECURRING_DAYS`]
/// distinct days or in at least [`RECURRING_SESSIONS`] distinct sessions,
/// counting `findings` given as (query, day, session).
#[must_use]
pub fn recurring<'a>(
    findings: impl IntoIterator<Item = (MiningQuery, &'a str, &'a str)>,
) -> BTreeSet<MiningQuery> {
    let mut days: BTreeMap<MiningQuery, BTreeSet<&str>> = BTreeMap::new();
    let mut sessions: BTreeMap<MiningQuery, BTreeSet<&str>> = BTreeMap::new();
    for (query, day, session) in findings {
        days.entry(query).or_default().insert(day);
        sessions.entry(query).or_default().insert(session);
    }
    MiningQuery::ALL
        .into_iter()
        .filter(|q| {
            days.get(q).is_some_and(|d| d.len() >= RECURRING_DAYS)
                || sessions
                    .get(q)
                    .is_some_and(|s| s.len() >= RECURRING_SESSIONS)
        })
        .collect()
}

/// Days on which a query's findings must recur. **Provisional**: a pattern seen
/// on three days is a habit, not an accident.
pub const RECURRING_DAYS: usize = 3;

/// Sessions in which a query's findings must recur. **Provisional**, for
/// the same reason.
pub const RECURRING_SESSIONS: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{
        AgentAdmitted, ContentRef, GlobalSeq, OperationFailed, SchemaVersion, StreamRef, StreamSeq,
        ToolCallRequested,
    };
    use oath_core::ids::{OperationId, SessionId, TaskId, TurnId};
    use oath_core::operation::OperationStatus;
    use oath_core::sensitivity::Sensitivity;
    use oath_core::testing::DeterministicWorld;

    struct Session {
        world: DeterministicWorld,
        id: SessionId,
        records: SourceRecords,
    }

    impl Session {
        fn new() -> Self {
            let world = DeterministicWorld::new(5);
            let id: SessionId = world.next_id();
            let records = SourceRecords {
                owner: world.next_id(),
                session_id: id,
                task_id: world.next_id(),
                high_water: GlobalSeq::new(0),
                events: Vec::new(),
                event_digest: String::new(),
                manifests: BTreeMap::new(),
                artifacts: BTreeMap::new(),
                argument_fingerprints: BTreeMap::new(),
            };
            Self { world, id, records }
        }

        fn push(&mut self, turn: Option<TurnId>, task: Option<TaskId>, payload: DomainEvent) {
            let seq = self.records.events.len() as u64 + 1;
            self.records.events.push(EventEnvelope {
                id: self.world.next_id(),
                global_seq: GlobalSeq::new(seq),
                stream: StreamRef::session(self.id),
                stream_seq: StreamSeq::new(seq),
                event_type: payload.event_type(),
                schema_version: SchemaVersion::new(1),
                occurred_at: Timestamp::from_unix_nanos(i128::from(seq) * 1_000_000_000).unwrap(),
                recorded_at: Timestamp::UNIX_EPOCH,
                principal_id: None,
                session_id: Some(self.id),
                turn_id: turn,
                task_id: task,
                agent_id: None,
                workspace_id: None,
                causation_id: None,
                correlation_id: None,
                payload,
                artifact_refs: Vec::new(),
                sensitivity: Sensitivity::Normal,
            });
        }

        fn read(&mut self, task: TaskId, fingerprint: &str) {
            let operation_id: OperationId = self.world.next_id();
            self.records
                .argument_fingerprints
                .insert(operation_id, fingerprint.to_owned());
            self.push(
                None,
                Some(task),
                DomainEvent::ToolCallRequested(ToolCallRequested {
                    operation_id,
                    tool_name: FILE_READ_TOOL.into(),
                    arguments: ContentRef::inline("{}").unwrap(),
                    place: None,
                }),
            );
        }

        fn fail(&mut self, turn: TurnId) {
            let operation_id = self.world.next_id();
            self.push(
                Some(turn),
                None,
                DomainEvent::OperationFailed(OperationFailed {
                    operation_id,
                    status: OperationStatus::Failed,
                    error: "no".into(),
                }),
            );
        }

        fn detect(&self, children: &[ChildEvidence]) -> Vec<Detected> {
            detect(&SessionEvidence {
                records: &self.records,
                children,
                later_contradicted: &BTreeMap::new(),
            })
        }
    }

    fn of(found: &[Detected], query: MiningQuery) -> Vec<&Detected> {
        found.iter().filter(|d| d.query == query).collect()
    }

    // "same file read >5 times", by one task, the same arguments; the finding
    // crosses its threshold at the sixth read.
    #[test]
    fn a_file_read_more_than_five_times_by_one_task_is_a_finding() {
        let mut s = Session::new();
        let (task, other): (TaskId, TaskId) = (s.world.next_id(), s.world.next_id());
        for _ in 0..5 {
            s.read(task, "blake3:a");
        }
        s.read(other, "blake3:a");
        s.read(task, "blake3:b");
        assert!(of(&s.detect(&[]), MiningQuery::RepeatedFileRead).is_empty());
        s.read(task, "blake3:a");
        s.read(task, "blake3:a");
        let found = s.detect(&[]);
        let reads = of(&found, MiningQuery::RepeatedFileRead);
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].count, 7);
        assert_eq!(reads[0].event_ids.len(), 7);
        // The sixth read of that file by that task, the eighth event.
        assert_eq!(reads[0].at, s.records.events[7].occurred_at);
    }

    #[test]
    fn three_tool_errors_in_one_turn_are_a_finding_and_spread_over_two_are_not() {
        let mut s = Session::new();
        let (first, second): (TurnId, TurnId) = (s.world.next_id(), s.world.next_id());
        s.fail(first);
        s.fail(first);
        s.fail(second);
        assert!(of(&s.detect(&[]), MiningQuery::RepeatedToolErrors).is_empty());
        s.fail(first);
        let found = s.detect(&[]);
        assert_eq!(of(&found, MiningQuery::RepeatedToolErrors).len(), 1);
    }

    // Siblings only, each signal by its own threshold, and a child whose result
    // never reached its parent.
    #[test]
    fn siblings_repeating_each_other_and_an_unused_result_are_findings() {
        let mut s = Session::new();
        let parent: AgentId = s.world.next_id();
        let (a, b, stranger): (AgentId, AgentId, AgentId) =
            (s.world.next_id(), s.world.next_id(), s.world.next_id());
        let elsewhere: AgentId = s.world.next_id();
        for (agent, by) in [(a, parent), (b, parent), (stranger, elsewhere)] {
            let profile_id = s.world.next_id();
            let task_id = s.world.next_id();
            s.push(
                None,
                None,
                DomainEvent::AgentAdmitted(AgentAdmitted {
                    agent_id: agent,
                    profile_id,
                    task_id,
                    parent_agent_id: Some(by),
                    root_agent_id: parent,
                    depth: 1,
                    budget_id: None,
                    workspace_id: None,
                    restart_of: None,
                }),
            );
        }
        let set = |items: &[&str]| items.iter().map(|i| (*i).to_owned()).collect();
        let child = |agent, parent, reads: &[&str], used| ChildEvidence {
            agent_id: Some(agent),
            parent: Some(parent),
            searches: set(&["inspect.search blake3:q"]),
            reads: set(reads),
            claims: BTreeSet::new(),
            result_reached_parent: Some(used),
        };
        let children = [
            child(a, parent, &["a", "b", "c"], true),
            child(b, parent, &["a", "b"], false),
            child(stranger, elsewhere, &["a", "b", "c"], true),
        ];
        let found = s.detect(&children);
        let searches = of(&found, MiningQuery::SiblingSameSearch);
        assert_eq!(searches.len(), 1, "a stranger is no sibling: {found:?}");
        assert_eq!(searches[0].event_ids.len(), 2);
        // Two shared files are under the threshold of three.
        assert!(of(&found, MiningQuery::SiblingSameFiles).is_empty());
        assert!(of(&found, MiningQuery::SiblingSameHypothesis).is_empty());
        assert_eq!(of(&found, MiningQuery::ChildResultUnused).len(), 1);
        // One unused result is not three.
        assert!(of(&found, MiningQuery::UnusedChildResults).is_empty());
    }

    // A query recurs on three days or in three sessions.
    #[test]
    fn a_query_recurs_on_three_days_or_in_three_sessions() {
        let q = MiningQuery::RepeatedFileRead;
        let r = MiningQuery::RouteChanges;
        let found = recurring([
            (q, "2026-10-01", "s1"),
            (q, "2026-10-02", "s1"),
            (r, "2026-10-01", "s1"),
            (r, "2026-10-01", "s2"),
        ]);
        assert!(found.is_empty());
        let found = recurring([
            (q, "2026-10-01", "s1"),
            (q, "2026-10-02", "s1"),
            (q, "2026-10-03", "s1"),
            (r, "2026-10-01", "s1"),
            (r, "2026-10-01", "s2"),
            (r, "2026-10-01", "s3"),
        ]);
        assert_eq!(found, BTreeSet::from([q, r]));
    }
}
