//! Deleting a session: the one sanctioned removal of history.
//!
//! Everywhere else the ledger only grows, and an artifact's record outlives
//! its content. Here a person's explicit, irreversible act removes a
//! session's history and every record that names it, in one transaction
//! [`crate::EventWriter::delete_session`] owns:
//!
//! - its events, by the session they were recorded for, by the stream of a
//!   record it owned, or by a task, agent or turn of it, and every row that
//!   references a removed event;
//! - its turns, tasks with their states, constraints and taints, agents, operations,
//!   processes and sandboxes, approvals, grants and budgets, workspace views
//!   and their change sets and journals, messages and results, route leases,
//!   model calls with their context and routes, context and runtime
//!   checkpoints, kernels and their saves, working memory, questions to its
//!   person, remote tasks, the extensions recorded for it alone with their
//!   tools, resources and prompts, and the policy rules scoped to it;
//! - its memory proposals; the memories it was all the evidence of, its
//!   episodes and the memories bound to it are forgotten, their words purged
//!   and their identities kept, as `memory.forgotten` forgets; any other
//!   memory loses the evidence the session gave it, its confidence computed
//!   again from what remains;
//! - each artifact the removed records referenced and nothing surviving
//!   references, its record now and its content once the commit is made;
//! - its restore points, with the restore points that are its restores' own
//!   spans, its restores' journals with the restore points they undo and the
//!   paths they may write, and what each closed restore point's change list
//!   needs (`restore_point_contents`); each change list's blob, and each
//!   content no remaining row of the restore store names, its row now and
//!   its file once the commit is made, under the writer
//!   ([`crate::restore::RestoreStore::unlink_unnamed`]); the content a
//!   folder's latest state still holds or another restore point still
//!   needs is the folder's, and expiry takes it when nothing does.
//!
//! What is kept is said: an artifact surviving history references, a memory
//! other evidence keeps, a standing rule the person made by answering one of
//! its approvals, which keeps the rule and no longer names the approval. The
//! folder the session worked in and any change already published to it are
//! never touched: nothing here reaches outside the store.
//!
//! Foreign keys are checked when the deletion commits rather than at each
//! statement (`PRAGMA defer_foreign_keys`, which SQLite resets at the end of
//! the transaction), so rows are removed in whatever order is clearest and
//! the commit still refuses to leave one dangling.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::Timestamp;
use oath_core::authority::EvidenceAuthority;
use oath_core::checkpoint::GlobalSeqRange;
use oath_core::event::GlobalSeq;
use oath_core::ids::{MemoryId, MemoryProposalId, PrincipalId, ProcessId, SessionId};
use oath_core::memory::{MemoryEvidence, UnitInterval, Veracity};
use oath_core::session::{BeyondRecall, DeletedRecords, SessionDeletionReport};

use crate::db::Database;
use crate::error::{StoreError, StoreResult};
use crate::repository::{id_from_sql, memory as memory_repo, u64_from_sql};

/// How a memory's confidence follows from its evidence: what the curator's
/// rule computes, passed in so the store depends on no cognition. Given the
/// memory's authority, the evidence it keeps, and whether it was retracted.
pub type Confidence<'a> = &'a dyn Fn(EvidenceAuthority, &[MemoryEvidence], bool) -> UnitInterval;

/// Why a session may not be deleted now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletionRefusal {
    /// A turn of it runs or waits: cancel it first.
    TurnActive {
        /// Whether it waits rather than runs.
        waiting: bool,
    },
    /// A process of it runs: stop it first.
    ProcessRunning(Vec<String>),
    /// Sessions forked from it, which depend on its history and its kernel's
    /// saves: delete them first.
    Forked(Vec<SessionId>),
    /// An effect of it is in flight, holding what its host holds for it, a
    /// publish's lock on its target among them, or a restore of it open:
    /// let it finish.
    InFlight(Vec<String>),
    /// Another session's restore names what deleting it would remove: a
    /// restore point of its, a restore of its, a turn or a checkpoint of its,
    /// or the session itself to bring back: delete that session first.
    Restored(Vec<SessionId>),
}

impl DeletionRefusal {
    /// What the person is told, saying how to go on.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::TurnActive { waiting: true } => {
                "a turn of the session is waiting; cancel it first".to_owned()
            }
            Self::TurnActive { waiting: false } => {
                "a turn of the session is running; cancel it first".to_owned()
            }
            Self::ProcessRunning(ids) => format!(
                "the session's process {} is running; stop it first",
                ids.join(", ")
            ),
            Self::Forked(forks) => format!(
                "sessions forked from it depend on its history: {}; delete them first",
                forks
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::InFlight(ids) => format!(
                "the session's operation {} is in flight; let it finish first",
                ids.join(", ")
            ),
            Self::Restored(sessions) => format!(
                "the restores of {} name the session's undo history; delete them first",
                sessions
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// Which of a session's running processes a deletion is refused for.
#[derive(Debug, Clone, Copy)]
pub enum Running<'a> {
    /// Before the host ends what the session holds: its kernel's process,
    /// and the processes `ended_first` names, the session's local MCP
    /// servers among them, are no refusal, since the host ends them itself
    /// before the commit, as an archive does (as built after the sweep). Any
    /// other process is the person's to stop.
    BeforeEnding {
        /// The processes the host ends itself, beside the kernel's.
        ended_first: &'a [ProcessId],
    },
    /// Once the host has ended what the session holds: every process still
    /// running is a refusal.
    AfterEnding,
}

/// Why `session_id` may not be deleted now, if it may not, as asked before
/// the host ends what the session holds ([`Running::BeforeEnding`]): its
/// kernel's process, an agent program's and what it runs, and those in
/// `ended_first` are no refusal.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for a session not stored.
pub fn refusal(
    connection: &Connection,
    session_id: SessionId,
    ended_first: &[ProcessId],
) -> StoreResult<Option<DeletionRefusal>> {
    refusal_counting(
        connection,
        session_id,
        Running::BeforeEnding { ended_first },
    )
}

fn refusal_counting(
    connection: &Connection,
    session_id: SessionId,
    running: Running<'_>,
) -> StoreResult<Option<DeletionRefusal>> {
    let session = session_id.to_string();
    let stored: Option<String> = connection
        .query_row("SELECT id FROM sessions WHERE id = ?1", [&session], |row| {
            row.get(0)
        })
        .optional()?;
    if stored.is_none() {
        return Err(StoreError::NotFound {
            entity: "session",
            id: session,
        });
    }
    let active: Option<String> = connection
        .query_row(
            "SELECT status FROM turns WHERE session_id = ?1 AND status IN ('RUNNING', 'WAITING')
             ORDER BY status LIMIT 1",
            [&session],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(status) = active {
        return Ok(Some(DeletionRefusal::TurnActive {
            waiting: status == "WAITING",
        }));
    }
    let mut processes = strings(
        connection,
        &format!(
            "SELECT id FROM processes
             WHERE ended_at IS NULL
               AND (task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
                    OR owner_agent_id IN (SELECT id FROM agents WHERE session_id = ?1))
               {}
             ORDER BY started_at, id",
            match running {
                Running::AfterEnding => "",
                Running::BeforeEnding { .. } => {
                    "AND id NOT IN (SELECT process_id FROM python_kernels WHERE session_id = ?1)
                     AND id NOT IN (SELECT process_id FROM browser_runs WHERE session_id = ?1)
                     AND (task_id IS NULL OR task_id NOT IN
                          (SELECT task_id FROM program_tasks WHERE session_id = ?1))"
                }
            }
        ),
        &session,
    )?;
    if let Running::BeforeEnding { ended_first } = running {
        processes.retain(|id| !ended_first.iter().any(|ended| ended.to_string() == *id));
    }
    if !processes.is_empty() {
        return Ok(Some(DeletionRefusal::ProcessRunning(processes)));
    }
    let forks = strings(
        connection,
        "SELECT id FROM sessions WHERE parent_session_id = ?1 ORDER BY created_at, id",
        &session,
    )?;
    if !forks.is_empty() {
        return Ok(Some(DeletionRefusal::Forked(
            forks
                .iter()
                .map(|raw| id_from_sql("sessions", "id", raw))
                .collect::<StoreResult<_>>()?,
        )));
    }
    let in_flight = strings(
        connection,
        &format!(
            "SELECT o.id FROM operations o
         WHERE o.status IN ('REQUESTED', 'AUTHORIZED', 'STARTED')
           AND (o.task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
                OR o.agent_id IN (SELECT id FROM agents WHERE session_id = ?1))
           {}
         UNION
         SELECT j.operation_id FROM publish_journals j
         WHERE j.status = 'OPEN'
           AND j.operation_id IN (
               SELECT id FROM operations
               WHERE task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
                  OR agent_id IN (SELECT id FROM agents WHERE session_id = ?1))
         UNION
         SELECT r.id FROM restore_journals r
         WHERE r.status IN ('OPEN', 'ROLLING_BACK')
           AND (r.session_id = ?1 OR r.unarchive_session_id = ?1
                OR r.own_point_id IN (SELECT id FROM restore_points WHERE session_id = ?1)
                OR r.id IN (SELECT rp.journal_id FROM restore_journal_points rp
                            JOIN restore_points p ON p.id = rp.restore_point_id
                            WHERE p.session_id = ?1)
                OR r.target_restore_id IN (
                    SELECT t.id FROM restore_journals t WHERE t.fork_session_id = ?1))
         ORDER BY 1",
            match running {
                Running::AfterEnding => "",
                Running::BeforeEnding { .. } => {
                    "AND (o.task_id IS NULL OR o.task_id NOT IN
                          (SELECT task_id FROM program_tasks WHERE session_id = ?1))"
                }
            }
        ),
        &session,
    )?;
    if !in_flight.is_empty() {
        return Ok(Some(DeletionRefusal::InFlight(in_flight)));
    }
    let restored = restored_by_others(connection, &session)?;
    if !restored.is_empty() {
        return Ok(Some(DeletionRefusal::Restored(
            restored
                .iter()
                .map(|raw| id_from_sql("restore_journals", "session_id", raw))
                .collect::<StoreResult<_>>()?,
        )));
    }
    Ok(None)
}

/// The restores a deletion of `session` would remove: its own.
const RESTORES_REMOVED: &str = "SELECT id FROM restore_journals WHERE session_id = ?1";

/// The restore points a deletion of `session` would remove: its own, any
/// of its turns', and those that are its restores' own spans, which name
/// its journals and go with them (a restore's own span is in the original's
/// line, and so is a redo's journal, whose session is the original it brings
/// back).
const POINTS_REMOVED: &str = "SELECT id FROM restore_points
     WHERE session_id = ?1
        OR turn_id IN (SELECT id FROM turns WHERE session_id = ?1)
        OR restore_id IN (SELECT id FROM restore_journals WHERE session_id = ?1)";

/// The other sessions whose restores name what a deletion of `session`
/// would remove, each once: a restore point it removes, among those the
/// restore undoes or as its own span; a restore it removes, as the one a
/// redo reverses; a turn or a checkpoint of it, as an undo of an inherited
/// turn names its ancestor's; or the session itself, to bring back.
///
/// Failing closed: refused rather than removing another session's
/// record of what it undid, so a session's undo history is never cut by
/// another's deletion.
fn restored_by_others(connection: &Connection, session: &str) -> StoreResult<Vec<String>> {
    strings(
        connection,
        &format!(
            "SELECT DISTINCT r.session_id FROM restore_journals r
             WHERE r.session_id <> ?1
               AND (r.unarchive_session_id = ?1
                    OR r.target_restore_id IN ({RESTORES_REMOVED})
                    OR r.target_turn_id IN (SELECT id FROM turns WHERE session_id = ?1)
                    OR r.checkpoint_id IN (
                        SELECT id FROM runtime_checkpoints WHERE session_id = ?1)
                    OR r.own_point_id IN ({POINTS_REMOVED})
                    OR r.rollback_point_id IN ({POINTS_REMOVED})
                    OR r.id IN (SELECT rp.journal_id FROM restore_journal_points rp
                                WHERE rp.restore_point_id IN ({POINTS_REMOVED})))
             ORDER BY r.session_id"
        ),
        session,
    )
}

/// What a deletion did, beside its report: what the writer records after
/// it, and what is finished once it commits.
#[derive(Debug, Default)]
pub(crate) struct Removal {
    /// The report.
    pub(crate) report: SessionDeletionReport,
    /// The ledger positions removed.
    pub(crate) ranges: Vec<GlobalSeqRange>,
    /// Each memory to forget now, with the proposals that became or merged
    /// into it whose words are cleared with it: recorded as
    /// `memory.forgotten`, which forgets them.
    pub(crate) forget: Vec<(MemoryId, Vec<MemoryProposalId>)>,
    /// The storage keys of the blobs of the artifacts removed, to unlink
    /// once no available artifact shares them.
    pub(crate) blobs: BTreeSet<String>,
    /// The restore store's blobs whose rows the deletion removed, no row
    /// naming them any more: their files to unlink once it commits.
    pub(crate) restore_blobs: Vec<oath_core::artifact::ContentDigest>,
}

/// The records of the session, by kind, as identities in their stored text.
#[derive(Debug, Default)]
struct Plan {
    session: String,
    principal: String,
    tasks: Vec<String>,
    agents: Vec<String>,
    turns: Vec<String>,
    operations: Vec<String>,
    processes: Vec<String>,
    sandboxes: Vec<String>,
    kernels: Vec<String>,
    kernel_saves: Vec<String>,
    views: Vec<String>,
    changesets: Vec<String>,
    journals: Vec<String>,
    approvals: Vec<String>,
    grants: Vec<String>,
    budgets: Vec<String>,
    remote_tasks: Vec<String>,
    program_tasks: Vec<String>,
    messages: Vec<String>,
    results: Vec<String>,
    extensions: Vec<String>,
    plugin_instances: Vec<String>,
    manifests: Vec<String>,
    invocations: Vec<String>,
    proposals: Vec<String>,
    restores: Vec<String>,
    restore_points: Vec<String>,
    events: Vec<i64>,
    event_ids: Vec<String>,
}

/// Remove `session_id` and everything it holds inside `tx`, as the module
/// says, leaving the session's tombstone and events to the writer. Refused
/// as [`refusal`] refuses and, [`Running::AfterEnding`], for every process
/// still running too: a host ends its kernel and servers before it
/// deletes.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] for a session that may not be
/// deleted now, and [`StoreError::NotFound`] for one not stored.
pub(crate) fn remove(
    tx: &Transaction<'_>,
    session_id: SessionId,
    confidence: Confidence<'_>,
    now: Timestamp,
    running: Running<'_>,
) -> StoreResult<Removal> {
    if let Some(refused) = refusal_counting(tx, session_id, running)? {
        return Err(StoreError::InvalidTransition {
            entity: "session",
            id: session_id.to_string(),
            actual: refused.describe(),
            target: "deleted",
        });
    }
    // Checked at the commit, which still refuses a reference to nothing.
    tx.pragma_update(None, "defer_foreign_keys", "ON")?;
    let plan = plan(tx, session_id)?;
    let mut removal = Removal::default();
    beyond_recall(tx, &plan, &mut removal.report.beyond_recall)?;

    // What the removed records reference among artifacts, read before they
    // go; judged once they have.
    let candidates = artifact_candidates(tx, &plan)?;
    // The memories the session is the whole of, read before its proposals
    // and evidence go.
    let mut forgotten: BTreeSet<String> = BTreeSet::new();
    forgotten.extend(strings(
        tx,
        "SELECT memory_id FROM episode_details WHERE session_id = ?1",
        &plan.session,
    )?);
    forgotten.extend(strings_in(
        tx,
        "SELECT DISTINCT memory_id FROM memory_scope_bindings
         WHERE (kind = 'SESSION' AND scope_id = ?1)
            OR (kind = 'TASK' AND scope_id IN (SELECT value FROM json_each(?2)))",
        &plan.session,
        &plan.tasks,
    )?);
    // A memory with no evidence of its own that only the session's proposals
    // became: what the person told it to remember, say.
    forgotten.extend(rows(
        tx,
        "SELECT m.id FROM memories m
         WHERE NOT EXISTS (SELECT 1 FROM memory_evidence e WHERE e.memory_id = m.id)
           AND EXISTS (SELECT 1 FROM memory_proposals p
                       WHERE p.memory_id = m.id AND p.id IN (SELECT value FROM json_each(?1)))
           AND NOT EXISTS (SELECT 1 FROM memory_proposals p
                           WHERE p.memory_id = m.id
                             AND p.id NOT IN (SELECT value FROM json_each(?1)))",
        &[&json(&plan.proposals)],
    )?);

    remove_records(tx, &plan, &mut removal.report.removed)?;
    removal.restore_blobs = remove_restores(tx, &plan)?;
    unlink_rules(tx, &plan, &mut removal.report)?;

    // The history's references to artifacts go first, so what judges an
    // artifact sees only what survives.
    let seqs = json_numbers(&plan.events);
    tx.execute(
        "DELETE FROM event_artifact_refs
         WHERE event_global_seq IN (SELECT value FROM json_each(?1))",
        [&seqs],
    )?;
    // An artifact no longer names the event that made it, which goes: its
    // attribution is a reference the walk reads, and it is the session's.
    tx.execute(
        "UPDATE artifacts SET created_by_event_id = NULL
         WHERE created_by_event_id IN (SELECT value FROM json_each(?1))",
        [json(&plan.event_ids)],
    )?;
    // Each artifact the removed records referenced: kept when anything
    // surviving references it, content and all, by the one walk beside a
    // memory's evidence, which is the session's evidence and goes with it; and
    // otherwise removed, its content once the commit is made.
    let surviving = crate::artifact::walk::referenced_beside(
        tx,
        &candidates,
        &[crate::artifact::walk::Place::MemoryEvidence],
    )?;
    let mut doomed: Vec<String> = Vec::new();
    for artifact in &candidates {
        if surviving.contains(artifact) {
            removal.report.kept.artifacts_still_referenced += 1;
        } else {
            doomed.push(artifact.clone());
        }
    }

    // Memory: the session's evidence is its events and the artifacts going
    // with it.
    let mut touched: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    {
        let mut statement = tx.prepare(
            "SELECT memory_id,
                    SUM(CASE WHEN (evidence_kind = 'EVENT'
                                   AND evidence_id IN (SELECT value FROM json_each(?1)))
                               OR (evidence_kind = 'ARTIFACT'
                                   AND evidence_id IN (SELECT value FROM json_each(?2)))
                             THEN 1 ELSE 0 END),
                    COUNT(*)
             FROM memory_evidence
             GROUP BY memory_id",
        )?;
        let mut rows = statement.query(params![json(&plan.event_ids), json(&doomed)])?;
        while let Some(row) = rows.next()? {
            let memory: String = row.get(0)?;
            let session: i64 = row.get(1)?;
            let all: i64 = row.get(2)?;
            if session > 0 {
                touched.insert(memory, (count(session)?, count(all)?));
            }
        }
    }
    for (memory, (session, all)) in &touched {
        if session == all {
            forgotten.insert(memory.clone());
        }
    }
    removal.report.removed.memory_evidence = count_changed(tx.execute(
        "DELETE FROM memory_evidence
         WHERE (evidence_kind = 'EVENT' AND evidence_id IN (SELECT value FROM json_each(?1)))
            OR (evidence_kind = 'ARTIFACT' AND evidence_id IN (SELECT value FROM json_each(?2)))",
        params![json(&plan.event_ids), json(&doomed)],
    )?);
    // A memory that keeps other evidence has its confidence computed again
    // from what it keeps.
    for memory in touched.keys().filter(|m| !forgotten.contains(*m)) {
        let id: MemoryId = id_from_sql("memories", "id", memory)?;
        let Some(stored) = memory_repo::get(tx, id)? else {
            continue;
        };
        let kept = memory_repo::evidence(tx, id)?;
        let value = confidence(
            stored.authority,
            &kept,
            stored.veracity == Veracity::Retracted,
        );
        tx.execute(
            "UPDATE memories SET confidence = ?1, updated_at = ?2 WHERE id = ?3",
            params![value.get(), now.to_rfc3339(), memory],
        )?;
        removal.report.kept.memories_with_other_evidence += 1;
    }
    // Relations the session's events recorded go with them.
    tx.execute(
        "DELETE FROM memory_relations WHERE source_event_id IN (SELECT value FROM json_each(?1))",
        [json(&plan.event_ids)],
    )?;
    for memory in &forgotten {
        forget_bindings(tx, memory, &plan)?;
        let id: MemoryId = id_from_sql("memories", "id", memory)?;
        let Some(stored) = memory_repo::get(tx, id)? else {
            continue;
        };
        removal.report.removed.memories_forgotten += 1;
        if stored.forgotten_at.is_some() {
            continue;
        }
        let proposals = strings(
            tx,
            "SELECT id FROM memory_proposals WHERE memory_id = ?1 AND forgotten_at IS NULL
             ORDER BY created_at, id",
            memory,
        )?
        .iter()
        .map(|raw| id_from_sql("memory_proposals", "id", raw))
        .collect::<StoreResult<Vec<MemoryProposalId>>>()?;
        removal.forget.push((id, proposals));
    }

    // The artifacts nothing surviving references, their records now.
    for artifact in &doomed {
        if let Some(key) = tx
            .query_row(
                "SELECT storage_key FROM artifacts WHERE id = ?1",
                [artifact],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            removal.blobs.insert(key);
        }
    }
    removal.report.removed.artifacts = count_changed(tx.execute(
        "DELETE FROM artifacts WHERE id IN (SELECT value FROM json_each(?1))",
        [json(&doomed)],
    )?);

    // An event of another history that one of the session's caused keeps
    // what it says and no longer names its cause, which is gone: a
    // deployment's health that the session's model call changed, say.
    tx.execute(
        "UPDATE events SET causation_id = NULL
         WHERE causation_id IN (SELECT value FROM json_each(?1))
           AND global_seq NOT IN (SELECT value FROM json_each(?2))",
        params![json(&plan.event_ids), seqs],
    )?;
    // The history itself, last, with every row that referenced it.
    removal.report.removed.events = count_changed(tx.execute(
        "DELETE FROM events WHERE global_seq IN (SELECT value FROM json_each(?1))",
        [&seqs],
    )?);
    tx.execute("DELETE FROM sessions WHERE id = ?1", [&plan.session])?;
    removal.ranges = GlobalSeqRange::covering(
        plan.events
            .iter()
            .filter_map(|seq| u64::try_from(*seq).ok())
            .map(GlobalSeq::new),
    );
    Ok(removal)
}

/// The deletion's preview: what [`crate::EventWriter::delete_session`] would
/// remove and keep, counted in a transaction that is rolled back, so it
/// removes nothing and agrees with the deletion exactly. A kernel still
/// running, and the processes in `ended_first`, are no refusal here: the
/// deletion ends them first. The preview ends nothing.
///
/// # Errors
///
/// As [`crate::EventWriter::delete_session`].
pub fn preview(
    db: &Database,
    session_id: SessionId,
    ended_first: &[ProcessId],
    confidence: Confidence<'_>,
    now: Timestamp,
) -> StoreResult<SessionDeletionReport> {
    let mut connection = db.writer();
    let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let removal = remove(
        &tx,
        session_id,
        confidence,
        now,
        Running::BeforeEnding { ended_first },
    )?;
    tx.rollback()?;
    Ok(removal.report)
}

fn plan(tx: &Connection, session_id: SessionId) -> StoreResult<Plan> {
    let session = session_id.to_string();
    let principal: String = tx.query_row(
        "SELECT principal_id FROM sessions WHERE id = ?1",
        [&session],
        |row| row.get(0),
    )?;
    let mut plan = Plan {
        tasks: strings(tx, "SELECT id FROM tasks WHERE session_id = ?1", &session)?,
        agents: strings(tx, "SELECT id FROM agents WHERE session_id = ?1", &session)?,
        turns: strings(tx, "SELECT id FROM turns WHERE session_id = ?1", &session)?,
        session,
        principal,
        ..Plan::default()
    };
    let (t, a) = (json(&plan.tasks), json(&plan.agents));
    plan.operations = rows(
        tx,
        "SELECT id FROM operations
         WHERE task_id IN (SELECT value FROM json_each(?1))
            OR agent_id IN (SELECT value FROM json_each(?2))",
        &[&t, &a],
    )?;
    let o = json(&plan.operations);
    plan.restores = strings(tx, RESTORES_REMOVED, &plan.session)?;
    plan.restore_points = strings(tx, POINTS_REMOVED, &plan.session)?;
    plan.extensions = strings(
        tx,
        "SELECT id FROM extensions WHERE session_id = ?1",
        &plan.session,
    )?;
    let x = json(&plan.extensions);
    plan.plugin_instances = rows(
        tx,
        "SELECT id FROM plugin_instances WHERE extension_id IN (SELECT value FROM json_each(?1))",
        &[&x],
    )?;
    let pi = json(&plan.plugin_instances);
    plan.processes = rows(
        tx,
        "SELECT id FROM processes
         WHERE task_id IN (SELECT value FROM json_each(?1))
            OR owner_agent_id IN (SELECT value FROM json_each(?2))
            OR operation_id IN (SELECT value FROM json_each(?3))
            OR plugin_instance_id IN (SELECT value FROM json_each(?4))",
        &[&t, &a, &o, &pi],
    )?;
    let p = json(&plan.processes);
    plan.kernels = rows(
        tx,
        "SELECT id FROM python_kernels
         WHERE session_id = ?1 OR agent_id IN (SELECT value FROM json_each(?2))
            OR process_id IN (SELECT value FROM json_each(?3))",
        &[&plan.session, &a, &p],
    )?;
    let k = json(&plan.kernels);
    plan.kernel_saves = rows(
        tx,
        "SELECT id FROM kernel_snapshots
         WHERE session_id = ?1 OR kernel_id IN (SELECT value FROM json_each(?2))",
        &[&plan.session, &k],
    )?;
    plan.views = closure(
        tx,
        rows(
            tx,
            "SELECT id FROM workspaces WHERE owner_agent_id IN (SELECT value FROM json_each(?1))",
            &[&a],
        )?,
        "SELECT id FROM workspaces WHERE parent_workspace_id IN (SELECT value FROM json_each(?1))",
    )?;
    let w = json(&plan.views);
    plan.changesets = rows(
        tx,
        "SELECT id FROM workspace_changesets
         WHERE source_workspace_id IN (SELECT value FROM json_each(?1))
            OR target_workspace_id IN (SELECT value FROM json_each(?1))",
        &[&w],
    )?;
    let cs = json(&plan.changesets);
    plan.journals = rows(
        tx,
        "SELECT id FROM publish_journals
         WHERE changeset_id IN (SELECT value FROM json_each(?1))
            OR operation_id IN (SELECT value FROM json_each(?2))
            OR target_workspace_id IN (SELECT value FROM json_each(?3))",
        &[&cs, &o, &w],
    )?;
    plan.sandboxes = rows(
        tx,
        "SELECT id FROM sandboxes
         WHERE task_id IN (SELECT value FROM json_each(?1))
            OR workspace_id IN (SELECT value FROM json_each(?2))
            OR plugin_instance_id IN (SELECT value FROM json_each(?3))
            OR id IN (SELECT sandbox_id FROM processes
                      WHERE id IN (SELECT value FROM json_each(?4)))",
        &[&t, &w, &pi, &p],
    )?;
    plan.remote_tasks = rows(
        tx,
        "SELECT id FROM remote_tasks
         WHERE session_id = ?1
            OR task_id IN (SELECT value FROM json_each(?2))
            OR requested_by_agent_id IN (SELECT value FROM json_each(?3))
            OR operation_id IN (SELECT value FROM json_each(?4))
            OR integration_id IN (SELECT value FROM json_each(?5))",
        &[&plan.session, &t, &a, &o, &x],
    )?;
    let rt = json(&plan.remote_tasks);
    plan.program_tasks = rows(
        tx,
        "SELECT id FROM program_tasks
         WHERE session_id = ?1
            OR task_id IN (SELECT value FROM json_each(?2))
            OR requested_by_agent_id IN (SELECT value FROM json_each(?3))
            OR operation_id IN (SELECT value FROM json_each(?4))
            OR integration_id IN (SELECT value FROM json_each(?5))
            OR workspace_id IN (SELECT value FROM json_each(?6))
            OR process_id IN (SELECT value FROM json_each(?7))",
        &[&plan.session, &t, &a, &o, &x, &w, &p],
    )?;
    let pt = json(&plan.program_tasks);
    plan.approvals = rows(
        tx,
        "SELECT id FROM approval_requests
         WHERE requesting_agent_id IN (SELECT value FROM json_each(?1))
            OR task_id IN (SELECT value FROM json_each(?2))
            OR operation_id IN (SELECT value FROM json_each(?3))
            OR extension_id IN (SELECT value FROM json_each(?4))",
        &[&a, &t, &o, &x],
    )?;
    let ar = json(&plan.approvals);
    let integration_sessions = format!("%/{}", plan.session);
    plan.grants = closure(
        tx,
        rows(
            tx,
            "SELECT id FROM capability_grants
             WHERE (subject_kind = 'AGENT' AND subject_id IN (SELECT value FROM json_each(?1)))
                OR (subject_kind = 'PROCESS' AND subject_id IN (SELECT value FROM json_each(?2)))
                OR (subject_kind = 'SKILL_INVOCATION'
                    AND subject_id IN (SELECT value FROM json_each(?3)))
                OR (subject_kind = 'INTEGRATION_SESSION' AND subject_id LIKE ?4)
                OR (subject_kind = 'PLUGIN_INSTANCE'
                    AND subject_id IN (SELECT value FROM json_each(?5)))
                OR (subject_kind = 'PROGRAM_TASK'
                    AND subject_id IN (SELECT value FROM json_each(?7)))
                OR held_for_operation_id IN (SELECT value FROM json_each(?3))
                OR (issuer_kind = 'APPROVAL' AND issuer_id IN (SELECT value FROM json_each(?6)))",
            &[&a, &p, &o, &integration_sessions, &pi, &ar, &pt],
        )?,
        "SELECT id FROM capability_grants
         WHERE parent_grant_id IN (SELECT value FROM json_each(?1))
            OR (issuer_kind = 'DELEGATION' AND issuer_id IN (SELECT value FROM json_each(?1)))",
    )?;
    plan.budgets = closure(
        tx,
        rows(
            tx,
            // A root turn's own allocation goes with its turn.
            "SELECT id FROM budgets
             WHERE (owner_kind = 'SESSION' AND owner_id = ?1)
                OR (owner_kind = 'TASK' AND owner_id IN (SELECT value FROM json_each(?2)))
                OR (owner_kind = 'AGENT' AND owner_id IN (SELECT value FROM json_each(?3)))
                OR (owner_kind = 'TURN' AND owner_id IN (SELECT value FROM json_each(?4)))",
            &[&plan.session, &t, &a, &json(&plan.turns)],
        )?,
        "SELECT id FROM budgets WHERE parent_budget_id IN (SELECT value FROM json_each(?1))",
    )?;
    plan.messages = closure(
        tx,
        rows(
            tx,
            "SELECT id FROM agent_messages
             WHERE from_agent_id IN (SELECT value FROM json_each(?1))
                OR to_agent_id IN (SELECT value FROM json_each(?1))
                OR task_id IN (SELECT value FROM json_each(?2))
                OR remote_task_id IN (SELECT value FROM json_each(?3))
                OR program_task_id IN (SELECT value FROM json_each(?4))",
            &[&a, &t, &rt, &pt],
        )?,
        "SELECT id FROM agent_messages WHERE in_reply_to IN (SELECT value FROM json_each(?1))",
    )?;
    plan.results = rows(
        tx,
        "SELECT id FROM agent_results
         WHERE agent_id IN (SELECT value FROM json_each(?1))
            OR task_id IN (SELECT value FROM json_each(?2))
            OR remote_task_id IN (SELECT value FROM json_each(?3))
            OR program_task_id IN (SELECT value FROM json_each(?4))",
        &[&a, &t, &rt, &pt],
    )?;
    plan.manifests = strings(
        tx,
        "SELECT id FROM context_manifests WHERE session_id = ?1",
        &plan.session,
    )?;
    plan.invocations = closure(
        tx,
        rows(
            tx,
            "SELECT id FROM inference_invocations
             WHERE context_manifest_id IN (SELECT value FROM json_each(?1))",
            &[&json(&plan.manifests)],
        )?,
        "SELECT id FROM inference_invocations
         WHERE retry_of_invocation_id IN (SELECT value FROM json_each(?1))
            OR continues_invocation_id IN (SELECT value FROM json_each(?1))",
    )?;
    let g = json(&plan.grants);
    let u = json(&plan.turns);
    let inv = json(&plan.invocations);
    // Its history: what was recorded for it, on the streams of what it
    // owned, or for one of its tasks, agents or turns.
    let mut events: Vec<(i64, String)> = Vec::new();
    {
        let mut statement = tx.prepare(
            "SELECT global_seq, id FROM events
             WHERE session_id = ?1
                OR task_id IN (SELECT value FROM json_each(?2))
                OR agent_id IN (SELECT value FROM json_each(?3))
                OR turn_id IN (SELECT value FROM json_each(?4))
                OR (stream_kind = 'SESSION' AND stream_id = ?1)
                OR (stream_kind = 'TURN' AND stream_id IN (SELECT value FROM json_each(?4)))
                OR (stream_kind = 'TASK' AND stream_id IN (SELECT value FROM json_each(?2)))
                OR (stream_kind = 'AGENT' AND stream_id IN (SELECT value FROM json_each(?3)))
                OR (stream_kind = 'OPERATION' AND stream_id IN (SELECT value FROM json_each(?5)))
                OR (stream_kind = 'INFERENCE' AND stream_id IN (SELECT value FROM json_each(?6)))
                OR (stream_kind = 'WORKSPACE' AND stream_id IN (SELECT value FROM json_each(?7)))
                OR (stream_kind = 'CAPABILITY' AND stream_id IN (SELECT value FROM json_each(?8)))
                OR (stream_kind = 'EXTENSION' AND stream_id IN (SELECT value FROM json_each(?9)))
             ORDER BY global_seq",
        )?;
        let mut found = statement.query(params![plan.session, t, a, u, o, inv, w, g, x])?;
        while let Some(row) = found.next()? {
            events.push((row.get(0)?, row.get(1)?));
        }
    }
    plan.events = events.iter().map(|(seq, _)| *seq).collect();
    plan.event_ids = events.into_iter().map(|(_, id)| id).collect();
    let e = json_numbers(&plan.events);
    // Its proposals: those whose making is in its history, and those bound
    // to it or one of its tasks.
    let mut proposals: BTreeSet<String> = rows(
        tx,
        "SELECT json_extract(payload, '$.proposal_id') FROM events
         WHERE type = 'memory.proposal.created'
           AND global_seq IN (SELECT value FROM json_each(?1))",
        &[&e],
    )?
    .into_iter()
    .collect();
    proposals.extend(rows(
        tx,
        "SELECT proposal_id FROM memory_proposal_scope_bindings
         WHERE (kind = 'SESSION' AND scope_id = ?1)
            OR (kind = 'TASK' AND scope_id IN (SELECT value FROM json_each(?2)))",
        &[&plan.session, &t],
    )?);
    plan.proposals = proposals.into_iter().collect();
    Ok(plan)
}

/// What left the host for good: the tasks it sent remote agents that may
/// have taken them, those it gave programs that started, and the telemetry deliveries that read past its first
/// event. Counted before anything goes.
fn beyond_recall(tx: &Connection, plan: &Plan, out: &mut BeyondRecall) -> StoreResult<()> {
    let sent: i64 = tx.query_row(
        "SELECT COUNT(*) FROM remote_tasks
         WHERE id IN (SELECT value FROM json_each(?1)) AND COALESCE(ending, '') <> 'NOT_TAKEN'",
        [json(&plan.remote_tasks)],
        |row| row.get(0),
    )?;
    out.remote_tasks_sent = count(sent)?;
    let started: i64 = tx.query_row(
        "SELECT COUNT(*) FROM program_tasks
         WHERE id IN (SELECT value FROM json_each(?1)) AND started_at IS NOT NULL",
        [json(&plan.program_tasks)],
        |row| row.get(0),
    )?;
    out.program_tasks_started = count(started)?;
    if let Some(first) = plan.events.first() {
        // A projection's watermark is the only consumer of the ledger
        // outside the host's own readers: a telemetry exporter's delivery.
        let read: i64 = tx.query_row(
            "SELECT COUNT(*) FROM projection_offsets WHERE last_global_seq >= ?1",
            [first],
            |row| row.get(0),
        )?;
        out.telemetry_deliveries = count(read)?;
    }
    Ok(())
}

/// Every artifact a record about to be removed references, by its own
/// column or its history's references.
fn artifact_candidates(tx: &Connection, plan: &Plan) -> StoreResult<BTreeSet<String>> {
    let e = json_numbers(&plan.events);
    let ids = json(&plan.event_ids);
    let mut out: BTreeSet<String> = BTreeSet::new();
    out.extend(rows(
        tx,
        "SELECT artifact_id FROM event_artifact_refs
         WHERE event_global_seq IN (SELECT value FROM json_each(?1))",
        &[&e],
    )?);
    out.extend(rows(
        tx,
        "SELECT id FROM artifacts WHERE created_by_event_id IN (SELECT value FROM json_each(?1))",
        &[&ids],
    )?);
    let by_column: [(&str, &str, &[String]); 19] = [
        ("SELECT artifact_id FROM agent_results", "id", &plan.results),
        (
            "SELECT plan_artifact_id FROM restore_journals",
            "id",
            &plan.restores,
        ),
        (
            "SELECT artifact_id FROM kernel_snapshots",
            "id",
            &plan.kernel_saves,
        ),
        (
            "SELECT stdout_artifact_id FROM processes",
            "id",
            &plan.processes,
        ),
        (
            "SELECT stderr_artifact_id FROM processes",
            "id",
            &plan.processes,
        ),
        (
            "SELECT backup_artifact_id FROM publish_journal_backups",
            "journal_id",
            &plan.journals,
        ),
        (
            "SELECT diff_artifact_id FROM workspace_changesets",
            "id",
            &plan.changesets,
        ),
        (
            "SELECT content_artifact_id FROM workspace_file_changes",
            "changeset_id",
            &plan.changesets,
        ),
        (
            "SELECT artifact_id FROM workspace_changeset_tests",
            "changeset_id",
            &plan.changesets,
        ),
        (
            "SELECT base_manifest_artifact_id FROM workspaces",
            "id",
            &plan.views,
        ),
        (
            "SELECT card_artifact_id FROM integrations",
            "extension_id",
            &plan.extensions,
        ),
        ("SELECT input_ref FROM operations", "id", &plan.operations),
        ("SELECT output_ref FROM operations", "id", &plan.operations),
        (
            "SELECT output_schema_artifact_ref FROM inference_invocations",
            "id",
            &plan.invocations,
        ),
        (
            "SELECT deliverable_ref FROM task_state",
            "task_id",
            &plan.tasks,
        ),
        (
            "SELECT content_artifact_id FROM working_memory",
            "task_id",
            &plan.tasks,
        ),
        (
            "SELECT content_artifact_id FROM working_memory",
            "agent_id",
            &plan.agents,
        ),
        (
            "SELECT value FROM task_state, json_each(task_state.active_artifacts)",
            "task_id",
            &plan.tasks,
        ),
        (
            "SELECT value FROM agent_results, json_each(agent_results.artifacts)",
            "agent_results.id",
            &plan.results,
        ),
    ];
    for (select, key, owners) in by_column {
        out.extend(rows(
            tx,
            &format!("{select} WHERE {key} IN (SELECT value FROM json_each(?1))"),
            &[&json(owners)],
        )?);
    }
    for (select, key) in [
        (
            "SELECT body_artifact_id FROM context_checkpoints",
            "session_id",
        ),
        (
            "SELECT task_state_artifact FROM runtime_checkpoints",
            "session_id",
        ),
        ("SELECT change_ref FROM setting_proposals", "session_id"),
        ("SELECT undo_ref FROM setting_proposals", "session_id"),
        ("SELECT begun_ref FROM setting_proposals", "session_id"),
        (
            "SELECT kernel_snapshot_artifact FROM runtime_checkpoints",
            "session_id",
        ),
    ] {
        out.extend(strings(
            tx,
            &format!("{select} WHERE {key} = ?1"),
            &plan.session,
        )?);
    }
    // Only what is stored: a reference to an artifact never recorded is
    // nothing to remove.
    let mut stored = BTreeSet::new();
    for id in out {
        let found: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE id = ?1)",
            [&id],
            |row| row.get(0),
        )?;
        if found {
            stored.insert(id);
        }
    }
    Ok(stored)
}

/// Remove the session's restore records: its restores' journals with the
/// restore points they undo and the paths they may write, its restore points
/// and those that are its restores' own spans, and what each needs; then each
/// blob of the restore store those rows named and no remaining row does, its
/// row now. Returns those blobs, whose files are unlinked once the deletion
/// commits.
fn remove_restores(
    tx: &Connection,
    plan: &Plan,
) -> StoreResult<Vec<oath_core::artifact::ContentDigest>> {
    let (journals, points) = (json(&plan.restores), json(&plan.restore_points));
    // What the removed rows alone name in the restore store, read before
    // they go: their change lists. A content a removed restore point needs
    // is still the folder's, which keeps its row until expiry lets it go, and
    // no restore point needs one the folder let go.
    let named: BTreeSet<String> = rows(
        tx,
        "SELECT changes_digest FROM restore_points
         WHERE id IN (SELECT value FROM json_each(?1)) AND changes_digest IS NOT NULL",
        &[&points],
    )?
    .into_iter()
    .collect();
    for sql in [
        "DELETE FROM restore_journal_paths WHERE journal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM restore_journal_points WHERE journal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM restore_journals WHERE id IN (SELECT value FROM json_each(?1))",
    ] {
        tx.execute(sql, [&journals])?;
    }
    for sql in [
        "DELETE FROM restore_point_contents
         WHERE restore_point_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM restore_points WHERE id IN (SELECT value FROM json_each(?1))",
    ] {
        tx.execute(sql, [&points])?;
    }
    let mut gone = Vec::new();
    for raw in named {
        let digest: oath_core::artifact::ContentDigest = raw
            .parse()
            .map_err(|e| StoreError::corrupt("restore_blobs", "digest", e))?;
        if crate::repository::restore::names_blob(tx, &digest)? {
            continue;
        }
        if tx.execute(
            "DELETE FROM restore_blobs WHERE digest = ?1",
            [digest.to_string()],
        )? > 0
        {
            gone.push(digest);
        }
    }
    Ok(gone)
}

/// Remove every record of the plan but its memories, artifacts and events,
/// counting each kind.
fn remove_records(tx: &Connection, plan: &Plan, removed: &mut DeletedRecords) -> StoreResult<()> {
    let j = |ids: &[String]| json(ids);
    let delete = |sql: &str, ids: &[String]| -> StoreResult<u64> {
        Ok(count_changed(tx.execute(sql, [j(ids)])?))
    };
    let by_session =
        |sql: &str| -> StoreResult<u64> { Ok(count_changed(tx.execute(sql, [&plan.session])?)) };
    // Memory's records drawn from the session.
    let pr = &plan.proposals;
    for sql in [
        "DELETE FROM memory_curations WHERE proposal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM memory_proposal_entities WHERE proposal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM memory_proposal_scope_bindings
         WHERE proposal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM memory_proposal_sources WHERE proposal_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM memory_fts WHERE owner_kind = 'PROPOSAL'
         AND owner_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM memory_vectors WHERE owner_kind = 'PROPOSAL'
         AND owner_id IN (SELECT value FROM json_each(?1))",
    ] {
        delete(sql, pr)?;
    }
    delete(
        "DELETE FROM memory_scope_questions WHERE proposal_id IN (SELECT value FROM json_each(?1))",
        pr,
    )?;
    by_session("DELETE FROM memory_scope_questions WHERE session_id = ?1")?;
    removed.memory_proposals = delete(
        "DELETE FROM memory_proposals WHERE id IN (SELECT value FROM json_each(?1))",
        pr,
    )?;
    // Another proposal's sources among the session's events.
    delete(
        "DELETE FROM memory_proposal_sources WHERE event_id IN (SELECT value FROM json_each(?1))",
        &plan.event_ids,
    )?;
    by_session("DELETE FROM episode_details WHERE session_id = ?1")?;

    removed.person_questions = by_session("DELETE FROM person_questions WHERE session_id = ?1")?;
    removed.setting_proposals = by_session("DELETE FROM setting_proposals WHERE session_id = ?1")?;
    removed.runtime_checkpoints =
        by_session("DELETE FROM runtime_checkpoints WHERE session_id = ?1")?;
    removed.context_checkpoints =
        by_session("DELETE FROM context_checkpoints WHERE session_id = ?1")?;
    removed.working_memory = count_changed(tx.execute(
        "DELETE FROM working_memory
         WHERE task_id IN (SELECT value FROM json_each(?1))
            OR agent_id IN (SELECT value FROM json_each(?2))",
        params![j(&plan.tasks), j(&plan.agents)],
    )?);
    // Model calls, their context and the routes chosen for them alone.
    let routes = rows(
        tx,
        "SELECT route_decision_id FROM context_manifests
         WHERE id IN (SELECT value FROM json_each(?1))
         UNION
         SELECT route_decision_id FROM inference_invocations
         WHERE id IN (SELECT value FROM json_each(?2))",
        &[&j(&plan.manifests), &j(&plan.invocations)],
    )?;
    removed.model_calls = delete(
        "DELETE FROM inference_invocations WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.invocations,
    )?;
    by_session("DELETE FROM context_manifests WHERE session_id = ?1")?;
    by_session("DELETE FROM context_demands WHERE session_id = ?1")?;
    delete(
        "DELETE FROM route_decisions WHERE id IN (SELECT value FROM json_each(?1))
           AND id NOT IN (SELECT route_decision_id FROM context_manifests)
           AND id NOT IN (SELECT route_decision_id FROM inference_invocations)",
        &routes,
    )?;
    removed.route_leases = count_changed(tx.execute(
        "DELETE FROM route_leases
         WHERE session_id = ?1
            OR agent_id IN (SELECT value FROM json_each(?2))
            OR task_id IN (SELECT value FROM json_each(?3))",
        params![plan.session, j(&plan.agents), j(&plan.tasks)],
    )?);
    // Kernels and their saves, and the discards that set its saves aside: the
    // session's own, and any naming a save that goes, which only the session's
    // own can, since a session with forks is not deleted.
    tx.execute(
        "DELETE FROM kernel_namespace_discards
         WHERE session_id = ?1 OR snapshot_id IN (SELECT value FROM json_each(?2))",
        params![plan.session, j(&plan.kernel_saves)],
    )?;
    delete(
        "DELETE FROM kernel_snapshot_variables
         WHERE snapshot_id IN (SELECT value FROM json_each(?1))",
        &plan.kernel_saves,
    )?;
    removed.kernel_saves = delete(
        "DELETE FROM kernel_snapshots WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.kernel_saves,
    )?;
    removed.kernels = delete(
        "DELETE FROM python_kernels WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.kernels,
    )?;
    delete(
        "DELETE FROM page_checks WHERE browser_id IN
             (SELECT id FROM browser_runs
              WHERE process_id IN (SELECT value FROM json_each(?1)))",
        &plan.processes,
    )?;
    // Its browsers' runs, each of which names a process of its.
    delete(
        "DELETE FROM browser_runs WHERE process_id IN (SELECT value FROM json_each(?1))",
        &plan.processes,
    )?;
    // Children's results, messages, and the views and change sets they
    // worked in. A verdict's evidence first, which names it, its operation
    // and its process.
    tx.execute(
        "DELETE FROM changeset_verification_evidence
         WHERE verification_id IN (
                   SELECT id FROM changeset_verifications
                   WHERE changeset_id IN (SELECT value FROM json_each(?1))
                      OR result_id IN (SELECT value FROM json_each(?2))
                      OR verifier_agent_id IN (SELECT value FROM json_each(?3)))
            OR process_id IN (SELECT value FROM json_each(?4))
            OR operation_id IN (SELECT value FROM json_each(?5))",
        params![
            j(&plan.changesets),
            j(&plan.results),
            j(&plan.agents),
            j(&plan.processes),
            j(&plan.operations)
        ],
    )?;
    tx.execute(
        "DELETE FROM changeset_verifications
         WHERE changeset_id IN (SELECT value FROM json_each(?1))
            OR result_id IN (SELECT value FROM json_each(?2))
            OR verifier_agent_id IN (SELECT value FROM json_each(?3))",
        params![j(&plan.changesets), j(&plan.results), j(&plan.agents)],
    )?;
    delete(
        "DELETE FROM agent_result_findings WHERE result_id IN (SELECT value FROM json_each(?1))",
        &plan.results,
    )?;
    removed.agent_results = delete(
        "DELETE FROM agent_results WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.results,
    )?;
    removed.messages = delete(
        "DELETE FROM agent_messages WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.messages,
    )?;
    delete(
        "DELETE FROM publish_journal_backups WHERE journal_id IN (SELECT value FROM json_each(?1))",
        &plan.journals,
    )?;
    delete(
        "DELETE FROM publish_journals WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.journals,
    )?;
    for sql in [
        "DELETE FROM workspace_file_changes WHERE changeset_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM workspace_changeset_tests
         WHERE changeset_id IN (SELECT value FROM json_each(?1))",
    ] {
        delete(sql, &plan.changesets)?;
    }
    removed.change_sets = delete(
        "DELETE FROM workspace_changesets WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.changesets,
    )?;
    // Remote tasks, after the messages and results that name them.
    removed.remote_tasks = delete(
        "DELETE FROM remote_tasks WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.remote_tasks,
    )?;
    // Programs' tasks, after the results that name them and before the views
    // and processes they name.
    removed.program_tasks = delete(
        "DELETE FROM program_tasks WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.program_tasks,
    )?;
    // Extensions recorded for the session alone, and what its agents
    // selected and activated.
    for sql in [
        "DELETE FROM integration_selections
         WHERE agent_id IN (SELECT value FROM json_each(?1))
            OR task_id IN (SELECT value FROM json_each(?2))
            OR extension_id IN (SELECT value FROM json_each(?3))",
        "DELETE FROM skill_activations
         WHERE agent_id IN (SELECT value FROM json_each(?1))
            OR task_id IN (SELECT value FROM json_each(?2))
            OR extension_id IN (SELECT value FROM json_each(?3))",
    ] {
        tx.execute(
            sql,
            params![j(&plan.agents), j(&plan.tasks), j(&plan.extensions)],
        )?;
    }
    // Grants; approvals go with the rules they made unlinked
    // ([`unlink_rules`]). Budgets go after the turns, which name theirs.
    removed.grants = delete(
        "DELETE FROM capability_grants WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.grants,
    )?;
    // Processes, their sandboxes, the views they ran in.
    removed.processes = delete(
        "DELETE FROM processes WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.processes,
    )?;
    delete(
        "DELETE FROM plugin_instances WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.plugin_instances,
    )?;
    delete(
        "DELETE FROM sandboxes WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.sandboxes,
    )?;
    removed.workspace_views = delete(
        "DELETE FROM workspaces WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.views,
    )?;
    removed.operations = delete(
        "DELETE FROM operations WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.operations,
    )?;
    for sql in [
        "DELETE FROM integration_tools WHERE extension_id IN (SELECT value FROM json_each(?1))",
        // An editor's server's resources and prompts, listed with its tools and
        // going with them.
        "DELETE FROM integration_resources WHERE extension_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM integration_prompts WHERE extension_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM integrations WHERE extension_id IN (SELECT value FROM json_each(?1))",
    ] {
        delete(sql, &plan.extensions)?;
    }
    removed.extensions = delete(
        "DELETE FROM extensions WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.extensions,
    )?;
    // Its tasks and agents, and its turns.
    // A task's taints go with it, and only with it: a taint of another
    // session's task that names one of these, a fork's copy, is never cleared
    // here, and a session with forks is not deleted, so the commit's check of
    // every reference stands guard.
    for sql in [
        "DELETE FROM task_constraints WHERE task_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM task_state WHERE task_id IN (SELECT value FROM json_each(?1))",
        "DELETE FROM task_taints WHERE task_id IN (SELECT value FROM json_each(?1))",
    ] {
        delete(sql, &plan.tasks)?;
    }
    removed.agents = delete(
        "DELETE FROM agents WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.agents,
    )?;
    removed.tasks = delete(
        "DELETE FROM tasks WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.tasks,
    )?;
    removed.turns = by_session("DELETE FROM turns WHERE session_id = ?1")?;
    removed.budgets = delete(
        "DELETE FROM budgets WHERE id IN (SELECT value FROM json_each(?1))",
        &plan.budgets,
    )?;
    // Policy rules scoped to the session, one of its tasks, or one of its
    // children's views.
    removed.policy_rules = count_changed(tx.execute(
        "DELETE FROM policy_rules
         WHERE (scope_kind = 'SESSION' AND scope_id = ?1)
            OR (scope_kind = 'TASK' AND scope_id IN (SELECT value FROM json_each(?2)))
            OR (scope_kind = 'WORKSPACE' AND scope_id IN (SELECT value FROM json_each(?3)))",
        params![plan.session, j(&plan.tasks), j(&plan.views)],
    )?);
    Ok(())
}

/// The approvals of the session: a standing rule the person made by
/// answering one keeps the rule, no longer naming the approval, and the
/// approval goes with the rest.
fn unlink_rules(
    tx: &Connection,
    plan: &Plan,
    report: &mut SessionDeletionReport,
) -> StoreResult<()> {
    let approvals = json(&plan.approvals);
    report.kept.policy_rules_from_its_approvals = count_changed(tx.execute(
        "UPDATE policy_rules SET approved_by = NULL
         WHERE approved_by IN (SELECT value FROM json_each(?1))",
        [&approvals],
    )?);
    report.removed.approvals = count_changed(tx.execute(
        "DELETE FROM approval_requests WHERE id IN (SELECT value FROM json_each(?1))",
        [&approvals],
    )?);
    Ok(())
}

/// A forgotten memory's bindings to the session or one of its tasks, which
/// name what is gone: removed, and where nothing else would bind it, it is
/// bound to the session's person instead. Narrowed, never widened: a memory
/// bound to the person and the session is bound to the person alone only
/// once it is forgotten, and a forgotten memory is never recalled.
fn forget_bindings(tx: &Connection, memory: &str, plan: &Plan) -> StoreResult<()> {
    let removed = tx.execute(
        "DELETE FROM memory_scope_bindings
         WHERE memory_id = ?1
           AND ((kind = 'SESSION' AND scope_id = ?2)
                OR (kind = 'TASK' AND scope_id IN (SELECT value FROM json_each(?3))))",
        params![memory, plan.session, json(&plan.tasks)],
    )?;
    if removed > 0 {
        let left: i64 = tx.query_row(
            "SELECT COUNT(*) FROM memory_scope_bindings WHERE memory_id = ?1",
            [memory],
            |row| row.get(0),
        )?;
        if left == 0 {
            tx.execute(
                "INSERT INTO memory_scope_bindings (memory_id, kind, scope_id)
                 VALUES (?1, 'USER', ?2)",
                params![memory, plan.principal],
            )?;
        }
    }
    Ok(())
}

/// The blobs a deletion removed artifacts from, still to unlink: work its
/// commit queued, done once it commits and, after a crash, at the next
/// start.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the work cannot be read.
pub fn pending_blobs(connection: &Connection) -> StoreResult<Vec<String>> {
    let mut statement = connection.prepare(
        "SELECT DISTINCT subject FROM session_deletion_work WHERE kind = 'BLOB' ORDER BY subject",
    )?;
    let found = statement.query_map([], |row| row.get::<_, String>(0))?;
    Ok(found.collect::<Result<_, _>>()?)
}

/// The deleted sessions whose copies in the evaluation store are still to
/// be removed, oldest deletion first.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the work cannot be read, and
/// [`StoreError::CorruptRow`] for an identity that does not decode.
pub fn pending_evaluations(connection: &Connection) -> StoreResult<Vec<SessionId>> {
    let mut statement = connection.prepare(
        "SELECT w.session_id FROM session_deletion_work w
         JOIN session_deletions d ON d.session_id = w.session_id
         WHERE w.kind = 'EVALUATION'
         ORDER BY d.deleted_at, w.session_id",
    )?;
    let found = statement.query_map([], |row| row.get::<_, String>(0))?;
    found
        .map(|raw| id_from_sql("session_deletion_work", "session_id", &raw?))
        .collect()
}

/// Record a deleted session's evaluation copies removed: its work done.
///
/// Bookkeeping, as a projection's watermark is: what it records is that a
/// step the deletion's own event stands for has finished, so it moves with
/// no event of its own.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the write fails.
pub fn evaluation_forgotten(db: &Database, session_id: SessionId) -> StoreResult<()> {
    db.writer().execute(
        "DELETE FROM session_deletion_work WHERE session_id = ?1 AND kind = 'EVALUATION'",
        [session_id.to_string()],
    )?;
    Ok(())
}

/// Rewrite this database's file and cut its write-ahead log on
/// `connection`, the writer the caller holds ([`Database::scrub`]), and
/// record the queued `FILE` work done if both were (as built after the sweep).
/// Best effort: what another connection holds is left queued, and `false`
/// returned; nothing here fails a deletion.
pub(crate) fn scrub_on(db: &Database, connection: &Connection) -> bool {
    match db.scrub_on(connection) {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!("another connection held the database; rewriting it is left queued");
            return false;
        }
        Err(error) => {
            tracing::warn!(%error, "the database could not be rewritten; it is left queued");
            return false;
        }
    }
    // The file is rewritten and the log cut, every deletion's removal gone
    // from both; this write starts a new log, holding none of it.
    match connection.execute("DELETE FROM session_deletion_work WHERE kind = 'FILE'", []) {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(%error, "the database was rewritten and not recorded so; rewriting it again is harmless");
            false
        }
    }
}

/// Rewrite this database's file and cut its log if a deletion's rewrite is
/// still queued: what finishing the deletions does after each one and at a
/// host's start. Returns whether nothing is left queued.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the queued work cannot be read.
pub fn finish_file(db: &Database) -> StoreResult<bool> {
    let connection = db.writer();
    let queued: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM session_deletion_work WHERE kind = 'FILE')",
        [],
        |row| row.get(0),
    )?;
    Ok(!queued || scrub_on(db, &connection))
}

/// Queue what the deletion of `session_id` leaves to finish after its
/// commit: the blobs, the evaluation store's copies, and the rewrite of
/// this database's file with its write-ahead log cut.
pub(crate) fn queue_work(
    tx: &Transaction<'_>,
    session_id: SessionId,
    blobs: &BTreeSet<String>,
) -> StoreResult<()> {
    let session = session_id.to_string();
    for key in blobs {
        tx.execute(
            "INSERT OR IGNORE INTO session_deletion_work (session_id, kind, subject)
             VALUES (?1, 'BLOB', ?2)",
            params![session, key],
        )?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO session_deletion_work (session_id, kind, subject)
         VALUES (?1, 'EVALUATION', '')",
        [&session],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO session_deletion_work (session_id, kind, subject)
         VALUES (?1, 'FILE', '')",
        [&session],
    )?;
    Ok(())
}

/// Who a session's tombstone says deleted it: the request's principal,
/// checked to be stored.
pub(crate) fn deleter_is_stored(tx: &Connection, by: PrincipalId) -> StoreResult<()> {
    let stored: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM principals WHERE id = ?1)",
        [by.to_string()],
        |row| row.get(0),
    )?;
    if stored {
        Ok(())
    } else {
        Err(StoreError::MissingReference {
            entity: "session deletion",
            id: by.to_string(),
        })
    }
}

/// Every identity `sql` selects, with `?1` bound to `value`, sorted and
/// distinct.
fn strings(connection: &Connection, sql: &str, value: &str) -> StoreResult<Vec<String>> {
    rows(connection, sql, &[&value.to_owned()])
}

/// As [`strings`], with `?2` bound to a list.
fn strings_in(
    connection: &Connection,
    sql: &str,
    value: &str,
    list: &[String],
) -> StoreResult<Vec<String>> {
    rows(connection, sql, &[&value.to_owned(), &json(list)])
}

/// Every non-null text `sql` selects, bound to `values` in order, sorted and
/// distinct.
fn rows(connection: &Connection, sql: &str, values: &[&String]) -> StoreResult<Vec<String>> {
    let mut statement = connection.prepare(sql)?;
    let found = statement.query_map(rusqlite::params_from_iter(values.iter()), |row| {
        row.get::<_, Option<String>>(0)
    })?;
    let mut out: BTreeSet<String> = BTreeSet::new();
    for value in found {
        if let Some(value) = value? {
            out.insert(value);
        }
    }
    Ok(out.into_iter().collect())
}

/// `seed` and everything `step` reaches from it, `step`'s `?1` bound to what
/// was found so far, until nothing more is found.
fn closure(connection: &Connection, seed: Vec<String>, step: &str) -> StoreResult<Vec<String>> {
    let mut found: BTreeSet<String> = seed.into_iter().collect();
    loop {
        let before = found.len();
        let all: Vec<String> = found.iter().cloned().collect();
        found.extend(rows(connection, step, &[&json(&all)])?);
        if found.len() == before {
            return Ok(found.into_iter().collect());
        }
    }
}

fn json(ids: &[String]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".to_owned())
}

fn json_numbers(values: &[i64]) -> String {
    serde_json::to_string(values).unwrap_or_else(|_| "[]".to_owned())
}

fn count(value: i64) -> StoreResult<u64> {
    u64_from_sql("session deletion", "count", value)
}

fn count_changed(changed: usize) -> u64 {
    u64::try_from(changed).unwrap_or(u64::MAX)
}
