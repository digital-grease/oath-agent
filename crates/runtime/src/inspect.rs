//! What a person can ask about a context and about their memory.
//!
//! Both are reads of the records, and record nothing. A context is explained
//! by its manifest: the budget it was compiled under, what it kept and why,
//! what it left out and why, the checkpoint it showed, and for each memory why
//! recall chose it, joined from the turn's `memory.recalled` records. A
//! person's memory is listed and shown in full: what each says, where it
//! applies, how it stands, and what made it.

use std::collections::HashMap;
use std::sync::Arc;

use oath_cognition::memory::rank::Score;
use oath_core::checkpoint::ContextCheckpoint;
use oath_core::context::{ContextManifest, FragmentKind};
use oath_core::event::{DomainEvent, RecallChannel, RecallPath};
use oath_core::ids::{ContextManifestId, MemoryId, PrincipalId, SessionId, TurnId};
use oath_core::memory::{
    Currency, Memory, MemoryCuration, MemoryEvidence, MemoryRelation, MemoryType, RetentionTier,
    ScopeBinding, ScopeKind, Veracity,
};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{context as context_repo, inference, memory as memory_repo};
use oath_store::{Database, EventQuery, EventStore};

use crate::error::{RuntimeError, RuntimeResult};
use crate::recall::{CandidateKey, RecallRecord};

/// Which manifest to explain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestChoice {
    /// The session's latest.
    Latest,
    /// A turn's last.
    Turn(TurnId),
    /// This one.
    Manifest(ContextManifestId),
}

/// Why recall chose a memory a context showed.
#[derive(Debug, Clone, PartialEq)]
pub struct RecallWhy {
    /// Ambient, proactive or explicit.
    pub path: RecallPath,
    /// The channels the recall ran.
    pub channels: Vec<RecallChannel>,
    /// The memory's rank among the recall's candidates, from 1, by score.
    pub rank: usize,
    /// How many candidates there were.
    pub of: usize,
    /// Its score, component by component.
    pub score: Score,
}

/// A manifest, explained.
#[derive(Debug, Clone)]
pub struct ContextExplanation {
    /// The manifest.
    pub manifest: ContextManifest,
    /// What its selected fragments cost together.
    pub spent: u64,
    /// The checkpoint it showed, if any.
    pub checkpoint: Option<ContextCheckpoint>,
    /// Why recall chose each memory and shadow item it showed, by source.
    pub recalls: HashMap<String, RecallWhy>,
}

/// Explain a manifest of `session`.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] when the session has no such manifest,
/// and the store's error otherwise.
pub fn explain_context(
    db: &Database,
    events: &dyn EventStore,
    artifacts: &Arc<dyn ArtifactStore>,
    session_id: SessionId,
    choice: ManifestChoice,
) -> RuntimeResult<ContextExplanation> {
    let reader = db.reader()?;
    let manifest = match choice {
        ManifestChoice::Latest => inference::latest_manifest_for_session(&reader, session_id)?,
        ManifestChoice::Turn(turn) => inference::list_manifests_for_turn(&reader, turn)?.pop(),
        ManifestChoice::Manifest(id) => inference::get_manifest(&reader, id)?,
    }
    .filter(|manifest| manifest.session_id == session_id)
    .ok_or_else(|| RuntimeError::NotFound(format!("context of session {session_id}")))?;

    let checkpoint = manifest
        .selected_fragments
        .iter()
        .filter(|f| f.kind == FragmentKind::Checkpoint)
        .find_map(|f| f.source_ref.strip_prefix("context-checkpoint:"))
        .and_then(|id| id.parse().ok())
        .map(|id| context_repo::get(&reader, id))
        .transpose()?
        .flatten();

    // The recalls of the manifest's turn up to its compilation, oldest first,
    // so the latest that selected a memory is the one that explains it. A
    // recall's event names the session and not the turn, so the turn is
    // bounded by its position in the ledger: from the turn's start to this
    // manifest's `context.compiled`.
    let mut recalls = HashMap::new();
    if let Some(turn) = manifest.turn_id {
        let all = events.read(&EventQuery::for_session(session_id))?;
        let started = all.iter().position(
            |event| matches!(&event.payload, DomainEvent::TurnStarted(t) if t.turn_id == turn),
        );
        let compiled = all.iter().position(|event| {
            matches!(&event.payload,
                DomainEvent::ContextCompiled(c) if c.context_manifest_id == manifest.id)
        });
        let window = match (started, compiled) {
            (Some(from), Some(to)) if from <= to => &all[from..=to],
            _ => &all[..0],
        };
        for event in window {
            let DomainEvent::MemoryRecalled(recalled) = &event.payload else {
                continue;
            };
            let Some(artifact) = recalled.candidates_artifact_id else {
                continue;
            };
            let Ok(bytes) = artifacts.get(artifact) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<RecallRecord>(&bytes) else {
                continue;
            };
            let mut ranked: Vec<&crate::recall::CandidateRecord> =
                record.candidates.iter().collect();
            ranked.sort_by(|a, b| b.score.total.total_cmp(&a.score.total));
            for (index, candidate) in ranked.iter().enumerate() {
                if !candidate.selected {
                    continue;
                }
                let source = match candidate.key {
                    CandidateKey::Memory(id) => format!("memory:{id}"),
                    CandidateKey::Shadow(id) => format!("memory-proposal:{id}"),
                };
                recalls.insert(
                    source,
                    RecallWhy {
                        path: record.path,
                        channels: record.channels.clone(),
                        rank: index + 1,
                        of: ranked.len(),
                        score: candidate.score,
                    },
                );
            }
        }
    }
    recalls.retain(|source, _| {
        manifest
            .selected_fragments
            .iter()
            .any(|f| &f.source_ref == source)
    });

    let spent = manifest
        .selected_fragments
        .iter()
        .map(|f| f.token_cost)
        .sum();
    Ok(ContextExplanation {
        manifest,
        spent,
        checkpoint,
        recalls,
    })
}

/// What a listing keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryFilter {
    /// Only memories with a binding of this kind.
    pub scope: Option<ScopeKind>,
    /// Only memories of this type.
    pub kind: Option<MemoryType>,
    /// Only memories of this veracity.
    pub veracity: Option<Veracity>,
    /// Only memories of this currency.
    pub currency: Option<Currency>,
    /// Only pinned memories, or only unpinned ones.
    pub pinned: Option<bool>,
}

/// The most memories one listing returns, and its default. **Provisional.**
pub const MAX_LISTED: usize = 100;

/// A person's memories, newest first: those bound to them or to no person,
/// kept by `filter`, at most `limit`, after `after` when it is given. A
/// forgotten memory is listed as forgotten, without its words.
///
/// # Errors
///
/// Returns the store's error.
pub fn list_memories(
    db: &Database,
    by: PrincipalId,
    filter: MemoryFilter,
    limit: usize,
    after: Option<MemoryId>,
) -> RuntimeResult<Vec<Memory>> {
    let reader = db.reader()?;
    let ids = memory_repo::ids_newest_first(&reader)?;
    let start = match after {
        Some(after) => ids
            .iter()
            .position(|id| *id == after)
            .map_or(ids.len(), |i| i + 1),
        None => 0,
    };
    let mut out = Vec::new();
    for id in &ids[start..] {
        if out.len() >= limit.clamp(1, MAX_LISTED) {
            break;
        }
        let Some(memory) = memory_repo::get(&reader, *id)? else {
            continue;
        };
        if owned_by(&memory, by) && kept(&memory, filter) {
            out.push(memory);
        }
    }
    Ok(out)
}

/// One memory, with what made it.
#[derive(Debug, Clone)]
pub struct MemoryDetail {
    /// The memory.
    pub memory: Memory,
    /// Its evidence edges.
    pub evidence: Vec<MemoryEvidence>,
    /// Its relations, either way.
    pub relations: Vec<MemoryRelation>,
    /// The curations of every proposal that became or merged into it.
    pub curations: Vec<MemoryCuration>,
}

/// Show one of `by`'s memories in full.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] for a memory that is not `by`'s, so
/// another person's is not disclosed, and the store's error otherwise.
pub fn memory_detail(
    db: &Database,
    by: PrincipalId,
    memory_id: MemoryId,
) -> RuntimeResult<MemoryDetail> {
    let reader = db.reader()?;
    let memory = memory_repo::get(&reader, memory_id)?
        .filter(|memory| owned_by(memory, by))
        .ok_or_else(|| RuntimeError::NotFound(format!("memory {memory_id}")))?;
    let mut curations = Vec::new();
    for proposal in memory_repo::proposals_of(&reader, memory_id)? {
        curations.extend(memory_repo::curations(&reader, proposal)?);
    }
    Ok(MemoryDetail {
        evidence: memory_repo::evidence(&reader, memory_id)?,
        relations: memory_repo::relations(&reader, memory_id)?,
        curations,
        memory,
    })
}

/// A memory is a person's when it is bound to them, or to no person at all.
fn owned_by(memory: &Memory, by: PrincipalId) -> bool {
    memory.scope.bindings().iter().all(|binding| match binding {
        ScopeBinding::User(person) => *person == by,
        _ => true,
    })
}

fn kept(memory: &Memory, filter: MemoryFilter) -> bool {
    filter
        .scope
        .is_none_or(|kind| memory.scope.bindings().iter().any(|b| b.kind() == kind))
        && filter.kind.is_none_or(|kind| memory.r#type == kind)
        && filter
            .veracity
            .is_none_or(|veracity| memory.veracity == veracity)
        && filter
            .currency
            .is_none_or(|currency| memory.currency == currency)
        && filter
            .pinned
            .is_none_or(|pinned| (memory.retention_tier == RetentionTier::Pinned) == pinned)
}

// ── Agents ────────────────────────────────────────

/// An agent, as `agent.inspect` answers: its instance and lineage, its
/// profile, its task's contract and state, its budget and spend, and its
/// result once it has one. Never its working memory.
#[derive(Debug, Clone)]
pub struct AgentInspection {
    /// The instance, with its lineage.
    pub instance: oath_core::agent::AgentInstance,
    /// Its profile, as `name@version`.
    pub profile: String,
    /// Its task's contract.
    pub task: oath_core::task::Task,
    /// Its task's state.
    pub state: oath_core::task::TaskState,
    /// Its budget, where it has one of its own.
    pub budget: Option<oath_core::budget::Budget>,
    /// What it has spent, counted from the ledger.
    pub spent: crate::budget::TurnSpend,
    /// Its result, once it has one.
    pub result: Option<oath_core::agent::AgentResult>,
}

/// Inspect one of `session_id`'s agents. `None` for an agent that is not the
/// session's, so another session's agent is not disclosed.
///
/// # Errors
///
/// Returns the store's error.
pub fn agent(
    db: &Database,
    events: &dyn EventStore,
    session_id: SessionId,
    agent_id: oath_core::ids::AgentId,
) -> RuntimeResult<Option<AgentInspection>> {
    use oath_store::repository::{agent as agent_repo, budget as budget_repo, task as task_repo};
    let reader = db.reader()?;
    let Some(instance) =
        agent_repo::get_agent(&reader, agent_id)?.filter(|a| a.session_id == session_id)
    else {
        return Ok(None);
    };
    let profile = agent_repo::get_profile(&reader, instance.profile_id)?.map_or_else(
        || instance.profile_id.to_string(),
        |p| format!("{}@{}", p.name, p.version),
    );
    let task = task_repo::get(&reader, instance.task_id)?
        .ok_or(RuntimeError::TaskNotFound(instance.task_id))?;
    let state = task_repo::get_state(&reader, instance.task_id)?
        .ok_or(RuntimeError::TaskNotFound(instance.task_id))?;
    let budget = match instance.budget_id {
        Some(budget_id) => budget_repo::get(&reader, budget_id)?,
        None => None,
    };
    let result = agent_repo::result_for_agent(&reader, agent_id)?;
    drop(reader);
    let all = events.read(&EventQuery::for_session(session_id))?;
    let spent = crate::agents::spend_of(all.iter().filter(|e| e.agent_id == Some(agent_id)));
    Ok(Some(AgentInspection {
        instance,
        profile,
        task,
        state,
        budget,
        spent,
        result,
    }))
}

/// The results of `session_id`'s children no turn has joined yet, oldest
/// first: a result is read once a join's observation has shown it, as that
/// observation's first line records.
///
/// # Errors
///
/// Returns the store's error.
pub fn unread_results(
    db: &Database,
    events: &dyn EventStore,
    session_id: SessionId,
) -> RuntimeResult<Vec<oath_core::agent::AgentResult>> {
    use oath_core::event::ContentRef;
    use oath_store::repository::agent as agent_repo;
    let reader = db.reader()?;
    let mut results = Vec::new();
    for agent in agent_repo::list_for_session(&reader, session_id)? {
        if agent.lineage.depth == 0 {
            continue;
        }
        if let Some(result) = agent_repo::result_for_agent(&reader, agent.id)? {
            results.push(result);
        }
    }
    drop(reader);
    if results.is_empty() {
        return Ok(results);
    }
    let all = events.read(&EventQuery::for_session(session_id))?;
    let joins: Vec<oath_core::ids::OperationId> = all
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "agents.join" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .collect();
    let shown: Vec<String> = all
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) if joins.contains(&c.operation_id) => {
                Some(match &c.observation {
                    ContentRef::Inline { text, .. } => text.clone(),
                    // An externalized observation keeps its beginning in
                    // its digest, after the digest's own preamble.
                    ContentRef::Artifact { digest_text, .. } => digest_text
                        .split_once("beginning: ")
                        .map_or_else(|| digest_text.clone(), |(_, rest)| rest.to_owned()),
                })
            }
            _ => None,
        })
        .collect();
    // Read from each join's first line, which names exactly the children
    // whose results it showed: never from what a child's own words quote.
    let joined: Vec<&str> = shown
        .iter()
        .filter_map(|text| text.lines().next())
        .filter_map(|line| line.strip_prefix(crate::agents::JOINED_HEADER))
        .flat_map(|ids| ids.split(", "))
        .collect();
    results.retain(|result| {
        let source = result
            .agent_id
            .map(|id| id.to_string())
            .or_else(|| result.remote_task_id.map(|id| id.to_string()))
            .unwrap_or_default();
        !joined.contains(&source.as_str())
    });
    results.sort_by_key(|result| result.created_at);
    Ok(results)
}

/// One verifier's verdict on a change set, with the checks its result gave.
#[derive(Debug, Clone)]
pub struct VerdictInspection {
    /// The verdict's record.
    pub verification: oath_core::workspace::ChangeSetVerification,
    /// The checks the verifier's result named, as it gave them; empty when
    /// its result could not be read.
    pub checks: Vec<oath_core::workspace::VerificationCheck>,
}

/// What a person reads of a change set: the record, the child that made it,
/// each file's size, and every verdict given on it.
#[derive(Debug, Clone)]
pub struct ChangesetInspection {
    /// The change set.
    pub changeset: oath_core::workspace::WorkspaceChangeSet,
    /// The child whose view it was made from.
    pub maker: Option<oath_core::ids::AgentId>,
    /// Each file change's new content's size in bytes, in the order of
    /// `file_changes`; `None` for a deletion.
    pub sizes: Vec<Option<u64>>,
    /// Every verdict, oldest first.
    pub verdicts: Vec<VerdictInspection>,
}

/// The agent whose view `changeset` was made in, when that agent is
/// `session_id`'s: a change set is a session's when one of its agents made
/// it, so another session's is not disclosed.
fn maker_in_session(
    reader: &oath_store::Database,
    changeset: &oath_core::workspace::WorkspaceChangeSet,
    session_id: SessionId,
) -> RuntimeResult<Option<oath_core::ids::AgentId>> {
    use oath_store::repository::{agent as agent_repo, workspace as workspace_repo};
    let reader = reader.reader()?;
    let maker = workspace_repo::get(&reader, changeset.source_workspace_id)?
        .and_then(|view| view.owner_agent_id)
        .map(|owner| agent_repo::get_agent(&reader, owner))
        .transpose()?
        .flatten()
        .filter(|agent| agent.session_id == session_id);
    Ok(maker.map(|agent| agent.id))
}

/// Inspect one of `session_id`'s change sets. `None` for one no agent of the
/// session made.
///
/// # Errors
///
/// Returns the store's error.
pub fn changeset(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    session_id: SessionId,
    changeset_id: oath_core::ids::ChangeSetId,
) -> RuntimeResult<Option<ChangesetInspection>> {
    use oath_store::artifact::ArtifactCatalog as _;
    use oath_store::repository::{agent as agent_repo, changeset as changeset_repo};
    let Some(changeset) = changeset_repo::get(&db.reader()?, changeset_id)? else {
        return Ok(None);
    };
    let Some(maker) = maker_in_session(db, &changeset, session_id)? else {
        return Ok(None);
    };
    let catalog = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(db));
    let mut sizes = Vec::with_capacity(changeset.file_changes.len());
    for change in &changeset.file_changes {
        sizes.push(match change.content_artifact_id {
            Some(id) => catalog.get(id)?.map(|artifact| artifact.size),
            None => None,
        });
    }
    let reader = db.reader()?;
    let mut verdicts = Vec::new();
    for verification in changeset_repo::verifications(&reader, changeset_id)? {
        // The checks are the verifier's own words, in its result's details.
        let checks = agent_repo::result_for_agent(&reader, verification.verifier_agent_id)?
            .and_then(|result| artifacts.get(result.artifact_id).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|whole| {
                serde_json::from_value::<Vec<oath_core::workspace::VerificationCheck>>(
                    whole.pointer("/details/checks")?.clone(),
                )
                .ok()
            })
            .unwrap_or_default();
        verdicts.push(VerdictInspection {
            verification,
            checks,
        });
    }
    Ok(Some(ChangesetInspection {
        changeset,
        maker: Some(maker),
        sizes,
        verdicts,
    }))
}

/// `session_id`'s change sets still in play, `CREATED`, `REVIEWED` or
/// `PUBLISHING`, oldest first, each with the child that made it and whether
/// its latest verdict is a pass.
///
/// # Errors
///
/// Returns the store's error.
pub fn session_changesets(
    db: &Database,
    session_id: SessionId,
) -> RuntimeResult<
    Vec<(
        oath_core::workspace::WorkspaceChangeSet,
        oath_core::ids::AgentId,
        bool,
    )>,
> {
    use oath_core::workspace::{ChangeSetStatus, Verdict};
    use oath_store::repository::{agent as agent_repo, changeset as changeset_repo};
    let reader = db.reader()?;
    let mut out = Vec::new();
    for agent in agent_repo::list_for_session(&reader, session_id)? {
        if agent.lineage.depth == 0 {
            continue;
        }
        let Some(view) = agent.workspace_id else {
            continue;
        };
        for changeset in changeset_repo::list_for_source(&reader, view)? {
            if !matches!(
                changeset.status,
                ChangeSetStatus::Created | ChangeSetStatus::Reviewed | ChangeSetStatus::Publishing
            ) {
                continue;
            }
            let passed = changeset_repo::verifications(&reader, changeset.id)?
                .last()
                .is_some_and(|v| v.verdict == Verdict::Pass);
            out.push((changeset, agent.id, passed));
        }
    }
    out.sort_by_key(|(changeset, _, _)| changeset.created_at);
    Ok(out)
}

/// The route `session_id`'s root agent holds now, by its model's configured
/// name and its provider: the root's open lease, the latest begun if it
/// somehow holds two. `None` when it holds none, as before its first turn
/// or after a host restart, until its next decision begins one. Its deployment
/// is not returned: that is infrastructure.
///
/// # Errors
///
/// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
/// the store's error otherwise.
pub fn current_route(
    db: &Database,
    session_id: SessionId,
) -> RuntimeResult<Option<(String, oath_core::inference::ProviderKind)>> {
    use oath_store::repository::{catalog, session as session_repo};
    let reader = db.reader()?;
    let session =
        session_repo::get(&reader, session_id)?.ok_or(RuntimeError::SessionNotFound(session_id))?;
    let Some(root) = session.root_agent_id else {
        return Ok(None);
    };
    let Some(lease) = catalog::open_leases(&reader)?
        .into_iter()
        .filter(|lease| lease.session_id == session_id && lease.agent_id == Some(root))
        .max_by_key(|lease| lease.started_at)
    else {
        return Ok(None);
    };
    let model = catalog::get_model(&reader, lease.model_id)?
        .ok_or_else(|| RuntimeError::NotFound(format!("model {}", lease.model_id)))?;
    let deployment = catalog::get_deployment(&reader, lease.deployment_id)?
        .ok_or_else(|| RuntimeError::NotFound(format!("deployment {}", lease.deployment_id)))?;
    Ok(Some((model.name, deployment.provider)))
}

/// An operation whose outcome is `UNKNOWN`, as a person is shown it to
/// settle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownOperation {
    /// The operation.
    pub operation_id: oath_core::ids::OperationId,
    /// The session it belongs to, if a session's call asked for it.
    pub session_id: Option<SessionId>,
    /// What kind of effect it is.
    pub kind: String,
    /// The tool the call named, if a call asked for it.
    pub tool: Option<String>,
    /// What it acted on, as the call named it.
    pub target: Option<String>,
    /// When it started.
    pub started_at: Option<oath_core::time::Timestamp>,
    /// Why its outcome is unknown, in the host's words.
    pub reason: Option<String>,
}

/// What the ledger says of the call that asked for an operation: its session,
/// its tool and its arguments.
#[derive(Debug, Default)]
pub(crate) struct Called {
    pub(crate) session_id: Option<SessionId>,
    pub(crate) tool: Option<String>,
    pub(crate) arguments: Option<serde_json::Value>,
}

/// Read `operation_id`'s call from the ledger: its `tool.call.requested`,
/// and its own stream for an operation no call asked for, as a person's
/// publish is. Arguments too large to be inline are read from `artifacts`
/// when it is given.
pub(crate) fn called(
    db: &Database,
    events: &dyn EventStore,
    artifacts: Option<&dyn ArtifactStore>,
    operation_id: oath_core::ids::OperationId,
) -> RuntimeResult<Called> {
    let mut called = Called::default();
    if let Some(request) =
        oath_store::repository::operation::request_event(&db.reader()?, operation_id)?
            .map(|id| events.read_one(id))
            .transpose()?
            .flatten()
    {
        called.session_id = request.session_id;
        if let DomainEvent::ToolCallRequested(requested) = &request.payload {
            called.tool = Some(requested.tool_name.clone());
            called.arguments = match &requested.arguments {
                oath_core::event::ContentRef::Inline { text, .. } => {
                    serde_json::from_str(text).ok()
                }
                oath_core::event::ContentRef::Artifact { artifact_id, .. } => artifacts
                    .and_then(|artifacts| artifacts.get(*artifact_id).ok())
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
            };
        }
    }
    if called.session_id.is_none() {
        called.session_id = events
            .read(&EventQuery::for_stream(
                oath_core::event::StreamRef::operation(operation_id),
            ))?
            .iter()
            .find_map(|event| event.session_id);
    }
    Ok(called)
}

/// The operations whose outcome is `UNKNOWN`, oldest first, of `session_id`
/// or of every session. A resolved one is not listed.
///
/// # Errors
///
/// Returns the store's error.
pub fn unknown_operations(
    db: &Database,
    events: &dyn EventStore,
    artifacts: &dyn ArtifactStore,
    session_id: Option<SessionId>,
) -> RuntimeResult<Vec<UnknownOperation>> {
    let mut out = Vec::new();
    for operation in oath_store::repository::operation::list_unknown(&db.reader()?)? {
        let called = called(db, events, Some(artifacts), operation.id)?;
        if session_id.is_some() && called.session_id != session_id {
            continue;
        }
        out.push(UnknownOperation {
            operation_id: operation.id,
            session_id: called.session_id,
            kind: operation.kind,
            tool: called.tool,
            target: called
                .arguments
                .as_ref()
                .and_then(crate::interruption::target_of),
            started_at: operation.started_at,
            reason: operation.error,
        });
    }
    Ok(out)
}
