//! `context.inspect` and `memory.inspect`: a person's reads of a context and
//! of their memory.
//!
//! One function answers both, for the daemon and for the CLI in process, as
//! [`crate::answer_memory_request`] does for the acts on memory. Both are
//! reads and record nothing; both need a connection whose peer the host
//! identified, because both disclose the person's memory.

use std::sync::Arc;

use oath_core::ids::PrincipalId;
use oath_core::memory::{EvidenceRef, Memory, RetentionTier, ScopeBinding};
use oath_protocol::command::{
    AgentInspectParams, AgentInspectResult, ApprovalChange, ApprovalSends, ContextBudget,
    ContextCheckpointView, ContextExclusionView, ContextFragmentView, ContextInspectParams,
    ContextInspectResult, MemoryCurationView, MemoryDetailView, MemoryEvidenceView,
    MemoryInspectParams, MemoryInspectResult, MemoryRelationView, MemoryScopeBinding, MemoryView,
    RecallComponents, RecallExplanation, RecallPenalties, Request, Response,
};
use oath_protocol::dto::{
    AgentResultSummary, AgentSummary, BudgetSummary, ContextFidelity, ContextFragmentKind,
    ContextRole, MemoryKind, SpendSummary, UnmappedValue,
};
use oath_runtime::inspect::{self, ManifestChoice, MemoryFilter};
use oath_store::artifact::ArtifactStore;
use oath_store::{Database, EventStore};

use crate::error::{DaemonError, DaemonResult};

/// Answer a `context.inspect` or `memory.inspect` for `principal`.
///
/// # Errors
///
/// Returns [`DaemonError::Unauthorized`] for a connection with no peer
/// identity, [`DaemonError::InvalidParams`] for a turn and a manifest named
/// together, the runtime's not-found for a context or memory not to be found,
/// and the store's error otherwise.
pub fn answer_inspect_request(
    db: &Arc<Database>,
    events: &dyn EventStore,
    artifacts: &Arc<dyn ArtifactStore>,
    state_dir: Option<&std::path::Path>,
    principal: Option<PrincipalId>,
    request: Request,
) -> DaemonResult<Response> {
    let by = principal.ok_or_else(|| {
        DaemonError::Unauthorized(
            "this connection has no peer identity, and an inspection discloses a person's memory"
                .to_owned(),
        )
    })?;
    match request {
        Request::ContextInspect(params) => Ok(Response::ContextInspect(Box::new(context(
            db, events, artifacts, params,
        )?))),
        Request::MemoryInspect(params) => Ok(Response::MemoryInspect(memory(db, by, &params)?)),
        Request::AgentInspect(params) => Ok(Response::AgentInspect(Box::new(agent(
            db, events, by, &params,
        )?))),
        Request::ChangesetInspect(params) => {
            // A change set names the person's files: the session's person's,
            // as every inspection of a session is.
            let session = oath_store::repository::session::get(&db.reader()?, params.session_id)?
                .ok_or(DaemonError::SessionNotFound(params.session_id))?;
            if session.principal_id != by {
                return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                    "the session is another principal's".to_owned(),
                )));
            }
            let Some(found) = inspect::changeset(
                db,
                artifacts.as_ref(),
                params.session_id,
                params.changeset_id,
            )?
            else {
                return Err(DaemonError::Store(oath_store::StoreError::NotFound {
                    entity: "change set",
                    id: params.changeset_id.to_string(),
                }));
            };
            Ok(Response::ChangesetInspect(Box::new(changeset_result(
                &found,
            ))))
        }
        Request::ApprovalInspect(params) => Ok(Response::ApprovalInspect(Box::new(approval(
            db,
            events,
            artifacts.as_ref(),
            state_dir,
            by,
            params.approval_id,
        )?))),
        Request::InstructionsShow(params) => Ok(Response::InstructionsShow(Box::new(instruction(
            db,
            artifacts.as_ref(),
            &params.root,
            &params.path,
        )?))),
        other => Err(DaemonError::InvalidParams(format!(
            "`{}` is not an inspection",
            other.method().as_str()
        ))),
    }
}

/// `instructions.show`: the instruction file at `path` of the folder at `root`,
/// as the host last read it, for a person to read before accepting it. Answered
/// for the daemon and for `oath instructions show` in process alike, to an
/// identified connection alone, as every inspection is.
///
/// # Errors
///
/// Returns the runtime's refusal for a folder the host does not know or a
/// file it never read as an instruction file of it.
pub fn instruction(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    root: &str,
    path: &str,
) -> DaemonResult<oath_protocol::command::InstructionsShowResult> {
    let root = std::path::Path::new(root);
    if !root.is_absolute() {
        return Err(DaemonError::InvalidParams(format!(
            "`{}` is not an absolute path",
            root.display()
        )));
    }
    let canonical = std::fs::canonicalize(root)
        .map_err(|_| DaemonError::InvalidParams(format!("`{}` is no folder", root.display())))?;
    let folder =
        oath_store::repository::workspace::find_root(&db.reader()?, &canonical.to_string_lossy())?
            .ok_or_else(|| {
                DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
            "no session of this host has worked in that folder, so none of its instruction \
             files was read"
                .to_owned(),
        ))
            })?;
    let shown = oath_runtime::instructions::show(db, artifacts, folder.id, path)?;
    Ok(oath_protocol::command::InstructionsShowResult {
        path: shown.path,
        digest: shown.digest.to_string(),
        accepted: shown.accepted,
        content: shown.content,
        invisible: shown
            .invisible
            .into_iter()
            .map(oath_core::text::code_point)
            .collect(),
        accepted_content: shown.accepted_content,
    })
}

/// `approval.inspect`: one of `by`'s questions, as the snapshot shows it, and
/// what its call sends whole, read from the artifact it is stored in when it
/// was not recorded inline, up to [`ApprovalSends::MAX_BYTES`], the rest
/// counted, and what a patch would change, over the folder the agent that asks works in, a child's
/// kept under `state_dir`. Answered for the daemon and for `oath approval show` in process
/// alike. A question of another principal's is answered as one the host does
/// not hold, so the answer says nothing of it.
///
/// # Errors
///
/// Returns the store's not-found for a question not `by`'s or not known, and
/// the store's error otherwise.
pub fn approval(
    db: &Database,
    events: &dyn EventStore,
    artifacts: &dyn ArtifactStore,
    state_dir: Option<&std::path::Path>,
    by: PrincipalId,
    approval_id: oath_core::ids::ApprovalRequestId,
) -> DaemonResult<oath_protocol::command::ApprovalInspectResult> {
    let not_found = || {
        DaemonError::Store(oath_store::StoreError::NotFound {
            entity: "approval",
            id: approval_id.to_string(),
        })
    };
    let request = oath_store::repository::approval::get(&db.reader()?, approval_id)?
        .filter(|request| request.principal_id == by)
        .ok_or_else(not_found)?;
    let shown = crate::snapshot::pending_approval(db, events, &request)?;
    let sends = match &shown.arguments {
        None => None,
        Some(oath_protocol::dto::ApprovalArguments::Inline { text }) => {
            Some(sends(text.as_bytes(), None))
        }
        Some(oath_protocol::dto::ApprovalArguments::Stored { artifact_id, .. }) => {
            Some(sends(&artifacts.get(*artifact_id)?, Some(*artifact_id)))
        }
    };
    let tool = match request.operation_id {
        Some(operation) => crate::snapshot::requested_call(db, events, operation)?,
        None => None,
    };
    let sends = sends.map(|sends| ApprovalSends {
        tool: tool.map(|requested| requested.tool_name),
        ..sends
    });
    let pending = request.status == oath_core::capability::ApprovalStatus::Pending;
    let change = change(db, artifacts, state_dir, &request)?;
    Ok(oath_protocol::command::ApprovalInspectResult {
        pending,
        approval: shown,
        sends,
        change,
    })
}

/// What the call `request` stalls would change of a file, as it was recorded with the question, its
/// difference read from `artifacts`.
fn change(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    state_dir: Option<&std::path::Path>,
    request: &oath_core::capability::ApprovalRequest,
) -> DaemonResult<Option<ApprovalChange>> {
    let Some(asked) = request.change.as_deref() else {
        return Ok(None);
    };
    let diff = match asked.diff_artifact_id {
        Some(id) => sends(&artifacts.get(id)?, None),
        None => sends(b"", None),
    };
    // A child's folder is a copy of its own, which its person's is changed from later or never.
    let reader = db.reader()?;
    let agent = oath_store::repository::agent::get_agent(&reader, request.requesting_agent_id)?;
    let workspace = match agent.and_then(|agent| agent.workspace_id) {
        Some(id) => oath_store::repository::workspace::get(&reader, id)?,
        None => None,
    };
    let copy = (workspace.filter(|workspace| !workspace.is_root())).map(|workspace| {
        state_dir.map_or_else(
            || workspace.id.to_string(),
            |state| {
                let at = oath_execution::isolation::workspace_directory(state, &workspace);
                at.to_string_lossy().into_owned()
            },
        )
    });
    Ok(Some(ApprovalChange {
        path: asked.path.clone(),
        named: asked.named.clone(),
        copy,
        moved_to: asked.moved_to.clone(),
        creates: asked.creates,
        deletes: asked.deletes,
        secret: asked.secret,
        unkept: asked.unkept,
        refused: asked.refused.clone(),
        diff: diff.text,
        omitted: diff.omitted,
    }))
}

/// `bytes`, a call's arguments, as an answer carries them: the first
/// [`ApprovalSends::MAX_BYTES`] as text, cut on a character's boundary, and
/// how many bytes past that are left out.
fn sends(bytes: &[u8], artifact_id: Option<oath_core::ids::ArtifactId>) -> ApprovalSends {
    let mut end = bytes.len().min(ApprovalSends::MAX_BYTES);
    if end < bytes.len() {
        while end > 0 && bytes[end] & 0xC0 == 0x80 {
            end -= 1;
        }
    }
    ApprovalSends {
        text: String::from_utf8_lossy(&bytes[..end]).into_owned(),
        size: bytes.len() as u64,
        omitted: (bytes.len() - end) as u64,
        artifact_id,
        tool: None,
    }
}

/// `agent.inspect`: one of the person's session's agents, its task, budget,
/// spend and result. Never its working memory.
fn agent(
    db: &Database,
    events: &dyn EventStore,
    by: PrincipalId,
    params: &AgentInspectParams,
) -> DaemonResult<AgentInspectResult> {
    let session = oath_store::repository::session::get(&db.reader()?, params.session_id)?
        .ok_or(DaemonError::SessionNotFound(params.session_id))?;
    if session.principal_id != by {
        return Err(DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
            "the session is another principal's".to_owned(),
        )));
    }
    let Some(found) = inspect::agent(db, events, params.session_id, params.agent_id)? else {
        return Err(DaemonError::Store(oath_store::StoreError::NotFound {
            entity: "agent",
            id: params.agent_id.to_string(),
        }));
    };
    Ok(AgentInspectResult {
        agent: AgentSummary::from_domain(&found.instance),
        profile: found.profile,
        // With its taints: a person inspecting an agent sees that its task read
        // private data, and from where.
        task: crate::snapshot::task_summary(db, &found.task, &found.state)?,
        deliverable: found.task.deliverable.clone(),
        success_criteria: found.task.success_criteria.clone(),
        constraints: found.task.constraint_words(),
        files_offered: found.task.context_spec.files.clone(),
        // What its delegation handed it, so its reach is visible.
        skills_handed: found.task.context_spec.skills.clone(),
        tools_handed: found.task.context_spec.tools.clone(),
        structured_result: found.task.result_schema.is_some(),
        current: found.state.current.clone(),
        completed: found.state.completed.clone(),
        blocked: found.state.blocked.clone(),
        unresolved: found.state.unresolved.clone(),
        budget: found
            .budget
            .as_ref()
            .map(|budget| BudgetSummary::from_domain(&budget.limits)),
        spent: SpendSummary {
            model_calls: found.spent.model_calls,
            tool_calls: found.spent.tool_calls,
            input_tokens: found.spent.input_tokens,
            output_tokens: found.spent.output_tokens,
            cost_micros: found.spent.cost_micros,
        },
        result: found
            .result
            .as_ref()
            .and_then(AgentResultSummary::from_domain),
    })
}

fn context(
    db: &Database,
    events: &dyn EventStore,
    artifacts: &Arc<dyn ArtifactStore>,
    params: ContextInspectParams,
) -> DaemonResult<ContextInspectResult> {
    let choice = match (params.turn_id, params.manifest_id) {
        (None, None) => ManifestChoice::Latest,
        (Some(turn), None) => ManifestChoice::Turn(turn),
        (None, Some(manifest)) => ManifestChoice::Manifest(manifest),
        (Some(_), Some(_)) => {
            return Err(DaemonError::InvalidParams(
                "name a turn or a manifest, not both".to_owned(),
            ));
        }
    };
    let explained = inspect::explain_context(db, events, artifacts, params.session_id, choice)?;
    let manifest = &explained.manifest;
    let selected = manifest
        .selected_fragments
        .iter()
        .map(|fragment| {
            Ok(ContextFragmentView {
                source_ref: fragment.source_ref.clone(),
                kind: ContextFragmentKind::try_from(fragment.kind).map_err(unmapped)?,
                role: ContextRole::try_from(fragment.semantic_role).map_err(unmapped)?,
                standing: fragment.context_authority.into(),
                class: fragment.priority.map(Into::into),
                fidelity: ContextFidelity::try_from(fragment.fidelity).map_err(unmapped)?,
                token_cost: fragment.token_cost,
                reason: fragment.reason.clone(),
                // Its source's hash, a project instruction file's digest
                // among them.
                digest: match &fragment.freshness {
                    oath_core::context::Freshness::SourceHash { hash } => Some(hash.clone()),
                    _ => None,
                },
                recall: explained
                    .recalls
                    .get(&fragment.source_ref)
                    .map(|why| RecallExplanation {
                        path: why.path.into(),
                        channels: why.channels.iter().map(|c| (*c).into()).collect(),
                        rank: u32::try_from(why.rank).unwrap_or(u32::MAX),
                        of: u32::try_from(why.of).unwrap_or(u32::MAX),
                        total: why.score.total,
                        components: RecallComponents {
                            exact: why.score.components.exact,
                            lexical: why.score.components.lexical,
                            semantic: why.score.components.semantic,
                            scope_proximity: why.score.components.scope_proximity,
                            entity_overlap: why.score.components.entity_overlap,
                            task_applicability: why.score.components.task_applicability,
                            authority: why.score.components.authority,
                            confidence: why.score.components.confidence,
                            importance: why.score.components.importance,
                            recency: why.score.components.recency,
                        },
                        penalties: RecallPenalties {
                            contradiction: why.score.penalties.contradiction,
                            stale: why.score.penalties.stale,
                            shadow: why.score.penalties.shadow,
                            not_current: why.score.penalties.not_current,
                        },
                    }),
            })
        })
        .collect::<DaemonResult<Vec<_>>>()?;
    Ok(ContextInspectResult {
        manifest_id: manifest.id,
        turn_id: manifest.turn_id,
        created_at: manifest.created_at,
        budget: ContextBudget {
            context_limit: manifest.context_limit,
            input_budget: manifest.input_budget,
            output_reserve: manifest.output_reserve,
            spent: explained.spent,
            optional_budget: manifest.optional_budget,
        },
        selected,
        excluded: manifest
            .excluded_candidates
            .iter()
            .map(|candidate| ContextExclusionView {
                source_ref: candidate.source_ref.clone(),
                reason: candidate.reason.clone(),
            })
            .collect(),
        excluded_coverage: manifest.excluded_candidates_coverage.into(),
        checkpoint: explained
            .checkpoint
            .as_ref()
            .map(|c| ContextCheckpointView {
                checkpoint_id: c.id,
                sequence: c.sequence,
                covered_through_event_id: c.covered_through.event_id,
            }),
    })
}

fn memory(
    db: &Database,
    by: PrincipalId,
    params: &MemoryInspectParams,
) -> DaemonResult<MemoryInspectResult> {
    if let Some(memory_id) = params.memory_id {
        let detail = inspect::memory_detail(db, by, memory_id)?;
        let view = view(&detail.memory);
        return Ok(MemoryInspectResult {
            memories: vec![view.clone()],
            detail: Some(MemoryDetailView {
                memory: view,
                evidence: detail
                    .evidence
                    .iter()
                    .map(|edge| MemoryEvidenceView {
                        evidence: match edge.evidence {
                            EvidenceRef::Event(id) => id.to_string(),
                            EvidenceRef::Artifact(id) => id.to_string(),
                            EvidenceRef::Memory(id) => id.to_string(),
                        },
                        relation: edge.relation.into(),
                        authority: edge.authority.into(),
                        family: edge.independent_family_id.clone(),
                    })
                    .collect(),
                relations: detail
                    .relations
                    .iter()
                    .map(|relation| MemoryRelationView {
                        source_memory_id: relation.source_memory_id,
                        link: relation.relation.into(),
                        target_memory_id: relation.target_memory_id,
                    })
                    .collect(),
                curations: detail
                    .curations
                    .iter()
                    .map(|curation| MemoryCurationView {
                        curation_id: curation.id,
                        proposal_id: curation.proposal_id,
                        action: curation.action.into(),
                        curator: curation.curator.into(),
                        reason: curation.reason.clone(),
                        decided_at: curation.decided_at,
                    })
                    .collect(),
            }),
        });
    }
    let filter = MemoryFilter {
        scope: params.scope.map(Into::into),
        kind: params.kind.map(Into::into),
        veracity: params.veracity.map(Into::into),
        currency: params.currency.map(Into::into),
        pinned: params.pinned,
    };
    let limit = params
        .limit
        .map_or(inspect::MAX_LISTED, |limit| limit as usize);
    let memories = inspect::list_memories(db, by, filter, limit, params.after)?;
    Ok(MemoryInspectResult {
        memories: memories.iter().map(view).collect(),
        detail: None,
    })
}

fn view(memory: &Memory) -> MemoryView {
    let forgotten = memory.forgotten_at.is_some();
    MemoryView {
        memory_id: memory.id,
        kind: MemoryKind::from(memory.r#type),
        content: (!forgotten).then(|| memory.content.clone()),
        scope: memory
            .scope
            .bindings()
            .iter()
            .map(|binding| MemoryScopeBinding {
                kind: binding.kind().into(),
                id: match binding {
                    ScopeBinding::Global => None,
                    other => other.id(),
                },
            })
            .collect(),
        veracity: memory.veracity.into(),
        currency: memory.currency.into(),
        pinned: memory.retention_tier == RetentionTier::Pinned,
        authority: memory.authority.into(),
        confidence: memory.confidence.get(),
        importance: memory.importance.get(),
        created_at: memory.created_at,
        updated_at: memory.updated_at,
        last_accessed_at: memory.last_accessed_at,
        access_count: memory.access_count,
        forgotten,
    }
}

fn unmapped(error: UnmappedValue) -> DaemonError {
    DaemonError::InvalidParams(error.to_string())
}

/// `changeset.inspect`'s answer, from what the runtime read.
pub(crate) fn changeset_result(
    found: &oath_runtime::inspect::ChangesetInspection,
) -> oath_protocol::command::ChangesetInspectResult {
    use oath_protocol::dto::{CheckEvidence, CheckSummary, FileChangeSummary, VerdictSummary};
    let changeset = &found.changeset;
    oath_protocol::command::ChangesetInspectResult {
        changeset_id: changeset.id,
        status: changeset.status.into(),
        made_by: Some(found.maker.agent_id),
        program_task_id: found.maker.program_task_id,
        source_workspace_id: changeset.source_workspace_id,
        target_workspace_id: changeset.target_workspace_id,
        files: changeset
            .file_changes
            .iter()
            .zip(&found.sizes)
            .map(|(change, size)| FileChangeSummary {
                path: change.path.clone(),
                change: change.kind.into(),
                size: *size,
            })
            .collect(),
        excluded_paths: changeset.excluded_paths.clone(),
        diff_artifact_id: changeset.diff_artifact_id,
        verdicts: found
            .verdicts
            .iter()
            .map(|verdict| VerdictSummary {
                verifier_agent_id: verdict.verification.verifier_agent_id,
                program_task_id: verdict.verification.program_task_id,
                result_id: verdict.verification.result_id,
                verification: verdict.verification.verdict.into(),
                target_revision: verdict.verification.target_revision.clone(),
                checks: verdict
                    .checks
                    .iter()
                    .enumerate()
                    .map(|(index, check)| CheckSummary {
                        subject: check.subject.clone(),
                        check: check.outcome.into(),
                        detail: check.detail.clone(),
                        evidence: verdict
                            .verification
                            .evidence
                            .iter()
                            .find(|found| usize::try_from(found.check).ok() == Some(index))
                            .map(|found| CheckEvidence {
                                operation_id: found.operation_id,
                                exit_code: found.exit_code,
                            }),
                    })
                    .collect(),
            })
            .collect(),
        reviewed_revision: changeset.reviewed_revision.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What an answer carries of a call's arguments is whole up to its bound,
    // cut on a character's boundary past it, and the bytes left out are
    // counted, never silently dropped.
    #[test]
    fn a_calls_arguments_are_whole_to_the_bound_and_the_rest_counted() {
        let whole = sends(b"{\"argv\":[\"ls\"]}", None);
        assert_eq!(whole.text, "{\"argv\":[\"ls\"]}");
        assert_eq!(whole.omitted, 0);
        assert_eq!(whole.size, 15);

        let mut long = "é".repeat(ApprovalSends::MAX_BYTES / 2 + 10).into_bytes();
        long.insert(0, b'x');
        let cut = sends(&long, Some(oath_core::ids::ArtifactId::generate()));
        assert!(cut.text.len() <= ApprovalSends::MAX_BYTES);
        assert_eq!(cut.size, long.len() as u64);
        assert_eq!(cut.omitted, (long.len() - cut.text.len()) as u64);
        assert!(cut.omitted > 0);
        assert!(!cut.text.contains('\u{FFFD}'), "cut on a boundary");
    }

    // Each check `changeset.inspect` shows carries the run the host bound it
    // to, its operation and exit, and a check it bound to nothing carries none.
    #[test]
    fn a_change_sets_checks_say_what_the_host_found_of_each() {
        use oath_core::ids::{
            AgentId, AgentResultId, ArtifactId, ChangeSetId, ChangeSetVerificationId, OperationId,
            ProcessId, WorkspaceId,
        };
        use oath_core::workspace::{
            ChangeSetStatus, ChangeSetVerification, CheckOutcome, Verdict, VerificationCheck,
            VerificationEvidence, WorkspaceChangeSet,
        };
        let changeset_id = ChangeSetId::generate();
        let operation_id = OperationId::generate();
        let check = |subject: &str| VerificationCheck {
            subject: subject.to_owned(),
            outcome: CheckOutcome::Passed,
            detail: None,
        };
        let found = oath_runtime::inspect::ChangesetInspection {
            changeset: WorkspaceChangeSet {
                id: changeset_id,
                source_workspace_id: WorkspaceId::generate(),
                target_workspace_id: WorkspaceId::generate(),
                base_ref: "blake3:00".to_owned(),
                file_changes: Vec::new(),
                diff_artifact_id: ArtifactId::generate(),
                test_artifact_ids: Vec::new(),
                status: ChangeSetStatus::Reviewed,
                reviewed_revision: Some("blake3:00".to_owned()),
                excluded_paths: Vec::new(),
                created_at: oath_core::Timestamp::UNIX_EPOCH,
            },
            maker: oath_runtime::inspect::MadeBy {
                agent_id: AgentId::generate(),
                program_task_id: None,
            },
            sizes: Vec::new(),
            verdicts: vec![oath_runtime::inspect::VerdictInspection {
                verification: ChangeSetVerification {
                    id: ChangeSetVerificationId::generate(),
                    changeset_id,
                    verifier_agent_id: AgentId::generate(),
                    program_task_id: None,
                    result_id: AgentResultId::generate(),
                    verdict: Verdict::Pass,
                    target_revision: "blake3:00".to_owned(),
                    evidence: vec![VerificationEvidence {
                        check: 1,
                        operation_id,
                        process_id: ProcessId::generate(),
                        exit_code: 0,
                        stdout_artifact_id: None,
                        stderr_artifact_id: None,
                    }],
                    created_at: oath_core::Timestamp::UNIX_EPOCH,
                },
                checks: vec![check("README.md"), check("cargo test")],
            }],
        };
        let shown = changeset_result(&found);
        let checks = &shown.verdicts[0].checks;
        assert_eq!(checks[0].evidence, None, "bound to nothing");
        let ran = checks[1].evidence.expect("bound to its run");
        assert_eq!((ran.operation_id, ran.exit_code), (operation_id, 0));
    }
}
