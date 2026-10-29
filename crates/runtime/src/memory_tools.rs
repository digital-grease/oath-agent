//! The memory tools.
//!
//! `memory.search`, `memory.get`, `memory.related` (one hop),
//! `memory.history`, `memory.as_of` and `memory.why` read memory under
//! `memory.read`; `memory.propose` proposes under `memory.propose`. Authority
//! is decided by the capability layer before a call runs
//! (`oath_execution::capability::memory`), and checked again here against the
//! proof it hands over, as every capability's work checks its authorization.
//!
//! Every tool reaches only memory eligible in the calling session's scope: a
//! memory outside it is not found, rather than refused, so its existence is not
//! disclosed. What an agent proposes is its inference, cited to what it saw,
//! and curated as any other proposal: without a model curator it is shadow.

use serde::{Deserialize, Serialize};

use oath_core::authority::EvidenceAuthority;
use oath_core::event::RecallPath;
use oath_core::ids::{EventId, MemoryId, OperationId};
use oath_core::memory::{
    Memory, MemoryRelationKind, MemoryScope, MemoryType, Proposer, ScopeBinding,
};
use oath_core::time::Timestamp;
use oath_execution::capability::memory::{require_propose, require_read};
use oath_execution::{Authorization, CapabilityError};
use oath_store::repository::memory as memory_repo;

use crate::memory::{Curated, MemoryHost, Origin, ProposalRequest, Proposed};
use crate::recall::{EXPLICIT_LIMIT, RecallRequest, Recalled};

/// The most of a memory's words a search result shows. **Provisional:** a
/// result is a pointer to `memory.get`, not the memory.
pub const SEARCH_PREVIEW_CHARS: usize = 300;
/// The most of a memory's words `memory.get` shows at gist fidelity.
pub const GIST_CHARS: usize = 200;
/// The most memories a supersession chain shows. **Provisional.**
pub const MAX_HISTORY: usize = 50;

/// A memory tool call, parsed.
#[derive(Debug, Clone, PartialEq)]
pub enum MemoryToolRequest {
    /// `memory.search`.
    Search(SearchRequest),
    /// `memory.get`.
    Get(GetRequest),
    /// `memory.related`.
    Related(MemoryRef),
    /// `memory.history`.
    History(MemoryRef),
    /// `memory.as_of`.
    AsOf(AsOfRequest),
    /// `memory.why`.
    Why(MemoryRef),
    /// `memory.propose`.
    Propose(ProposeRequest),
}

impl MemoryToolRequest {
    /// Parse `arguments` for the tool `name`, or `None` for a tool that is
    /// not a memory tool.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for arguments that do
    /// not parse.
    pub fn parse(name: &str, arguments: &str) -> Option<Result<Self, CapabilityError>> {
        fn json<T: serde::de::DeserializeOwned>(arguments: &str) -> Result<T, CapabilityError> {
            serde_json::from_str(arguments).map_err(|e| CapabilityError::InvalidArguments {
                detail: e.to_string(),
            })
        }
        Some(match name {
            "memory.search" => json(arguments).map(Self::Search),
            "memory.get" => json(arguments).map(Self::Get),
            "memory.related" => json(arguments).map(Self::Related),
            "memory.history" => json(arguments).map(Self::History),
            "memory.as_of" => json(arguments).map(Self::AsOf),
            "memory.why" => json(arguments).map(Self::Why),
            "memory.propose" => json(arguments).map(Self::Propose),
            _ => return None,
        })
    }

    /// Whether the call proposes rather than reads.
    #[must_use]
    pub const fn proposes(&self) -> bool {
        matches!(self, Self::Propose(_))
    }
}

/// `memory.search`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    /// What to look for.
    pub query: String,
    /// At most this many.
    pub limit: Option<usize>,
    /// Include what is no longer current, ranked lower and shown as history.
    #[serde(default)]
    pub include_history: bool,
}

/// How much of a memory `memory.get` shows (`memory.expand` is deferred to
/// this).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GetFidelity {
    /// Its header and the start of its words.
    Gist,
    /// Its header and all its words.
    #[default]
    Full,
}

/// `memory.get`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRequest {
    /// Which memory.
    pub memory_id: MemoryId,
    /// How much of it.
    #[serde(default)]
    pub fidelity: GetFidelity,
}

/// A memory named.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRef {
    /// Which memory.
    pub memory_id: MemoryId,
}

/// `memory.as_of`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsOfRequest {
    /// What to look for.
    pub query: String,
    /// The moment, RFC 3339.
    pub at: Timestamp,
}

/// Where an agent's proposal would apply: never broader than the person's
/// project, and narrower if the agent says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposedScope {
    /// The person's, in this project.
    #[default]
    Project,
    /// This task only.
    Task,
    /// This session only.
    Session,
}

/// `memory.propose`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposeRequest {
    /// The claim.
    pub content: String,
    /// What kind of knowledge it is.
    #[serde(rename = "type")]
    pub r#type: MemoryType,
    /// What it is about.
    #[serde(default)]
    pub entities: Vec<String>,
    /// Why it should be remembered.
    #[serde(default)]
    pub rationale: String,
    /// Where it would apply.
    #[serde(default)]
    pub scope: ProposedScope,
    /// Operations whose results it rests on, from this session.
    #[serde(default)]
    pub cites: Vec<OperationId>,
}

/// One line about a memory, for a result.
#[derive(Debug, Clone, Serialize)]
struct MemoryLine {
    memory_id: MemoryId,
    r#type: MemoryType,
    veracity: oath_core::memory::Veracity,
    currency: oath_core::memory::Currency,
    authority: EvidenceAuthority,
    confidence: f64,
    content: String,
}

impl MemoryLine {
    fn of(memory: &Memory, chars: usize) -> Self {
        Self {
            memory_id: memory.id,
            r#type: memory.r#type,
            veracity: memory.veracity,
            currency: memory.currency,
            authority: memory.authority,
            confidence: memory.confidence.get(),
            content: clip(&memory.content, chars),
        }
    }

    fn render(&self) -> String {
        format!(
            "{} · {} · {}/{} · {} · confidence {:.2}\n  {}",
            self.memory_id,
            word(&self.r#type),
            word(&self.veracity),
            word(&self.currency),
            word(&self.authority),
            self.confidence,
            self.content
        )
    }
}

impl MemoryHost {
    /// Run a memory tool for the agent `authorization` names. Returns the
    /// observation the model reads and a structured value.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] when the authorization does
    /// not cover the call, [`CapabilityError::NotFound`] for a memory not in
    /// the session's scope, and [`CapabilityError::InvalidArguments`] for a
    /// request that cannot be carried out.
    pub fn run_tool(
        &self,
        authorization: &Authorization,
        request: &MemoryToolRequest,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        if request.proposes() {
            require_propose(authorization)?;
        } else {
            require_read(authorization)?;
        }
        let context = authorization.context();
        let origin = Origin {
            principal_id: context.principal_id,
            project: Some(context.workspace_id),
            session_id: Some(context.session_id),
            task_id: Some(context.task_id),
            agent_id: Some(context.agent_id),
        };
        match request {
            MemoryToolRequest::Search(search) => self.tool_search(&origin, search),
            MemoryToolRequest::Get(get) => {
                let memory = self.visible(&origin, get.memory_id)?;
                let chars = match get.fidelity {
                    GetFidelity::Gist => GIST_CHARS,
                    GetFidelity::Full => usize::MAX,
                };
                let line = MemoryLine::of(&memory, chars);
                let rendered = Recalled::Memory {
                    score: zero_score(),
                    memory: Box::new(memory),
                }
                .fragment();
                // The full rendering is its header, then its words.
                let full = &rendered.renderings[1].text;
                let header = full.lines().next().unwrap_or_default();
                Ok((format!("{header}\n{}", line.content), value(&line)))
            }
            MemoryToolRequest::Related(MemoryRef { memory_id }) => {
                self.visible(&origin, *memory_id)?;
                let reader = self.db().reader()?;
                let mut lines = Vec::new();
                let mut out = Vec::new();
                for relation in memory_repo::relations(&reader, *memory_id)? {
                    let (direction, other) = if relation.source_memory_id == *memory_id {
                        ("→", relation.target_memory_id)
                    } else {
                        ("←", relation.source_memory_id)
                    };
                    // One hop, and only to what the session may see.
                    let Ok(other) = self.visible(&origin, other) else {
                        continue;
                    };
                    let line = MemoryLine::of(&other, SEARCH_PREVIEW_CHARS);
                    lines.push(format!(
                        "{direction} {} {}",
                        word(&relation.relation),
                        line.render()
                    ));
                    out.push(serde_json::json!({
                        "relation": relation.relation,
                        "direction": if direction == "→" { "OUTGOING" } else { "INCOMING" },
                        "memory": line,
                    }));
                }
                Ok((
                    or_none(lines, "no related memory in scope"),
                    serde_json::json!({ "related": out }),
                ))
            }
            MemoryToolRequest::History(MemoryRef { memory_id }) => {
                self.visible(&origin, *memory_id)?;
                let chain = self.chain(&origin, *memory_id)?;
                let lines: Vec<String> = chain
                    .iter()
                    .map(|m| {
                        format!(
                            "{} – {}: {}",
                            m.valid_from
                                .map_or_else(|| "?".to_owned(), |t| t.to_rfc3339()),
                            m.valid_until
                                .map_or_else(|| "now".to_owned(), |t| t.to_rfc3339()),
                            MemoryLine::of(m, SEARCH_PREVIEW_CHARS).render()
                        )
                    })
                    .collect();
                // Each version as its line shows it: when it held, and what.
                let versions: Vec<serde_json::Value> = chain
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "valid_from": m.valid_from,
                            "valid_until": m.valid_until,
                            "memory": MemoryLine::of(m, SEARCH_PREVIEW_CHARS),
                        })
                    })
                    .collect();
                Ok((
                    or_none(lines, "no history"),
                    serde_json::json!({ "versions": versions }),
                ))
            }
            MemoryToolRequest::AsOf(as_of) => self.tool_as_of(&origin, as_of),
            MemoryToolRequest::Why(MemoryRef { memory_id }) => self.tool_why(&origin, *memory_id),
            // Caused by the call's request, so a host that stops before the
            // call's outcome is recorded finds the proposal it made.
            MemoryToolRequest::Propose(propose) => self.tool_propose(
                &origin,
                propose,
                context.operation.map(|op| op.requested_by),
            ),
        }
    }

    fn tool_search(
        &self,
        origin: &Origin,
        search: &SearchRequest,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        if search.query.trim().is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "the query is empty".to_owned(),
            });
        }
        let limit = search.limit.unwrap_or(10).clamp(1, EXPLICIT_LIMIT);
        let found = self
            .recall(
                origin,
                &RecallRequest {
                    path: RecallPath::Explicit,
                    query: &search.query,
                    query_entities: &[],
                    limit,
                    token_budget: None,
                    include_history: search.include_history,
                    at: None,
                },
                &|text: &str| text.len() as u64 / 4,
                None,
            )
            .map_err(storage)?;
        let mut lines = Vec::new();
        let mut values = Vec::new();
        for item in &found {
            match item {
                Recalled::Memory { memory, score } => {
                    let line = MemoryLine::of(memory, SEARCH_PREVIEW_CHARS);
                    lines.push(format!("{:.2} {}", score.total, line.render()));
                    values.push(serde_json::json!({ "memory": line, "score": score.total }));
                }
                Recalled::Shadow { proposal, score } => {
                    lines.push(format!(
                        "{:.2} SHADOW/UNVERIFIED {} · {} · {}\n  {}",
                        score.total,
                        proposal.id,
                        word(&proposal.proposed_type),
                        word(&proposal.authority),
                        clip(&proposal.proposed_content, SEARCH_PREVIEW_CHARS)
                    ));
                    values.push(serde_json::json!({
                        "shadow_proposal_id": proposal.id,
                        "type": proposal.proposed_type,
                        "authority": proposal.authority,
                        "content": clip(&proposal.proposed_content, SEARCH_PREVIEW_CHARS),
                        "score": score.total,
                    }));
                }
            }
        }
        Ok((
            or_none(lines, "no memory matches"),
            serde_json::json!({ "results": values }),
        ))
    }

    fn tool_as_of(
        &self,
        origin: &Origin,
        as_of: &AsOfRequest,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        let found = self
            .recall(
                origin,
                &RecallRequest {
                    path: RecallPath::Explicit,
                    query: &as_of.query,
                    query_entities: &[],
                    limit: EXPLICIT_LIMIT,
                    token_budget: None,
                    include_history: true,
                    at: Some(as_of.at),
                },
                &|text: &str| text.len() as u64 / 4,
                None,
            )
            .map_err(storage)?;
        // What was current then: established by then, and not yet ended.
        let then: Vec<MemoryLine> = found
            .iter()
            .filter_map(|item| match item {
                Recalled::Memory { memory, .. }
                    if memory.forgotten_at.is_none()
                        && memory.valid_from.unwrap_or(memory.created_at) <= as_of.at
                        && memory.valid_until.is_none_or(|until| as_of.at < until) =>
                {
                    Some(MemoryLine::of(memory, SEARCH_PREVIEW_CHARS))
                }
                _ => None,
            })
            .collect();
        let lines = then.iter().map(MemoryLine::render).collect();
        Ok((
            or_none(lines, "nothing in scope was current then"),
            serde_json::json!({ "at": as_of.at, "memories": then }),
        ))
    }

    fn tool_why(
        &self,
        origin: &Origin,
        memory_id: MemoryId,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        let memory = self.visible(origin, memory_id)?;
        let reader = self.db().reader()?;
        let evidence = memory_repo::evidence(&reader, memory_id)?;
        let mut lines = vec![format!(
            "{} is {} by {}, established by {} ({}), confidence {:.2}",
            memory_id,
            word(&memory.veracity),
            word(&memory.authority),
            word(&memory.created_by),
            memory.curator_version.as_deref().unwrap_or("no curator"),
            memory.confidence.get()
        )];
        for edge in &evidence {
            lines.push(format!(
                "evidence: {} {} · {} · family {}",
                word(&edge.relation),
                serde_json::to_value(edge.evidence)
                    .ok()
                    .map(|v| format!(
                        "{} {}",
                        v["evidence_kind"].as_str().unwrap_or(""),
                        v["evidence_id"].as_str().unwrap_or("")
                    ))
                    .unwrap_or_default(),
                word(&edge.authority),
                edge.independent_family_id
            ));
        }
        let mut curations = Vec::new();
        for proposal in memory_repo::proposals_of(&reader, memory_id)? {
            for curation in memory_repo::curations(&reader, proposal)? {
                lines.push(format!(
                    "curation: {} by {} {}: {}",
                    word(&curation.action),
                    word(&curation.curator),
                    curation.curator_version,
                    curation.reason
                ));
                curations.push(serde_json::json!({
                    "action": curation.action,
                    "curator": curation.curator,
                    "curator_version": curation.curator_version,
                    "reason": curation.reason,
                }));
            }
        }
        // What the lines say, and no more.
        let evidence: Vec<serde_json::Value> = evidence
            .iter()
            .map(|edge| {
                serde_json::json!({
                    "relation": edge.relation,
                    "evidence": edge.evidence,
                    "authority": edge.authority,
                    "independent_family_id": edge.independent_family_id,
                })
            })
            .collect();
        Ok((
            lines.join("\n"),
            serde_json::json!({
                "memory_id": memory_id,
                "veracity": memory.veracity,
                "authority": memory.authority,
                "created_by": memory.created_by,
                "curator_version": memory.curator_version,
                "confidence": memory.confidence.get(),
                "evidence": evidence,
                "curations": curations,
            }),
        ))
    }

    fn tool_propose(
        &self,
        origin: &Origin,
        propose: &ProposeRequest,
        caused_by: Option<EventId>,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        let session = origin
            .session_id
            .ok_or_else(|| CapabilityError::InvalidArguments {
                detail: "a proposal is made in a session".to_owned(),
            })?;
        if propose.r#type == MemoryType::Episode {
            return Err(CapabilityError::InvalidArguments {
                detail: "an episode is consolidation's to make, not a proposal".to_owned(),
            });
        }
        // A bounded citation, from the model or from code, refused before
        // any of it is read, so a long list fails as a refusal naming the
        // bound rather than as a record too large to write.
        if propose.cites.len() > crate::memory::MAX_CITATIONS {
            return Err(CapabilityError::InvalidArguments {
                detail: format!(
                    "a proposal cites at most {} operations, and this one names {}; cite the \
                     ones the claim rests on",
                    crate::memory::MAX_CITATIONS,
                    propose.cites.len()
                ),
            });
        }
        let reader = self.db().reader()?;
        // A working-memory note is never evidence: an agent's own tentative
        // words cannot become the support for a memory.
        for cited in &propose.cites {
            let operation = oath_store::repository::operation::get(&reader, *cited)?;
            // Only an operation of this session is cited: one of another
            // session's, or none at all, is refused rather than dropped in
            // silence, naming nothing about it.
            let of_session = match operation.as_ref().and_then(|op| op.task_id) {
                Some(task) => oath_store::repository::task::get(&reader, task)?
                    .is_some_and(|task| task.session_id == session),
                None => false,
            };
            if !of_session {
                return Err(CapabilityError::InvalidArguments {
                    detail: format!("operation {cited} is not an operation of this session"),
                });
            }
            let note = operation.is_some_and(|operation| operation.kind == "memory.note");
            if note {
                return Err(CapabilityError::InvalidArguments {
                    detail: format!(
                        "operation {cited} wrote a working-memory note, which is never evidence"
                    ),
                });
            }
        }
        // What it rests on: the person's latest message, and the results of
        // the operations it names. Each edge keeps its own authority; the
        // proposal is the agent's inference whatever it cites.
        let mut sources: Vec<_> = memory_repo::latest_user_message(&reader, session)?
            .into_iter()
            .collect();
        sources.extend(memory_repo::operation_outcomes(
            &reader,
            session,
            &propose.cites,
        )?);
        drop(reader);
        let mut bindings = vec![ScopeBinding::User(origin.principal_id)];
        bindings.extend(origin.project.map(ScopeBinding::Project));
        match propose.scope {
            ProposedScope::Project => {}
            ProposedScope::Task => bindings.extend(origin.task_id.map(ScopeBinding::Task)),
            ProposedScope::Session => bindings.push(ScopeBinding::Session(session)),
        }
        let scope = MemoryScope::new(bindings).map_err(|e| CapabilityError::InvalidArguments {
            detail: e.to_string(),
        })?;
        // A child's proposal is a subagent's inference, a root's an agent's.
        let authority = match origin.agent_id {
            Some(agent) => {
                let child = oath_store::repository::agent::get_agent(&self.db().reader()?, agent)?
                    .is_some_and(|instance| instance.lineage.parent_agent_id.is_some());
                if child {
                    EvidenceAuthority::SubagentInference
                } else {
                    EvidenceAuthority::AgentInference
                }
            }
            None => EvidenceAuthority::AgentInference,
        };
        let proposed = self
            .propose(
                origin,
                ProposalRequest {
                    proposed_by: Proposer::Agent,
                    authority,
                    r#type: propose.r#type,
                    content: propose.content.clone(),
                    entities: propose.entities.clone(),
                    rationale: propose.rationale.clone(),
                    scope: Some(scope),
                    source_events: sources,
                    supersedes: None,
                    caused_by,
                },
            )
            .map_err(storage)?;
        let (said, outcome, memory) = match &proposed {
            Proposed::Refused { reason } => (format!("refused: {reason}"), "REFUSED", None),
            Proposed::Recorded {
                proposal_id,
                curated,
            } => match curated {
                Curated::Shadow | Curated::ForModel | Curated::Unchanged => (
                    format!(
                        "proposed as {proposal_id}; kept as an unverified shadow item until it is established"
                    ),
                    "SHADOW",
                    None,
                ),
                Curated::Merged(memory) => (
                    format!("already remembered as {memory}; added as evidence"),
                    "MERGED",
                    Some(*memory),
                ),
                Curated::Promoted(memory)
                | Curated::Superseded {
                    memory_id: memory, ..
                } => (
                    format!("remembered as {memory}"),
                    "REMEMBERED",
                    Some(*memory),
                ),
                Curated::Rejected { reason } => (format!("rejected: {reason}"), "REJECTED", None),
                Curated::AwaitingScope(_) => (
                    "waiting for the person to choose where it applies".to_owned(),
                    "AWAITING_SCOPE",
                    None,
                ),
            },
        };
        // The proposal the call made, which a shadow item is, and the memory
        // it became or joined, each named only where the line names it.
        let proposal = match &proposed {
            Proposed::Recorded {
                proposal_id,
                curated: Curated::Shadow | Curated::ForModel | Curated::Unchanged,
            } => Some(*proposal_id),
            _ => None,
        };
        let reason = match &proposed {
            Proposed::Refused { reason }
            | Proposed::Recorded {
                curated: Curated::Rejected { reason },
                ..
            } => Some(reason.clone()),
            Proposed::Recorded { .. } => None,
        };
        Ok((
            said,
            serde_json::json!({
                "outcome": outcome,
                "proposal_id": proposal,
                "memory_id": memory,
                "reason": reason,
            }),
        ))
    }

    /// A memory, if it is eligible in the origin's scope and not forgotten;
    /// not found otherwise, so nothing outside the scope is disclosed.
    fn visible(&self, origin: &Origin, memory_id: MemoryId) -> Result<Memory, CapabilityError> {
        let not_found = || CapabilityError::NotFound {
            detail: format!("memory {memory_id}"),
        };
        let memory = memory_repo::get(&self.db().reader()?, memory_id)?.ok_or_else(not_found)?;
        if memory.forgotten_at.is_some() || !memory.scope.eligible_in(&origin.situation()) {
            return Err(not_found());
        }
        Ok(memory)
    }

    /// A memory's supersession chain, oldest first, within the scope.
    fn chain(&self, origin: &Origin, memory_id: MemoryId) -> Result<Vec<Memory>, CapabilityError> {
        let reader = self.db().reader()?;
        let mut chain = vec![memory_id];
        // Back through what each superseded, then forward through what
        // superseded each.
        for forward in [false, true] {
            let mut at = memory_id;
            while chain.len() < MAX_HISTORY {
                let next = memory_repo::relations(&reader, at)?
                    .into_iter()
                    .find_map(|r| {
                        (r.relation == MemoryRelationKind::Supersedes)
                            .then_some(())
                            .and_then(|()| {
                                if forward && r.target_memory_id == at {
                                    Some(r.source_memory_id)
                                } else if !forward && r.source_memory_id == at {
                                    Some(r.target_memory_id)
                                } else {
                                    None
                                }
                            })
                    });
                match next {
                    Some(next) if !chain.contains(&next) => {
                        if forward {
                            chain.push(next);
                        } else {
                            chain.insert(0, next);
                        }
                        at = next;
                    }
                    _ => break,
                }
            }
        }
        drop(reader);
        Ok(chain
            .into_iter()
            .filter_map(|id| self.visible(origin, id).ok())
            .collect())
    }
}

fn storage(error: crate::error::RuntimeError) -> CapabilityError {
    match error {
        crate::error::RuntimeError::Store(error) => CapabilityError::Storage(error),
        other => CapabilityError::InvalidArguments {
            detail: other.to_string(),
        },
    }
}

fn zero_score() -> oath_cognition::memory::rank::Score {
    oath_cognition::memory::rank::Score {
        components: oath_cognition::memory::rank::Components::default(),
        penalties: oath_cognition::memory::rank::Penalties::default(),
        total: 0.0,
    }
}

fn value(item: &impl Serialize) -> serde_json::Value {
    serde_json::to_value(item).unwrap_or(serde_json::Value::Null)
}

fn or_none(lines: Vec<String>, none: &str) -> String {
    if lines.is_empty() {
        none.to_owned()
    } else {
        lines.join("\n")
    }
}

/// A closed vocabulary's wire spelling.
fn word<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn clip(text: &str, chars: usize) -> String {
    if text.chars().count() <= chars {
        return text.to_owned();
    }
    text.chars().take(chars).chain(['…']).collect()
}
