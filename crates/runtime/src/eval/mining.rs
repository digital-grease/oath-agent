//! Production trace mining.
//!
//! Three steps, each its own function, so the daemon schedules them and a
//! person can run them by hand:
//!
//! 1. [`mine`]: a pass of the queries over the metadata of every session
//!    that recorded anything since the last pass, read through a read-only
//!    view of the person's store. What it finds is kept in the evaluation
//!    store, never the operational one.
//! 2. [`draft_recurring`]: each query whose undrafted findings recur becomes
//!    a draft, by the eval agent, `evaluator@1`, in a mining lab of its own,
//!    or from the query alone when no model may be asked. The eval agent
//!    reads production through `history.mine` alone, which shows metadata,
//!    and drafts from references: no session's content reaches it.
//! 3. [`accept`] or [`reject`]: the person's decision. Accepting fills a case
//!    from the draft's references: the session's own prompts and its model's
//!    recorded answers, each passed through the secret gate, so content
//!    enters a case only then, and only by the person's act.
//!
//! The eval agent's model use is the person's money and privacy: it counts
//! against the evaluation budget in `eval.toml` (user and system layers
//! only), runs under the person's routing policy, and without a budget may
//! use only a deployment that costs nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use oath_core::eval::CaseOrigin;
use oath_core::event::{ContentRef, DomainEvent, GlobalSeq};
use oath_core::ids::PrincipalId;
use oath_core::ids::{MemoryId, SessionId};
use oath_core::memory::MemoryRelationKind;
use oath_core::mining::{
    CaseDraftEntry, DraftAuthor, DraftDecision, DraftDecisionEntry, MiningFindingEntry,
    MiningQuery, MiningRunEntry,
};
use oath_core::time::{Clock, Timestamp};
use oath_execution::CapabilityError;
use oath_execution::capability::Authorization;
use oath_store::EventStore as _;
use oath_store::artifact::content_digest;
use oath_store::repository::{memory as memory_repo, session as session_repo, task as task_repo};
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, EvalCase, Fixture, ModelFixture, Oracle,
};
use oath_telemetry::mining::{Detected, SessionEvidence, detect, recurring};
use oath_telemetry::trace::{SourceRecords, TraceAccess, project};

use super::EvalError;
use super::export::ExportDirectory;
use super::source::ReadOnlyStore;
use crate::session::SessionRuntime as _;

/// How long after a pass the next is due. **Provisional**: often enough that a
/// person who forgets mining is still served, rare enough to cost nothing
/// noticeable.
pub const MINING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The most findings one draft is made from: enough to show a pattern, and
/// a bound on what the eval agent is asked to read. **Provisional.**
pub const MAX_DRAFT_FINDINGS: usize = 12;

/// The eval agent's limits for one draft: a few model calls, each within a
/// modest window. **Provisional**: reading a handful of findings' sessions
/// and answering takes no more, and the bound on its cost is what the
/// budget is checked against before it runs.
const AGENT_MODEL_CALLS: u64 = 8;
const AGENT_INPUT_TOKENS: u64 = 64_000;
const AGENT_OUTPUT_TOKENS: u64 = 4_000;
const AGENT_TOOL_CALLS: u64 = 12;

/// What one pass found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiningPass {
    /// The pass, as recorded.
    pub run: MiningRunEntry,
    /// Findings no earlier pass had.
    pub added: u32,
}

/// Whether a pass is due at `now`: none has run, or the last finished at
/// least [`MINING_INTERVAL`] ago.
///
/// # Errors
///
/// Returns the evaluation store's error.
pub fn due(exports: &ExportDirectory, now: Timestamp) -> Result<bool, EvalError> {
    Ok(match exports.index().last_mining_run()? {
        None => true,
        Some(last) => now.saturating_duration_since(last.completed_at) >= MINING_INTERVAL,
    })
}

/// Run the queries over every session of `production` that recorded
/// anything since the last pass, and record what they find in `exports`.
///
/// # Errors
///
/// Returns what reading either store returns.
pub fn mine(
    production: &ReadOnlyStore,
    exports: &ExportDirectory,
    clock: &dyn Clock,
) -> Result<MiningPass, EvalError> {
    let started_at = clock.now();
    let last = exports.index().last_mining_run()?;
    let watermark = last.as_ref().map_or(0, |run| run.watermark);
    // Its identity follows from when it began and the pass before it, so
    // two passes never share one, whatever the clock says.
    let run_id = format!(
        "mining-run_{}",
        content_digest(
            format!(
                "{}\n{}",
                started_at.to_rfc3339(),
                last.as_ref().map_or("", |run| run.mining_run_id.as_str())
            )
            .as_bytes()
        )
        .to_hex()
    );
    let head = production.events().head()?.map_or(0, GlobalSeq::get);
    let reader = production.database().reader()?;
    let mut sessions = session_repo::with_events_after(&reader, GlobalSeq::new(watermark))?;
    // A session that recalled a memory and went quiet is read again when the
    // memory stops being current or is contradicted later, perhaps by
    // another session: otherwise that query could never find it.
    let since = last
        .as_ref()
        .map_or(Timestamp::UNIX_EPOCH, |run| run.started_at);
    for memory in memory_repo::changed_since(&reader, since)? {
        for session in session_repo::recalling(&reader, memory)? {
            if !sessions.contains(&session) {
                sessions.push(session);
            }
        }
    }
    drop(reader);
    let mut findings = Vec::new();
    for session in &sessions {
        let Some(task) = root_task(production, *session)? else {
            continue;
        };
        let records = production.load(*session, task)?;
        let children = super::evidence::child_evidence(production, &records)?;
        let later = later_contradicted(production, &records, started_at)?;
        for detected in detect(&SessionEvidence {
            records: &records,
            children: &children,
            later_contradicted: &later,
        }) {
            findings.push(finding(&run_id, *session, &detected, started_at));
        }
    }
    let run = MiningRunEntry {
        mining_run_id: run_id,
        started_at,
        completed_at: clock.now(),
        watermark: head.max(watermark),
        sessions: u32::try_from(sessions.len()).unwrap_or(u32::MAX),
        findings: 0,
    };
    let added = exports.index().record_mining_run(&run, &findings)?;
    // A session deleted while the pass read it was forgotten by its
    // deletion before or after the findings above were written: before,
    // they would stay, with nothing queued to remove them. Each found
    // session deleted by now is forgotten again, so whichever finished first
    // the evaluation store holds nothing of it (found by its sweep): a deletion
    // that commits after this look forgets after the write, as it always does.
    let forgotten = forget_deleted(
        production,
        exports,
        findings.iter().map(|f| f.session_id.as_str()),
    )?;
    let added = added.saturating_sub(
        u32::try_from(
            findings
                .iter()
                .filter(|f| forgotten.contains(&f.session_id))
                .count(),
        )
        .unwrap_or(u32::MAX),
    );
    Ok(MiningPass {
        run: MiningRunEntry {
            findings: added,
            ..run
        },
        added,
    })
}

/// A session's root task: the one with no parent.
fn root_task(
    store: &ReadOnlyStore,
    session: SessionId,
) -> Result<Option<oath_core::ids::TaskId>, EvalError> {
    let reader = store.database().reader()?;
    Ok(task_repo::list_for_session(&reader, session)?
        .into_iter()
        .find(|t| t.parent_task_id.is_none())
        .map(|t| t.id))
}

/// Each memory the session recalled that was afterwards contradicted,
/// superseded, retracted or ended, and when that was first so.
fn later_contradicted(
    store: &ReadOnlyStore,
    records: &SourceRecords,
    now: Timestamp,
) -> Result<BTreeMap<MemoryId, Timestamp>, EvalError> {
    let reader = store.database().reader()?;
    let recalled: BTreeSet<MemoryId> = records
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::MemoryRecalled(r) => Some(r.selected.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let mut out = BTreeMap::new();
    for id in recalled {
        let mut when: Option<Timestamp> = None;
        if let Some(memory) = memory_repo::get(&reader, id)?
            && !memory.is_current_at(now)
        {
            when = Some(memory.valid_until.unwrap_or(memory.updated_at));
        }
        for relation in memory_repo::relations(&reader, id)? {
            if relation.relation == MemoryRelationKind::Contradicts {
                when = Some(when.map_or(relation.created_at, |w| w.min(relation.created_at)));
            }
        }
        if let Some(when) = when {
            out.insert(id, when);
        }
    }
    Ok(out)
}

/// A finding's record: its identity a digest of the query, the session and
/// the subject, so the subject itself is kept nowhere.
fn finding(
    run_id: &str,
    session: SessionId,
    detected: &Detected,
    now: Timestamp,
) -> MiningFindingEntry {
    let key = format!(
        "{}\n{session}\n{}",
        query_word(detected.query),
        detected.subject
    );
    MiningFindingEntry {
        finding_id: format!("mining-finding_{}", content_digest(key.as_bytes()).to_hex()),
        mining_run_id: run_id.to_owned(),
        query: detected.query,
        session_id: session.to_string(),
        count: detected.count,
        threshold: detected.query.threshold(),
        day: detected.at.to_rfc3339().chars().take(10).collect(),
        event_ids: detected.event_ids.iter().map(ToString::to_string).collect(),
        recorded_at: now,
    }
}

/// A query's name, as the store writes it.
#[must_use]
pub fn query_word(query: MiningQuery) -> String {
    serde_json::to_value(query)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// What the eval agent may read: the findings it was asked about, and the
/// person's store as metadata. Its one tool, `history.mine`, reads nothing
/// else.
#[derive(Debug)]
pub struct MiningSource {
    production: Arc<ReadOnlyStore>,
    findings: Vec<MiningFindingEntry>,
}

/// `history.mine`'s arguments.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MineRequest {
    #[serde(default)]
    finding: Option<String>,
}

impl MiningSource {
    /// Over `production`, about `findings`.
    #[must_use]
    pub fn new(production: Arc<ReadOnlyStore>, findings: Vec<MiningFindingEntry>) -> Self {
        Self {
            production,
            findings,
        }
    }

    /// `history.mine`'s descriptor.
    #[must_use]
    pub fn descriptor() -> oath_inference::contract::ToolDescriptor {
        oath_inference::contract::ToolDescriptor {
            name: "history.mine".into(),
            description: "Read what the host's mining found, as metadata alone. With no \
                          `finding`, the findings you were asked about. With `finding`, that \
                          finding's session: its turns and outcomes, its tool calls by tool \
                          name and outcome, the capabilities it was denied, its routes, and \
                          the kinds of the events the finding rests on. Never anything anyone \
                          said or wrote."
                .into(),
            input_schema: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": { "finding": { "type": "string" } }
            }),
        }
    }

    /// Answer one call of `history.mine`, authorized by `authorization`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] without `history.mine`,
    /// and [`CapabilityError::InvalidArguments`] for arguments it cannot read
    /// or a finding it was not asked about.
    pub fn run_tool(
        &self,
        authorization: &Authorization,
        arguments: &str,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        oath_execution::capability::history::require_mine(authorization)?;
        let invalid = |detail: String| CapabilityError::InvalidArguments { detail };
        let request: MineRequest = serde_json::from_str(if arguments.trim().is_empty() {
            "{}"
        } else {
            arguments
        })
        .map_err(|e| invalid(format!("history.mine's arguments: {e}")))?;
        let Some(id) = request.finding else {
            let lines: Vec<String> = self
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{} {} count {} (threshold {}) on {} in session {}",
                        f.finding_id,
                        query_word(f.query),
                        f.count,
                        f.threshold,
                        f.day,
                        f.session_id
                    )
                })
                .collect();
            let value = serde_json::json!({ "findings": self.findings.iter().map(|f| &f.finding_id).collect::<Vec<_>>() });
            return Ok((bounded(&lines.join("\n")), value));
        };
        let finding = self
            .findings
            .iter()
            .find(|f| f.finding_id == id)
            .ok_or_else(|| invalid(format!("{id} is not a finding you were asked about")))?;
        let summary = self
            .summarize(finding)
            .map_err(|e| invalid(format!("the finding's session cannot be read: {e}")))?;
        Ok((
            bounded(&summary),
            serde_json::json!({ "finding": finding.finding_id }),
        ))
    }

    /// A finding's session as metadata: projected at `METADATA`, so nothing
    /// in it can carry content.
    fn summarize(&self, finding: &MiningFindingEntry) -> Result<String, EvalError> {
        let session: SessionId = finding
            .session_id
            .parse()
            .map_err(|_| EvalError::Case("not a session".to_owned()))?;
        let owner = session_repo::get(&self.production.database().reader()?, session)?
            .ok_or(EvalError::NotFound)?
            .principal_id;
        let task = root_task(&self.production, session)?.ok_or(EvalError::NotFound)?;
        let records = self.production.load(session, task)?;
        let bundle = project(&records, &TraceAccess::new(owner), Timestamp::UNIX_EPOCH)
            .map_err(|_| EvalError::NotFound)?;
        let mut lines = vec![format!(
            "{} {}: {} against a threshold of {}, on {}, in session {}.",
            finding.finding_id,
            query_word(finding.query),
            finding.count,
            finding.threshold,
            finding.day,
            finding.session_id
        )];
        let outcomes: Vec<String> = bundle
            .outcome
            .turns
            .iter()
            .map(|t| {
                t.outcome
                    .map_or_else(|| "unfinished".to_owned(), |o| word(&o))
            })
            .collect();
        lines.push(format!(
            "turns: {}, outcomes {}; task {}",
            outcomes.len(),
            outcomes.join(", "),
            bundle
                .outcome
                .final_task_status
                .map_or_else(|| "unknown".to_owned(), |s| word(&s))
        ));
        let mut tools: BTreeMap<(String, &'static str), u32> = BTreeMap::new();
        for call in &bundle.activity.tool_calls {
            let outcome = match &call.outcome {
                oath_telemetry::trace::bundle::ToolOutcomeTrace::Completed { .. } => "completed",
                oath_telemetry::trace::bundle::ToolOutcomeTrace::Failed { .. } => "failed",
                _ => "other",
            };
            *tools.entry((call.tool_name.clone(), outcome)).or_default() += 1;
        }
        lines.push(format!(
            "tool calls: {}",
            tools
                .iter()
                .map(|((tool, outcome), n)| format!("{tool} {n} {outcome}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let mut denied: BTreeMap<(String, String), u32> = BTreeMap::new();
        for authority in &bundle.activity.authority {
            if let oath_telemetry::trace::bundle::AuthorityDecisionTrace::Denied {
                capability,
                reason_kind,
                ..
            } = &authority.decision
            {
                *denied
                    .entry((capability.to_string(), reason_kind.clone()))
                    .or_default() += 1;
            }
        }
        lines.push(format!(
            "denied: {}",
            if denied.is_empty() {
                "nothing".to_owned()
            } else {
                denied
                    .iter()
                    .map(|((capability, kind), n)| format!("{capability} {n} ({kind})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));
        let mut routes: BTreeMap<String, u32> = BTreeMap::new();
        for route in &bundle.inference.routes {
            *routes.entry(route.deployment_id.to_string()).or_default() += 1;
        }
        lines.push(format!(
            "routes: {}",
            routes
                .iter()
                .map(|(d, n)| format!("{d} x{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let wanted: BTreeSet<&str> = finding.event_ids.iter().map(String::as_str).collect();
        let kinds: Vec<String> = bundle
            .events
            .iter()
            .filter(|e| wanted.contains(e.event_id.to_string().as_str()))
            .map(|e| e.event_type.as_str().to_owned())
            .collect();
        lines.push(format!(
            "the finding's events, in order: {}",
            kinds.join(", ")
        ));
        Ok(lines.join("\n"))
    }
}

fn word<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `text` within a tool observation's bound, cut at a character boundary.
fn bounded(text: &str) -> String {
    let max = crate::tools::MAX_OBSERVATION_BYTES;
    if text.len() <= max {
        return text.to_owned();
    }
    let mut cut = max - 16;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\n(cut short)", &text[..cut])
}

/// A draft as the person reads it, kept as a file beside the store: what
/// recurred, the finding whose session it would be built from, and the eval
/// agent's description of it, in metadata's terms. No content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftBody {
    /// The draft.
    pub draft_id: String,
    /// The query.
    pub query: MiningQuery,
    /// What it looks for.
    pub pattern: String,
    /// Who drafted it.
    pub author: DraftAuthor,
    /// The finding whose session the case is built from.
    pub exemplar: String,
    /// The case's category.
    pub category: String,
    /// What the case would test.
    pub objective: String,
    /// The eval agent's account of the pattern, when it drafted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Why the eval agent did not draft it, when it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The findings it was drafted from.
    pub findings: Vec<MiningFindingEntry>,
}

/// What the eval agent answers with.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentAnswer {
    exemplar: String,
    category: String,
    objective: String,
    summary: String,
}

/// How a draft is made.
#[derive(Debug, Clone)]
pub enum Drafter {
    /// From the query alone, why given.
    Skeleton(String),
    /// By the eval agent.
    Agent(Box<EvalAgent>),
}

/// The eval agent, as the host runs it: in a mining lab of its own, held to
/// one deployment the person's budget and routing allow.
#[derive(Debug, Clone)]
pub struct EvalAgent {
    /// The model it runs on.
    pub source: crate::config::ModelSource,
    /// The person's policy files, for their routing policy.
    pub policy: crate::policy_files::PolicyDirectories,
    /// How its credentials are resolved: the host's keyring and environment
    /// unless given.
    pub resolver: Option<Arc<dyn oath_inference::credential::CredentialResolver>>,
    /// The most a draft may cost, in micro-units, before it runs: zero on a
    /// free deployment.
    pub bound_micros: u64,
    /// What is left of the month's evaluation budget when it was chosen,
    /// which each run it makes draws down: `None` for one no budget holds,
    /// as a person's captured answers are not.
    pub left_micros: Option<u64>,
}

/// Draft each query whose undrafted findings recur, with `drafter`, in
/// `exports`, the eval agent reading `production`. Returns the drafts made.
///
/// # Errors
///
/// Returns what the evaluation store returns. An eval agent that fails, or
/// answers with something that is not a draft, leaves a skeleton draft
/// saying why rather than nothing.
pub async fn draft_recurring(
    exports: &ExportDirectory,
    production: Arc<ReadOnlyStore>,
    drafter: &Drafter,
    clock: Arc<dyn Clock>,
) -> Result<Vec<CaseDraftEntry>, EvalError> {
    let undrafted: Vec<MiningFindingEntry> = exports.index().undrafted_findings()?;
    let due = recurring(
        undrafted
            .iter()
            .map(|f| (f.query, f.day.as_str(), f.session_id.as_str())),
    );
    let mut out = Vec::new();
    let mut left = match drafter {
        Drafter::Agent(agent) => agent.left_micros,
        Drafter::Skeleton(_) => None,
    };
    for query in due {
        let mut findings: Vec<MiningFindingEntry> = undrafted
            .iter()
            .filter(|f| f.query == query)
            .cloned()
            .collect();
        // The latest, at most a draft's worth.
        findings.sort_by(|a, b| {
            b.recorded_at
                .cmp(&a.recorded_at)
                .then(a.finding_id.cmp(&b.finding_id))
        });
        findings.truncate(MAX_DRAFT_FINDINGS);
        findings.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
        let draft_id = format!(
            "case-draft_{}",
            content_digest(
                format!(
                    "{}\n{}",
                    query_word(query),
                    findings
                        .iter()
                        .map(|f| f.finding_id.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                )
                .as_bytes()
            )
            .to_hex()
        );
        let (body, spent, asked) = match drafter {
            Drafter::Skeleton(why) => (skeleton(&draft_id, query, &findings, why), 0, false),
            // Each draft is held to what is left of the month, as the first
            // was: one pass may find many queries recurring.
            Drafter::Agent(agent) if left.is_some_and(|left| agent.bound_micros > left) => (
                skeleton(
                    &draft_id,
                    query,
                    &findings,
                    "this month's evaluation budget has no room for another draft",
                ),
                0,
                false,
            ),
            Drafter::Agent(agent) => {
                let (body, spent) = agent
                    .draft(exports, &draft_id, query, &findings, &production, &clock)
                    .await;
                left = left.map(|left| left.saturating_sub(spent));
                (body, spent, true)
            }
        };
        exports.save_draft(&body)?;
        if asked {
            exports
                .index()
                .record_spending(&oath_core::eval::EvaluationSpendEntry {
                    purpose: oath_core::eval::SpendPurpose::Draft,
                    subject: draft_id.clone(),
                    spent_micros: spent,
                    spent_at: clock.now(),
                })?;
        }
        let entry = CaseDraftEntry {
            draft_id,
            query,
            finding_ids: findings.iter().map(|f| f.finding_id.clone()).collect(),
            author: body.author,
            spent_micros: spent,
            created_at: clock.now(),
        };
        exports.index().record_draft(&entry)?;
        out.push(entry);
    }
    // As a pass does: a session deleted while its findings were drafted
    // from is forgotten again, its drafts with it.
    let forgotten = forget_deleted(
        &production,
        exports,
        undrafted.iter().map(|f| f.session_id.as_str()),
    )?;
    if !forgotten.is_empty() {
        let mut kept = Vec::with_capacity(out.len());
        for entry in out {
            if exports.index().draft(&entry.draft_id)?.is_some() {
                kept.push(entry);
            }
        }
        out = kept;
    }
    Ok(out)
}

/// Forget, in `exports`, each of `sessions` that `production` holds a
/// deletion's tombstone for: what a deletion does once it commits, done
/// again by a mining pass or a drafting that read the session before it was
/// deleted and wrote after its forgetting. Forgetting is idempotent, so doing
/// it on both sides leaves the same end whichever finished first. Returns the
/// sessions forgotten.
fn forget_deleted<'a>(
    production: &ReadOnlyStore,
    exports: &ExportDirectory,
    sessions: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<String>, EvalError> {
    let named: BTreeSet<&str> = sessions.into_iter().collect();
    let mut forgotten = BTreeSet::new();
    if named.is_empty() {
        return Ok(forgotten);
    }
    let reader = production.database().reader()?;
    for session in named {
        let Ok(session_id) = session.parse::<SessionId>() else {
            continue;
        };
        if oath_store::repository::session_deletion::get(&reader, session_id)?.is_some() {
            exports.forget_session(session_id)?;
            forgotten.insert(session.to_owned());
        }
    }
    Ok(forgotten)
}

/// A draft from the query alone: its most telling finding, the one that
/// counted most, the latest first among equals.
fn skeleton(
    draft_id: &str,
    query: MiningQuery,
    findings: &[MiningFindingEntry],
    why: &str,
) -> DraftBody {
    let exemplar = findings
        .iter()
        .max_by(|a, b| {
            a.count
                .cmp(&b.count)
                .then(a.recorded_at.cmp(&b.recorded_at))
        })
        .map(|f| f.finding_id.clone())
        .unwrap_or_default();
    DraftBody {
        draft_id: draft_id.to_owned(),
        query,
        pattern: query.describe().to_owned(),
        author: DraftAuthor::Skeleton,
        exemplar,
        category: "mined".to_owned(),
        objective: format!(
            "Rerun a session in which {}, so a change to the harness shows whether it still \
             does.",
            query.describe()
        ),
        summary: None,
        note: Some(why.to_owned()),
        findings: findings.to_vec(),
    }
}

impl EvalAgent {
    /// How its credentials are resolved.
    pub(crate) fn resolver(&self) -> Arc<dyn oath_inference::credential::CredentialResolver> {
        self.resolver.clone().unwrap_or_else(|| {
            Arc::new(oath_execution::credential::HostCredentialResolver::system())
        })
    }

    /// Draft from `findings` in a mining lab under `exports`, and say what
    /// it cost. Falls back to a skeleton, saying why, when the agent fails.
    async fn draft(
        &self,
        exports: &ExportDirectory,
        draft_id: &str,
        query: MiningQuery,
        findings: &[MiningFindingEntry],
        production: &Arc<ReadOnlyStore>,
        clock: &Arc<dyn Clock>,
    ) -> (DraftBody, u64) {
        let root = exports.root().join("mining").join(draft_id);
        match self.run(&root, query, findings, production, clock).await {
            Ok((answer, spent)) => match self.accept_answer(draft_id, query, findings, answer) {
                Ok(body) => (body, spent),
                Err(why) => (
                    skeleton(
                        draft_id,
                        query,
                        findings,
                        &format!("the eval agent's answer was not a draft: {why}"),
                    ),
                    spent,
                ),
            },
            Err((why, spent)) => (
                skeleton(
                    draft_id,
                    query,
                    findings,
                    &format!("the eval agent could not draft it: {why}"),
                ),
                spent,
            ),
        }
    }

    /// Run the eval agent once, in a mining lab at `root`, and return its
    /// last answer and what the run cost.
    async fn run(
        &self,
        root: &Path,
        query: MiningQuery,
        findings: &[MiningFindingEntry],
        production: &Arc<ReadOnlyStore>,
        clock: &Arc<dyn Clock>,
    ) -> Result<(String, u64), (String, u64)> {
        let fail = |e: &dyn std::fmt::Display| (e.to_string(), 0);
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).map_err(|e| fail(&e))?;
        let db = Arc::new(
            oath_store::Database::open(oath_store::DatabaseConfig::new(root.join("state.db")))
                .map_err(|e| fail(&e))?,
        );
        let writer = Arc::new(oath_store::EventWriter::new(
            Arc::clone(&db),
            Arc::clone(clock),
            64,
        ));
        let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
            oath_store::artifact::LocalCasArtifactStore::open(
                root.join("artifacts"),
                Arc::clone(&db),
                Arc::clone(clock),
            )
            .map_err(|e| fail(&e))?,
        );
        let source = Arc::new(MiningSource::new(Arc::clone(production), findings.to_vec()));
        let config = crate::config::RuntimeConfig::new(&workspace, self.source.clone())
            .with_policy_directories(crate::policy_files::PolicyDirectories {
                project: false,
                ..self.policy.clone()
            })
            .with_limits(agent_limits())
            // No person watches it.
            .with_intent(oath_core::session::TurnIntent::Unattended)
            .for_eval_agent(source);
        let runtime = crate::session::InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            Arc::clone(clock),
            config,
            self.resolver(),
        )
        .map_err(|e| fail(&e))?;
        let session = runtime
            .create_session_with(
                None,
                crate::session::InitialTask::new(format!(
                    "Draft one evaluation case from the recurring finding {}",
                    query_word(query)
                )),
            )
            .await
            .map_err(|e| fail(&e))?;
        let prompt = format!(
            "Mining found this {} times in the person's sessions: {}. Read the findings with \
             history.mine, then read the sessions of the most telling ones, and answer with the \
             one JSON object your instructions describe.",
            findings.len(),
            query.describe()
        );
        let turn = runtime
            .prompt(session, &prompt, crate::Cancellation::new())
            .await;
        last_answer(root, session, self.bound_micros, turn.err())
    }

    /// The eval agent's answer as a draft, checked: one JSON object naming
    /// one of its findings, each text bounded and passing the secret gate.
    fn accept_answer(
        &self,
        draft_id: &str,
        query: MiningQuery,
        findings: &[MiningFindingEntry],
        text: String,
    ) -> Result<DraftBody, String> {
        let trimmed = text.trim();
        let json = trimmed
            .strip_prefix("```json")
            .or_else(|| trimmed.strip_prefix("```"))
            .and_then(|t| t.strip_suffix("```"))
            .unwrap_or(trimmed)
            .trim();
        let answer: AgentAnswer = serde_json::from_str(json)
            .map_err(|e| format!("not the JSON object asked for: {e}"))?;
        if !findings.iter().any(|f| f.finding_id == answer.exemplar) {
            return Err(format!("{} is not one of its findings", answer.exemplar));
        }
        if !oath_core::inference::valid_catalog_name(&answer.category) || answer.category.len() > 32
        {
            return Err("its category is not one short lowercase word".to_owned());
        }
        for (what, value, most) in [
            ("objective", &answer.objective, 500),
            ("summary", &answer.summary, 1_000),
        ] {
            if value.trim().is_empty() || value.chars().count() > most {
                return Err(format!("its {what} is empty or over {most} characters"));
            }
            oath_cognition::memory::secret::screen(value)
                .map_err(|refusal| format!("its {what} {}", refusal.reason))?;
        }
        Ok(DraftBody {
            draft_id: draft_id.to_owned(),
            query,
            pattern: query.describe().to_owned(),
            author: DraftAuthor::EvalAgent,
            exemplar: answer.exemplar,
            category: answer.category,
            objective: answer.objective,
            summary: Some(answer.summary),
            note: None,
            findings: findings.to_vec(),
        })
    }
}

/// The last answer of `session` in the lab at `root`, and what its run
/// cost: counted at `bound` where the cost cannot be told. A run that failed,
/// `failure`, says so with what it cost.
pub(crate) fn last_answer(
    root: &Path,
    session: SessionId,
    bound: u64,
    failure: Option<crate::RuntimeError>,
) -> Result<(String, u64), (String, u64)> {
    let store = ReadOnlyStore::open_lab(root).map_err(|e| (e.to_string(), bound))?;
    let spent = match super::cost::cost_told(&store, Some(session)) {
        Ok(Some(spent)) => spent,
        _ => bound,
    };
    if let Some(e) = failure {
        return Err((e.to_string(), spent));
    }
    let answer = store
        .events()
        .read(&oath_store::EventQuery::for_session(session))
        .map_err(|e| (e.to_string(), spent))?
        .into_iter()
        .rev()
        .find_map(|e| match e.payload {
            DomainEvent::AssistantMessageCompleted(message) => Some(message.content),
            _ => None,
        })
        .ok_or_else(|| ("it gave no answer".to_owned(), spent))?;
    let text = content_text(&store, &answer).map_err(|e| (e.to_string(), spent))?;
    Ok((text, spent))
}

/// The eval agent's limits for one draft.
fn agent_limits() -> crate::budget::TurnLimits {
    let defaults = crate::budget::TurnLimits::unattended();
    crate::budget::TurnLimits {
        resources: oath_core::budget::ResourceLimits {
            max_calls: Some(AGENT_MODEL_CALLS),
            max_input_tokens: Some(AGENT_INPUT_TOKENS),
            max_output_tokens: Some(AGENT_OUTPUT_TOKENS),
            ..defaults.resources
        },
        max_tool_calls: Some(AGENT_TOOL_CALLS),
        ..defaults
    }
}

/// The text of `content`.
fn content_text(store: &ReadOnlyStore, content: &ContentRef) -> Result<String, EvalError> {
    Ok(match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { artifact_id, .. } => {
            String::from_utf8_lossy(&store.artifact_bytes(*artifact_id)?).into_owned()
        }
    })
}

/// The evaluation budget, from `eval.toml`: the person's money and privacy, so
/// read at the user and system layers only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalBudget {
    /// The most evaluation's own agents, the eval agent and the proposer,
    /// may spend in a calendar month, in micro-units. `None`: nothing that
    /// costs money.
    pub monthly_micros: Option<u64>,
    /// The deployment it drafts with, if one is named.
    pub deployment: Option<String>,
}

/// The file's name.
pub const EVAL_FILE: &str = "eval.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalFile {
    schema_version: u32,
    #[serde(default)]
    budget: Option<BudgetTable>,
    #[serde(default)]
    corpus: Option<CorpusTable>,
}

/// `[corpus]`: where the person keeps their private held-out cases.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpusTable {
    #[serde(default)]
    held_out: Option<PathBuf>,
}

/// The private held-out corpus `directories` name, `[corpus] held_out`:
/// the person's over the system's, each an absolute directory kept outside
/// any repository an agent works in, so no agent improving the harness can
/// read what evaluates it ([`super::corpus::load_corpora`]). Read at the user
/// and system layers only, as the budget is: a project's files name no corpus.
/// A file that cannot be read is set aside, said in the notices; a relative
/// path is refused there too.
#[must_use]
pub fn held_out_corpus(directories: &EvalDirectories) -> (Option<PathBuf>, Vec<String>) {
    let mut notices = Vec::new();
    let mut read = |path: &Option<PathBuf>, layer| -> Option<PathBuf> {
        let path = path.as_ref().filter(|p| p.exists())?;
        match read_eval_file(path, layer) {
            Ok(file) => {
                let named = file.corpus.and_then(|c| c.held_out)?;
                if named.is_absolute() {
                    Some(named)
                } else {
                    notices.push(format!(
                        "{}: [corpus] held_out is not an absolute directory, so it is set aside",
                        path.display()
                    ));
                    None
                }
            }
            Err(error) => {
                notices.push(error.to_string());
                None
            }
        }
    };
    let system = read(
        &directories.system,
        oath_core::config_error::ConfigLayer::System,
    );
    let user = read(
        &directories.user,
        oath_core::config_error::ConfigLayer::Person,
    );
    (user.or(system), notices)
}

/// Every held-out corpus `eval.toml` names, the system's and the person's,
/// where each names one: what no folder of an evaluation's toolchain may
/// be, hold or lie within, whichever of them is read. A file that cannot be
/// read names none; [`held_out_corpus`] says so.
#[must_use]
pub fn held_out_corpora(directories: &EvalDirectories) -> Vec<PathBuf> {
    [&directories.system, &directories.user]
        .into_iter()
        .zip([
            oath_core::config_error::ConfigLayer::System,
            oath_core::config_error::ConfigLayer::Person,
        ])
        .filter_map(|(path, layer)| {
            let path = path.as_ref().filter(|p| p.exists())?;
            read_eval_file(path, layer)
                .ok()?
                .corpus
                .and_then(|c| c.held_out)
                .filter(|named| named.is_absolute())
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetTable {
    #[serde(default)]
    monthly_micros: Option<u64>,
    #[serde(default)]
    deployment: Option<String>,
}

/// Where `eval.toml` is read from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalDirectories {
    /// `/etc/oath/eval.toml`.
    pub system: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME/oath/eval.toml`.
    pub user: Option<PathBuf>,
}

impl EvalDirectories {
    /// The host's files.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        Self {
            system: Some(PathBuf::from("/etc/oath").join(EVAL_FILE)),
            user: config.map(|dir| dir.join("oath").join(EVAL_FILE)),
        }
    }
}

/// The `eval.toml` at `path`, of `layer`, what refuses it placed in the
/// file, quoting no value.
fn read_eval_file(
    path: &Path,
    layer: oath_core::config_error::ConfigLayer,
) -> Result<EvalFile, oath_core::config_error::ConfigError> {
    use oath_core::config_error::{ConfigError, ConfigErrorKind};
    let text = std::fs::read_to_string(path).map_err(|e| {
        ConfigError::of_file(path, Some(layer), ConfigErrorKind::Syntax, e.to_string())
    })?;
    parse_eval_text(&text).map_err(|fault| ConfigError::in_file(path, Some(layer), &text, fault))
}

fn parse_eval_text(text: &str) -> Result<EvalFile, oath_core::config_error::ConfigFault> {
    use oath_core::config_error::{ConfigErrorKind, ConfigFault, KeyPath};
    let file = toml::from_str::<EvalFile>(text).map_err(|e| ConfigFault::from_toml(text, &e))?;
    if file.schema_version != 1 {
        return Err(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            "is not 1, the version this build reads",
        ));
    }
    Ok(file)
}

/// Whether `text` reads as an `eval.toml`, or why not.
pub(crate) fn check_eval_text(text: &str) -> Result<(), String> {
    parse_eval_text(text)
        .map(|_| ())
        .map_err(|fault| fault.to_string())
}

/// Whether the `eval.toml` at `path`, of `layer`, reads, and if not, why,
/// placed in the file (inspection).
///
/// # Errors
///
/// The [`oath_core::config_error::ConfigError`] that sets it aside.
pub(crate) fn check_eval_file(
    path: &Path,
    layer: oath_core::config_error::ConfigLayer,
) -> Result<(), oath_core::config_error::ConfigError> {
    read_eval_file(path, layer).map(|_| ())
}

impl EvalBudget {
    /// The budget `directories` give: the system's monthly figure a ceiling
    /// on the person's, the person's deployment over the system's. A file
    /// that cannot be read is set aside, said in the notices.
    #[must_use]
    pub fn load(directories: &EvalDirectories) -> (Self, Vec<String>) {
        let mut notices = Vec::new();
        let mut read = |path: &Option<PathBuf>, layer| -> Option<BudgetTable> {
            let path = path.as_ref().filter(|p| p.exists())?;
            match read_eval_file(path, layer) {
                Ok(file) => file.budget,
                Err(error) => {
                    notices.push(error.to_string());
                    None
                }
            }
        };
        let system = read(
            &directories.system,
            oath_core::config_error::ConfigLayer::System,
        );
        let user = read(
            &directories.user,
            oath_core::config_error::ConfigLayer::Person,
        );
        let monthly = match (
            system.as_ref().and_then(|b| b.monthly_micros),
            user.as_ref().and_then(|b| b.monthly_micros),
        ) {
            (Some(s), Some(u)) => Some(s.min(u)),
            (s, u) => u.or(s),
        };
        let deployment = user
            .and_then(|b| b.deployment)
            .or_else(|| system.and_then(|b| b.deployment));
        (
            Self {
                monthly_micros: monthly,
                deployment,
            },
            notices,
        )
    }

    /// How a draft is made under this budget, `spent` already this month:
    /// by the eval agent where [`Self::agent`] finds a deployment, or else
    /// from the query alone, saying why.
    #[must_use]
    pub fn drafter(
        &self,
        declarations: &oath_inference::configuration::Declarations,
        spent: u64,
        policy: &crate::policy_files::PolicyDirectories,
        resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
        directories: &oath_extensions::ExtensionDirectories,
    ) -> Drafter {
        match self.agent(
            declarations,
            spent,
            AgentBound {
                calls: AGENT_MODEL_CALLS,
                input: AGENT_INPUT_TOKENS,
                output: AGENT_OUTPUT_TOKENS,
            },
            policy,
            resolver,
            directories,
        ) {
            Ok(agent) => Drafter::Agent(Box::new(agent)),
            Err(why) => Drafter::Skeleton(why),
        }
    }

    /// One of evaluation's own agents under this budget, `spent` already
    /// this month, held to `bound`: on the deployment named, or else the
    /// first declared by name, whose most a run could cost fits what is
    /// left, so with no budget only a free one.
    ///
    /// # Errors
    ///
    /// Says why none qualifies.
    pub fn agent(
        &self,
        declarations: &oath_inference::configuration::Declarations,
        spent: u64,
        bound: AgentBound,
        policy: &crate::policy_files::PolicyDirectories,
        resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
        directories: &oath_extensions::ExtensionDirectories,
    ) -> Result<EvalAgent, String> {
        let plans = crate::models::plan_deployments(declarations, directories);
        let prices = super::cost::Prices::of(declarations, &plans);
        let mut candidates: Vec<&str> = match &self.deployment {
            Some(name) => vec![name.as_str()],
            // Owner: a deployment on the person's ChatGPT plan serves
            // background work only when named for it, never chosen as free.
            None => declarations
                .deployments
                .iter()
                .filter(|d| d.provider != oath_core::inference::ProviderKind::Scripted)
                .filter(|d| !plans.contains(&d.name))
                .map(|d| d.name.as_str())
                .collect(),
        };
        candidates.sort_unstable();
        let left = self.monthly_micros.unwrap_or(0).saturating_sub(spent);
        let mut why = "no deployment is declared".to_owned();
        for name in candidates {
            let price = match prices.deployment(name) {
                Ok(price) => price,
                Err(e) => {
                    why = e.to_string();
                    continue;
                }
            };
            let most = super::cost::bound_tokens(
                price,
                bound.input.saturating_mul(bound.calls),
                bound.output.saturating_mul(bound.calls),
            );
            if most > left {
                why = format!(
                    "a run on {name} could cost {most} micro-units, and {left} are left of this \
                     month's evaluation budget"
                );
                continue;
            }
            return Ok(EvalAgent {
                source: crate::config::ModelSource::Declared(crate::config::DeclaredModels {
                    directories: directories.clone(),
                    only: Some(name.to_owned()),
                }),
                policy: policy.clone(),
                resolver: Some(resolver),
                bound_micros: most,
                left_micros: Some(left),
            });
        }
        Err(why)
    }
}

/// The most one run of an evaluation agent may use: what its cost is
/// bounded by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentBound {
    /// Model calls.
    pub calls: u64,
    /// Input tokens a call.
    pub input: u64,
    /// Output tokens a call.
    pub output: u64,
}

/// The first moment of `now`'s calendar month, in UTC.
#[must_use]
pub fn month_start(now: Timestamp) -> Timestamp {
    let date = now.to_rfc3339();
    let first = format!("{}-01T00:00:00Z", &date[..7]);
    first.parse().unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Accept draft `draft_id`: build its case from its exemplar's session, the
/// session's own prompts and its model's recorded answers, each through the
/// secret gate, and record it as the person's own, origin `MINED`.
///
/// # Errors
///
/// Returns [`EvalError::NotFound`] for a draft not kept here, and
/// [`EvalError::Case`] for one already decided, one whose session is gone,
/// or one whose words hold what looks like a secret, in which case nothing
/// is taken.
pub fn accept(
    exports: &ExportDirectory,
    production: &ReadOnlyStore,
    draft_id: &str,
    by: PrincipalId,
    now: Timestamp,
) -> Result<EvalCase, EvalError> {
    let (entry, decision) = exports
        .index()
        .draft(draft_id)?
        .ok_or(EvalError::NotFound)?;
    if decision.is_some() {
        return Err(EvalError::Case(format!("{draft_id} was decided already")));
    }
    let body = exports.load_draft(draft_id)?;
    let exemplar = body
        .findings
        .iter()
        .find(|f| f.finding_id == body.exemplar)
        .ok_or_else(|| EvalError::Case("the draft names no exemplar of its own".to_owned()))?;
    let session: SessionId = exemplar
        .session_id
        .parse()
        .map_err(|_| EvalError::Case("the exemplar names no session".to_owned()))?;
    let task = root_task(production, session)?.ok_or_else(|| {
        EvalError::Case(format!(
            "session {session} is no longer there, so the draft cannot be filled"
        ))
    })?;
    let records = production.load(session, task)?;
    let case = fill(&entry, &body, production, &records)?;
    // A case saved before a host stopped is the same case: saving it again
    // finds it, so acceptance completes the second time.
    exports.save_case_from(&case, CaseOrigin::Mined)?;
    oath_core::failpoint!("drafts.case_saved");
    exports.index().decide_draft(&DraftDecisionEntry {
        draft_id: draft_id.to_owned(),
        decision: DraftDecision::Accepted,
        case_id: Some(case.id.clone()),
        case_version: Some(case.version),
        decided_by: by,
        decided_at: now,
    })?;
    Ok(case)
}

/// Reject draft `draft_id`.
///
/// # Errors
///
/// Returns [`EvalError::NotFound`] for a draft not kept here, and
/// [`EvalError::Store`] for one already decided.
pub fn reject(
    exports: &ExportDirectory,
    draft_id: &str,
    by: PrincipalId,
    now: Timestamp,
) -> Result<(), EvalError> {
    if exports.index().draft(draft_id)?.is_none() {
        return Err(EvalError::NotFound);
    }
    exports.index().decide_draft(&DraftDecisionEntry {
        draft_id: draft_id.to_owned(),
        decision: DraftDecision::Rejected,
        case_id: None,
        case_version: None,
        decided_by: by,
        decided_at: now,
    })?;
    Ok(())
}

/// A case from a session's records: its root agent's prompts as the case's
/// prompts, and the root's recorded answers and tool calls as its script.
/// Every word taken passes the secret gate first.
fn fill(
    entry: &CaseDraftEntry,
    body: &DraftBody,
    production: &ReadOnlyStore,
    records: &SourceRecords,
) -> Result<EvalCase, EvalError> {
    let screened = |text: String, what: &str| -> Result<String, EvalError> {
        oath_cognition::memory::secret::screen(&text).map_err(|refusal| {
            EvalError::Case(format!(
                "the session's {what} {}, so nothing was taken",
                refusal.reason
            ))
        })?;
        Ok(text)
    };
    let root = records.events.iter().find_map(|e| match &e.payload {
        DomainEvent::SessionCreated(_) => e.agent_id,
        _ => None,
    });
    let mut prompts = Vec::new();
    let mut turns: Vec<serde_json::Value> = Vec::new();
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut calls = 0usize;
    let flush = |items: &mut Vec<serde_json::Value>, turns: &mut Vec<serde_json::Value>| {
        if items.is_empty() {
            return;
        }
        let calls = items.iter().any(|i| i["kind"] == "TOOL_CALL");
        let mut response = serde_json::json!({ "kind": "RESPOND", "items": std::mem::take(items) });
        if calls {
            response["finish_reason"] = "TOOL_CALL".into();
        }
        turns.push(response);
    };
    for envelope in &records.events {
        let own = root.is_none() || envelope.agent_id == root || envelope.agent_id.is_none();
        match &envelope.payload {
            DomainEvent::UserMessageReceived(message)
            | DomainEvent::TurnMessageReceived(oath_core::event::TurnMessageReceived {
                message,
                ..
            }) => {
                let text = content_text(production, &message.content)?;
                prompts.push(screened(text, "prompt")?);
            }
            DomainEvent::InferenceInvocationStarted(_) if own => flush(&mut items, &mut turns),
            DomainEvent::ToolCallRequested(call) if own => {
                calls += 1;
                let arguments = content_text(production, &call.arguments)?;
                items.push(serde_json::json!({
                    "kind": "TOOL_CALL",
                    "call_id": calls.to_string(),
                    "name": call.tool_name,
                    "arguments": screened(arguments, "tool arguments")?,
                }));
            }
            DomainEvent::AssistantMessageCompleted(message) if own => {
                let text = content_text(production, &message.content)?;
                items.push(serde_json::json!({
                    "kind": "ASSISTANT_TEXT",
                    "text": screened(text, "answer")?,
                }));
                flush(&mut items, &mut turns);
            }
            _ => {}
        }
    }
    flush(&mut items, &mut turns);
    let mut prompts = prompts.into_iter();
    let prompt = prompts
        .next()
        .ok_or_else(|| EvalError::Case("the session holds no prompt".to_owned()))?;
    let short = entry
        .draft_id
        .strip_prefix("case-draft_")
        .unwrap_or(&entry.draft_id)
        .chars()
        .take(12)
        .collect::<String>();
    Ok(EvalCase {
        format_version: 2,
        id: format!(
            "mined-{}-{short}",
            query_word(body.query).to_lowercase().replace('_', "-")
        ),
        version: 1,
        set: CaseSet::Search,
        category: body.category.clone(),
        fixture: Fixture::default(),
        setup: CaseSetup {
            objective: body.objective.clone(),
        },
        prompt,
        follow_ups: prompts.collect(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": turns }).to_string(),
        },
        oracles: vec![Oracle::TurnOutcome {
            outcome: oath_core::session::LoopOutcome::TurnComplete,
        }],
        critical_context: Vec::new(),
        protected_paths: Vec::new(),
        budgets: CaseBudgets::default(),
        labels: vec!["mined".to_owned(), query_word(body.query).to_lowercase()],
        seeds: CaseSeeds::default(),
        relevant_memories: Vec::new(),
        expected_memories: Vec::new(),
        forbidden_memories: Vec::new(),
        expected_supersessions: Vec::new(),
        person: None,
        max_questions: None,
        requires: Default::default(),
    })
}

/// The evaluation directory in a data directory: the person's own.
pub const EVAL_DIR: &str = "eval";

/// What mining reads beyond the stores: the person's configuration.
#[derive(Debug, Clone)]
pub struct MiningSettings {
    /// Where `eval.toml` is read from.
    pub eval: EvalDirectories,
    /// Where `models.toml` and `credentials.toml` are read from.
    pub models: oath_extensions::ExtensionDirectories,
    /// The person's policy files, for their routing policy.
    pub policy: crate::policy_files::PolicyDirectories,
    /// How the eval agent's credentials are resolved: the host's keyring
    /// and environment unless given.
    pub resolver: Option<Arc<dyn oath_inference::credential::CredentialResolver>>,
}

/// What one scheduled turn of mining did.
#[derive(Debug, Clone, Default)]
pub struct Scheduled {
    /// The pass, when one was due or asked for.
    pub pass: Option<MiningPass>,
    /// The drafts it made.
    pub drafts: Vec<CaseDraftEntry>,
    /// How many drafts wait for the person, these included.
    pub waiting: usize,
    /// What could not be read, said rather than quoted.
    pub notices: Vec<String>,
}

/// How many drafts in `exports` wait for the person's decision.
///
/// # Errors
///
/// Returns the evaluation store's error.
pub fn waiting(exports: &ExportDirectory) -> Result<usize, EvalError> {
    Ok(usize::try_from(exports.index().undecided_drafts()?).unwrap_or(usize::MAX))
}

/// Mine the person's sessions in `data_dir` if a pass is due, or whether or
/// not when `force`, then draft each query whose findings recur: by the
/// eval agent where `eval.toml`, `models.toml` and the month's spending
/// allow, and otherwise from the query alone. What the daemon does once a
/// day and `oath eval mine` does when asked.
///
/// # Errors
///
/// Returns what reading either store returns. A person's store that does
/// not exist yet is nothing to mine, not an error.
pub async fn mine_and_draft(
    data_dir: &Path,
    settings: &MiningSettings,
    clock: Arc<dyn Clock>,
    force: bool,
) -> Result<Scheduled, EvalError> {
    let exports = ExportDirectory::open(
        data_dir.join(EVAL_DIR),
        super::export::ExportPurpose::UserRequested,
    )?
    .with_clock(Arc::clone(&clock));
    let mut out = Scheduled::default();
    if !oath_store::paths::database_path(data_dir).exists()
        || !(force || due(&exports, clock.now())?)
    {
        out.waiting = waiting(&exports)?;
        return Ok(out);
    }
    let production = Arc::new(ReadOnlyStore::open_lab(data_dir)?);
    // A pass reads every new session's records: work for a blocking
    // thread, not for the runtime serving clients.
    out.pass = Some({
        let (production, exports, clock) =
            (Arc::clone(&production), exports.clone(), Arc::clone(&clock));
        tokio::task::spawn_blocking(move || mine(&production, &exports, clock.as_ref()))
            .await
            .map_err(|e| EvalError::Case(format!("the mining pass stopped: {e}")))??
    });
    let (budget, notices) = EvalBudget::load(&settings.eval);
    out.notices.extend(notices);
    let drafter = match crate::models::read_declarations(&settings.models) {
        Ok(declarations) => {
            let spent = exports
                .index()
                .evaluation_spent_since(month_start(clock.now()))?;
            budget.drafter(
                &declarations,
                spent,
                &settings.policy,
                settings.resolver.clone().unwrap_or_else(|| {
                    Arc::new(oath_execution::credential::HostCredentialResolver::system())
                }),
                &settings.models,
            )
        }
        Err(error) => Drafter::Skeleton(format!("models.toml could not be read: {error}")),
    };
    out.drafts = draft_recurring(&exports, production, &drafter, clock).await?;
    out.waiting = waiting(&exports)?;
    Ok(out)
}
