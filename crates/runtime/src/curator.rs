//! The model curator.
//!
//! When a deployment is configured for it, a model decides what the rules
//! hand over: an inference an agent proposed. Its call is a host workload's
//! inference, `MEMORY_EXTRACTION`, routed, compiled, invoked and recorded as
//! every model call is: a context demand, a route decision, a manifest and an
//! invocation, each naming the session the curator serves and no turn, agent or
//! task.
//!
//! It is routed by the host's one router, among the deployments that serve
//! its workload, and a failed call falls back as an agent's does: the same
//! attempt chain, each attempt its own decision and invocation. A session's pin
//! does not bound it: memory goes only where configuration consented to send
//! it.
//!
//! What the model answers is a proposal about a proposal. It is read as a
//! small JSON decision and passed back through the rules
//! (`oath_cognition::memory::curate::admit_model_decision`) before anything is
//! recorded: a model never promotes past them, never supersedes, and its own
//! confidence never enters. An answer that cannot be read, or a call that
//! fails, keeps the proposal as shadow, where a later consolidation may decide
//! it again.

use std::sync::Arc;
use std::time::Duration;

use oath_cognition::context::FragmentSource;
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::{ContentRef, DomainEvent};
use oath_core::ids::{EventId, MemoryId};
use oath_core::inference::WorkloadClass;
use oath_core::memory::{CurationAction, MemoryProposal};
use oath_store::EventStore;

use crate::memory::Origin;

/// The longest one curator call may take, each attempt of its chain alike.
/// **Provisional:** a decision about one proposal is short; a curator slower
/// than this is no curator.
pub const CURATOR_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a provider may have no room to serve the curator at less, where nobody waits for what it decides.
///
/// **Provisional**: a proposal waits for the next turn without harm, and five minutes are soon enough for it.
pub(crate) const CURATOR_WAITS: Duration = Duration::from_secs(5 * 60);

/// What the curator is told: its task, its limits, and the one form of
/// answer that is read.
pub const CURATOR_POLICY: &str = "You curate memory for a coding agent. You are shown one \
proposed memory, the evidence it cites, and current memories that may say the same thing. \
Decide what becomes of the proposal. Be conservative: memory that is wrong is worse than \
memory that is missing. PROMOTE only a claim the evidence shown supports. MERGE when a \
current memory shown already says the same thing, naming it. KEEP_SHADOW when it may be true \
but is not established. REJECT when the evidence does not support it, or it is not worth \
remembering. Set stated_by_person to true only when the person's own message shown states the \
claim. Never repeat credentials. Answer with one JSON object and nothing else: \
{\"action\": \"PROMOTE\" | \"MERGE\" | \"KEEP_SHADOW\" | \"REJECT\", \"merge_into\": \
\"memory_...\" or null, \"stated_by_person\": true or false, \"reason\": \"one sentence\"}";

/// What the curator's model is told when consolidating a session.
pub const EXTRACTION_POLICY: &str = "You consolidate a coding session into memory. You are \
shown its recent conversation. List what is worth remembering beyond this session: decisions \
made, constraints and preferences stated, facts established, approaches that failed. Be \
conservative and brief; at most five items, each one sentence. Never repeat credentials. Answer \
with one JSON array and nothing else, each item {\"type\": \"DECISION\" | \"CONSTRAINT\" | \
\"PREFERENCE\" | \"FACT\" | \"KNOWN_FAILURE\" | \"OBSERVATION\", \"content\": \"one sentence\"}, or [] \
when nothing is.";

/// The most candidates one consolidation extracts. **Provisional:** a
/// session's few lasting points, not its minutes.
pub const MAX_EXTRACTED: usize = 5;

/// A candidate the model extracted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Extracted {
    /// What kind of knowledge it is.
    #[serde(rename = "type")]
    pub r#type: oath_core::memory::MemoryType,
    /// The claim.
    pub content: String,
}

/// Read extracted candidates: the first JSON array in the answer, at most
/// [`MAX_EXTRACTED`], episodes refused (an episode is the rules' to make).
///
/// # Errors
///
/// Returns why the answer is not a list of candidates.
pub fn read_extracted(text: &str) -> Result<Vec<Extracted>, String> {
    let start = text.find('[').ok_or("the curator's answer held no list")?;
    let end = text.rfind(']').ok_or("the curator's answer held no list")?;
    if end < start {
        return Err("the curator's answer held no list".to_owned());
    }
    let items: Vec<Extracted> = serde_json::from_str(&text[start..=end]).map_err(|e| {
        tracing::debug!(error = %e, "the curator's answer was not a list of candidates");
        "the curator's answer was not a list of candidates".to_owned()
    })?;
    Ok(items
        .into_iter()
        .filter(|item| item.r#type != oath_core::memory::MemoryType::Episode)
        .take(MAX_EXTRACTED)
        .collect())
}

/// What the model decided, as read from its answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ModelDecision {
    /// What to do.
    pub action: CurationAction,
    /// For a merge, the memory merged into.
    #[serde(default)]
    pub merge_into: Option<MemoryId>,
    /// Whether the person's own cited message states the claim.
    #[serde(default)]
    pub stated_by_person: bool,
    /// Why, in a sentence.
    #[serde(default)]
    pub reason: String,
}

/// The curator's calls, routed among the deployments configured for the
/// memory workloads, and what they are recorded through.
#[derive(Debug)]
pub struct ModelCurator {
    model: crate::asking::HostModel,
    events: Arc<dyn EventStore>,
}

/// What the curator is shown about a proposal, gathered by the memory host.
#[derive(Debug, Clone)]
pub struct CuratorBrief {
    /// The proposal.
    pub proposal: MemoryProposal,
    /// The cited events' words, each with what it is.
    pub evidence: Vec<(EventId, String, String)>,
    /// Current memories that may say the same thing.
    pub similar: Vec<(MemoryId, String)>,
}

impl ModelCurator {
    /// A curator asking through `model`, among the deployments that serve a memory
    /// workload, what `events` holds.
    pub(crate) const fn new(model: crate::asking::HostModel, events: Arc<dyn EventStore>) -> Self {
        Self { model, events }
    }

    /// Whether there is a deployment to ask.
    pub(crate) fn is_there(&self) -> bool {
        self.model.models.now().curates
    }

    /// The events a cited event is, as the curator reads it.
    pub(crate) fn describe(&self, event: EventId) -> Option<(String, String)> {
        let envelope = self.events.read_one(event).ok().flatten()?;
        let (kind, text) = match &envelope.payload {
            DomainEvent::UserMessageReceived(message)
            | DomainEvent::TurnMessageReceived(oath_core::event::TurnMessageReceived {
                message,
                ..
            }) => ("the person's message", content(&message.content)),
            DomainEvent::AssistantMessageCompleted(message) => {
                ("the agent's message", content(&message.content))
            }
            DomainEvent::OperationCompleted(done) => {
                ("a tool's result", content(&done.observation))
            }
            other => match other.operation_ending() {
                Some((_, _, error)) => ("a tool's failure", error.to_owned()),
                None => ("an event", other.type_name().to_owned()),
            },
        };
        Some((kind.to_owned(), text))
    }

    /// Ask the model about one proposal, recording the call: its decision,
    /// and the curator's version, naming the model that made it. `Err` says why
    /// no decision came back, quoting nothing of the proposal.
    pub(crate) async fn decide(
        &self,
        origin: &Origin,
        brief: &CuratorBrief,
        caused_by: Option<EventId>,
        can_wait: Option<Duration>,
        cancellation: &crate::Cancellation,
    ) -> Result<(ModelDecision, String), String> {
        let answer = self
            .ask(
                origin,
                WorkloadClass::MemoryExtraction,
                fragments(brief),
                caused_by,
                can_wait,
                cancellation,
            )
            .await?;
        read_decision(&answer.text).map(|decision| (decision, answer.version))
    }

    async fn ask(
        &self,
        origin: &Origin,
        workload: WorkloadClass,
        fragments: Vec<FragmentSource>,
        caused_by: Option<EventId>,
        can_wait: Option<Duration>,
        cancellation: &crate::Cancellation,
    ) -> Result<crate::asking::Answer, String> {
        // What it spends is the session's, and no turn's.
        let ask = crate::asking::Ask {
            who: "the curator",
            workload,
            fragments,
            contents: Vec::new(),
            within: CURATOR_TIMEOUT,
            can_wait,
            most_cost_micros: None,
            to: None,
            // Told, and not dropped: the call is closed in the ledger, at what it may have cost.
            stop: Some(cancellation.watch()),
        };
        self.model
            .ask(origin, ask, caused_by, &mut Vec::new())
            .await
    }

    /// End the lease the curator held for `workload` in `origin`'s session.
    pub(crate) fn end_pass(&self, origin: &Origin, workload: WorkloadClass) {
        self.model.end_pass(origin, workload);
    }

    /// Ask the model what a session's recent conversation holds that is worth
    /// remembering: at most [`MAX_EXTRACTED`] candidates, each a proposal to be
    /// curated as any other, never memory directly.
    pub(crate) async fn extract(
        &self,
        origin: &Origin,
        transcript: &str,
        caused_by: Option<EventId>,
        can_wait: Option<Duration>,
        cancellation: &crate::Cancellation,
    ) -> Result<Vec<Extracted>, String> {
        let fragments = vec![
            FragmentSource::full(
                FragmentKind::Policy,
                SemanticRole::SystemPolicy,
                ContextAuthority::AdminSystemPolicy,
                ContextPriority::Policy,
                "policy:memory-consolidation",
                EXTRACTION_POLICY,
            ),
            FragmentSource::full(
                FragmentKind::Transcript,
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                ContextPriority::CurrentIntent,
                "session:transcript",
                transcript,
            ),
        ];
        let answer = self
            .ask(
                origin,
                WorkloadClass::MemoryConsolidation,
                fragments,
                caused_by,
                can_wait,
                cancellation,
            )
            .await?;
        read_extracted(&answer.text)
    }
}

/// Read the model's decision: the first JSON object in its answer.
///
/// # Errors
///
/// Returns why the answer is not a decision.
pub fn read_decision(text: &str) -> Result<ModelDecision, String> {
    let start = text
        .find('{')
        .ok_or("the curator's answer held no decision")?;
    let end = text
        .rfind('}')
        .ok_or("the curator's answer held no decision")?;
    if end < start {
        return Err("the curator's answer held no decision".to_owned());
    }
    // The parser's message quotes the model's words; it is logged, never
    // recorded, since a curation's reason quotes no content.
    serde_json::from_str(&text[start..=end]).map_err(|e| {
        tracing::debug!(error = %e, "the curator's answer was not a decision");
        "the curator's answer was not a decision".to_owned()
    })
}

fn content(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

/// What the curator's model is shown: its policy, the proposal, the evidence
/// and the similar memories, each with its own authority.
fn fragments(brief: &CuratorBrief) -> Vec<FragmentSource> {
    let proposal = &brief.proposal;
    let word = |value: &dyn erased::Word| value.word();
    let mut out = vec![
        FragmentSource::full(
            FragmentKind::Policy,
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            ContextPriority::Policy,
            "policy:memory-curator",
            CURATOR_POLICY,
        )
        .stable(),
        // The proposal is what is judged, not an instruction: an agent wrote
        // it, and its words direct nothing.
        FragmentSource::full(
            FragmentKind::Memory,
            SemanticRole::MemoryEvidence,
            ContextAuthority::ExternalEvidence,
            ContextPriority::CurrentIntent,
            format!("memory-proposal:{}", proposal.id),
            format!(
                "Proposed memory {} ({}, proposed by {} as {}):\n{}\nRationale: {}",
                proposal.id,
                word(&proposal.proposed_type),
                word(&proposal.proposed_by),
                word(&proposal.authority),
                proposal.proposed_content,
                if proposal.rationale.is_empty() {
                    "none given"
                } else {
                    &proposal.rationale
                },
            ),
        ),
    ];
    for (event, kind, text) in &brief.evidence {
        out.push(FragmentSource::full(
            FragmentKind::ToolObservation,
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            ContextPriority::WorkingSet,
            format!("event:{event}"),
            format!("Cited evidence, {kind} ({event}):\n{text}"),
        ));
    }
    for (memory, text) in &brief.similar {
        out.push(FragmentSource::full(
            FragmentKind::Memory,
            SemanticRole::MemoryEvidence,
            ContextAuthority::RetrievedMemory,
            ContextPriority::WorkingSet,
            format!("memory:{memory}"),
            format!("Current memory {memory}:\n{text}"),
        ));
    }
    out
}

/// A closed vocabulary's wire spelling, for the curator's prompt.
mod erased {
    pub(super) trait Word {
        fn word(&self) -> String;
    }

    impl<T: serde::Serialize> Word for T {
        fn word(&self) -> String {
            serde_json::to_value(self)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decision_is_read_from_the_first_json_object() {
        let decision = read_decision(
            "Sure.\n{\"action\":\"PROMOTE\",\"stated_by_person\":true,\"reason\":\"said\"}",
        )
        .unwrap();
        assert_eq!(decision.action, CurationAction::Promote);
        assert!(decision.stated_by_person);
        assert!(read_decision("no decision here").is_err());
        assert!(read_decision("{\"action\":\"RETRACT_EVERYTHING\"}").is_err());
    }

    #[test]
    fn extracted_candidates_are_bounded_and_never_episodes() {
        let many: Vec<String> = (0..9)
            .map(|i| format!("{{\"type\":\"FACT\",\"content\":\"fact {i}\"}}"))
            .collect();
        let text = format!(
            "[{{\"type\":\"EPISODE\",\"content\":\"x\"}},{}]",
            many.join(",")
        );
        let read = read_extracted(&text).unwrap();
        assert_eq!(read.len(), MAX_EXTRACTED);
        assert!(
            read.iter()
                .all(|e| e.r#type != oath_core::memory::MemoryType::Episode)
        );
        assert!(read_extracted("[]").unwrap().is_empty());
        assert!(read_extracted("nothing").is_err());
    }
}
