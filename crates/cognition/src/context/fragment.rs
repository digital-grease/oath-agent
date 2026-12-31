//! What the compiler is given, and what it may choose from.
//!
//! The design lists the potential context sources. The compiler does not go and
//! fetch them: the agent loop gathers them and hands them over, which is what
//! `build_situation` is. Keeping the compiler a pure function of its inputs is
//! what makes a context assertion reproducible.

use oath_core::authority::EvidenceAuthority;
use oath_core::context::{
    Attachment, ContextAuthority, ContextPriority, Fidelity, FragmentKind, Freshness, SemanticRole,
};
use oath_core::ids::{AgentId, SessionId, TaskId, TurnId};
use oath_core::task::{Task, TaskState};

/// One rendering of a fragment at one fidelity.
///
/// The design keeps the options a fragment *has* separate from the one the
/// compiler *chose*, because the first is a property of the source and the
/// second is a decision made against a budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendering {
    /// How much of the fragment this is.
    pub fidelity: Fidelity,
    /// The text.
    pub text: String,
    /// What goes with the text that is not text, by identity: an image
    /// `artifact.view` shows the model, beside its result. Each is priced
    /// as the route's estimator prices one, and a rendering with one the route
    /// does not accept is never chosen.
    pub attachments: Vec<Attachment>,
}

impl Rendering {
    /// A rendering at `fidelity`.
    #[must_use]
    pub fn new(fidelity: Fidelity, text: impl Into<String>) -> Self {
        Self {
            fidelity,
            text: text.into(),
            attachments: Vec::new(),
        }
    }

    /// The same rendering, with `attachment` going with its text.
    #[must_use]
    pub fn with_attachment(mut self, attachment: Attachment) -> Self {
        self.attachments.push(attachment);
        self
    }
}

/// One candidate unit of context, with the text that would be rendered.
///
/// The compiler's input counterpart to [`oath_core::context::ContextFragment`],
/// which is the *record* of what it chose. They are separate types because the
/// record deliberately holds no rendered content: a manifest saying what was
/// chosen and why, not a second copy of the prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentSource {
    /// What the fragment is to the compiler.
    pub kind: FragmentKind,
    /// What standing it has when rendered.
    pub semantic_role: SemanticRole,
    /// Its standing relative to other fragments.
    pub context_authority: ContextAuthority,
    /// Where its content's support comes from, for fragments carrying a claim.
    pub evidence_authority: Option<EvidenceAuthority>,
    /// Which priority class protects it.
    pub priority: ContextPriority,
    /// Where it came from.
    pub source_ref: String,
    /// Whether it is still current.
    pub freshness: Freshness,
    /// The renderings available, cheapest first.
    ///
    /// Must be non-empty; a fragment with nothing to render is not a candidate.
    pub renderings: Vec<Rendering>,
    /// What the fragment says about why it offers what it offers, added to the
    /// reason it was kept: that its source is stale, for one.
    pub note: Option<String>,
    /// Whether it changes little within a session: policy and the task
    /// contract. The compiler to expose stable and dynamic fragments apart; the
    /// demand fingerprints the stable ones.
    pub stable: bool,
    /// On a tool's result in the turn that made the call, the call it
    /// answers: carried onto its message whatever rendering is chosen, and
    /// counted with every one, so the call and its result are kept or left out
    /// together.
    pub call: Option<oath_core::context::AnsweredCall>,
    /// On what the model wrote beside its calls in the turn compiled for, which
    /// of the turn's model calls wrote it: carried onto its message, as
    /// [`Self::call`] is.
    pub beside: Option<u32>,
    /// On what came to the turn compiled for once one of its model calls was answered, which of
    /// them: carried onto its message, as [`Self::call`] is.
    pub after: Option<u32>,
    /// Whether what it attaches asks nothing of the route: it goes where the route
    /// that was chosen takes it, and chooses none.
    pub asks_nothing: bool,
}

impl FragmentSource {
    /// A fragment with one full-fidelity rendering.
    #[must_use]
    pub fn full(
        kind: FragmentKind,
        semantic_role: SemanticRole,
        context_authority: ContextAuthority,
        priority: ContextPriority,
        source_ref: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            semantic_role,
            context_authority,
            evidence_authority: None,
            priority,
            source_ref: source_ref.into(),
            freshness: Freshness::Static,
            renderings: vec![Rendering::new(Fidelity::Full, text)],
            note: None,
            stable: false,
            call: None,
            beside: None,
            after: None,
            asks_nothing: false,
        }
    }

    /// The same fragment, what it attaches going only where the route chosen for
    /// the rest takes it: an image of an earlier turn's, which is no reason to
    /// leave the model its person is speaking to.
    #[must_use]
    pub const fn asking_nothing(mut self) -> Self {
        self.asks_nothing = true;
        self
    }

    /// The same fragment, written beside the calls of the turn's model call
    /// `response`.
    #[must_use]
    pub const fn beside(mut self, response: u32) -> Self {
        self.beside = Some(response);
        self
    }

    /// The same fragment, after the answer of the turn's model call `response` and what its
    /// calls returned.
    #[must_use]
    pub const fn after(mut self, response: u32) -> Self {
        self.after = Some(response);
        self
    }

    /// The same fragment, answering `call`: a tool's result in the turn
    /// that made it.
    #[must_use]
    pub fn answering(mut self, call: oath_core::context::AnsweredCall) -> Self {
        self.call = Some(call);
        self
    }

    /// Add a cheaper rendering the compiler may fall back to.
    #[must_use]
    pub fn with_rendering(mut self, fidelity: Fidelity, text: impl Into<String>) -> Self {
        self.renderings.push(Rendering::new(fidelity, text));
        self.renderings.sort_by_key(|r| r.fidelity);
        self
    }

    /// Add `rendering`, attachments and all, in its place by fidelity.
    #[must_use]
    pub fn with_full_rendering(mut self, rendering: Rendering) -> Self {
        self.renderings.push(rendering);
        self.renderings.sort_by_key(|r| r.fidelity);
        self
    }

    /// Whether any rendering of it carries something that is not text, an
    /// image among them: what a demand asks a route to accept.
    #[must_use]
    pub fn attaches(&self, modality: oath_core::inference::Modality) -> bool {
        !self.asks_nothing
            && self
                .renderings
                .iter()
                .any(|r| r.attachments.iter().any(|a| a.modality == modality))
    }

    /// Whether any rendering of it carries an attachment that may go only
    /// to a model this host reaches at a loopback or a private address: an
    /// image classed `SENSITIVE` or `SECRET_ADJACENT`, which asks a demand for
    /// a local route.
    #[must_use]
    pub fn attaches_what_stays_on_host(&self) -> bool {
        !self.asks_nothing
            && self
                .renderings
                .iter()
                .any(|r| r.attachments.iter().any(Attachment::stays_on_host))
    }

    /// Record where the fragment's claim gets its support.
    #[must_use]
    pub fn with_evidence(mut self, authority: EvidenceAuthority) -> Self {
        self.evidence_authority = Some(authority);
        self
    }

    /// Record what the fragment was derived from, so staleness is detectable.
    #[must_use]
    pub fn with_source_hash(mut self, hash: impl Into<String>) -> Self {
        self.freshness = Freshness::SourceHash { hash: hash.into() };
        self
    }

    /// Say why the fragment offers what it offers, in the reason it is kept
    /// with.
    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Mark the fragment as one that changes little within a session.
    #[must_use]
    pub const fn stable(mut self) -> Self {
        self.stable = true;
        self
    }

    /// What the fragment says about itself, if anything.
    #[must_use]
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    /// The renderings, most expensive first.
    pub(crate) fn by_descending_fidelity(&self) -> impl Iterator<Item = &Rendering> {
        self.renderings.iter().rev()
    }
}

/// Everything the loop knows when it plans a continuation.
///
/// The design lists the inputs, and is explicit that the contract and the
/// execution state are separate inputs that stay separate: demand planning
/// needs both, and neither is derivable from the other.
#[derive(Debug, Clone)]
pub struct Situation<'a> {
    /// The session.
    pub session_id: SessionId,
    /// The turn being planned; absent only for a host workload, which has
    /// no turn.
    pub turn_id: Option<TurnId>,
    /// The agent that will be invoked; absent, with the turn, only for a
    /// host workload.
    pub agent_id: Option<AgentId>,
    /// The responsibility contract, when there is a task.
    pub task: Option<&'a Task>,
    /// Execution progress against it.
    pub state: Option<&'a TaskState>,
    /// The candidate fragments, in the order the loop gathered them.
    pub fragments: Vec<FragmentSource>,
    /// The tools the invocation will need.
    pub tool_requirements: Vec<String>,
    /// Whether the invocation requires schema-constrained output.
    pub structured_output_required: bool,
    /// Tool definitions beyond the host's own, rendered as the provider is
    /// sent them: an agent's selected MCP tools, whose schemas a fixed
    /// overhead cannot cover. Their estimated cost is held back with the
    /// provider overhead.
    pub extra_tool_definitions: Vec<String>,
}

impl Situation<'_> {
    /// The task this situation is about, if any.
    #[must_use]
    pub fn task_id(&self) -> Option<TaskId> {
        self.task.map(|task| task.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderings_are_kept_cheapest_first() {
        let fragment = FragmentSource::full(
            FragmentKind::Code,
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            ContextPriority::WorkingSet,
            "src/lib.rs",
            "the whole file",
        )
        .with_rendering(Fidelity::Gist, "a file about adding");

        assert_eq!(fragment.renderings[0].fidelity, Fidelity::Gist);
        assert_eq!(fragment.renderings[1].fidelity, Fidelity::Full);

        let preferred: Vec<Fidelity> = fragment
            .by_descending_fidelity()
            .map(|r| r.fidelity)
            .collect();
        assert_eq!(
            preferred,
            vec![Fidelity::Full, Fidelity::Gist],
            "the compiler tries the best rendering first and degrades"
        );
    }

    #[test]
    fn a_source_hash_makes_staleness_detectable() {
        // A fragment derived from a file carries what it was derived from, so a
        // later reader can tell the file moved.
        let fragment = FragmentSource::full(
            FragmentKind::Code,
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            ContextPriority::WorkingSet,
            "src/lib.rs",
            "content",
        )
        .with_source_hash("blake3:abc");
        assert_eq!(
            fragment.freshness,
            Freshness::SourceHash {
                hash: "blake3:abc".into()
            }
        );
    }
}
