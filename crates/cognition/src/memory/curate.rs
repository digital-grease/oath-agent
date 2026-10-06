//! The rules curator.
//!
//! Deterministic rules always run. They refuse what has no evidence, holds
//! credential material, or claims a scope broader than its evidence; merge an
//! exact duplicate of a current memory; apply a person's explicit
//! supersession; promote what a person established and what the host observed
//! directly; and keep everything inferred as shadow, unless a model curator is
//! configured, in which case they hand it over. What a model curator then
//! decides is checked here again before it is applied, so a model can never
//! promote past these rules.
//!
//! Nothing here touches storage. A caller gathers the situation and the
//! current memories, asks for a verdict, and records it.

use oath_core::authority::EvidenceAuthority;
use oath_core::ids::MemoryId;
use oath_core::memory::{
    CurationAction, Memory, MemoryCreator, MemoryProposal, MemoryScope, MemoryType, ProposalStatus,
    Proposer, RetentionTier, ScopeBinding, ScopeKind, UnitInterval, Veracity, check_content,
};

use super::secret;

/// The rules' version, recorded on every curation they make.
pub const RULES_VERSION: &str = "rules/1";

/// What the rules see beside the proposal.
#[derive(Debug, Clone, Copy)]
pub struct RulesContext<'a> {
    /// The situation the proposal's evidence came from: the session's person,
    /// project, task and session. A proposal not from the person may not claim
    /// a scope broader than this.
    pub origin: &'a [ScopeBinding],
    /// Current memories eligible in `origin`, among which a duplicate is found.
    pub current: &'a [Memory],
    /// A memory the person explicitly replaces with this proposal (`correct`).
    pub supersedes: Option<&'a Memory>,
    /// Whether a model curator is configured for `MEMORY_EXTRACTION`.
    pub model_curator: bool,
}

/// What the rules decided.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// A decision to record.
    Decided(Decision),
    /// An inference a model curator decides; the rules found nothing to stop it.
    ForModel,
    /// A proposal waiting on the person's answer to its scope question.
    AwaitingScope,
    /// A shadow item the rules would keep as it is: nothing to record.
    Unchanged,
}

/// A curation to record.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// What is done.
    pub action: CurationAction,
    /// The status the proposal takes.
    pub status: ProposalStatus,
    /// Why, naming memories and evidence and never quoting content.
    pub reason: String,
    /// For `MERGE`, the memory merged into; for `SUPERSEDE`, the memory
    /// superseded.
    pub target: Option<MemoryId>,
    /// For `PROMOTE` and `SUPERSEDE`, the memory to create.
    pub promotion: Option<Promotion>,
}

/// The attributes a promoted memory is created with.
#[derive(Debug, Clone, PartialEq)]
pub struct Promotion {
    /// The establishing step's authority.
    pub authority: EvidenceAuthority,
    /// Whether its claim holds.
    pub veracity: Veracity,
    /// What established it.
    pub created_by: MemoryCreator,
    /// Where it applies.
    pub scope: MemoryScope,
    /// Expected usefulness.
    pub importance: UnitInterval,
    /// How long it is kept.
    pub retention_tier: RetentionTier,
    /// How strongly it competes for attention.
    pub retrieval_priority: UnitInterval,
}

/// The rules' verdict on `proposal`.
#[must_use]
pub fn rules(proposal: &MemoryProposal, ctx: RulesContext<'_>) -> Verdict {
    if let Some(reason) = refusal(proposal) {
        return reject(reason);
    }
    let Some(scope) = proposal.proposed_scope.as_ref() else {
        return Verdict::AwaitingScope;
    };
    let from_person = proposal.proposed_by == Proposer::Person;
    if !from_person && !within(scope, ctx.origin) {
        return reject("its scope is broader than the situation its evidence came from".into());
    }

    if let Some(old) = ctx.supersedes {
        if !from_person {
            return reject("only the person supersedes a memory by correcting it".into());
        }
        return Verdict::Decided(Decision {
            action: CurationAction::Supersede,
            // The proposal became the memory that supersedes the old one, so
            // it is accepted, naming what it became.
            status: ProposalStatus::Accepted,
            reason: format!("the person corrected {}", old.id),
            target: Some(old.id),
            promotion: Some(promotion(proposal, scope.clone())),
        });
    }

    if let Some(duplicate) = ctx
        .current
        .iter()
        .find(|m| is_duplicate(proposal, scope, m))
    {
        return Verdict::Decided(Decision {
            action: CurationAction::Merge,
            status: ProposalStatus::Merged,
            reason: format!("an exact duplicate of {}", duplicate.id),
            target: Some(duplicate.id),
            promotion: None,
        });
    }

    if from_person
        || (proposal.authority.is_observational() && proposal.proposed_by == Proposer::Rules)
    {
        return Verdict::Decided(Decision {
            action: CurationAction::Promote,
            status: ProposalStatus::Accepted,
            reason: if from_person {
                "the person established it".into()
            } else {
                "the host observed it directly".into()
            },
            target: None,
            promotion: Some(promotion(proposal, scope.clone())),
        });
    }

    if ctx.model_curator {
        return Verdict::ForModel;
    }
    if proposal.status == ProposalStatus::Shadow {
        return Verdict::Unchanged;
    }
    Verdict::Decided(Decision {
        action: CurationAction::KeepShadow,
        status: ProposalStatus::Shadow,
        reason: "an inference, and no model curator is configured".into(),
        target: None,
        promotion: None,
    })
}

/// Check a model curator's decision against the rules before it is applied.
///
/// A model may reject, keep as shadow, merge into a current duplicate, or
/// promote; it may not supersede, which is the person's alone, and what it
/// promotes keeps the proposal's inferential authority, `AGENT_INFERENCE` or
/// below, unless the proposal cites the person's own message, in which case it
/// is the person's claim and `USER_EXPLICIT`. Its own confidence never enters.
///
/// # Errors
///
/// Returns why the decision is refused; the caller then keeps the proposal
/// as shadow.
pub fn admit_model_decision(
    proposal: &MemoryProposal,
    ctx: RulesContext<'_>,
    action: CurationAction,
    merge_into: Option<MemoryId>,
    cites_persons_message: bool,
) -> Result<Decision, &'static str> {
    if let Verdict::Decided(rules_decision) = rules(
        proposal,
        RulesContext {
            model_curator: false,
            ..ctx
        },
    ) {
        // What the rules decide for themselves is not the model's to change.
        if rules_decision.action != CurationAction::KeepShadow {
            return Err("the rules decide this proposal themselves");
        }
    }
    let scope = proposal
        .proposed_scope
        .clone()
        .ok_or("the proposal has no scope yet")?;
    match action {
        CurationAction::Reject => Ok(Decision {
            action,
            status: ProposalStatus::Rejected,
            reason: "the model curator rejected it".into(),
            target: None,
            promotion: None,
        }),
        CurationAction::KeepShadow => Ok(Decision {
            action,
            status: ProposalStatus::Shadow,
            reason: "the model curator kept it as shadow".into(),
            target: None,
            promotion: None,
        }),
        CurationAction::Merge => {
            let target = merge_into.ok_or("a merge names the memory merged into")?;
            if !ctx
                .current
                .iter()
                .any(|m| m.id == target && m.r#type == proposal.proposed_type)
            {
                return Err("a merge is into a current memory of the same type in scope");
            }
            Ok(Decision {
                action,
                status: ProposalStatus::Merged,
                reason: format!("the model curator merged it into {target}"),
                target: Some(target),
                promotion: None,
            })
        }
        CurationAction::Promote => {
            let mut promoted = promotion(proposal, scope);
            if cites_persons_message {
                promoted.authority = EvidenceAuthority::UserExplicit;
            }
            promoted.created_by = MemoryCreator::ModelCurator;
            Ok(Decision {
                action,
                status: ProposalStatus::Accepted,
                reason: if cites_persons_message {
                    "the model curator found it stated in the person's own message".into()
                } else {
                    "the model curator promoted it as an inference".into()
                },
                target: None,
                promotion: Some(promoted),
            })
        }
        CurationAction::Supersede => Err("only the person supersedes a memory"),
    }
}

/// The scope an agent's proposal takes when it names none: the person's in
/// the project the evidence came from, or the person's alone where there is
/// no project. The narrowest scope a durable claim is useful in, and never
/// broader than its evidence.
#[must_use]
pub fn default_scope(origin: &[ScopeBinding]) -> Option<MemoryScope> {
    let keep: Vec<ScopeBinding> = origin
        .iter()
        .filter(|b| matches!(b.kind(), ScopeKind::User | ScopeKind::Project))
        .copied()
        .collect();
    if keep.is_empty() {
        return None;
    }
    MemoryScope::new(keep).ok()
}

/// Whether `scope` is no broader than `origin`: every binding it carries is
/// the origin's, never `GLOBAL`, and it keeps the origin's person and project.
#[must_use]
pub fn within(scope: &MemoryScope, origin: &[ScopeBinding]) -> bool {
    let carried_by_origin = scope.bindings().iter().all(|b| origin.contains(b));
    let keeps = |kind: ScopeKind| {
        origin
            .iter()
            .filter(|b| b.kind() == kind)
            .all(|b| scope.bindings().contains(b))
    };
    carried_by_origin && keeps(ScopeKind::User) && keeps(ScopeKind::Project)
}

fn refusal(proposal: &MemoryProposal) -> Option<String> {
    if proposal.source_events.is_empty() {
        return Some("it cites no evidence".into());
    }
    if proposal.forgotten_at.is_some() {
        return Some("it was forgotten".into());
    }
    if let Err(e) = check_content(&proposal.proposed_content) {
        return Some(format!("its content is unusable: {e}"));
    }
    if let Err(refusal) = secret::screen(&proposal.proposed_content) {
        return Some(format!("it holds {}", refusal.reason));
    }
    None
}

fn reject(reason: String) -> Verdict {
    Verdict::Decided(Decision {
        action: CurationAction::Reject,
        status: ProposalStatus::Rejected,
        reason,
        target: None,
        promotion: None,
    })
}

/// Whether `memory` already says what `proposal` says, of the same type and
/// in the same scope. Exact after normalizing case and whitespace; anything
/// looser is a judgment, and the model curator's to make.
fn is_duplicate(proposal: &MemoryProposal, scope: &MemoryScope, memory: &Memory) -> bool {
    memory.r#type == proposal.proposed_type
        && &memory.scope == scope
        && normalize(&memory.content) == normalize(&proposal.proposed_content)
}

/// How much of a claim's meaningful words the person's message must hold for
/// the claim to be found stated there. **Provisional:** most of them, so a
/// restatement in the model's words still counts and a claim the message
/// merely touches on does not.
pub const STATED_OVERLAP: f64 = 0.6;

/// Whether `claim` is stated in `message`, the person's own words: most of
/// the claim's meaningful words appear in the message. The check a model
/// curator's "the person said it" must pass before the claim is the person's: a
/// model cannot make a claim the person's by saying so.
#[must_use]
pub fn stated_in(message: &str, claim: &str) -> bool {
    let words = |text: &str| -> std::collections::BTreeSet<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 3)
            .map(str::to_lowercase)
            .filter(|w| !STOP_WORDS.contains(&w.as_str()))
            .collect()
    };
    let (said, claimed) = (words(message), words(claim));
    if claimed.len() < 2 {
        return false;
    }
    // A claim that turns the person's words around is not what they said:
    // the two must agree on negation.
    if negated(message) != negated(claim) {
        return false;
    }
    let found = claimed.iter().filter(|w| said.contains(*w)).count();
    found as f64 / claimed.len() as f64 >= STATED_OVERLAP
}

/// Whether a sentence negates: a negating word, or a contracted `n't`.
fn negated(text: &str) -> bool {
    const NEGATIONS: &[&str] = &[
        "not", "no", "never", "none", "nothing", "neither", "nor", "without", "cannot",
    ];
    let lower = text.to_lowercase();
    lower.contains("n't")
        || lower.contains("n\u{2019}t")
        || lower.split(|c: char| !c.is_alphanumeric()).any(|w| {
            NEGATIONS.contains(&w)
                || [
                    "dont", "doesnt", "isnt", "wont", "cant", "shouldnt", "mustnt",
                ]
                .contains(&w)
        })
}

/// Words too common to show that a message states a claim.
const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "are", "was", "were", "that", "this", "with", "from", "have", "has",
    "had", "will", "would", "should", "could", "can", "all", "any", "our", "your", "their", "its",
    "not", "but", "use", "using", "used", "from", "into", "onto", "out", "about", "what", "which",
    "who", "how", "when", "where", "why", "there", "here", "then", "than", "also", "just", "very",
    "they", "them", "you", "she", "his", "her", "him", "let", "lets",
];

/// Content compared for duplication: lower case, whitespace collapsed,
/// trailing punctuation dropped.
#[must_use]
pub fn normalize(content: &str) -> String {
    content
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', '!', ';'])
        .to_lowercase()
}

fn promotion(proposal: &MemoryProposal, scope: MemoryScope) -> Promotion {
    let from_person = proposal.proposed_by == Proposer::Person;
    let importance = importance(proposal.proposed_type, from_person);
    Promotion {
        authority: if from_person {
            EvidenceAuthority::UserExplicit
        } else {
            proposal.authority
        },
        // Only the person's own claim is verified on arrival; anything else
        // is verified by evidence later.
        veracity: if from_person {
            Veracity::Verified
        } else {
            Veracity::Unverified
        },
        created_by: match proposal.proposed_by {
            Proposer::Person => MemoryCreator::Person,
            Proposer::Rules => MemoryCreator::Rules,
            Proposer::Consolidation => MemoryCreator::Consolidation,
            Proposer::Agent => MemoryCreator::Rules,
        },
        scope,
        importance,
        retention_tier: retention(proposal.proposed_type, from_person),
        retrieval_priority: importance,
    }
}

/// Importance by type and source. **Provisional:** what constrains or decides
/// the work matters more than what was once observed, and what the person said
/// matters more than what was inferred.
#[must_use]
pub fn importance(kind: MemoryType, from_person: bool) -> UnitInterval {
    let base = match kind {
        MemoryType::Constraint => 0.8,
        MemoryType::Decision | MemoryType::Preference | MemoryType::KnownFailure => 0.7,
        MemoryType::Procedure => 0.6,
        MemoryType::Fact | MemoryType::Episode => 0.5,
        MemoryType::Observation | MemoryType::OpenQuestion => 0.4,
        MemoryType::Hypothesis => 0.3,
    };
    UnitInterval::clamped(if from_person { base + 0.1 } else { base })
}

/// Retention by type and source. **Provisional:** what the person said is
/// kept; an observation of a running system is for the work in hand.
#[must_use]
pub fn retention(kind: MemoryType, from_person: bool) -> RetentionTier {
    match (from_person, kind) {
        (true, _) => RetentionTier::Durable,
        (false, MemoryType::Observation) => RetentionTier::Working,
        (false, _) => RetentionTier::Normal,
    }
}

#[cfg(test)]
mod tests {
    use oath_core::ids::{PrincipalId, SessionId, TaskId, WorkspaceId};
    use oath_core::memory::{Currency, MemoryVisibility};
    use oath_core::testing::DeterministicWorld;
    use oath_core::time::Timestamp;

    use super::*;

    struct World {
        world: DeterministicWorld,
        person: PrincipalId,
        project: WorkspaceId,
        origin: Vec<ScopeBinding>,
    }

    fn world() -> World {
        let world = DeterministicWorld::new(7);
        let person = world.next_id();
        let project = world.next_id();
        let origin = vec![
            ScopeBinding::User(person),
            ScopeBinding::Project(project),
            ScopeBinding::Task(world.next_id::<TaskId>()),
            ScopeBinding::Session(world.next_id::<SessionId>()),
        ];
        World {
            world,
            person,
            project,
            origin,
        }
    }

    fn proposal(
        w: &World,
        by: Proposer,
        authority: EvidenceAuthority,
        content: &str,
    ) -> MemoryProposal {
        MemoryProposal {
            id: w.world.next_id(),
            proposed_by: by,
            source_events: vec![w.world.next_id()],
            proposed_type: MemoryType::Decision,
            proposed_content: content.into(),
            proposed_scope: default_scope(&w.origin),
            proposed_entities: Vec::new(),
            authority,
            rationale: String::new(),
            status: ProposalStatus::Proposed,
            memory_id: None,
            created_at: Timestamp::UNIX_EPOCH,
            decided_at: None,
            forgotten_at: None,
        }
    }

    fn memory(w: &World, content: &str, scope: MemoryScope) -> Memory {
        Memory {
            id: w.world.next_id(),
            r#type: MemoryType::Decision,
            subtype: None,
            content: content.into(),
            scope,
            importance: UnitInterval::ONE,
            confidence: UnitInterval::ONE,
            authority: EvidenceAuthority::UserExplicit,
            veracity: Veracity::Verified,
            currency: Currency::Active,
            retention_tier: RetentionTier::Durable,
            retrieval_priority: UnitInterval::ONE,
            visibility: MemoryVisibility::SharedCanonical,
            valid_from: None,
            valid_until: None,
            last_verified_at: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            last_accessed_at: None,
            access_count: 0,
            entities: Vec::new(),
            tags: Vec::new(),
            created_by: MemoryCreator::Person,
            curator_version: None,
            forgotten_at: None,
        }
    }

    fn ctx<'a>(w: &'a World, current: &'a [Memory], model_curator: bool) -> RulesContext<'a> {
        RulesContext {
            origin: &w.origin,
            current,
            supersedes: None,
            model_curator,
        }
    }

    fn decided(verdict: Verdict) -> Decision {
        match verdict {
            Verdict::Decided(d) => d,
            other => panic!("expected a decision, got {other:?}"),
        }
    }

    // The person's remember is promoted USER_EXPLICIT, VERIFIED.
    #[test]
    fn a_persons_proposal_is_promoted_as_their_explicit_claim() {
        let w = world();
        let p = proposal(
            &w,
            Proposer::Person,
            EvidenceAuthority::UserExplicit,
            "use WAL",
        );
        let d = decided(rules(&p, ctx(&w, &[], false)));
        assert_eq!(d.action, CurationAction::Promote);
        let promoted = d.promotion.unwrap();
        assert_eq!(promoted.authority, EvidenceAuthority::UserExplicit);
        assert_eq!(promoted.veracity, Veracity::Verified);
        assert_eq!(promoted.created_by, MemoryCreator::Person);
        assert_eq!(promoted.retention_tier, RetentionTier::Durable);
    }

    // Without a model curator, an inference is shadow.
    #[test]
    fn an_inference_stays_shadow_without_a_model_curator() {
        let w = world();
        let p = proposal(
            &w,
            Proposer::Agent,
            EvidenceAuthority::AgentInference,
            "the bug is in the parser",
        );
        let d = decided(rules(&p, ctx(&w, &[], false)));
        assert_eq!(d.action, CurationAction::KeepShadow);
        assert_eq!(d.status, ProposalStatus::Shadow);
        assert!(d.promotion.is_none());

        let mut shadow = p;
        shadow.status = ProposalStatus::Shadow;
        assert_eq!(rules(&shadow, ctx(&w, &[], false)), Verdict::Unchanged);
        assert_eq!(rules(&shadow, ctx(&w, &[], true)), Verdict::ForModel);
    }

    // Hallucination: an agent claiming observational authority is not the
    // host, and is not promoted by the rules.
    #[test]
    fn an_agent_claiming_observation_is_not_promoted_by_the_rules() {
        let w = world();
        let p = proposal(
            &w,
            Proposer::Agent,
            EvidenceAuthority::ToolDirectObservation,
            "tests passed",
        );
        let d = decided(rules(&p, ctx(&w, &[], false)));
        assert_eq!(d.action, CurationAction::KeepShadow);
    }

    #[test]
    fn the_hosts_own_observation_is_promoted_unverified() {
        let w = world();
        let p = proposal(
            &w,
            Proposer::Rules,
            EvidenceAuthority::ToolDirectObservation,
            "build took 4m",
        );
        let d = decided(rules(&p, ctx(&w, &[], false)));
        assert_eq!(d.action, CurationAction::Promote);
        let promoted = d.promotion.unwrap();
        assert_eq!(promoted.veracity, Veracity::Unverified);
        assert_eq!(promoted.authority, EvidenceAuthority::ToolDirectObservation);
        assert_eq!(promoted.created_by, MemoryCreator::Rules);
    }

    #[test]
    fn a_proposal_without_evidence_or_with_a_secret_is_rejected() {
        let w = world();
        let mut p = proposal(&w, Proposer::Person, EvidenceAuthority::UserExplicit, "x");
        p.source_events.clear();
        assert_eq!(
            decided(rules(&p, ctx(&w, &[], false))).action,
            CurationAction::Reject
        );

        let token = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6");
        let p = proposal(
            &w,
            Proposer::Person,
            EvidenceAuthority::UserExplicit,
            &format!("the token is {token}"),
        );
        let d = decided(rules(&p, ctx(&w, &[], false)));
        assert_eq!(d.action, CurationAction::Reject);
        assert!(!d.reason.contains("ghp_"), "{}", d.reason);
    }

    // A proposal not from the person may not broaden its scope.
    #[test]
    fn an_agents_proposal_broader_than_its_evidence_is_rejected() {
        let w = world();
        let elsewhere: WorkspaceId = w.world.next_id();
        for scope in [
            MemoryScope::global(),
            MemoryScope::new([ScopeBinding::User(w.person)]).unwrap(),
            MemoryScope::new([
                ScopeBinding::User(w.person),
                ScopeBinding::Project(elsewhere),
            ])
            .unwrap(),
            MemoryScope::new([
                ScopeBinding::User(w.world.next_id()),
                ScopeBinding::Project(w.project),
            ])
            .unwrap(),
        ] {
            let mut p = proposal(&w, Proposer::Agent, EvidenceAuthority::AgentInference, "x");
            p.proposed_scope = Some(scope.clone());
            assert_eq!(
                decided(rules(&p, ctx(&w, &[], true))).action,
                CurationAction::Reject,
                "{scope:?}"
            );
        }
        // Narrower than the origin is fine.
        let mut p = proposal(&w, Proposer::Agent, EvidenceAuthority::AgentInference, "x");
        p.proposed_scope = Some(MemoryScope::new(w.origin.clone()).unwrap());
        assert_eq!(rules(&p, ctx(&w, &[], true)), Verdict::ForModel);
    }

    #[test]
    fn the_person_may_state_any_scope() {
        let w = world();
        let mut p = proposal(
            &w,
            Proposer::Person,
            EvidenceAuthority::UserExplicit,
            "I use fish",
        );
        p.proposed_scope = Some(MemoryScope::new([ScopeBinding::User(w.person)]).unwrap());
        assert_eq!(
            decided(rules(&p, ctx(&w, &[], false))).action,
            CurationAction::Promote
        );
    }

    #[test]
    fn a_proposal_with_no_scope_waits_for_the_person() {
        let w = world();
        let mut p = proposal(&w, Proposer::Person, EvidenceAuthority::UserExplicit, "x");
        p.proposed_scope = None;
        assert_eq!(rules(&p, ctx(&w, &[], false)), Verdict::AwaitingScope);
    }

    #[test]
    fn an_exact_duplicate_in_the_same_scope_is_merged() {
        let w = world();
        let scope = default_scope(&w.origin).unwrap();
        let existing = memory(&w, "Use SQLite WAL mode.", scope);
        let p = proposal(
            &w,
            Proposer::Agent,
            EvidenceAuthority::AgentInference,
            "use  sqlite wal mode",
        );
        let d = decided(rules(&p, ctx(&w, std::slice::from_ref(&existing), true)));
        assert_eq!(d.action, CurationAction::Merge);
        assert_eq!(d.target, Some(existing.id));

        // The same words in another scope are not a duplicate.
        let other = memory(
            &w,
            "use sqlite wal mode",
            MemoryScope::new([ScopeBinding::User(w.person)]).unwrap(),
        );
        assert_eq!(
            rules(&p, ctx(&w, std::slice::from_ref(&other), true)),
            Verdict::ForModel
        );
    }

    #[test]
    fn only_the_person_supersedes() {
        let w = world();
        let old = memory(&w, "deploy on Mondays", default_scope(&w.origin).unwrap());
        let p = proposal(
            &w,
            Proposer::Person,
            EvidenceAuthority::UserExplicit,
            "deploy on Tuesdays",
        );
        let mut c = ctx(&w, &[], false);
        c.supersedes = Some(&old);
        let d = decided(rules(&p, c));
        assert_eq!(d.action, CurationAction::Supersede);
        assert_eq!(d.target, Some(old.id));
        assert_eq!(
            d.promotion.unwrap().authority,
            EvidenceAuthority::UserExplicit
        );

        let agent = proposal(
            &w,
            Proposer::Agent,
            EvidenceAuthority::AgentInference,
            "deploy on Fridays",
        );
        assert_eq!(decided(rules(&agent, c)).action, CurationAction::Reject);
    }

    // What a model promotes stays an inference, unless it is the person's own
    // stated claim; a model never supersedes.
    #[test]
    fn a_model_promotion_keeps_inferential_authority_unless_the_person_said_it() {
        let w = world();
        let p = proposal(
            &w,
            Proposer::Agent,
            EvidenceAuthority::AgentInference,
            "we chose tokio",
        );
        let c = ctx(&w, &[], true);
        let inferred = admit_model_decision(&p, c, CurationAction::Promote, None, false).unwrap();
        let promoted = inferred.promotion.unwrap();
        assert_eq!(promoted.authority, EvidenceAuthority::AgentInference);
        assert_eq!(promoted.veracity, Veracity::Unverified);
        assert_eq!(promoted.created_by, MemoryCreator::ModelCurator);

        let stated = admit_model_decision(&p, c, CurationAction::Promote, None, true).unwrap();
        assert_eq!(
            stated.promotion.unwrap().authority,
            EvidenceAuthority::UserExplicit
        );

        assert!(admit_model_decision(&p, c, CurationAction::Supersede, None, true).is_err());
    }

    #[test]
    fn a_model_cannot_override_what_the_rules_decide() {
        let w = world();
        let mut broad = proposal(&w, Proposer::Agent, EvidenceAuthority::AgentInference, "x");
        broad.proposed_scope = Some(MemoryScope::global());
        assert!(
            admit_model_decision(
                &broad,
                ctx(&w, &[], true),
                CurationAction::Promote,
                None,
                true
            )
            .is_err()
        );

        let unknown = w.world.next_id();
        let p = proposal(&w, Proposer::Agent, EvidenceAuthority::AgentInference, "x");
        assert!(
            admit_model_decision(
                &p,
                ctx(&w, &[], true),
                CurationAction::Merge,
                Some(unknown),
                false
            )
            .is_err()
        );
    }

    // A claim is the person's only when their message states it.
    #[test]
    fn a_claim_is_stated_only_where_the_message_holds_most_of_it() {
        assert!(stated_in(
            "we ship releases on Tuesdays",
            "releases ship on Tuesdays"
        ));
        // A claim with words the message never said is not stated there.
        assert!(!stated_in(
            "let's use nextest from now on",
            "the team will use nextest for every crate in the workspace"
        ));
        assert!(!stated_in(
            "how is the release branch?",
            "the integration tests all pass on the release branch"
        ));
        assert!(!stated_in("yes", "the cache is warm"));
        assert!(!stated_in("cache", "cache"), "one word is not a claim");
        // Turned around, it is not what was said.
        assert!(!stated_in(
            "We do not deploy the service on Fridays",
            "We deploy the service on Fridays"
        ));
        assert!(!stated_in(
            "Never commit directly to the main branch",
            "Always commit directly to the main branch"
        ));
        assert!(!stated_in("we don't ship on Fridays", "we ship on Fridays"));
        assert!(stated_in(
            "we never ship on Fridays",
            "never ship on Fridays"
        ));
    }

    #[test]
    fn the_default_scope_is_the_persons_in_the_project() {
        let w = world();
        assert_eq!(
            default_scope(&w.origin).unwrap(),
            MemoryScope::new([
                ScopeBinding::User(w.person),
                ScopeBinding::Project(w.project)
            ])
            .unwrap()
        );
        assert!(default_scope(&[ScopeBinding::Session(w.world.next_id())]).is_none());
    }
}
