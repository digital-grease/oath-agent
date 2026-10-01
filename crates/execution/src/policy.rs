//! Policy evaluation: the restrictive merge, and the explanation of it.
//!
//! "Security policy is not ordinary configuration merge." the same from the
//! configuration side, "restrictive intersection, not naive last-writer-wins",
//! ends "denial dominates allowance".
//!
//! # The merge
//!
//! Given every rule that applies to a request ([`PolicyRule::applies_to`]):
//!
//! 1. **Untrusted rules are discounted, except their denials.** Before workspace
//!    trust, a project's deny is honoured and its allow ignored. Applies that
//!    once, here, to any rule whose origin was untrusted when it was loaded: its
//!    `DENY` stands and any other effect is ignored, `REQUIRE_APPROVAL`
//!    included, because "any other effect". A discounted rule is still reported,
//!    which is why trust is recorded on the rule rather than re-decided here.
//! 2. **The most restrictive effect wins**, whatever layer it comes from:
//!    `DENY` over `REQUIRE_APPROVAL` over `ALLOW`. A weaker layer cannot
//!    override a stronger layer's deny, and a stronger layer's allow cannot
//!    override a weaker layer's deny either, because an intersection has no
//!    direction: second invariant is that deny dominates allow, not that a
//!    strong allow dominates a weak deny.
//! 3. **The layer says which rule is cited.** Among the rules that share the
//!    winning effect, the one from the strongest layer is decisive, then the
//!    higher priority, then the earlier rule. That is what means by "which
//!    higher-level rule overrode workspace config": the answer is the strongest
//!    rule that said so, not whichever was read first.
//! 4. **An approved allow answers a requirement.** An `ALLOW` that records the
//!    approval that created it (`PolicyRule::approved_by`) satisfies a
//!    `REQUIRE_APPROVAL` from its own layer or a weaker one: the question that
//!    rule asks was answered, standing. It answers nothing from a stronger
//!    layer, because a user's standing choice cannot waive an administrator's
//!    "ask every time", and it never outranks a `DENY`. An allow nobody approved
//!    answers no requirement at all. When every honoured requirement is
//!    answered, the verdict is the allow; otherwise the strongest requirement
//!    left unanswered decides.
//! 5. **An allow's constraints accumulate.** Every honoured `ALLOW` narrows the
//!    grant it would mint, so the verdict carries the intersection of all of
//!    them rather than the decisive rule's alone.
//!
//! No applicable rule is not an allow. It is its own verdict,
//! [`PolicyVerdict::NoApplicableRule`], and what it means for a request is the
//! broker's decision; a policy engine that turned silence into permission would
//! be the fail-open the rest of this crate refuses.
//!
//! # What this is not
//!
//! Not authority. A verdict of [`PolicyVerdict::Allow`] says a grant may be
//! minted for the request; it is not the grant, and it does not mint one. Not
//! the broker either, which consults existing grants and decides what to do with
//! each verdict. This module is a pure function of the rules it is handed, so
//! the same rules and the same request always give the same answer and the same
//! explanation.

use std::cmp::Ordering;

use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyRule, PolicySubject,
};
use oath_core::ids::PolicyRuleId;

/// What policy says about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    /// A grant may be minted, narrowed by `constraints`.
    Allow {
        /// The decisive rule: the one a minted grant names as its issuer.
        rule_id: PolicyRuleId,
        /// The intersection of every honoured `ALLOW`'s constraints.
        constraints: GrantConstraints,
    },
    /// Refused by policy.
    Deny {
        /// The decisive rule.
        rule_id: PolicyRuleId,
    },
    /// A principal must decide first.
    RequireApproval {
        /// The decisive rule.
        rule_id: PolicyRuleId,
    },
    /// No honoured rule applies.
    ///
    /// Not an allow. Discounted rules may still have matched; the explanation
    /// lists them.
    NoApplicableRule,
}

/// How one matching rule figured in a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// This rule decided the verdict.
    Decisive,
    /// This rule agreed with the verdict. An agreeing `ALLOW` also narrowed
    /// the grant.
    Concurring,
    /// A more restrictive rule overrode this one.
    Overridden {
        /// The decisive rule that did.
        by: PolicyRuleId,
    },
    /// Ignored because its origin was untrusted and it did not deny.
    Discounted,
    /// A requirement for approval that a standing approval answered.
    Satisfied {
        /// The approved `ALLOW` that answered it.
        by: PolicyRuleId,
    },
}

/// One matching rule, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consideration {
    /// The rule.
    pub rule_id: PolicyRuleId,
    /// Whose authority it spoke with.
    pub source: PolicyLayer,
    /// What it said.
    pub effect: PolicyEffect,
    /// Whether its origin was trusted.
    pub trusted: bool,
    /// What became of it.
    pub standing: Standing,
}

/// A verdict and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    /// What policy says.
    pub verdict: PolicyVerdict,
    /// Every rule that matched, strongest first, and what became of each.
    ///
    /// Rules that did not apply to the request are absent: they did not match,
    /// and listing them would bury the answer to "which rule matched?".
    pub considered: Vec<Consideration>,
}

impl PolicyVerdict {
    /// The decisive rule, if one decided.
    #[must_use]
    pub const fn decisive(&self) -> Option<PolicyRuleId> {
        match self {
            Self::Allow { rule_id, .. }
            | Self::Deny { rule_id }
            | Self::RequireApproval { rule_id } => Some(*rule_id),
            Self::NoApplicableRule => None,
        }
    }

    /// The effect the verdict carries, if a rule decided it.
    #[must_use]
    pub const fn effect(&self) -> Option<PolicyEffect> {
        match self {
            Self::Allow { .. } => Some(PolicyEffect::Allow),
            Self::Deny { .. } => Some(PolicyEffect::Deny),
            Self::RequireApproval { .. } => Some(PolicyEffect::RequireApproval),
            Self::NoApplicableRule => None,
        }
    }
}

impl PolicyEvaluation {
    /// The decisive rule, if one decided.
    #[must_use]
    pub const fn decisive(&self) -> Option<PolicyRuleId> {
        self.verdict.decisive()
    }
}

/// Whether the merge honours a rule's effect.
const fn honoured(rule: &PolicyRule) -> bool {
    rule.trusted || matches!(rule.effect, PolicyEffect::Deny)
}

/// Strongest layer first, then higher priority, then the earlier rule, then
/// the smaller id, so that the order is total and never depends on the order
/// rules were handed in.
fn citation_order(a: &PolicyRule, b: &PolicyRule) -> Ordering {
    a.source
        .cmp(&b.source)
        .then_with(|| b.priority.cmp(&a.priority))
        .then_with(|| a.created_at.cmp(&b.created_at))
        .then_with(|| a.id.cmp(&b.id))
}

/// Evaluate `rules` for one request.
///
/// `rules` may contain rules that do not apply to `subject`, and rules that
/// were withdrawn; both are filtered here, with [`PolicyRule::applies_to`] and
/// by `revoked_at`, so a caller can pass everything the store holds for the
/// capability. A withdrawn rule takes part in no evaluation: it is kept only so
/// that decisions which cited it still resolve. Nothing mints a withdrawal
/// dated in the future, so being withdrawn at all is enough.
#[must_use]
pub fn evaluate(rules: &[PolicyRule], subject: &PolicySubject<'_>) -> PolicyEvaluation {
    let mut matching: Vec<&PolicyRule> = rules
        .iter()
        .filter(|r| r.revoked_at.is_none() && r.applies_to(subject))
        .collect();
    matching.sort_by(|a, b| citation_order(a, b));

    let honoured_with = |effect: PolicyEffect| {
        matching
            .iter()
            .copied()
            .filter(move |rule| honoured(rule) && rule.effect == effect)
    };

    // The approved allow that answers `requirement`, if one does: the
    // strongest one from its own layer or a stronger one.
    let answer_to = |requirement: &PolicyRule| {
        honoured_with(PolicyEffect::Allow)
            .find(|allow| allow.approved_by.is_some() && !requirement.source.outranks(allow.source))
            .map(|allow| allow.id)
    };

    let verdict = if let Some(deny) = honoured_with(PolicyEffect::Deny).next() {
        PolicyVerdict::Deny { rule_id: deny.id }
    } else if let Some(unanswered) =
        honoured_with(PolicyEffect::RequireApproval).find(|r| answer_to(r).is_none())
    {
        PolicyVerdict::RequireApproval {
            rule_id: unanswered.id,
        }
    } else if let Some(allow) = honoured_with(PolicyEffect::Allow).next() {
        PolicyVerdict::Allow {
            rule_id: allow.id,
            constraints: honoured_with(PolicyEffect::Allow)
                .fold(GrantConstraints::default(), |acc, rule| {
                    acc.intersect(rule.constraints)
                }),
        }
    } else {
        PolicyVerdict::NoApplicableRule
    };
    let decisive = verdict.decisive();
    let winning = verdict.effect();

    let considered = matching
        .iter()
        .map(|rule| Consideration {
            rule_id: rule.id,
            source: rule.source,
            effect: rule.effect,
            trusted: rule.trusted,
            standing: if !honoured(rule) {
                Standing::Discounted
            } else if Some(rule.id) == decisive {
                Standing::Decisive
            } else if winning != Some(PolicyEffect::Deny)
                && rule.effect == PolicyEffect::RequireApproval
                && let Some(by) = answer_to(rule)
            {
                Standing::Satisfied { by }
            } else if Some(rule.effect) == winning {
                Standing::Concurring
            } else {
                // Honoured, not answered, and not the winning effect: a less
                // restrictive rule than the verdict, so there is a decisive
                // rule to name.
                Standing::Overridden {
                    by: decisive.expect("a verdict with a winning effect has a decisive rule"),
                }
            },
        })
        .collect();

    PolicyEvaluation {
        verdict,
        considered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::capability::PolicyTarget;
    use oath_core::capability::{
        Capability, PolicyMatcher, PolicyScope, ResourceMatch, ResourceScope,
    };
    use oath_core::ids::{PrincipalId, TaskId, WorkspaceId};
    use oath_core::testing::DeterministicWorld;
    use oath_core::time::Timestamp;

    struct Fixture {
        world: DeterministicWorld,
        principal_id: PrincipalId,
        workspace_id: WorkspaceId,
        task_id: TaskId,
        capability: Capability,
        resource_scope: ResourceScope,
    }

    impl Fixture {
        fn new() -> Self {
            let world = DeterministicWorld::new(7);
            let workspace_id = world.next_id();
            Self {
                principal_id: world.next_id(),
                task_id: world.next_id(),
                workspace_id,
                capability: "network.connect".parse().unwrap(),
                resource_scope: ResourceScope::Workspace { workspace_id },
                world,
            }
        }

        fn subject(&self) -> PolicySubject<'_> {
            PolicySubject {
                principal_id: self.principal_id,
                session_id: None,
                task_id: Some(self.task_id),
                workspace_id: Some(self.workspace_id),
                target: PolicyTarget::Capability {
                    capability: &self.capability,
                    resource_scope: &self.resource_scope,
                },
            }
        }

        fn rule(&self, source: PolicyLayer, effect: PolicyEffect, trusted: bool) -> PolicyRule {
            PolicyRule {
                id: self.world.next_id(),
                scope: PolicyScope::Global,
                effect,
                matcher: PolicyMatcher::Capability {
                    capability: self.capability.clone(),
                    resource: ResourceMatch::Any,
                },
                constraints: GrantConstraints::default(),
                source,
                priority: 0,
                trusted,
                approved_by: None,
                provenance: None,
                created_at: Timestamp::UNIX_EPOCH,
                revoked_at: None,
            }
        }
    }

    fn standing_of(evaluation: &PolicyEvaluation, rule: &PolicyRule) -> Standing {
        evaluation
            .considered
            .iter()
            .find(|c| c.rule_id == rule.id)
            .map(|c| c.standing)
            .expect("the rule matched")
    }

    #[test]
    fn the_worked_example_of_31_section_5_is_a_denial() {
        // User policy denies network.connect; a trusted project allows
        // crates.io. Restrictive merge: DENY.
        let f = Fixture::new();
        let user_deny = f.rule(PolicyLayer::User, PolicyEffect::Deny, true);
        let project_allow = f.rule(PolicyLayer::Workspace, PolicyEffect::Allow, true);
        let evaluation = evaluate(&[project_allow.clone(), user_deny.clone()], &f.subject());
        assert_eq!(
            evaluation.verdict,
            PolicyVerdict::Deny {
                rule_id: user_deny.id
            }
        );
        // And the explanation answers fourth question: which higher-level rule
        // overrode workspace config.
        assert_eq!(
            standing_of(&evaluation, &project_allow),
            Standing::Overridden { by: user_deny.id }
        );
    }

    #[test]
    fn a_withdrawn_rule_takes_part_in_no_evaluation() {
        // A rule a policy file no longer holds is kept so decisions citing it
        // resolve, and decides nothing. A withdrawn deny that still counted
        // would be a restriction nobody could lift by editing the file.
        let f = Fixture::new();
        let allow = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        let mut withdrawn = f.rule(PolicyLayer::System, PolicyEffect::Deny, true);
        withdrawn.revoked_at = Some(Timestamp::UNIX_EPOCH);
        let evaluation = evaluate(&[allow.clone(), withdrawn.clone()], &f.subject());
        assert!(matches!(evaluation.verdict, PolicyVerdict::Allow { .. }));
        assert!(
            evaluation
                .considered
                .iter()
                .all(|c| c.rule_id != withdrawn.id)
        );
    }

    #[test]
    fn a_strong_allow_does_not_override_a_weak_deny() {
        // Intersection has no direction. A system allow and a session-override
        // deny intersect to a deny, or the weakest layer's restriction would be
        // one any stronger layer could erase.
        let f = Fixture::new();
        let system_allow = f.rule(PolicyLayer::System, PolicyEffect::Allow, true);
        let session_deny = f.rule(PolicyLayer::SessionOverride, PolicyEffect::Deny, true);
        assert_eq!(
            evaluate(&[system_allow, session_deny.clone()], &f.subject()).verdict,
            PolicyVerdict::Deny {
                rule_id: session_deny.id
            }
        );
    }

    #[test]
    fn an_untrusted_project_cannot_allow_itself_anything() {
        // Roadmap acceptance criterion "project cannot self-grant network", at
        // the policy layer. The allow is ignored, and a rule set with nothing
        // honoured in it is not an allow.
        let f = Fixture::new();
        let project_allow = f.rule(PolicyLayer::Workspace, PolicyEffect::Allow, false);
        let evaluation = evaluate(std::slice::from_ref(&project_allow), &f.subject());
        assert_eq!(evaluation.verdict, PolicyVerdict::NoApplicableRule);
        // It matched, and the explanation says it was discounted rather than
        // leaving it looking as though nothing matched.
        assert_eq!(
            standing_of(&evaluation, &project_allow),
            Standing::Discounted
        );
    }

    #[test]
    fn an_untrusted_project_can_still_restrict_itself() {
        // "Repository content may restrict authority but cannot silently expand
        // it."
        let f = Fixture::new();
        let user_allow = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        let project_deny = f.rule(PolicyLayer::Workspace, PolicyEffect::Deny, false);
        assert_eq!(
            evaluate(&[user_allow, project_deny.clone()], &f.subject()).verdict,
            PolicyVerdict::Deny {
                rule_id: project_deny.id
            }
        );
    }

    #[test]
    fn an_untrusted_request_for_approval_is_ignored_like_any_other_non_denial() {
        // "an untrusted rule's DENY is honoured and any other effect is
        // ignored". Honouring an untrusted REQUIRE_APPROVAL would let
        // repository text decide when a person gets interrupted.
        let f = Fixture::new();
        let user_allow = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        let project_asks = f.rule(PolicyLayer::Workspace, PolicyEffect::RequireApproval, false);
        let evaluation = evaluate(&[user_allow.clone(), project_asks.clone()], &f.subject());
        assert!(
            matches!(evaluation.verdict, PolicyVerdict::Allow { rule_id, .. } if rule_id == user_allow.id)
        );
        assert_eq!(
            standing_of(&evaluation, &project_asks),
            Standing::Discounted
        );
    }

    #[test]
    fn approval_is_required_when_any_honoured_rule_asks_for_it() {
        let f = Fixture::new();
        let system_allow = f.rule(PolicyLayer::System, PolicyEffect::Allow, true);
        let task_asks = f.rule(PolicyLayer::Task, PolicyEffect::RequireApproval, true);
        let evaluation = evaluate(&[system_allow.clone(), task_asks.clone()], &f.subject());
        assert_eq!(
            evaluation.verdict,
            PolicyVerdict::RequireApproval {
                rule_id: task_asks.id
            }
        );
        assert_eq!(
            standing_of(&evaluation, &system_allow),
            Standing::Overridden { by: task_asks.id }
        );
    }

    fn approved(mut rule: PolicyRule, f: &Fixture) -> PolicyRule {
        rule.approved_by = Some(f.world.next_id());
        rule
    }

    #[test]
    fn a_standing_approval_answers_the_requirement_that_asked() {
        // Second example, and the reason `approved_by` exists: "allow from now
        // on" must stop the asking.
        let f = Fixture::new();
        let asks = f.rule(PolicyLayer::User, PolicyEffect::RequireApproval, true);
        let answer = approved(f.rule(PolicyLayer::User, PolicyEffect::Allow, true), &f);
        let evaluation = evaluate(&[asks.clone(), answer.clone()], &f.subject());
        assert!(matches!(
            evaluation.verdict,
            PolicyVerdict::Allow { rule_id, .. } if rule_id == answer.id
        ));
        assert_eq!(
            standing_of(&evaluation, &asks),
            Standing::Satisfied { by: answer.id },
            "and the explanation says the question was answered, not overridden"
        );
    }

    #[test]
    fn a_user_s_standing_approval_does_not_waive_an_administrator_s_question() {
        // First example. A system requirement is a stronger layer's.
        let f = Fixture::new();
        let admin_asks = f.rule(PolicyLayer::System, PolicyEffect::RequireApproval, true);
        let user_answer = approved(f.rule(PolicyLayer::User, PolicyEffect::Allow, true), &f);
        let evaluation = evaluate(&[admin_asks.clone(), user_answer.clone()], &f.subject());
        assert_eq!(
            evaluation.verdict,
            PolicyVerdict::RequireApproval {
                rule_id: admin_asks.id
            }
        );
        assert_eq!(
            standing_of(&evaluation, &user_answer),
            Standing::Overridden { by: admin_asks.id }
        );
    }

    #[test]
    fn a_standing_approval_never_outranks_a_denial() {
        // Third example.
        let f = Fixture::new();
        let deny = f.rule(PolicyLayer::User, PolicyEffect::Deny, true);
        let asks = f.rule(PolicyLayer::User, PolicyEffect::RequireApproval, true);
        let answer = approved(f.rule(PolicyLayer::User, PolicyEffect::Allow, true), &f);
        let evaluation = evaluate(&[deny.clone(), asks.clone(), answer], &f.subject());
        assert_eq!(evaluation.verdict, PolicyVerdict::Deny { rule_id: deny.id });
        assert_eq!(
            standing_of(&evaluation, &asks),
            Standing::Overridden { by: deny.id },
            "under a denial nothing is 'answered'; the question no longer arises"
        );
    }

    #[test]
    fn an_allow_nobody_approved_answers_no_requirement() {
        let f = Fixture::new();
        let asks = f.rule(PolicyLayer::Task, PolicyEffect::RequireApproval, true);
        let plain = f.rule(PolicyLayer::CompiledSafety, PolicyEffect::Allow, true);
        assert_eq!(
            evaluate(&[asks.clone(), plain], &f.subject()).verdict,
            PolicyVerdict::RequireApproval { rule_id: asks.id }
        );
    }

    #[test]
    fn an_answer_must_cover_every_requirement_not_just_one() {
        let f = Fixture::new();
        let user_asks = f.rule(PolicyLayer::User, PolicyEffect::RequireApproval, true);
        let task_asks = f.rule(PolicyLayer::Task, PolicyEffect::RequireApproval, true);
        let task_answer = approved(f.rule(PolicyLayer::Task, PolicyEffect::Allow, true), &f);
        let evaluation = evaluate(
            &[user_asks.clone(), task_asks.clone(), task_answer.clone()],
            &f.subject(),
        );
        assert_eq!(
            evaluation.verdict,
            PolicyVerdict::RequireApproval {
                rule_id: user_asks.id
            }
        );
        assert_eq!(
            standing_of(&evaluation, &task_asks),
            Standing::Satisfied { by: task_answer.id }
        );
    }

    #[test]
    fn the_strongest_layer_is_cited_among_rules_that_agree() {
        let f = Fixture::new();
        let session_deny = f.rule(PolicyLayer::SessionOverride, PolicyEffect::Deny, true);
        let safety_deny = f.rule(PolicyLayer::CompiledSafety, PolicyEffect::Deny, true);
        let user_deny = f.rule(PolicyLayer::User, PolicyEffect::Deny, true);
        let evaluation = evaluate(
            &[session_deny.clone(), user_deny.clone(), safety_deny.clone()],
            &f.subject(),
        );
        assert_eq!(
            evaluation.verdict,
            PolicyVerdict::Deny {
                rule_id: safety_deny.id
            }
        );
        assert_eq!(standing_of(&evaluation, &user_deny), Standing::Concurring);
        assert_eq!(
            standing_of(&evaluation, &session_deny),
            Standing::Concurring
        );
        let order: Vec<PolicyLayer> = evaluation.considered.iter().map(|c| c.source).collect();
        assert_eq!(
            order,
            vec![
                PolicyLayer::CompiledSafety,
                PolicyLayer::User,
                PolicyLayer::SessionOverride
            ],
            "the explanation reads strongest first"
        );
    }

    #[test]
    fn priority_orders_citation_within_a_layer_and_never_changes_the_effect() {
        let f = Fixture::new();
        let mut loud_allow = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        loud_allow.priority = 1_000;
        let mut quiet_deny = f.rule(PolicyLayer::User, PolicyEffect::Deny, true);
        quiet_deny.priority = -1_000;
        assert_eq!(
            evaluate(&[loud_allow.clone(), quiet_deny.clone()], &f.subject()).verdict,
            PolicyVerdict::Deny {
                rule_id: quiet_deny.id
            },
            "a priority that could outvote a deny would make a deny's precedence \
             depend on numbering"
        );

        let mut first = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        first.priority = 1;
        let mut second = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        second.priority = 5;
        assert!(matches!(
            evaluate(&[first, second.clone()], &f.subject()).verdict,
            PolicyVerdict::Allow { rule_id, .. } if rule_id == second.id
        ));
    }

    #[test]
    fn every_honoured_allow_narrows_the_grant_it_would_mint() {
        // Rules may narrow. Narrowings are restrictions, and restrictions
        // accumulate; the decisive rule's alone would drop the others'.
        let f = Fixture::new();
        let mut system = f.rule(PolicyLayer::System, PolicyEffect::Allow, true);
        system.constraints.max_operations = Some(10);
        let mut user = f.rule(PolicyLayer::User, PolicyEffect::Allow, true);
        user.constraints.read_only = true;
        user.constraints.max_operations = Some(50);
        // An untrusted allow's narrowing is discounted with it. It cannot widen
        // anything either way, but a discounted rule must not shape a grant.
        let mut project = f.rule(PolicyLayer::Workspace, PolicyEffect::Allow, false);
        project.constraints.max_bytes = Some(1);

        let PolicyVerdict::Allow {
            rule_id,
            constraints,
        } = evaluate(&[user, project, system.clone()], &f.subject()).verdict
        else {
            panic!("allowed");
        };
        assert_eq!(rule_id, system.id);
        assert_eq!(constraints.max_operations, Some(10));
        assert!(constraints.read_only);
        assert_eq!(constraints.max_bytes, None);
    }

    #[test]
    fn a_rule_that_does_not_apply_is_neither_counted_nor_explained() {
        let f = Fixture::new();
        let mut elsewhere = f.rule(PolicyLayer::User, PolicyEffect::Deny, true);
        elsewhere.scope = PolicyScope::Task {
            task_id: f.world.next_id(),
        };
        let evaluation = evaluate(&[elsewhere], &f.subject());
        assert_eq!(evaluation.verdict, PolicyVerdict::NoApplicableRule);
        assert!(evaluation.considered.is_empty());
    }

    // ── Exhaustive properties ──────────────────────────────────────────────
    //
    // Every rule set of up to three rules drawn from every layer, effect and
    // trust combination: 42 single rules, so 42 + 42² + 42³ sets. Exhaustive
    // rather than sampled, because a merge is small enough to enumerate and
    // an enumeration is deterministic by construction.

    /// A rule's shape: layer, effect, trusted, and whether an approval
    /// created it. Only an allow is ever approved; the approval flow creates
    /// nothing else.
    type Shape = (PolicyLayer, PolicyEffect, bool, bool);

    fn every_rule_shape() -> Vec<Shape> {
        let layers = [
            PolicyLayer::CompiledSafety,
            PolicyLayer::System,
            PolicyLayer::User,
            PolicyLayer::Workspace,
            PolicyLayer::Profile,
            PolicyLayer::Task,
            PolicyLayer::SessionOverride,
        ];
        let effects = [
            PolicyEffect::Allow,
            PolicyEffect::RequireApproval,
            PolicyEffect::Deny,
        ];
        let mut out = Vec::new();
        for layer in layers {
            for effect in effects {
                for trusted in [true, false] {
                    out.push((layer, effect, trusted, false));
                    if effect == PolicyEffect::Allow {
                        out.push((layer, effect, trusted, true));
                    }
                }
            }
        }
        out
    }

    fn for_every_rule_set(mut check: impl FnMut(&Fixture, &[PolicyRule])) {
        let f = Fixture::new();
        let shapes = every_rule_shape();
        let build = |(layer, effect, trusted, approved): Shape| {
            let mut rule = f.rule(layer, effect, trusted);
            if approved {
                rule.approved_by = Some(f.world.next_id());
            }
            rule
        };
        for &a in &shapes {
            check(&f, &[build(a)]);
            for &b in &shapes {
                check(&f, &[build(a), build(b)]);
                for &c in &shapes {
                    check(&f, &[build(a), build(b), build(c)]);
                }
            }
        }
    }

    #[test]
    fn deny_dominates_allow_in_every_rule_set() {
        // Invariant 2: if any honoured rule denies, the verdict is a denial,
        // whatever else is present and in whatever order.
        for_every_rule_set(|f, rules| {
            let honoured_deny = rules.iter().any(|r| r.effect == PolicyEffect::Deny);
            let verdict = evaluate(rules, &f.subject()).verdict;
            assert_eq!(
                honoured_deny,
                matches!(verdict, PolicyVerdict::Deny { .. }),
                "{rules:?} gave {verdict:?}"
            );
        });
    }

    #[test]
    fn an_allow_is_never_produced_by_untrusted_rules_alone() {
        // Invariant 1: project text cannot self-authorize.
        for_every_rule_set(|f, rules| {
            if let PolicyVerdict::Allow { rule_id, .. } = evaluate(rules, &f.subject()).verdict {
                let decisive = rules.iter().find(|r| r.id == rule_id).unwrap();
                assert!(decisive.trusted, "{rules:?}");
                assert_eq!(decisive.effect, PolicyEffect::Allow);
            }
        });
    }

    #[test]
    fn removing_a_discounted_rule_never_changes_the_verdict() {
        // What ignores must be truly inert: if dropping an untrusted non-denial
        // moved the verdict, it was not ignored.
        for_every_rule_set(|f, rules| {
            let full = evaluate(rules, &f.subject()).verdict;
            let kept: Vec<PolicyRule> = rules
                .iter()
                .filter(|r| r.trusted || r.effect == PolicyEffect::Deny)
                .cloned()
                .collect();
            assert_eq!(full, evaluate(&kept, &f.subject()).verdict, "{rules:?}");
        });
    }

    #[test]
    fn the_verdict_and_its_explanation_do_not_depend_on_input_order() {
        // A decision reproducible only from rules handed over in one order is
        // not reproducible. Every permutation of every three-rule set agrees.
        for_every_rule_set(|f, rules| {
            if rules.len() != 3 {
                return;
            }
            let reference = evaluate(rules, &f.subject());
            for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
                let permuted: Vec<PolicyRule> = order.iter().map(|&i| rules[i].clone()).collect();
                assert_eq!(evaluate(&permuted, &f.subject()), reference);
            }
        });
    }

    #[test]
    fn adding_a_rule_never_makes_a_verdict_more_permissive() {
        // The merge is monotone in restriction. Were it not, a new rule could
        // be a way to widen authority, and every rule would be a potential
        // escalation rather than only the allows.
        fn rank(verdict: &PolicyVerdict) -> u8 {
            match verdict {
                PolicyVerdict::NoApplicableRule => 0,
                PolicyVerdict::Allow { .. } => 1,
                PolicyVerdict::RequireApproval { .. } => 2,
                PolicyVerdict::Deny { .. } => 3,
            }
        }
        for_every_rule_set(|f, rules| {
            // An approved allow is the one rule that is *meant* to widen: it
            // answers a requirement. Every other addition may only stay or
            // tighten, and the property below covers what an approved allow may
            // answer.
            if rules.len() < 2 || rules[rules.len() - 1].approved_by.is_some() {
                return;
            }
            let fewer = evaluate(&rules[..rules.len() - 1], &f.subject()).verdict;
            let more = evaluate(rules, &f.subject()).verdict;
            // NoApplicableRule to Allow is the one legitimate widening: an
            // honoured allow where there was nothing. Everything else may only
            // stay or tighten.
            if fewer != PolicyVerdict::NoApplicableRule {
                assert!(
                    rank(&more) >= rank(&fewer),
                    "{rules:?}: {fewer:?} became {more:?}"
                );
            }
        });
    }

    #[test]
    fn an_allow_answers_a_requirement_only_when_approved_and_as_strong() {
        // An allow verdict in the presence of an honoured requirement means
        // every such requirement was answered by an honoured, approved allow
        // from its own layer or a stronger one. Nothing else answers.
        for_every_rule_set(|f, rules| {
            let evaluation = evaluate(rules, &f.subject());
            if !matches!(evaluation.verdict, PolicyVerdict::Allow { .. }) {
                return;
            }
            for requirement in rules
                .iter()
                .filter(|r| r.trusted && r.effect == PolicyEffect::RequireApproval)
            {
                assert!(
                    rules.iter().any(|a| a.trusted
                        && a.effect == PolicyEffect::Allow
                        && a.approved_by.is_some()
                        && !requirement.source.outranks(a.source)),
                    "{rules:?} allowed past {requirement:?}"
                );
            }
        });
    }

    #[test]
    fn every_matching_rule_is_explained_exactly_once() {
        for_every_rule_set(|f, rules| {
            let evaluation = evaluate(rules, &f.subject());
            assert_eq!(evaluation.considered.len(), rules.len());
            let decisive = evaluation
                .considered
                .iter()
                .filter(|c| c.standing == Standing::Decisive)
                .count();
            assert_eq!(
                decisive,
                usize::from(evaluation.verdict != PolicyVerdict::NoApplicableRule),
                "{rules:?}"
            );
            assert_eq!(evaluation.decisive().is_some(), decisive == 1);
        });
    }
}
