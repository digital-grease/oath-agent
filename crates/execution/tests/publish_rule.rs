//! The host's one built-in rule: every publish of a change set is asked about,
//! at the profile layer, so a person's standing answer satisfies it, a policy
//! file's `DENY` still denies, and a plain `ALLOW` from any file does not waive
//! it.

use crate::common;

use common::World;
use oath_core::capability::{
    BUILT_IN_PUBLISH_RULE, DenialReason, PolicyEffect, PolicyLayer, built_in_rules,
};
use oath_execution::{AuthorizationDecision, CapabilityBroker};

// With no rule stored, a publish is asked about, and only a publish.
#[test]
fn every_publish_is_asked_about_and_nothing_else_is() {
    let w = World::new();
    let broker = w.broker(Vec::new());
    assert_eq!(
        broker.authorize(&w.request("workspace.publish")),
        AuthorizationDecision::ApprovalRequired
    );
    assert!(built_in_rules(&"filesystem.write".parse().unwrap()).is_empty());
    let rules = built_in_rules(&"workspace.publish".parse().unwrap());
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, BUILT_IN_PUBLISH_RULE);
    assert_eq!(rules[0].source, PolicyLayer::Profile);
    assert!(rules[0].trusted);
    assert_eq!(rules[0].provenance, None);
}

// A plain `ALLOW` never satisfies a `REQUIRE_APPROVAL`, whatever file it comes
// from; the person is still asked.
#[test]
fn a_policy_files_allow_does_not_waive_the_question() {
    let w = World::new();
    w.rule(
        "workspace.publish",
        PolicyLayer::Workspace,
        PolicyEffect::Allow,
        true,
    );
    w.rule(
        "workspace.publish",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    let broker = w.broker(Vec::new());
    assert_eq!(
        broker.authorize(&w.request("workspace.publish")),
        AuthorizationDecision::ApprovalRequired
    );
}

// A person's standing answer, "always", is a user-layer rule that records the
// approval it came from, and it satisfies a requirement from the profile layer,
// so the person is not asked again.
#[test]
fn a_persons_standing_answer_waives_the_question() {
    use oath_core::capability::{ApprovalResolution, ApprovalRisk};
    use oath_execution::{ApprovalDesk, ApprovalOutcome};
    let w = World::new();
    let broker = w.broker(Vec::new());
    let desk = ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );
    let asked = desk
        .raise(
            &w.request("workspace.publish"),
            None,
            "changeset.publish wants to publish a change set",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    let ApprovalOutcome::RuleCreated { rule } = desk
        .resolve(asked.id, ApprovalResolution::AllowedPolicy, w.principal_id)
        .unwrap()
    else {
        panic!("always creates a standing rule");
    };
    assert_eq!(rule.source, PolicyLayer::User);
    for _ in 0..2 {
        assert!(
            matches!(
                broker.authorize(&w.request("workspace.publish")),
                AuthorizationDecision::Authorized { .. }
            ),
            "not asked again"
        );
    }
}

// A policy file's `DENY` denies a publish however it is asked for.
#[test]
fn a_policy_files_deny_denies_every_publish() {
    let w = World::new();
    let deny = w.rule(
        "workspace.publish",
        PolicyLayer::Workspace,
        PolicyEffect::Deny,
        false,
    );
    let broker = w.broker(Vec::new());
    assert_eq!(
        broker.authorize(&w.request("workspace.publish")),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}

// The host's built-in rule for a classified path's write, `REQUIRE_APPROVAL`
// for `workspace.protected_path_write` at the profile layer, as publishing's
// is: asked about with no rule stored, and a policy file's plain `ALLOW` does
// not waive it.
#[test]
fn every_write_to_a_classified_path_is_asked_about_and_a_plain_allow_does_not_waive_it() {
    use oath_core::capability::BUILT_IN_PROTECTED_PATH_RULE;
    let w = World::new();
    let rules = built_in_rules(&"workspace.protected_path_write".parse().unwrap());
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, BUILT_IN_PROTECTED_PATH_RULE);
    assert_eq!(rules[0].source, PolicyLayer::Profile);
    let mut request = w.request("workspace.protected_path_write");
    request.resource_scope =
        oath_core::capability::ResourceScope::workspace_path(w.workspace_id, "deploy/keys.toml")
            .unwrap();
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::ApprovalRequired
    );
    w.rule(
        "workspace.protected_path_write",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::ApprovalRequired
    );
}

// C: a process's network and stand-in are asked about at the profile layer,
// which a person's standing answer waives; a value at the compiled-safety
// layer, the strongest, which no approved allow answers, so nothing waives it.
#[test]
fn a_processs_network_is_asked_at_the_profile_layer_and_a_value_at_the_compiled_safety_layer() {
    use oath_core::capability::{BUILT_IN_PROCESS_ELEVATION_RULE, BUILT_IN_REVEAL_RULE};
    for capability in ["network.connect", "secrets.use"] {
        let rules = built_in_rules(&capability.parse().unwrap());
        assert_eq!(rules.len(), 1, "{capability}");
        assert_eq!(rules[0].id, BUILT_IN_PROCESS_ELEVATION_RULE);
        assert_eq!(rules[0].source, PolicyLayer::Profile);
        assert_eq!(rules[0].effect, PolicyEffect::RequireApproval);
    }
    let reveal = built_in_rules(&"secrets.reveal".parse().unwrap());
    assert_eq!(reveal.len(), 1);
    assert_eq!(reveal[0].id, BUILT_IN_REVEAL_RULE);
    assert_eq!(reveal[0].source, PolicyLayer::CompiledSafety);
    assert_eq!(reveal[0].effect, PolicyEffect::RequireApproval);
    assert!(reveal[0].trusted);
}

// A browser signed in as its person, and what it sends there, are asked about for a session at
// most; and what is sent with a password filled in each time, as a secret's value is.
#[test]
fn a_signed_in_browser_is_asked_about_for_a_session_at_most_and_a_password_each_time() {
    use oath_core::capability::{
        ApprovalResolution as Said, BUILT_IN_SEND_SECRET_RULE, BUILT_IN_SIGNED_IN_RULE,
        answer_offered, is_process_only,
    };
    for (name, rule, layer, offered) in [
        (
            "browser.signed_in",
            BUILT_IN_SIGNED_IN_RULE,
            PolicyLayer::Profile,
            [true, true, true, false],
        ),
        (
            "browser.send",
            BUILT_IN_SIGNED_IN_RULE,
            PolicyLayer::Profile,
            [true, true, true, false],
        ),
        (
            "browser.send_secret",
            BUILT_IN_SEND_SECRET_RULE,
            PolicyLayer::CompiledSafety,
            [true, false, false, false],
        ),
    ] {
        let capability = name.parse().unwrap();
        let rules = built_in_rules(&capability);
        assert_eq!((rules[0].id, rules[0].source), (rule, layer), "{name}");
        assert_eq!(rules[0].effect, PolicyEffect::RequireApproval);
        assert!(is_process_only(&capability), "{name}");
        let answers = [
            Said::AllowedOnce,
            Said::AllowedTask,
            Said::AllowedSession,
            Said::AllowedPolicy,
        ]
        .map(|said| answer_offered(&capability, said));
        assert_eq!(answers, offered, "{name}");
        assert!(answer_offered(&capability, Said::Denied));
    }
}

// The host's built-in rule for a secret path's read, `REQUIRE_APPROVAL` for
// `workspace.secret_path_read` at the profile layer, as a classified path's
// write's is: enforced, asked about with no rule stored, a policy file's
// plain `ALLOW` does not waive it, and its `DENY` denies.
#[test]
fn a_secret_paths_read_is_asked_at_the_profile_layer_and_a_plain_allow_does_not_waive_it() {
    use oath_core::capability::BUILT_IN_SECRET_PATH_RULE;
    let w = World::new();
    let rules = built_in_rules(&"workspace.secret_path_read".parse().unwrap());
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, BUILT_IN_SECRET_PATH_RULE);
    assert_eq!(rules[0].source, PolicyLayer::Profile);
    assert_eq!(rules[0].effect, PolicyEffect::RequireApproval);
    assert!(rules[0].trusted);
    assert_ne!(
        BUILT_IN_SECRET_PATH_RULE,
        oath_core::capability::BUILT_IN_PROTECTED_PATH_RULE
    );
    let mut request = w.request("workspace.secret_path_read");
    request.resource_scope =
        oath_core::capability::ResourceScope::workspace_path(w.workspace_id, ".env").unwrap();
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::ApprovalRequired
    );
    w.rule(
        "workspace.secret_path_read",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::ApprovalRequired
    );
    let deny = w.rule(
        "workspace.secret_path_read",
        PolicyLayer::Workspace,
        PolicyEffect::Deny,
        false,
    );
    assert_eq!(
        w.broker(Vec::new()).authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}
