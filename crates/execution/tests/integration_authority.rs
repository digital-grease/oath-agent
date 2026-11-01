//! Authority over integrations: every MCP call is asked about, a person's
//! standing answer for a server covers its tools and one for a tool that tool
//! alone, a policy file's `DENY` scoped to a server denies its tools, and
//! `secrets.use` is never an agent's.

use crate::common;

use common::World;
use oath_core::capability::{
    BUILT_IN_INTEGRATION_RULE, DenialReason, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch, ResourceScope, built_in_rules,
};
use oath_core::ids::ExtensionId;
use oath_execution::{AuthorizationDecision, CapabilityBroker};

fn scope(integration: ExtensionId, tool: Option<&str>) -> ResourceScope {
    ResourceScope::Integration {
        integration_id: integration,
        item: tool.map(|t| oath_core::capability::IntegrationItem::Tool(t.to_owned())),
    }
}

fn call(
    w: &World,
    capability: &str,
    integration: ExtensionId,
    tool: &str,
) -> AuthorizationDecision {
    let mut request = w.request(capability);
    request.resource_scope = scope(integration, Some(tool));
    w.broker(Vec::new()).authorize(&request)
}

fn rule(
    w: &World,
    capability: &str,
    layer: PolicyLayer,
    effect: PolicyEffect,
    resource_scope: ResourceScope,
) -> PolicyRule {
    let rule = PolicyRule {
        id: w.ids.next_id(),
        scope: PolicyScope::Global,
        effect,
        matcher: PolicyMatcher::Capability {
            capability: capability.parse().unwrap(),
            resource: ResourceMatch::Scope { resource_scope },
        },
        constraints: Default::default(),
        source: layer,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: w.now(),
        revoked_at: None,
    };
    w.store_rule(&rule);
    rule
}

/// A person's standing answer, "always", for `capability` over `resource`:
/// raised and resolved through the approval desk, as a person's answer is.
fn standing(w: &World, capability: &str, resource: ResourceScope) {
    use oath_core::capability::{ApprovalResolution, ApprovalRisk};
    use oath_execution::{ApprovalDesk, ApprovalOutcome};
    let desk = ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );
    let mut request = w.request(capability);
    request.resource_scope = resource;
    let asked = desk
        .raise(&request, None, "an MCP call", ApprovalRisk::Unknown)
        .unwrap();
    assert!(matches!(
        desk.resolve(asked.id, ApprovalResolution::AllowedPolicy, w.principal_id)
            .unwrap(),
        ApprovalOutcome::RuleCreated { .. }
    ));
}

// With nothing stored, a call of a read tool and a call of a write tool are
// both asked about, by the built-in profile-layer rule.
#[test]
fn every_mcp_call_is_asked_about() {
    let w = World::new();
    let github = ExtensionId::generate();
    for capability in ["integration.mcp.read", "integration.mcp.write"] {
        assert_eq!(
            call(&w, capability, github, "get_issue"),
            AuthorizationDecision::ApprovalRequired,
            "{capability}"
        );
        let rules = built_in_rules(&capability.parse().unwrap());
        assert_eq!(rules[0].id, BUILT_IN_INTEGRATION_RULE);
        assert_eq!(rules[0].source, PolicyLayer::Profile);
    }
}

// A person's standing answer for a server waives the question for each of its
// tools; one for a tool, for that tool alone; and neither reaches another
// server.
#[test]
fn a_standing_answer_for_a_server_covers_its_tools_and_one_for_a_tool_that_tool() {
    let w = World::new();
    let github = ExtensionId::generate();
    let tracker = ExtensionId::generate();
    standing(&w, "integration.mcp.read", scope(github, None));
    standing(
        &w,
        "integration.mcp.write",
        scope(github, Some("create_issue")),
    );
    assert!(call(&w, "integration.mcp.read", github, "get_issue").is_allowed());
    assert!(call(&w, "integration.mcp.read", github, "search").is_allowed());
    assert!(call(&w, "integration.mcp.write", github, "create_issue").is_allowed());
    assert_eq!(
        call(&w, "integration.mcp.write", github, "delete_repo"),
        AuthorizationDecision::ApprovalRequired
    );
    assert_eq!(
        call(&w, "integration.mcp.read", tracker, "get_issue"),
        AuthorizationDecision::ApprovalRequired
    );
}

// A plain `ALLOW` from a policy file, with no person's answer behind it, does
// not waive the question.
#[test]
fn a_policy_files_allow_does_not_waive_the_question() {
    let w = World::new();
    let github = ExtensionId::generate();
    rule(
        &w,
        "integration.mcp.read",
        PolicyLayer::User,
        PolicyEffect::Allow,
        scope(github, None),
    );
    assert_eq!(
        call(&w, "integration.mcp.read", github, "get_issue"),
        AuthorizationDecision::ApprovalRequired
    );
}

// A `DENY` scoped to a server denies every tool of it, a person's standing
// answer notwithstanding.
#[test]
fn a_deny_for_a_server_denies_its_tools() {
    let w = World::new();
    let github = ExtensionId::generate();
    standing(&w, "integration.mcp.read", scope(github, None));
    let deny = rule(
        &w,
        "integration.mcp.read",
        PolicyLayer::Workspace,
        PolicyEffect::Deny,
        scope(github, None),
    );
    assert_eq!(
        call(&w, "integration.mcp.read", github, "get_issue"),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}

// `secrets.use` is the gateway's alone. An agent that asks for it is answered
// unsupported, even with a policy file allowing it and a grant naming it: no
// path from a model's request reaches credential material.
#[test]
fn secrets_use_is_never_an_agents() {
    let w = World::new();
    rule(
        &w,
        "secrets.use",
        PolicyLayer::System,
        PolicyEffect::Allow,
        ResourceScope::Workspace {
            workspace_id: w.workspace_id,
        },
    );
    let grant = w.host_grant("secrets.use");
    let broker = w.broker(vec![grant]);
    assert_eq!(
        broker.authorize(&w.request("secrets.use")),
        AuthorizationDecision::Unsupported
    );
}

// The catalog and skill capabilities are supported and scoped to the workspace,
// as every root grant is.
#[test]
fn the_catalog_and_skill_capabilities_are_enforced() {
    let w = World::new();
    for capability in [
        "integration.catalog.read",
        "integration.skill.read",
        "integration.skill.invoke",
    ] {
        let broker = w.broker(vec![w.host_grant(capability)]);
        assert!(
            broker.authorize(&w.request(capability)).is_allowed(),
            "{capability}"
        );
        assert_eq!(
            w.broker(Vec::new()).authorize(&w.request(capability)),
            AuthorizationDecision::Denied {
                reason: DenialReason::NoMatchingGrant
            },
            "{capability} without a grant"
        );
    }
}
