//! What a child is handed of its parent's extensions, as authority: the four
//! item capabilities are delegated only narrowed to one item, never whole and
//! never over the parent's workspace; and the broker refuses a child's request
//! for any item its delegation did not hand it, past its ceiling first, before
//! any rule or question, while the built-in rule still asks for what it was
//! handed and a person's standing answer covers it.

use crate::common;

use common::World;
use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, Capability, CapabilityGrant, DelegationPolicy, DenialReason,
    GrantIssuer, GrantLifetime, GrantSubject, IntegrationItem, ResourceScope,
};
use oath_core::event::{CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, ExtensionId};
use oath_execution::delegation::{ITEM_ONLY, item_only};
use oath_execution::{
    ApprovalDesk, ApprovalOutcome, AuthorizationDecision, CapabilityBroker, ChildGrantRequest,
    GrantDelegator, derive_child_grant,
};
use oath_store::StateMutation;

fn tool(integration: ExtensionId, name: &str) -> ResourceScope {
    ResourceScope::integration_item(integration, IntegrationItem::Tool(name.to_owned()))
}

/// The root's host grant of `capability` over the session's workspace,
/// delegable one level down, as `crates/runtime/src/grants.rs` issues one.
fn root_grant(w: &World, capability: &str) -> CapabilityGrant {
    let mut grant = w.host_grant(capability);
    grant.delegation_policy = DelegationPolicy::one_level();
    w.store_grant(&grant);
    grant
}

fn ceiling(capabilities: &[&str]) -> CapabilityCeiling {
    CapabilityCeiling {
        allowed: capabilities.iter().map(|c| c.parse().unwrap()).collect(),
        delegation: DelegationPolicy::default(),
    }
}

fn asked(child: AgentId, capability: &str, scope: ResourceScope) -> ChildGrantRequest {
    ChildGrantRequest {
        delegate: oath_execution::delegation::Delegate::Child(child),
        capability: capability.parse().unwrap(),
        resource_scope: scope,
        view: None,
        lifetime: GrantLifetime::Task,
        constraints: Default::default(),
        expires_at: None,
        delegation: DelegationPolicy::default(),
        reason: "handed".into(),
    }
}

/// Hand `child` the item `scope` of `capability`, derived from `parent`.
fn hand(
    w: &World,
    parent: &CapabilityGrant,
    child: AgentId,
    capability: &str,
    scope: ResourceScope,
) {
    GrantDelegator::new(w.db.clone(), w.writer.clone(), w.clock.clone())
        .delegate(
            parent.id,
            &asked(child, capability, scope),
            &ceiling(&[capability]),
        )
        .expect("the item is handed");
}

/// `child`'s request for `capability` over `scope`.
fn request_of(
    w: &World,
    child: AgentId,
    capability: &str,
    scope: ResourceScope,
) -> oath_execution::CapabilityRequest {
    let mut request = w.request(capability);
    request.agent_id = child;
    request.resource_scope = scope;
    request
}

fn questions(w: &World) -> usize {
    oath_store::repository::approval::list_for_task(&w.db.reader().unwrap(), w.task_id)
        .unwrap()
        .len()
}

// (narrower-scope term): an item capability is delegated narrowed to exactly
// one item of one integration, from the parent's grant over the session's
// workspace or over that integration; never whole, never over the workspace,
// never over a view, a skill's read as the skill itself and a tool's or an
// export's as that item; and the catalog is not among them.
#[test]
fn an_item_capability_is_delegated_only_narrowed_to_one_item() {
    let w = World::new();
    let child = w.child_of(w.agent_id);
    let tracker = ExtensionId::generate();
    let wide = ceiling(ITEM_ONLY);
    let derive = |parent: &CapabilityGrant, capability: &str, scope: ResourceScope| {
        derive_child_grant(
            parent,
            &asked(child, capability, scope),
            &wide,
            w.ids.next_id(),
            w.now(),
        )
    };
    for capability in [
        "integration.mcp.read",
        "integration.mcp.write",
        "integration.skill.invoke",
    ] {
        let parent = {
            let mut grant = w.host_grant(capability);
            grant.delegation_policy = DelegationPolicy::one_level();
            grant
        };
        let one = derive(&parent, capability, tool(tracker, "get_issue")).unwrap();
        assert_eq!(one.resource_scope, tool(tracker, "get_issue"));
        assert!(!one.delegation_policy.allowed, "one level down, no further");
        assert_eq!(
            derive(&parent, capability, ResourceScope::integration(tracker)),
            Err(DenialReason::NotDelegable),
            "{capability}: never the whole integration"
        );
        assert_eq!(
            derive(&parent, capability, parent.resource_scope.clone()),
            Err(DenialReason::NotDelegable),
            "{capability}: never the parent's workspace"
        );
        // From a parent over one integration, only an item of that one.
        let mut narrow = parent.clone();
        narrow.resource_scope = ResourceScope::integration(tracker);
        assert!(derive(&narrow, capability, tool(tracker, "get_issue")).is_ok());
        assert_eq!(
            derive(
                &narrow,
                capability,
                tool(ExtensionId::generate(), "get_issue")
            ),
            Err(DenialReason::NotDelegable),
            "{capability}: never another integration's item"
        );
    }
    // A skill's read is the skill itself, never an item of it.
    let mut parent = w.host_grant("integration.skill.read");
    parent.delegation_policy = DelegationPolicy::one_level();
    let skill = ExtensionId::generate();
    assert!(
        derive(
            &parent,
            "integration.skill.read",
            ResourceScope::integration(skill)
        )
        .is_ok()
    );
    assert_eq!(
        derive(&parent, "integration.skill.read", tool(skill, "x")),
        Err(DenialReason::NotDelegable)
    );
    // Never over a view.
    let mut over_view = asked(child, "integration.mcp.read", tool(tracker, "get_issue"));
    over_view.view = Some(oath_core::workspace::Workspace {
        id: w.ids.next_id(),
        backend: oath_core::workspace::WorkspaceBackendKind::Copy,
        host_path: None,
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: Some(w.workspace_id),
        mode: oath_core::workspace::WorkspaceMode::SnapshotRo,
        owner_agent_id: Some(child),
        status: oath_core::workspace::WorkspaceStatus::Ready,
        created_at: w.now(),
        ended_at: None,
    });
    let mut mcp = w.host_grant("integration.mcp.read");
    mcp.delegation_policy = DelegationPolicy::one_level();
    assert_eq!(
        derive_child_grant(&mcp, &over_view, &wide, w.ids.next_id(), w.now()),
        Err(DenialReason::NotDelegable)
    );
    // The catalog is not an item capability, and the profile ceiling
    // still bounds what is.
    assert!(!item_only(
        &"integration.catalog.read".parse::<Capability>().unwrap()
    ));
    assert_eq!(
        derive_child_grant(
            &mcp,
            &asked(child, "integration.mcp.read", tool(tracker, "get_issue")),
            &ceiling(&["filesystem.read"]),
            w.ids.next_id(),
            w.now(),
        ),
        Err(DenialReason::AboveProfileCeiling)
    );
}

// A child reaches exactly the item it was handed. Its call of that tool is
// asked of the person by the built-in rule, as the root's is; any other tool of
// the same integration, a resource of it, another integration's tool of the
// same name, a skill, or an export is refused before any question, as a request
// with no grant to answer it. The root, whose reach its host configures, is
// never held to this.
#[test]
fn a_child_reaches_exactly_the_tool_it_was_handed_and_nothing_else() {
    let w = World::new();
    let child = w.child_with_ceiling(w.agent_id, ITEM_ONLY);
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.read");
    hand(
        &w,
        &parent,
        child,
        "integration.mcp.read",
        tool(tracker, "get_issue"),
    );
    let broker = w.broker(Vec::new());

    assert_eq!(
        broker.authorize(&request_of(
            &w,
            child,
            "integration.mcp.read",
            tool(tracker, "get_issue")
        )),
        AuthorizationDecision::ApprovalRequired,
        "what it was handed is asked about, as the root's call is"
    );
    let asked_before = questions(&w);
    for (capability, scope) in [
        ("integration.mcp.read", tool(tracker, "list_issues")),
        ("integration.mcp.write", tool(tracker, "get_issue")),
        ("integration.mcp.read", ResourceScope::integration(tracker)),
        (
            "integration.mcp.read",
            ResourceScope::integration_item(
                tracker,
                IntegrationItem::Resource("tracker://issues/7".into()),
            ),
        ),
        (
            "integration.mcp.read",
            tool(ExtensionId::generate(), "get_issue"),
        ),
        (
            "integration.skill.read",
            ResourceScope::integration(tracker),
        ),
        ("integration.skill.invoke", tool(tracker, "get_issue")),
    ] {
        assert_eq!(
            broker.authorize(&request_of(&w, child, capability, scope.clone())),
            AuthorizationDecision::Denied {
                reason: DenialReason::NoMatchingGrant
            },
            "{capability} over {scope:?}"
        );
        assert!(
            !broker
                .preview(&request_of(&w, child, capability, scope))
                .unwrap_or(true),
            "a preview agrees"
        );
    }
    assert_eq!(
        questions(&w),
        asked_before,
        "nothing past its reach is asked"
    );
    // The root itself is asked about any tool: its reach is configured.
    assert_eq!(
        broker.authorize(&request_of(
            &w,
            w.agent_id,
            "integration.mcp.read",
            tool(tracker, "list_issues")
        )),
        AuthorizationDecision::ApprovalRequired
    );
}

// A child is held to its profile's ceiling before any reach, rule or question.
// An explorer's ceiling holds no `integration.mcp.write`, so even a write grant
// stored for it, as no delegation would ever derive, answers nothing, and
// nothing is asked.
#[test]
fn a_childs_ceiling_refuses_a_write_before_any_rule_or_question() {
    let w = World::new();
    let explorer = w.child_with_ceiling(
        w.agent_id,
        &[
            "filesystem.read",
            "integration.mcp.read",
            "integration.skill.read",
        ],
    );
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.write");
    // Forged past the delegator, which would have refused it.
    let forged = derive_child_grant(
        &parent,
        &asked(
            explorer,
            "integration.mcp.write",
            tool(tracker, "close_issue"),
        ),
        &ceiling(&["integration.mcp.write"]),
        w.ids.next_id(),
        w.now(),
    )
    .unwrap();
    w.store_grant(&forged);
    let before = questions(&w);
    assert_eq!(
        w.broker(Vec::new()).authorize(&request_of(
            &w,
            explorer,
            "integration.mcp.write",
            tool(tracker, "close_issue")
        )),
        AuthorizationDecision::Denied {
            reason: DenialReason::AboveProfileCeiling
        }
    );
    assert_eq!(questions(&w), before, "nothing is asked");
}

// A person's standing answer, the rule "from now on" writes, covers a child's
// call of the tool it was handed; it never reaches a tool the child was not
// handed, even of the same integration the answer covers whole.
#[test]
fn a_standing_answer_covers_a_childs_handed_tool_and_reaches_nothing_more() {
    let w = World::new();
    let child = w.child_with_ceiling(w.agent_id, ITEM_ONLY);
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.read");
    hand(
        &w,
        &parent,
        child,
        "integration.mcp.read",
        tool(tracker, "get_issue"),
    );
    // The person answers the root's question for the whole integration,
    // from now on.
    let desk = ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );
    let raised = desk
        .raise(
            &request_of(
                &w,
                w.agent_id,
                "integration.mcp.read",
                ResourceScope::integration(tracker),
            ),
            None,
            "an MCP call",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    assert!(matches!(
        desk.resolve(raised.id, ApprovalResolution::AllowedPolicy, w.principal_id)
            .unwrap(),
        ApprovalOutcome::RuleCreated { .. }
    ));
    let broker = w.broker(Vec::new());
    assert!(
        broker
            .authorize(&request_of(
                &w,
                child,
                "integration.mcp.read",
                tool(tracker, "get_issue")
            ))
            .is_allowed(),
        "the standing answer covers the child too"
    );
    assert_eq!(
        broker.authorize(&request_of(
            &w,
            child,
            "integration.mcp.read",
            tool(tracker, "list_issues")
        )),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        },
        "never what it was not handed"
    );
}

// A child's reach is live only while its parent's grant is: the root's grant
// revoked, the handed tool is refused, before any question.
#[test]
fn a_childs_reach_ends_with_its_parents_grant() {
    let w = World::new();
    let child = w.child_with_ceiling(w.agent_id, ITEM_ONLY);
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.read");
    hand(
        &w,
        &parent,
        child,
        "integration.mcp.read",
        tool(tracker, "get_issue"),
    );
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(parent.id),
                w.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id: parent.id,
                    reason: "no longer configured".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant {
                grant_id: parent.id,
            }],
        )
        .unwrap();
    let before = questions(&w);
    assert_eq!(
        w.broker(Vec::new()).authorize(&request_of(
            &w,
            child,
            "integration.mcp.read",
            tool(tracker, "get_issue")
        )),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
    assert_eq!(questions(&w), before);
}

// A grant handed to a child is not passed on: one level down, and the child of
// a child holds nothing of it.
#[test]
fn a_handed_item_goes_one_level_down_and_no_further() {
    let w = World::new();
    let child = w.child_with_ceiling(w.agent_id, ITEM_ONLY);
    let grandchild = w.child_with_ceiling(child, ITEM_ONLY);
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.read");
    hand(
        &w,
        &parent,
        child,
        "integration.mcp.read",
        tool(tracker, "get_issue"),
    );
    let held = oath_store::repository::grant::list_active_for_subject(
        &w.db.reader().unwrap(),
        GrantSubject::Agent(child),
    )
    .unwrap();
    let [handed] = &held[..] else {
        panic!("one grant handed: {held:?}");
    };
    assert!(matches!(handed.issued_by, GrantIssuer::Delegation { .. }));
    assert!(!handed.delegation_policy.allowed);
    assert!(matches!(
        GrantDelegator::new(w.db.clone(), w.writer.clone(), w.clock.clone()).delegate(
            handed.id,
            &asked(
                grandchild,
                "integration.mcp.read",
                tool(tracker, "get_issue")
            ),
            &ceiling(ITEM_ONLY),
        ),
        Err(oath_execution::DelegationError::Refused(
            DenialReason::NotDelegable
        ))
    ));
}

// A grant a child holds of an item it was never handed, as no answer to a
// question it could be asked would mint, answers nothing: a decision refuses
// it, and a preview and a standing check agree.
#[test]
fn a_grant_a_child_holds_past_its_reach_answers_nothing() {
    let w = World::new();
    let child = w.child_with_ceiling(w.agent_id, ITEM_ONLY);
    let tracker = ExtensionId::generate();
    let parent = root_grant(&w, "integration.mcp.read");
    hand(
        &w,
        &parent,
        child,
        "integration.mcp.read",
        tool(tracker, "get_issue"),
    );
    // Forged: an answer's grant for the session, to the child, of a tool it
    // was not handed.
    let mut forged = w.approved_grant("integration.mcp.read", GrantLifetime::Session, w.task_id);
    forged.id = w.ids.next_id();
    forged.subject = GrantSubject::Agent(child);
    forged.resource_scope = tool(tracker, "list_issues");
    w.store_grant(&forged);
    let request = request_of(
        &w,
        child,
        "integration.mcp.read",
        tool(tracker, "list_issues"),
    );
    let broker = w.broker(Vec::new());
    assert!(!broker.holds(&request), "no standing past its reach");
    assert_eq!(broker.preview(&request), Some(false));
    assert_eq!(
        broker.authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
}
