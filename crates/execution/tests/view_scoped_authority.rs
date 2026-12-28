//! Authority over a child's own view: what writes files or runs a process is
//! delegated only over a view of the parent's workspace that the child owns, policy
//! written for the workspace reaches what is done in its views, and an ephemeral
//! view is mounted read-write whatever the grants.

use crate::common;

use common::World;
use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    DelegationPolicy, DenialReason, GrantConstraints, GrantIssuer, GrantLifetime, PolicyEffect,
    PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{DomainEvent, NewEvent, StreamRef, WorkspaceCreated};
use oath_core::ids::{AgentId, GrantId, WorkspaceId};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_execution::delegation::{DelegationError, VIEW_ONLY};
use oath_execution::sandbox::WorkspaceAccess;
use oath_execution::{
    AuthorizationDecision, CapabilityBroker, ChildGrantRequest, GrantDelegator, derive_child_grant,
};
use oath_store::StateMutation;

fn root_record(w: &World) -> Workspace {
    Workspace {
        id: w.workspace_id,
        backend: WorkspaceBackendKind::HostDirectory,
        host_path: Some("/repo".into()),
        base_ref: None,
        base_manifest_artifact_id: None,
        parent_workspace_id: None,
        mode: WorkspaceMode::LiveRw,
        owner_agent_id: None,
        status: WorkspaceStatus::Ready,
        created_at: w.now(),
        ended_at: None,
    }
}

fn view_record(w: &World, parent: WorkspaceId, owner: AgentId, mode: WorkspaceMode) -> Workspace {
    Workspace {
        id: w.ids.next_id(),
        backend: WorkspaceBackendKind::Copy,
        host_path: None,
        base_ref: Some("blake3:00".into()),
        base_manifest_artifact_id: None,
        parent_workspace_id: Some(parent),
        mode,
        owner_agent_id: Some(owner),
        status: WorkspaceStatus::Ready,
        created_at: w.now(),
        ended_at: None,
    }
}

fn store_workspace(w: &World, workspace: &Workspace) -> Workspace {
    // A view records the manifest it was made from, which must be stored.
    let mut workspace = workspace.clone();
    if workspace.parent_workspace_id.is_some() {
        use oath_store::artifact::{ArtifactStore as _, LocalCasArtifactStore, PutRequest};
        let store = LocalCasArtifactStore::open(
            w.dir.path().join("artifacts"),
            w.db.clone(),
            w.clock.clone(),
        )
        .unwrap();
        workspace.base_manifest_artifact_id = Some(
            store
                .put(
                    b"{\"files\":{}}",
                    PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "application/json"),
                )
                .unwrap()
                .id,
        );
    }
    let stored = workspace.clone();
    let workspace = &workspace;
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(workspace.id),
                w.now(),
                DomainEvent::WorkspaceCreated(WorkspaceCreated::from(workspace)),
            )
            .build(),
            vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
        )
        .expect("store workspace");
    stored
}

/// A delegable root grant of `capability` over the world's workspace.
fn delegable(w: &World, capability: &str) -> oath_core::capability::CapabilityGrant {
    let mut grant = w.grant(
        capability,
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: w.ids.next_id(),
        },
    );
    grant.delegation_policy = DelegationPolicy::one_level();
    grant
}

fn ceiling(capability: &str) -> CapabilityCeiling {
    CapabilityCeiling {
        allowed: vec![capability.parse().unwrap()],
        delegation: DelegationPolicy::default(),
    }
}

fn request(child: AgentId, capability: &str, view: Option<&Workspace>) -> ChildGrantRequest {
    ChildGrantRequest {
        delegate: oath_execution::delegation::Delegate::Child(child),
        capability: capability.parse().unwrap(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: view.map_or_else(WorkspaceId::generate, |v| v.id),
        },
        view: view.cloned(),
        lifetime: GrantLifetime::Task,
        constraints: GrantConstraints::default(),
        expires_at: None,
        delegation: DelegationPolicy::default(),
        reason: "to a child".into(),
    }
}

// Every capability that writes or runs is delegable only over the child's own
// view; over the parent's workspace it is not delegable at all, however the
// parent's grant allows delegation.
#[test]
fn what_writes_or_runs_is_never_delegated_over_the_parents_workspace() {
    let w = World::new();
    let child = AgentId::generate();
    for capability in VIEW_ONLY {
        let parent = delegable(&w, capability);
        let mut over_workspace = request(child, capability, None);
        over_workspace.resource_scope = parent.resource_scope.clone();
        assert_eq!(
            derive_child_grant(
                &parent,
                &over_workspace,
                &ceiling(capability),
                GrantId::generate(),
                w.now()
            ),
            Err(DenialReason::NotDelegable),
            "{capability} was delegated over the parent's workspace"
        );
        let view = view_record(&w, w.workspace_id, child, WorkspaceMode::OverlayRw);
        let granted = derive_child_grant(
            &parent,
            &request(child, capability, Some(&view)),
            &ceiling(capability),
            GrantId::generate(),
            w.now(),
        )
        .unwrap_or_else(|e| panic!("{capability} over the child's view: {e:?}"));
        assert_eq!(
            granted.resource_scope,
            ResourceScope::Workspace {
                workspace_id: view.id
            }
        );
    }
    // A read is still delegable over the parent's workspace.
    let read = delegable(&w, "filesystem.read");
    let mut over_workspace = request(child, "filesystem.read", None);
    over_workspace.resource_scope = read.resource_scope.clone();
    assert!(
        derive_child_grant(
            &read,
            &over_workspace,
            &ceiling("filesystem.read"),
            GrantId::generate(),
            w.now()
        )
        .is_ok()
    );
}

// A view is an attenuation of its parent's workspace only when it is a view of
// that workspace, owned by the child receiving the grant, and not ended; a
// grant over anyone else's view, or a view of another workspace, is not
// derived.
#[test]
fn a_view_attenuates_only_when_it_is_the_childs_own_view_of_the_parents_workspace() {
    let w = World::new();
    let child = AgentId::generate();
    let parent = delegable(&w, "filesystem.write");
    let derive = |view: &Workspace| {
        derive_child_grant(
            &parent,
            &request(child, "filesystem.write", Some(view)),
            &ceiling("filesystem.write"),
            GrantId::generate(),
            w.now(),
        )
    };
    let own = view_record(&w, w.workspace_id, child, WorkspaceMode::OverlayRw);
    assert!(derive(&own).is_ok());

    let elsewhere = view_record(&w, WorkspaceId::generate(), child, WorkspaceMode::OverlayRw);
    assert_eq!(derive(&elsewhere), Err(DenialReason::NoMatchingGrant));
    let anothers = view_record(
        &w,
        w.workspace_id,
        AgentId::generate(),
        WorkspaceMode::OverlayRw,
    );
    assert_eq!(derive(&anothers), Err(DenialReason::NoMatchingGrant));
    let mut ended = own.clone();
    ended.status = WorkspaceStatus::Discarded;
    assert_eq!(derive(&ended), Err(DenialReason::NoMatchingGrant));
    let mut root_as_view = root_record(&w);
    root_as_view.owner_agent_id = Some(child);
    assert_eq!(derive(&root_as_view), Err(DenialReason::NoMatchingGrant));

    // The scope asked for must be the view named, not something else.
    let mut mismatched = request(child, "filesystem.write", Some(&own));
    mismatched.resource_scope = parent.resource_scope.clone();
    assert_eq!(
        derive_child_grant(
            &parent,
            &mismatched,
            &ceiling("filesystem.write"),
            GrantId::generate(),
            w.now()
        ),
        Err(DenialReason::NoMatchingGrant)
    );
}

// The view named for a grant is checked against the one stored, so a caller
// cannot describe a view into being.
#[test]
fn a_stored_delegation_names_the_view_as_it_is_stored() {
    let w = World::new();
    store_workspace(&w, &root_record(&w));
    let parent = delegable(&w, "filesystem.write");
    w.store_grant(&parent);
    let child = w.child_of(w.agent_id);
    let view = view_record(&w, w.workspace_id, child, WorkspaceMode::OverlayRw);
    let delegator = GrantDelegator::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );

    // Not stored yet: described, not real.
    assert!(matches!(
        delegator.delegate(
            parent.id,
            &request(child, "filesystem.write", Some(&view)),
            &ceiling("filesystem.write")
        ),
        Err(DelegationError::Refused(DenialReason::NoMatchingGrant))
    ));
    let view = store_workspace(&w, &view);
    let granted = delegator
        .delegate(
            parent.id,
            &request(child, "filesystem.write", Some(&view)),
            &ceiling("filesystem.write"),
        )
        .expect("the child's own stored view");
    assert_eq!(
        granted.resource_scope,
        ResourceScope::Workspace {
            workspace_id: view.id
        }
    );
}

fn workspace_rule(
    w: &World,
    capability: &str,
    effect: PolicyEffect,
    resource: ResourceMatch,
) -> PolicyRule {
    let rule = PolicyRule {
        id: w.ids.next_id(),
        scope: PolicyScope::Workspace {
            workspace_id: w.workspace_id,
        },
        effect,
        matcher: PolicyMatcher::Capability {
            capability: capability.parse().unwrap(),
            resource,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::Workspace,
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

// Policy is read from the root, never a view, and a rule scoped to the
// workspace, or matching it as a resource, is matched against the root a view
// was made from, so a project's DENY reaches a child's writes in its view.
#[test]
fn a_rule_for_the_workspace_reaches_what_is_done_in_its_views() {
    let w = World::new();
    store_workspace(&w, &root_record(&w));
    let view = view_record(&w, w.workspace_id, w.agent_id, WorkspaceMode::OverlayRw);
    store_workspace(&w, &view);
    let mut held = w.host_grant("filesystem.write");
    held.resource_scope = ResourceScope::Workspace {
        workspace_id: view.id,
    };
    let broker = w.broker(vec![held]);
    let in_view = || {
        let mut request = w.request("filesystem.write");
        request.workspace_id = Some(view.id);
        request.resource_scope = ResourceScope::Workspace {
            workspace_id: view.id,
        };
        request
    };
    assert!(matches!(
        broker.authorize(&in_view()),
        AuthorizationDecision::Authorized { .. }
    ));

    let deny = workspace_rule(
        &w,
        "filesystem.write",
        PolicyEffect::Deny,
        ResourceMatch::Any,
    );
    assert_eq!(
        broker.authorize(&in_view()),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}

#[test]
fn a_rule_matching_the_workspace_as_a_resource_reaches_its_views_too() {
    let w = World::new();
    store_workspace(&w, &root_record(&w));
    let view = view_record(&w, w.workspace_id, w.agent_id, WorkspaceMode::OverlayRw);
    store_workspace(&w, &view);
    let broker = w.broker(Vec::new());
    let mut request = w.request("process.exec");
    request.workspace_id = Some(view.id);
    request.resource_scope = ResourceScope::Workspace {
        workspace_id: view.id,
    };
    let rule = workspace_rule(
        &w,
        "process.exec",
        PolicyEffect::Deny,
        ResourceMatch::Scope {
            resource_scope: ResourceScope::Workspace {
                workspace_id: w.workspace_id,
            },
        },
    );
    assert_eq!(
        broker.authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: rule.id }
        }
    );
}

// As amended: an ephemeral view is mounted read-write whenever it is mounted at
// all; a hidden workspace stays hidden, and any other view or root keeps the
// grant-derived mount.
#[test]
fn an_ephemeral_view_is_mounted_read_write_whenever_it_is_mounted() {
    assert_eq!(
        WorkspaceAccess::ReadOnly.in_ephemeral_view(true),
        WorkspaceAccess::ReadWrite
    );
    assert_eq!(
        WorkspaceAccess::Hidden.in_ephemeral_view(true),
        WorkspaceAccess::Hidden
    );
    assert_eq!(
        WorkspaceAccess::ReadOnly.in_ephemeral_view(false),
        WorkspaceAccess::ReadOnly
    );
    assert_eq!(
        WorkspaceAccess::ReadWrite.in_ephemeral_view(false),
        WorkspaceAccess::ReadWrite
    );
}

// A person's answer to a question a child asked over its own view is for what
// was asked. "Once" mints a grant over the view, which answers the child's next
// identical request; "always" makes a rule for the root the view was made from,
// since policy is matched against the root and a rule naming a view would never
// apply.
#[test]
fn a_childs_question_about_its_view_is_answered_for_the_view_once_and_the_root_always() {
    use oath_core::capability::{
        ApprovalResolution, ApprovalRisk, PolicyMatcher as M, ResourceMatch as R,
    };
    use oath_execution::{ApprovalDesk, ApprovalOutcome};

    let w = World::new();
    store_workspace(&w, &root_record(&w));
    let view = store_workspace(
        &w,
        &view_record(&w, w.workspace_id, w.agent_id, WorkspaceMode::OverlayRw),
    );
    w.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let in_view = || {
        let mut request = w.request("filesystem.write");
        request.workspace_id = Some(view.id);
        request.resource_scope = ResourceScope::Workspace {
            workspace_id: view.id,
        };
        request
    };
    let broker = w.broker(Vec::new());
    assert_eq!(
        broker.authorize(&in_view()),
        AuthorizationDecision::ApprovalRequired
    );
    let desk = ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as std::sync::Arc<dyn oath_core::time::Clock>,
    );

    let once = desk
        .raise(
            &in_view(),
            None,
            "patch wants to write notes.txt",
            ApprovalRisk::Low,
        )
        .unwrap();
    let ApprovalOutcome::Granted { grant } = desk
        .resolve(once.id, ApprovalResolution::AllowedOnce, w.principal_id)
        .unwrap()
    else {
        panic!("once mints a grant");
    };
    assert_eq!(
        grant.resource_scope,
        ResourceScope::Workspace {
            workspace_id: view.id
        }
    );
    assert!(matches!(
        broker.authorize(&in_view()),
        AuthorizationDecision::Authorized { .. }
    ));

    let always = desk
        .raise(
            &in_view(),
            None,
            "patch wants to write notes.txt",
            ApprovalRisk::Low,
        )
        .unwrap();
    let ApprovalOutcome::RuleCreated { rule } = desk
        .resolve(always.id, ApprovalResolution::AllowedPolicy, w.principal_id)
        .unwrap()
    else {
        panic!("always creates a rule");
    };
    assert_eq!(
        rule.matcher,
        M::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: R::Scope {
                resource_scope: ResourceScope::Workspace {
                    workspace_id: w.workspace_id
                }
            }
        }
    );
    // What a person is shown a policy answer reaches before they choose it is
    // this rule's scope, read by the function the desk makes the rule with: the
    // root, never the view.
    assert_eq!(
        oath_execution::approval::standing_scope(&w.db, &always.resource_scope).unwrap(),
        ResourceScope::Workspace {
            workspace_id: w.workspace_id
        }
    );
    // And it answers the child's writes in the view from now on.
    assert!(matches!(
        broker.authorize(&in_view()),
        AuthorizationDecision::Authorized { .. }
    ));
}
