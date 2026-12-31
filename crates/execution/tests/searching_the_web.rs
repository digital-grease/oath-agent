//! Whom a person's answer about a search of the web covers.
//!
//! One is asked about for each service or deployment that answers, since each is given the
//! words. An answer for the task holds for whoever its agent gives work to while it does, and
//! only one a person gave: what nobody answered is asked about. A task let read what may be a
//! secret since is asked again, by a question no standing answer waives.

use std::sync::Arc;

use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, CapabilityGrant, DelegationPolicy, GrantConstraints,
    GrantLifetime, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantIssued, DomainEvent, NewEvent, OperationAuthorized, StreamRef,
};
use oath_core::ids::{AgentId, OperationId};
use oath_execution::delegation::{ChildGrantRequest, Delegate, derive_child_grant};
use oath_execution::{
    ApprovalDesk, ApprovalOutcome, AuthorizationDecision, CapabilityBroker as _, CapabilityRequest,
};
use oath_store::StateMutation;

use crate::common::World;

fn by(who: &str) -> ResourceScope {
    ResourceScope::Search { by: who.into() }
}

fn search(w: &World, who: &str) -> CapabilityRequest {
    let mut request = w.request("web.search");
    request.resource_scope = by(who);
    request
}

fn desk(w: &World) -> ApprovalDesk {
    ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
}

fn answered(
    w: &World,
    request: &CapabilityRequest,
    resolution: ApprovalResolution,
) -> Option<CapabilityGrant> {
    let desk = desk(w);
    let asked = desk
        .raise(request, None, "the agent asked", ApprovalRisk::Unknown)
        .unwrap();
    match desk.resolve(asked.id, resolution, w.principal_id).unwrap() {
        ApprovalOutcome::Granted { grant } => Some(*grant),
        _ => None,
    }
}

fn decide(w: &World, request: &CapabilityRequest) -> AuthorizationDecision {
    w.broker(Vec::new()).authorize(request)
}

/// Hand `parent` on to `child`, as a delegation does.
fn handed(w: &World, parent: &CapabilityGrant, child: AgentId) {
    let request = ChildGrantRequest {
        delegate: Delegate::Child(child),
        capability: parent.capability.clone(),
        resource_scope: parent.resource_scope.clone(),
        view: None,
        lifetime: GrantLifetime::Task,
        constraints: GrantConstraints::default(),
        expires_at: None,
        delegation: DelegationPolicy::default(),
        reason: "delegated".into(),
    };
    let ceiling = CapabilityCeiling {
        allowed: vec!["web.search".parse().unwrap()],
        delegation: DelegationPolicy::default(),
    };
    let grant = derive_child_grant(parent, &request, &ceiling, w.ids.next_id(), w.now()).unwrap();
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                w.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
        )
        .unwrap();
}

/// The task is let read a file that may hold a secret.
fn reads_a_secret(w: &World, task: oath_core::ids::TaskId) {
    let operation_id: OperationId = w.ids.next_id();
    w.writer
        .commit(
            NewEvent::builder(
                StreamRef::operation(operation_id),
                w.now(),
                DomainEvent::OperationAuthorized(OperationAuthorized {
                    operation_id,
                    capabilities: vec!["workspace.secret_path_read".parse().unwrap()],
                    grant_ids: Vec::new(),
                }),
            )
            .task(task)
            .build(),
            Vec::new(),
        )
        .unwrap();
}

#[test]
fn an_answer_covers_the_one_it_was_asked_about_and_whoever_is_given_the_work() {
    let w = World::new();
    let tavily = search(&w, "tavily");
    assert_eq!(decide(&w, &tavily), AuthorizationDecision::ApprovalRequired);
    let grant = answered(&w, &tavily, ApprovalResolution::AllowedTask).unwrap();
    assert!(matches!(
        decide(&w, &tavily),
        AuthorizationDecision::Authorized { .. }
    ));
    assert_eq!(
        decide(&w, &search(&w, "deployment:haiku")),
        AuthorizationDecision::ApprovalRequired,
        "another is given the words, so another is asked about"
    );

    let child = w.child_with_ceiling(w.agent_id, &["web.search"]);
    let task = oath_store::repository::agent::get_agent(&w.db.reader().unwrap(), child)
        .unwrap()
        .unwrap()
        .task_id;
    let of_child = CapabilityRequest {
        agent_id: child,
        task_id: task,
        ..search(&w, "tavily")
    };
    assert_eq!(
        decide(&w, &of_child),
        AuthorizationDecision::ApprovalRequired
    );
    handed(&w, &grant, child);
    assert!(matches!(
        decide(&w, &of_child),
        AuthorizationDecision::Authorized { .. }
    ));
    // What the one that gave it its work was let read may be in what it was given.
    reads_a_secret(&w, w.task_id);
    assert_eq!(
        decide(&w, &of_child),
        AuthorizationDecision::ApprovalRequired
    );
}

// A host's own grant of the capability waives no question, the agent's nor a child's that was
// handed it.
#[test]
fn what_no_person_answered_waives_nothing() {
    let w = World::new();
    let mut host = w.host_grant("web.search");
    host.resource_scope = by("tavily");
    host.delegation_policy = DelegationPolicy::one_level();
    w.store_grant(&host);
    let tavily = search(&w, "tavily");
    assert_eq!(decide(&w, &tavily), AuthorizationDecision::ApprovalRequired);
    let child = w.child_with_ceiling(w.agent_id, &["web.search"]);
    handed(&w, &host, child);
    let task = oath_store::repository::agent::get_agent(&w.db.reader().unwrap(), child)
        .unwrap()
        .unwrap()
        .task_id;
    let of_child = CapabilityRequest {
        agent_id: child,
        task_id: task,
        ..search(&w, "tavily")
    };
    assert_eq!(
        decide(&w, &of_child),
        AuthorizationDecision::ApprovalRequired
    );
}

// A standing answer covers a task until that task is let read what may be a secret; then only
// an answer to the question asked since does, once or for the task.
#[test]
fn a_secret_read_since_asks_again_whatever_was_allowed() {
    let w = World::new();
    let tavily = search(&w, "tavily");
    assert!(answered(&w, &tavily, ApprovalResolution::AllowedPolicy).is_none());
    assert!(matches!(
        decide(&w, &tavily),
        AuthorizationDecision::Authorized { .. }
    ));
    reads_a_secret(&w, w.task_id);
    assert_eq!(decide(&w, &tavily), AuthorizationDecision::ApprovalRequired);
    let desk = desk(&w);
    let asked = desk
        .raise(&tavily, None, "the agent asked", ApprovalRisk::Unknown)
        .unwrap();
    assert!(asked.reason.contains("may be a secret"), "{}", asked.reason);
    assert!(
        desk.resolve(asked.id, ApprovalResolution::AllowedPolicy, w.principal_id)
            .is_err(),
        "no answer to it outlives its task"
    );
    desk.resolve(asked.id, ApprovalResolution::AllowedTask, w.principal_id)
        .unwrap();
    assert!(matches!(
        decide(&w, &tavily),
        AuthorizationDecision::Authorized { .. }
    ));
    reads_a_secret(&w, w.task_id);
    assert_eq!(decide(&w, &tavily), AuthorizationDecision::ApprovalRequired);
}

// An answer covers what was so of its task when it was asked for and nothing that came after,
// whichever came first: a secret read after private data was, or private data after a secret.
#[test]
fn an_answer_covers_nothing_that_came_about_after_it_was_asked_for() {
    for private_first in [true, false] {
        let w = World::new();
        let mail = crate::private_data_taint::integration(
            &w,
            "mail",
            oath_core::extension::ExtensionSource::User,
            Some(oath_core::extension::DataClass::Private),
        );
        let tavily = search(&w, "tavily");
        let comes = |private: bool| {
            if private {
                crate::private_data_taint::taint(&w, w.task_id, mail);
            } else {
                reads_a_secret(&w, w.task_id);
            }
        };
        comes(private_first);
        answered(&w, &tavily, ApprovalResolution::AllowedTask).unwrap();
        assert!(matches!(
            decide(&w, &tavily),
            AuthorizationDecision::Authorized { .. }
        ));
        comes(!private_first);
        assert_eq!(decide(&w, &tavily), AuthorizationDecision::ApprovalRequired);
        let asked = desk(&w)
            .raise(&tavily, None, "the agent asked", ApprovalRisk::Unknown)
            .unwrap();
        for named in ["may be a secret", "integration mail"] {
            assert!(asked.reason.contains(named), "{}", asked.reason);
        }
        answered(&w, &tavily, ApprovalResolution::AllowedTask).unwrap();
        assert!(matches!(
            decide(&w, &tavily),
            AuthorizationDecision::Authorized { .. }
        ));
    }
}

// Searches asked about side by side are one question, unless something came about between them;
// two changes to publish never are, whatever is answered of one.
#[test]
fn only_searches_asked_about_side_by_side_are_one_question() {
    let w = World::new();
    let desk = desk(&w);
    let raise = |request: &CapabilityRequest| {
        desk.raise(request, None, "the agent asked", ApprovalRisk::Unknown)
            .unwrap()
    };
    let beside = |request: &CapabilityRequest, between: &dyn Fn()| {
        let first = raise(request);
        between();
        let second = raise(request);
        desk.resolve(first.id, ApprovalResolution::AllowedTask, w.principal_id)
            .unwrap();
        let covered = desk
            .covered_by(&first, ApprovalResolution::AllowedTask)
            .unwrap();
        (second.id, covered)
    };
    let (second, covered) = beside(&search(&w, "tavily"), &|| {});
    assert_eq!(covered, [second]);
    let (_, covered) = beside(&search(&w, "exa"), &|| reads_a_secret(&w, w.task_id));
    assert_eq!(covered, []);
    let (_, covered) = beside(&w.request("workspace.publish"), &|| {});
    assert_eq!(covered, []);
}

// One allowed once is allowed for its own words: let go of with its call never sent, it answers
// no other search, which its scope could not tell from it.
#[test]
fn a_search_allowed_once_answers_no_other() {
    let w = World::new();
    let grant = answered(&w, &search(&w, "tavily"), ApprovalResolution::AllowedOnce).unwrap();
    assert_eq!(grant.held_for_operation_id, None);
    let mut other = search(&w, "tavily");
    other.operation = Some(oath_execution::OperationBinding {
        operation_id: w.ids.next_id(),
        requested_by: w.ids.next_id(),
    });
    assert_eq!(decide(&w, &other), AuthorizationDecision::ApprovalRequired);
}

// A policy file that denies it is answered by nobody: not by what a person allows, and no
// question is raised.
#[test]
fn a_policys_refusal_is_no_question() {
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let w = World::new();
    let tavily = search(&w, "tavily");
    answered(&w, &tavily, ApprovalResolution::AllowedTask).unwrap();
    w.rule("web.search", PolicyLayer::User, PolicyEffect::Deny, true);
    assert!(matches!(
        decide(&w, &tavily),
        AuthorizationDecision::Denied { .. }
    ));
}
