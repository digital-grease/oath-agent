//! Integration tests for the inference pipeline's current-state tables and for
//! the projection watermarks that sit beside them.
//!
//! The four inference tables record one pass in the only order permits — demand,
//! route, manifest, invocation — so most of these tests drive a whole pass and
//! then ask the repository what it can still answer afterwards: what the router
//! considered, what the model was actually given, and how little the provider
//! handle was worth .

use crate::common;

use common::{Bootstrap, Harness};

use oath_core::artifact::{ArtifactContentState, ArtifactKind};
use oath_core::authority::EvidenceAuthority;
use oath_core::context::{
    CandidateCoverage, ContextAuthority, ContextDemand, ContextManifest, ContextPriority,
    ExcludedCandidate, Fidelity, FragmentKind, Freshness, SelectedFragment, SemanticRole,
};
use oath_core::event::{
    ContextCompiled, ContextDemandPlanned, DomainEvent, EventEnvelope, GlobalSeq,
    InferenceInvocationCompleted, InferenceInvocationStarted, NewEvent, RouteSelected, StreamRef,
};
use oath_core::ids::ArtifactId;
use oath_core::ids::{DeploymentId, InvocationId, ModelId, RouteDecisionId, TurnId};
use oath_core::inference::{
    AdmittedSpend, Billing, CandidateScore, FinishReason, InferenceInvocation, InvocationStatus,
    Modality, ProviderStateRef, ReasoningIntensity, RouteDecision, RouteExclusion,
    StructuredOutputMechanism, Usage,
};
use oath_store::artifact::{ArtifactCatalog, ArtifactStore, PutRequest, SqliteArtifactCatalog};
use oath_store::repository::{inference, projection};
use oath_store::{EventStore, SqliteEventStore, StateMutation, StoreError, StoreResult};

// --------------------------------------------------------------------------------
// Fixtures
// --------------------------------------------------------------------------------

/// One complete pass through the pipeline, as it was written.
#[derive(Debug)]
struct Pass {
    demand: ContextDemand,
    route: RouteDecision,
    manifest: ContextManifest,
    invocation: InferenceInvocation,
}

/// A demand with every optional field populated, so a round trip has something
/// to lose.
fn a_demand(h: &Harness, b: &Bootstrap, turn_id: TurnId) -> ContextDemand {
    // A warm route from an earlier turn. The column carries no foreign key: a
    // cache hint is a hint, and the route it names may have been pruned.
    let warm_route: RouteDecisionId = h.world.next_id();
    ContextDemand {
        id: h.world.next_id(),
        session_id: b.session_id,
        turn_id: Some(turn_id),
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        mandatory_semantic_roles: vec![
            SemanticRole::SystemPolicy,
            SemanticRole::CurrentUser,
            SemanticRole::TaskState,
        ],
        estimated_mandatory_tokens: 4_096,
        estimated_desired_tokens: 32_768,
        expected_output_tokens: 2_048,
        minimum_output_capacity: Some(1_024),
        modality_requirements: vec![Modality::Text, Modality::Image],
        tool_requirements: vec!["fs.read".into(), "process.run".into()],
        structured_output_required: true,
        // Set, so a column dropped on the way shows.
        local_deployment_required: true,
        stable_prefix_fingerprint: Some("blake3:0f1e2d3c".into()),
        cache_affinity_hint: Some(warm_route),
        created_at: h.now(),
    }
}

/// A route that kept one candidate and threw one away.
fn a_route(h: &Harness) -> RouteDecision {
    let chosen_model: ModelId = h.world.next_id();
    let chosen_deployment: DeploymentId = h.world.next_id();
    let rejected_model: ModelId = h.world.next_id();
    let rejected_deployment: DeploymentId = h.world.next_id();
    RouteDecision {
        id: h.world.next_id(),
        inference_intent_id: h.world.next_id(),
        selected_model_id: chosen_model,
        selected_deployment_id: chosen_deployment,
        selected_credential_binding_id: Some(h.world.next_id()),
        candidate_scores: vec![CandidateScore {
            model_id: chosen_model,
            deployment_id: chosen_deployment,
            score: 0.87,
        }],
        exclusions: vec![RouteExclusion {
            model_id: rejected_model,
            deployment_id: rejected_deployment,
            reason: "deployment does not serve the image modality".into(),
        }],
        reasoning_effort: ReasoningIntensity::High,
        // 52 lease arrives with route stickiness; the column is nullable
        // precisely so a decision taken without one is representable.
        route_lease_id: None,
        policy_version: "routing/2026-02-01".into(),
        created_at: h.now(),
        fallback_step: None,
        // The level a person preferred, which `High` met exactly: stored
        // beside the level asked.
        reasoning_asked: Some(ReasoningIntensity::High),
    }
}

/// A manifest naming both what survived compilation and what did not.
fn a_manifest(
    h: &Harness,
    b: &Bootstrap,
    turn_id: TurnId,
    demand: &ContextDemand,
    route: &RouteDecision,
) -> ContextManifest {
    ContextManifest {
        id: h.world.next_id(),
        session_id: b.session_id,
        turn_id: Some(turn_id),
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        context_demand_id: demand.id,
        route_decision_id: route.id,
        model_constraints_fingerprint: "blake3:constraints-v4".into(),
        context_limit: 200_000,
        input_budget: 180_000,
        output_reserve: 20_000,
        selected_fragments: vec![
            SelectedFragment {
                fragment_id: h.world.next_id(),
                kind: FragmentKind::Policy,
                semantic_role: SemanticRole::SystemPolicy,
                source_ref: "policy://runtime/base".into(),
                fidelity: Fidelity::Full,
                token_cost: 900,
                reason: "P0 policy is never evicted".into(),
                context_authority: ContextAuthority::AdminSystemPolicy,
                evidence_authority: None,
                freshness: Freshness::Static,
                priority: Some(ContextPriority::Policy),
            },
            SelectedFragment {
                fragment_id: h.world.next_id(),
                kind: FragmentKind::Memory,
                semantic_role: SemanticRole::MemoryEvidence,
                source_ref: "memory://canonical/42".into(),
                fidelity: Fidelity::Gist,
                token_cost: 120,
                reason: "recalled for the current objective, compressed to fit".into(),
                context_authority: ContextAuthority::RetrievedMemory,
                evidence_authority: Some(EvidenceAuthority::UserExplicit),
                freshness: Freshness::SourceHash {
                    hash: "blake3:aa".into(),
                },
                priority: Some(ContextPriority::WorkingSet),
            },
        ],
        excluded_candidates: vec![ExcludedCandidate {
            fragment_id: h.world.next_id(),
            source_ref: Some("memory://canonical/7".into()),
            reason: "below the input budget cut line at P5".into(),
        }],
        excluded_candidates_coverage: CandidateCoverage::Complete,
        optional_budget: Some(24_000),
        created_at: h.now(),
    }
}

/// An invocation as it starts: no completion, no usage worth reporting yet.
fn an_invocation(
    h: &Harness,
    route: &RouteDecision,
    manifest: &ContextManifest,
    provider_handle: Option<&str>,
) -> InferenceInvocation {
    InferenceInvocation {
        id: h.world.next_id(),
        route_decision_id: route.id,
        context_manifest_id: manifest.id,
        status: InvocationStatus::Started,
        started_at: h.now(),
        completed_at: None,
        usage: Usage::default(),
        finish_reason: None,
        // Diagnostic-only identifiers, deliberately independent of the
        // continuation handle so a test can vary one without the other.
        provider_request_id: None,
        provider_response_id: None,
        provider_state_ref: provider_handle.map(|handle| ProviderStateRef {
            route_decision_id: route.id,
            handle: handle.to_owned(),
        }),
        structured_output_mechanism: None,
        output_schema_artifact_ref: None,
        output_schema_digest: None,
        attempt_index: 1,
        retry_of_invocation_id: None,
        continues_invocation_id: None,
        retry_reason: None,
        error_class: None,
        reasoning_carried: None,
        admitted: None,
        billing: None,
    }
}

fn commit_demand(h: &Harness, b: &Bootstrap, demand: &ContextDemand) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::turn(demand.turn_id.unwrap()),
            h.now(),
            DomainEvent::ContextDemandPlanned(ContextDemandPlanned {
                context_demand_id: demand.id,
                estimated_mandatory_tokens: demand.estimated_mandatory_tokens,
                estimated_desired_tokens: demand.estimated_desired_tokens,
                expected_output_tokens: demand.expected_output_tokens,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .turn(demand.turn_id.unwrap())
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::InsertContextDemand(Box::new(demand.clone()))],
    )
}

fn commit_route(
    h: &Harness,
    b: &Bootstrap,
    turn_id: TurnId,
    route: &RouteDecision,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::turn(turn_id),
            h.now(),
            DomainEvent::RouteSelected(RouteSelected {
                route_decision_id: route.id,
                inference_intent_id: route.inference_intent_id,
                selected_model_id: route.selected_model_id,
                selected_deployment_id: route.selected_deployment_id,
                reasoning_effort: route.reasoning_effort,
                reasoning_asked: route.reasoning_asked,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .turn(turn_id)
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::InsertRouteDecision(Box::new(route.clone()))],
    )
}

fn commit_manifest(
    h: &Harness,
    b: &Bootstrap,
    manifest: &ContextManifest,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::turn(manifest.turn_id.unwrap()),
            h.now(),
            DomainEvent::ContextCompiled(ContextCompiled {
                context_manifest_id: manifest.id,
                selected_fragment_count: manifest.selected_fragments.len() as u32,
                excluded_candidate_count: manifest.excluded_candidates.len() as u32,
                input_budget: manifest.input_budget,
                output_reserve: manifest.output_reserve,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .turn(manifest.turn_id.unwrap())
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::InsertContextManifest(Box::new(
            manifest.clone(),
        ))],
    )
}

fn commit_invocation(
    h: &Harness,
    b: &Bootstrap,
    invocation: &InferenceInvocation,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::inference(invocation.id),
            h.now(),
            DomainEvent::InferenceInvocationStarted(InferenceInvocationStarted {
                invocation_id: invocation.id,
                route_decision_id: invocation.route_decision_id,
                context_manifest_id: invocation.context_manifest_id,
                attempt_index: 1,
                retry_of_invocation_id: None,
                continues_invocation_id: None,
                retry_reason: None,
                admitted: None,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::InsertInferenceInvocation(Box::new(
            invocation.clone(),
        ))],
    )
}

/// Close one invocation with a given outcome.
///
/// Completion is the only path that writes a status after the row exists, so it
/// is also the only path through which a widened vocabulary can be exercised.
fn commit_completion(
    h: &Harness,
    b: &Bootstrap,
    invocation_id: InvocationId,
    status: InvocationStatus,
    finish_reason: FinishReason,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::inference(invocation_id),
            h.now(),
            DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                invocation_id,
                finish_reason,
                usage: Usage::default(),
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: None,
                billing: None,
                goes_on: false,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::CompleteInferenceInvocation {
            invocation_id,
            status,
            usage: Usage::default(),
            finish_reason: Some(finish_reason),
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing: None,
        }],
    )
}

/// Demand, route, manifest, invocation — committed in the order.
fn commit_pass(h: &Harness, b: &Bootstrap, turn_id: TurnId, provider_handle: Option<&str>) -> Pass {
    let demand = a_demand(h, b, turn_id);
    commit_demand(h, b, &demand).expect("commit the context demand");
    let route = a_route(h);
    commit_route(h, b, turn_id, &route).expect("commit the route decision");
    let manifest = a_manifest(h, b, turn_id, &demand, &route);
    commit_manifest(h, b, &manifest).expect("commit the context manifest");
    let invocation = an_invocation(h, &route, &manifest, provider_handle);
    commit_invocation(h, b, &invocation).expect("commit the inference invocation");
    Pass {
        demand,
        route,
        manifest,
        invocation,
    }
}

/// Advance one projector's watermark. Current state is only ever written
/// alongside an event, so the advance rides on an ordinary session event.
fn advance_offset(h: &Harness, b: &Bootstrap, projector: &str, position: GlobalSeq) {
    h.writer
        .commit(
            h.user_message(b.session_id, "an event the projector consumed"),
            vec![StateMutation::SetProjectionOffset {
                projector: projector.to_owned(),
                last_global_seq: position,
            }],
        )
        .expect("commit the projection watermark");
}

/// Drop one projector's watermark.
///
/// Dropping a projection is an operator action on derived data rather than a
/// domain event, so it has no [`StateMutation`] — but it is still a write, so it
/// goes through the writer that owns the write connection rather than a
/// connection of the test's own.
fn reset_offset(h: &Harness, projector: &str) -> bool {
    h.writer
        .reset_projection(projector)
        .expect("reset the watermark")
}

// --------------------------------------------------------------------------------
// Context demands
// --------------------------------------------------------------------------------

#[test]
fn a_context_demand_round_trips_every_requirement_it_records() {
    // The demand is the pre-route estimate routing is fed, so every requirement
    // in it has to survive storage intact — a lost modality or a lost tool would
    // route the next turn to a model that cannot serve it.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_demand(&reader, demand.id)
        .expect("read the demand back")
        .expect("the demand was committed");

    assert_eq!(stored, demand, "every field of the demand round trips");
    assert_eq!(
        stored.mandatory_semantic_roles,
        vec![
            SemanticRole::SystemPolicy,
            SemanticRole::CurrentUser,
            SemanticRole::TaskState
        ],
        "the roles that must be present survive in order"
    );
    assert_eq!(
        stored.modality_requirements,
        vec![Modality::Text, Modality::Image]
    );
    assert_eq!(
        stored.tool_requirements,
        vec!["fs.read".to_owned(), "process.run".to_owned()]
    );
    assert!(
        stored.structured_output_required,
        "the 0/1 column decodes back to a bool"
    );
    assert_eq!(stored.minimum_output_capacity, Some(1_024));
    assert_eq!(stored.cache_affinity_hint, demand.cache_affinity_hint);
}

#[test]
fn a_demand_with_no_optional_requirements_reads_back_absent_rather_than_zero() {
    // An absent minimum output capacity means "no floor", not "a floor of zero";
    // collapsing the two would let routing pick a model with no room to answer.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = ContextDemand {
        task_id: None,
        minimum_output_capacity: None,
        stable_prefix_fingerprint: None,
        cache_affinity_hint: None,
        mandatory_semantic_roles: Vec::new(),
        modality_requirements: Vec::new(),
        tool_requirements: Vec::new(),
        structured_output_required: false,
        local_deployment_required: false,
        ..a_demand(&h, &b, turn_id)
    };
    commit_demand(&h, &b, &demand).expect("commit the context demand");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_demand(&reader, demand.id)
        .expect("read the demand back")
        .expect("the demand was committed");

    assert_eq!(stored, demand);
    assert_eq!(stored.minimum_output_capacity, None, "absent is not zero");
    assert_eq!(stored.task_id, None);
    assert!(stored.mandatory_semantic_roles.is_empty());
    assert!(!stored.structured_output_required);
}

#[test]
fn the_same_context_demand_cannot_be_recorded_twice() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");
    let err = commit_demand(&h, &b, &demand).expect_err("a demand id is claimed once");

    assert!(
        matches!(
            err,
            StoreError::AlreadyExists {
                entity: "context demand",
                ..
            }
        ),
        "expected a duplicate demand, got {err}"
    );
}

#[test]
fn an_unknown_context_demand_is_not_found() {
    let h = Harness::new();
    let reader = h.db.reader().expect("open a reader");
    let missing = inference::get_demand(&reader, h.world.next_id()).expect("query the table");
    assert!(
        missing.is_none(),
        "a demand that was never written must not be invented"
    );
}

// --------------------------------------------------------------------------------
// Route decisions
// --------------------------------------------------------------------------------

#[test]
fn a_route_decision_keeps_the_candidate_it_chose_and_the_one_it_excluded() {
    // A routing outcome must be auditable, which means the score of what won
    // and the reason what lost was dropped both outlive the decision. A route
    // that stored only its winner could not be reviewed.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let route = a_route(&h);
    commit_route(&h, &b, turn_id, &route).expect("commit the route decision");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_route(&reader, route.id)
        .expect("read the route back")
        .expect("the route was committed");

    assert_eq!(stored, route, "every field of the decision round trips");
    assert_eq!(
        stored.candidate_scores.len(),
        1,
        "the scored candidate survives the round trip"
    );
    assert_eq!(
        stored.exclusions.len(),
        1,
        "so does the one that never reached scoring"
    );

    let scored = &stored.candidate_scores[0];
    assert_eq!(
        scored.model_id, stored.selected_model_id,
        "the winner is in the audit list"
    );
    assert!(
        (scored.score - 0.87).abs() < f64::EPSILON,
        "its score survives as a number, not a rounding"
    );

    let excluded = &stored.exclusions[0];
    assert_eq!(
        excluded.reason, "deployment does not serve the image modality",
        "why it lost is what makes the decision auditable"
    );
    assert_ne!(excluded.deployment_id, stored.selected_deployment_id);
    assert!(
        stored
            .candidate_scores
            .iter()
            .all(|c| c.deployment_id != excluded.deployment_id),
        "the two lists are disjoint, so nothing is both scored and excluded"
    );
    assert_eq!(
        stored.route_lease_id, None,
        "a build with no stability lease stores none rather than inventing one"
    );
    assert_eq!(
        stored.selected_credential_binding_id, route.selected_credential_binding_id,
        "credential selection is audited too"
    );
    assert_eq!(stored.reasoning_effort, ReasoningIntensity::High);
    assert_eq!(stored.policy_version, "routing/2026-02-01");
}

#[test]
fn the_same_route_decision_cannot_be_recorded_twice() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let route = a_route(&h);
    commit_route(&h, &b, turn_id, &route).expect("commit the route decision");
    let err = commit_route(&h, &b, turn_id, &route).expect_err("a route id is claimed once");

    assert!(
        matches!(
            err,
            StoreError::AlreadyExists {
                entity: "route decision",
                ..
            }
        ),
        "expected a duplicate route, got {err}"
    );
}

// --------------------------------------------------------------------------------
// Context manifests
// --------------------------------------------------------------------------------

#[test]
fn a_context_manifest_round_trips_what_was_kept_and_what_was_dropped() {
    // The manifest is the durable answer to "what did the model actually have
    // access to?". Both halves matter — the fragment that was included at a
    // given fidelity, and the candidate that was not.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let pass = commit_pass(&h, &b, turn_id, None);

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_manifest(&reader, pass.manifest.id)
        .expect("read the manifest back")
        .expect("the manifest was committed");

    assert_eq!(
        stored, pass.manifest,
        "every field of the manifest round trips"
    );
    assert_eq!(
        stored.context_demand_id, pass.demand.id,
        "it names the demand it satisfied"
    );
    assert_eq!(
        stored.route_decision_id, pass.route.id,
        "and the route it compiled against"
    );
    assert_eq!(stored.context_limit, 200_000);
    assert_eq!(stored.input_budget, 180_000);
    assert_eq!(
        stored.output_reserve, 20_000,
        "the output reserve is part of the record"
    );

    let policy = &stored.selected_fragments[0];
    assert_eq!(policy.semantic_role, SemanticRole::SystemPolicy);
    assert_eq!(policy.fidelity, Fidelity::Full);
    assert_eq!(
        policy.context_authority,
        ContextAuthority::AdminSystemPolicy
    );
    assert_eq!(
        policy.evidence_authority, None,
        "policy has authority, not evidence"
    );
    assert_eq!(policy.freshness, Freshness::Static);

    let memory = &stored.selected_fragments[1];
    assert_eq!(memory.kind, FragmentKind::Memory);
    assert_eq!(
        memory.fidelity,
        Fidelity::Gist,
        "the fidelity it was rendered at survives"
    );
    assert_eq!(memory.context_authority, ContextAuthority::RetrievedMemory);
    assert_eq!(
        memory.evidence_authority,
        Some(EvidenceAuthority::UserExplicit),
        "the two authority axes stay apart across storage"
    );
    assert_eq!(
        memory.freshness,
        Freshness::SourceHash {
            hash: "blake3:aa".into()
        },
        "the source hash is what makes staleness detectable later"
    );

    assert_eq!(stored.excluded_candidates.len(), 1);
    assert_eq!(
        stored.excluded_candidates[0].reason, "below the input budget cut line at P5",
        "why a candidate was dropped is kept, not just that it was"
    );
    // An exclusion names what was dropped, and the manifest says whether its
    // excluded list is whole. Both survive storage, or absence from the list
    // could never be read as "not a candidate".
    assert_eq!(
        stored.excluded_candidates[0].source_ref.as_deref(),
        Some("memory://canonical/7"),
        "what was dropped is kept, not only that something was"
    );
    assert_eq!(
        stored.excluded_candidates_coverage,
        CandidateCoverage::Complete
    );
}

#[test]
fn a_manifest_whose_route_is_missing_is_refused_until_the_route_exists() {
    // Final compilation happens *after* routing, so a manifest cannot predate
    // its route. The foreign key enforces it rather than trusting callers to
    // write the two in order.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let store = SqliteEventStore::from_writer(&h.writer);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");
    // Built, deliberately not committed: routing has not happened yet.
    let route = a_route(&h);
    let manifest = a_manifest(&h, &b, turn_id, &demand, &route);

    let head_before = store.head().expect("read the ledger head");
    commit_manifest(&h, &b, &manifest).expect_err("a manifest may not predate its route");

    {
        let reader = h.db.reader().expect("open a reader");
        assert!(
            inference::get_manifest(&reader, manifest.id)
                .expect("query the table")
                .is_none(),
            "the rejected manifest left no row behind"
        );
    }
    assert_eq!(
        store.head().expect("read the ledger head"),
        head_before,
        "the compilation event rolled back with the rejected row"
    );

    // The very same manifest is accepted once the route it names is stored,
    // which is what makes this the foreign key and not some other objection.
    commit_route(&h, &b, turn_id, &route).expect("commit the route decision");
    commit_manifest(&h, &b, &manifest).expect("commit the context manifest");

    let reader = h.db.reader().expect("open a reader");
    assert_eq!(
        inference::get_manifest(&reader, manifest.id).expect("read the manifest back"),
        Some(manifest),
        "with its route in place the identical manifest stores"
    );
}

#[test]
fn a_manifest_refused_for_a_missing_route_is_not_reported_as_a_duplicate() {
    // A foreign-key failure carries the same primary error code a duplicate key
    // does, so conflating them would report a manifest whose route does not
    // exist as `AlreadyExists` — telling a caller to stop retrying when what it
    // should do is write the route first.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");
    let route = a_route(&h);
    let manifest = a_manifest(&h, &b, turn_id, &demand, &route);

    let err = commit_manifest(&h, &b, &manifest).expect_err("a manifest may not predate its route");
    assert!(
        matches!(err, StoreError::MissingReference { .. }),
        "a missing route is a missing reference, not a duplicate manifest id: {err}"
    );
}

#[test]
fn list_manifests_for_turn_returns_that_turns_compilations_oldest_first() {
    // A turn may invoke a model several times and each invocation compiles its
    // own context, so the per-turn list is the diagnostic view. It is ordered
    // by when compilation happened, not by the order rows happened to be
    // written.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let other_turn = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");
    let route = a_route(&h);
    commit_route(&h, &b, turn_id, &route).expect("commit the route decision");

    // Built oldest first, then written newest first, so insert order and
    // compilation order disagree.
    let earlier = a_manifest(&h, &b, turn_id, &demand, &route);
    let later = a_manifest(&h, &b, turn_id, &demand, &route);
    let elsewhere = a_manifest(&h, &b, other_turn, &demand, &route);
    assert!(
        earlier.created_at < later.created_at,
        "the fixture clock advanced"
    );
    commit_manifest(&h, &b, &later).expect("commit the second compilation");
    commit_manifest(&h, &b, &earlier).expect("commit the first compilation");
    commit_manifest(&h, &b, &elsewhere).expect("commit another turn's compilation");

    let reader = h.db.reader().expect("open a reader");
    let listed = inference::list_manifests_for_turn(&reader, turn_id).expect("list the turn");

    assert_eq!(
        listed.iter().map(|m| m.id).collect::<Vec<_>>(),
        vec![earlier.id, later.id],
        "oldest compilation first, regardless of write order"
    );
    assert!(
        !listed.iter().any(|m| m.id == elsewhere.id),
        "another turn's compilation must not leak into this turn's record"
    );
    assert_eq!(
        inference::list_manifests_for_turn(&reader, other_turn)
            .expect("list the other turn")
            .len(),
        1,
        "the other turn keeps its own single compilation"
    );
    assert!(
        inference::list_manifests_for_turn(&reader, common::turn_id(&h.world))
            .expect("list a turn that never ran")
            .is_empty(),
        "a turn that never compiled anything lists nothing"
    );
}

// --------------------------------------------------------------------------------
// Inference invocations
// --------------------------------------------------------------------------------

#[test]
fn an_inference_invocation_round_trips_while_it_is_still_in_flight() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let pass = commit_pass(&h, &b, turn_id, Some("resp_01HQ"));

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_invocation(&reader, pass.invocation.id)
        .expect("read the invocation back")
        .expect("the invocation was committed");

    assert_eq!(
        stored, pass.invocation,
        "every field of the invocation round trips"
    );
    assert_eq!(stored.status, InvocationStatus::Started);
    assert_eq!(
        stored.completed_at, None,
        "an invocation in flight has no end"
    );
    assert_eq!(stored.finish_reason, None);
    assert_eq!(
        stored.usage,
        Usage::default(),
        "nothing is reported before it finishes"
    );
    assert_eq!(stored.route_decision_id, pass.route.id);
    assert_eq!(
        stored.context_manifest_id, pass.manifest.id,
        "it names what it was given"
    );
    assert_eq!(
        stored.provider_state_ref,
        Some(ProviderStateRef {
            route_decision_id: pass.route.id,
            handle: "resp_01HQ".into()
        }),
        "a continuation handle is bound to the route it came from"
    );
}

#[test]
fn completing_an_invocation_records_its_status_usage_and_finish_reason() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let pass = commit_pass(&h, &b, turn_id, Some("resp_01HQ"));

    let usage = Usage {
        input_tokens: 12_345,
        output_tokens: 678,
        reasoning_tokens: Some(910),
        thinking_tokens: None,
        cached_input_tokens: Some(8_192),
        cache_write_tokens: None,
        lasting_cache_write_tokens: None,
        sound_millis: None,
        price_percent: None,
        cost_micros: Some(4_200),
        provider_reported: true,
        cost_source: None,
        searches: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(pass.invocation.id),
                h.now(),
                DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                    invocation_id: pass.invocation.id,
                    finish_reason: FinishReason::ToolCall,
                    usage,
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing: None,
                    goes_on: false,
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .agent(b.agent_id)
            .build(),
            vec![StateMutation::CompleteInferenceInvocation {
                invocation_id: pass.invocation.id,
                status: InvocationStatus::Completed,
                usage,
                finish_reason: Some(FinishReason::ToolCall),
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: None,
                billing: None,
            }],
        )
        .expect("commit the completion");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_invocation(&reader, pass.invocation.id)
        .expect("read the invocation back")
        .expect("the invocation was committed");

    assert_eq!(stored.status, InvocationStatus::Completed);
    assert_eq!(
        stored.finish_reason,
        Some(FinishReason::ToolCall),
        "a tool call is not a stop"
    );
    assert_eq!(stored.usage, usage, "every accounting field is recorded");
    assert_eq!(
        stored.usage.cache_write_tokens, None,
        "an unreported figure stays absent"
    );
    assert!(
        stored.usage.provider_reported,
        "reported figures stay distinguishable from estimates"
    );
    let completed_at = stored
        .completed_at
        .expect("a finished invocation is stamped");
    assert!(
        completed_at > stored.started_at,
        "it finished after it started"
    );
    assert_eq!(
        stored.provider_state_ref, pass.invocation.provider_state_ref,
        "completing an invocation leaves the non-authoritative handle alone"
    );
}

// What an invocation was admitted is kept from its start, and what it was
// billed from its end, each read back as recorded: the admission's cost absent
// where its deployment was unpriced, and an invocation recorded with neither
// reading both absent.
#[test]
fn an_invocations_admission_and_billing_round_trip() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    // A pass's route and manifest, which each invocation here shares.
    let Pass {
        route, manifest, ..
    } = commit_pass(&h, &b, turn_id, None);
    let reader = || h.db.reader().expect("open a reader");
    for (admitted, billing) in [
        (
            Some(AdmittedSpend {
                input_tokens: 12_000,
                output_tokens: 4_096,
                cost_micros: Some(97_440),
                searches: None,
            }),
            Billing::AtMost,
        ),
        (
            Some(AdmittedSpend {
                input_tokens: 800,
                output_tokens: 1_000,
                cost_micros: None,
                searches: None,
            }),
            Billing::NotSent,
        ),
        (None, Billing::Reported),
    ] {
        let invocation = InferenceInvocation {
            admitted,
            ..an_invocation(&h, &route, &manifest, None)
        };
        commit_invocation(&h, &b, &invocation).expect("commit the start");
        let started = inference::get_invocation(&reader(), invocation.id)
            .unwrap()
            .unwrap();
        assert_eq!(started.admitted, admitted, "kept from its start");
        assert_eq!(started.billing, None, "not known while it runs");
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation.id),
                    h.now(),
                    DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                        invocation_id: invocation.id,
                        finish_reason: FinishReason::Error,
                        usage: Usage::default(),
                        structured_output_mechanism: None,
                        error_class: None,
                        reasoning_carried: None,
                        billing: Some(billing),
                        goes_on: false,
                    }),
                )
                .id(h.world.next_id())
                .session(b.session_id)
                .agent(b.agent_id)
                .build(),
                vec![StateMutation::CompleteInferenceInvocation {
                    invocation_id: invocation.id,
                    status: InvocationStatus::Failed,
                    usage: Usage::default(),
                    finish_reason: Some(FinishReason::Error),
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing: Some(billing),
                }],
            )
            .expect("commit the end");
        let ended = inference::get_invocation(&reader(), invocation.id)
            .unwrap()
            .unwrap();
        assert_eq!(ended.billing, Some(billing));
        assert_eq!(
            ended.admitted, admitted,
            "its end leaves its admission alone"
        );
    }
    let before = an_invocation(&h, &route, &manifest, None);
    commit_invocation(&h, &b, &before).expect("commit the start");
    commit_completion(
        &h,
        &b,
        before.id,
        InvocationStatus::Completed,
        FinishReason::Stop,
    )
    .expect("commit the end");
    let read = inference::get_invocation(&reader(), before.id)
        .unwrap()
        .unwrap();
    assert_eq!((read.admitted, read.billing), (None, None));
}

#[test]
fn the_structured_output_contract_survives_a_round_trip() {
    // The mechanism that produced a structured value, and the exact schema it
    // was validated against, are durable. A digest alone would not do, because
    // it establishes identity and cannot be validated against, so the artifact
    // reference and the digest are stored together and read back together.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let pass = commit_pass(&h, &b, turn_id, None);

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_invocation(&reader, pass.invocation.id)
        .expect("read the invocation back")
        .expect("the invocation was committed");

    // The ordinary case first: no schema was requested, so all three are absent
    // together rather than one of them carrying a default.
    assert_eq!(
        stored.structured_output_mechanism, None,
        "an invocation that asked for no schema records no mechanism"
    );
    assert_eq!(stored.output_schema_artifact_ref, None);
    assert_eq!(stored.output_schema_digest, None);

    // And the case the fields exist for.
    let schema = ArtifactId::generate();
    let recorded = InferenceInvocation {
        id: h.world.next_id(),
        structured_output_mechanism: Some(StructuredOutputMechanism::FallbackParsed),
        output_schema_artifact_ref: Some(schema),
        output_schema_digest: Some("blake3:0123456789abcdef".to_owned()),
        ..stored
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(recorded.id),
                h.now(),
                DomainEvent::InferenceInvocationStarted(
                    oath_core::event::InferenceInvocationStarted {
                        invocation_id: recorded.id,
                        route_decision_id: recorded.route_decision_id,
                        context_manifest_id: recorded.context_manifest_id,
                        attempt_index: 1,
                        retry_of_invocation_id: None,
                        continues_invocation_id: None,
                        retry_reason: None,
                        admitted: None,
                    },
                ),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .agent(b.agent_id)
            .build(),
            vec![StateMutation::InsertInferenceInvocation(Box::new(
                recorded.clone(),
            ))],
        )
        .expect("commit a second invocation carrying a schema contract");

    let back = inference::get_invocation(&reader, recorded.id)
        .expect("read")
        .expect("there");
    assert_eq!(
        back.structured_output_mechanism,
        Some(StructuredOutputMechanism::FallbackParsed),
        "how the value was produced is durable, not inferred later from a capability claim"
    );
    assert_eq!(
        back.output_schema_artifact_ref,
        Some(schema),
        "and so is the exact contract it was validated against"
    );
    assert_eq!(
        back.output_schema_digest.as_deref(),
        Some("blake3:0123456789abcdef"),
        "with the digest beside it, for identity and integrity"
    );
}

#[test]
fn every_structured_output_mechanism_survives_a_round_trip() {
    // The closed vocabulary, each value through storage. A mechanism that came
    // back as the other one would make an old invocation claim a provider had
    // constrained output it had only parsed.
    let h = Harness::new();
    let b = h.bootstrap();
    for mechanism in [
        StructuredOutputMechanism::ProviderConstrained,
        StructuredOutputMechanism::FallbackParsed,
    ] {
        let turn_id = common::turn_id(&h.world);
        let pass = commit_pass(&h, &b, turn_id, None);
        let reader = h.db.reader().expect("open a reader");
        let started = inference::get_invocation(&reader, pass.invocation.id)
            .expect("read")
            .expect("there");
        let recorded = InferenceInvocation {
            id: h.world.next_id(),
            structured_output_mechanism: Some(mechanism),
            ..started
        };
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::inference(recorded.id),
                    h.now(),
                    DomainEvent::InferenceInvocationStarted(
                        oath_core::event::InferenceInvocationStarted {
                            invocation_id: recorded.id,
                            route_decision_id: recorded.route_decision_id,
                            context_manifest_id: recorded.context_manifest_id,
                            attempt_index: 1,
                            retry_of_invocation_id: None,
                            continues_invocation_id: None,
                            retry_reason: None,
                            admitted: None,
                        },
                    ),
                )
                .id(h.world.next_id())
                .session(b.session_id)
                .agent(b.agent_id)
                .build(),
                vec![StateMutation::InsertInferenceInvocation(Box::new(
                    recorded.clone(),
                ))],
            )
            .expect("recorded");
        let back = inference::get_invocation(&reader, recorded.id)
            .expect("read")
            .expect("there");
        assert_eq!(
            back.structured_output_mechanism,
            Some(mechanism),
            "{mechanism:?} survives storage as itself"
        );
    }
}

// A call that goes on with another's answer names it, read back alone and among
// its turn's, each with the window its context was compiled for.
#[test]
fn an_invocation_names_the_one_whose_answer_it_goes_on_with() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let pass = commit_pass(&h, &b, turn_id, None);
    let reader = h.db.reader().expect("open a reader");
    let first = inference::get_invocation(&reader, pass.invocation.id)
        .expect("read")
        .expect("there");
    assert_eq!(first.continues_invocation_id, None);
    let recorded = InferenceInvocation {
        id: h.world.next_id(),
        continues_invocation_id: Some(first.id),
        ..first.clone()
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(recorded.id),
                h.now(),
                DomainEvent::InferenceInvocationStarted(
                    oath_core::event::InferenceInvocationStarted {
                        invocation_id: recorded.id,
                        route_decision_id: recorded.route_decision_id,
                        context_manifest_id: recorded.context_manifest_id,
                        attempt_index: 1,
                        retry_of_invocation_id: None,
                        continues_invocation_id: Some(first.id),
                        retry_reason: None,
                        admitted: None,
                    },
                ),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .agent(b.agent_id)
            .build(),
            vec![StateMutation::InsertInferenceInvocation(Box::new(
                recorded.clone(),
            ))],
        )
        .expect("recorded");
    let turn = inference::list_invocations_for_turn(&reader, turn_id).expect("read");
    let read: Vec<_> = turn
        .iter()
        .map(|(invocation, _)| (invocation.id, invocation.continues_invocation_id))
        .collect();
    assert!(read.contains(&(first.id, None)), "{read:?}");
    assert!(read.contains(&(recorded.id, Some(first.id))), "{read:?}");
    assert!(turn.iter().all(|(_, window)| *window > 0));
}

#[test]
fn every_finish_reason_in_the_closed_list_survives_a_round_trip() {
    // Domain model closes the `finish_reason` list, and the two members this
    // build gained are the reason the closure is safe: `CONTENT_FILTER` gives a
    // provider block somewhere to land, and `UNKNOWN` gives an unrecognised
    // provider value somewhere to land. Without them a provider that reports
    // something new would be written as a value no reader can decode, so a
    // single unfamiliar response would make history unreadable rather than
    // merely imprecise.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the context demand");
    let route = a_route(&h);
    commit_route(&h, &b, turn_id, &route).expect("commit the route decision");
    let manifest = a_manifest(&h, &b, turn_id, &demand, &route);
    commit_manifest(&h, &b, &manifest).expect("commit the context manifest");

    // `FinishReason` is `#[non_exhaustive]`, so a `match` cannot be made to fail
    // when a member is added; this list is the closed set and is maintained
    // alongside it.
    let closed_list = [
        FinishReason::Stop,
        FinishReason::Length,
        FinishReason::ToolCall,
        FinishReason::Refusal,
        FinishReason::ContentFilter,
        FinishReason::Cancelled,
        FinishReason::Error,
        FinishReason::Unknown,
    ];

    for reason in closed_list {
        let invocation = an_invocation(&h, &route, &manifest, None);
        commit_invocation(&h, &b, &invocation).expect("commit the inference invocation");
        commit_completion(&h, &b, invocation.id, InvocationStatus::Completed, reason)
            .expect("commit the completion");

        let reader = h.db.reader().expect("open a reader");
        let stored = inference::get_invocation(&reader, invocation.id)
            .expect("read the invocation back")
            .expect("the invocation was committed");
        assert_eq!(
            stored.finish_reason,
            Some(reason),
            "{reason:?} must read back as itself, not as a decode failure"
        );
    }
}

#[test]
fn a_content_filtered_stop_stays_distinct_from_a_refusal_and_from_an_error() {
    // A provider block and a model refusal are different facts, and neither is
    // an availability failure that may be retried against another model.
    // Storing them as one value would let a recovery path read a policy outcome
    // as a transport outcome and cycle models to obtain a different answer, so
    // the distinction has to outlive the write.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let filtered = commit_pass(&h, &b, turn_id, None);
    commit_completion(
        &h,
        &b,
        filtered.invocation.id,
        InvocationStatus::Completed,
        FinishReason::ContentFilter,
    )
    .expect("commit the filtered completion");

    let refused = commit_pass(&h, &b, turn_id, None);
    commit_completion(
        &h,
        &b,
        refused.invocation.id,
        InvocationStatus::Completed,
        FinishReason::Refusal,
    )
    .expect("commit the refused completion");

    let reader = h.db.reader().expect("open a reader");
    let stored_filtered = inference::get_invocation(&reader, filtered.invocation.id)
        .expect("read the filtered invocation back")
        .expect("it was committed");
    let stored_refused = inference::get_invocation(&reader, refused.invocation.id)
        .expect("read the refused invocation back")
        .expect("it was committed");

    assert_eq!(
        stored_filtered.finish_reason,
        Some(FinishReason::ContentFilter),
        "the provider blocked the request"
    );
    assert_eq!(
        stored_refused.finish_reason,
        Some(FinishReason::Refusal),
        "the model declined"
    );
    assert_ne!(
        stored_filtered.finish_reason, stored_refused.finish_reason,
        "a provider block and a model refusal must not collapse into one value"
    );
    assert_ne!(
        stored_filtered.finish_reason,
        Some(FinishReason::Error),
        "neither is an availability failure"
    );
    assert_eq!(
        stored_filtered.status,
        InvocationStatus::Completed,
        "a filtered answer is still an answer the provider returned"
    );
}

#[test]
fn an_invocation_the_runtime_cannot_resolve_stores_as_unknown() {
    // Domain model closes the invocation status list and keeps `UNKNOWN` in it
    // for the case where transport or process loss leaves the runtime unable to
    // say whether the provider ran the request. It is narrower than an
    // operation's `UNKNOWN`, but it is still a fact the store has to be able to
    // hold: written as `FAILED` it would invite a retry the runtime has no right
    // to make, and written as a value no reader decodes it would make the row
    // unreadable.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let pass = commit_pass(&h, &b, turn_id, Some("resp_01HQ"));

    commit_completion(
        &h,
        &b,
        pass.invocation.id,
        InvocationStatus::Unknown,
        FinishReason::Unknown,
    )
    .expect("commit the unresolvable outcome");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_invocation(&reader, pass.invocation.id)
        .expect("read the invocation back")
        .expect("the invocation was committed");

    assert_eq!(
        stored.status,
        InvocationStatus::Unknown,
        "an unresolvable outcome reads back as unresolved"
    );
    assert_ne!(
        stored.status,
        InvocationStatus::Failed,
        "not knowing is not the same as knowing it failed"
    );
    assert_ne!(
        stored.status,
        InvocationStatus::Completed,
        "nor the same as knowing it succeeded"
    );
    assert_eq!(
        stored.finish_reason,
        Some(FinishReason::Unknown),
        "the reason is unknown too, and that is a value rather than a decode failure"
    );
    assert_eq!(
        stored.provider_state_ref, pass.invocation.provider_state_ref,
        "an unresolved outcome still leaves the non-authoritative handle alone"
    );
}

#[test]
fn completing_an_invocation_that_was_never_started_is_not_found() {
    let h = Harness::new();
    let b = h.bootstrap();
    let missing: InvocationId = h.world.next_id();

    let err = h
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(missing),
                h.now(),
                DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                    invocation_id: missing,
                    finish_reason: FinishReason::Stop,
                    usage: Usage::default(),
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing: None,
                    goes_on: false,
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .build(),
            vec![StateMutation::CompleteInferenceInvocation {
                invocation_id: missing,
                status: InvocationStatus::Completed,
                usage: Usage::default(),
                finish_reason: Some(FinishReason::Stop),
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: None,
                billing: None,
            }],
        )
        .expect_err("there is nothing to complete");

    assert!(
        matches!(
            err,
            StoreError::NotFound {
                entity: "inference invocation",
                ..
            }
        ),
        "expected a missing invocation, got {err}"
    );
}

/// Run one pass on a fresh database and read the invocation back.
///
/// Everything it writes comes from the harness's seeded id source and fixed
/// clock, so two runs with the same seed must produce the same record.
fn replayed_invocation(seed: u64, provider_handle: Option<&str>) -> InferenceInvocation {
    let h = Harness::with_seed(seed);
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let pass = commit_pass(&h, &b, turn_id, provider_handle);

    let reader = h.db.reader().expect("open a reader");
    inference::get_invocation(&reader, pass.invocation.id)
        .expect("read the invocation back")
        .expect("the invocation was committed")
}

#[test]
fn an_invocation_without_provider_state_replays_to_identical_state() {
    // A provider continuation handle is cached optimization state, not session
    // state. An invocation that never had one persists and replays exactly like
    // one that did, and losing a handle costs a context recompilation rather
    // than a fact.
    let first = replayed_invocation(11, None);
    let second = replayed_invocation(11, None);

    assert_eq!(
        first.provider_state_ref, None,
        "a missing handle is ordinary, not damage"
    );
    assert_eq!(
        second, first,
        "the same pass on the same seed replays to identical state"
    );

    let with_handle = replayed_invocation(11, Some("resp_01HQ"));
    assert!(
        with_handle.provider_state_ref.is_some(),
        "this pass did cache a handle"
    );
    assert_eq!(
        InferenceInvocation {
            provider_state_ref: None,
            ..with_handle
        },
        first,
        "discarding the handle leaves the authoritative record identical"
    );
}

// --------------------------------------------------------------------------------
// Projection watermarks
// --------------------------------------------------------------------------------

#[test]
fn setting_an_offset_upserts_the_projectors_single_row() {
    let h = Harness::new();
    let b = h.bootstrap();

    advance_offset(&h, &b, "search-index", GlobalSeq::new(4));
    let reader = h.db.reader().expect("open a reader");
    let first = projection::get_offset(&reader, "search-index")
        .expect("read the watermark")
        .expect("the watermark was committed");
    assert_eq!(first.projector, "search-index");
    assert_eq!(first.last_global_seq, GlobalSeq::new(4));
    assert!(
        projection::get_offset(&reader, "vector-index")
            .expect("query the table")
            .is_none(),
        "a projector that has never run has no watermark"
    );
    drop(reader);

    advance_offset(&h, &b, "search-index", GlobalSeq::new(9));
    let reader = h.db.reader().expect("open a reader");
    let second = projection::get_offset(&reader, "search-index")
        .expect("read the watermark")
        .expect("the watermark is still there");

    assert_eq!(
        second.last_global_seq,
        GlobalSeq::new(9),
        "the upsert moved the watermark"
    );
    assert!(
        second.updated_at > first.updated_at,
        "and stamped when it moved"
    );
    assert_eq!(
        projection::list_offsets(&reader)
            .expect("list the watermarks")
            .len(),
        1,
        "an upsert must not leave a second row for the same projector"
    );
}

#[test]
fn list_offsets_returns_every_projector_by_name() {
    let h = Harness::new();
    let b = h.bootstrap();

    advance_offset(&h, &b, "vector-index", GlobalSeq::new(3));
    advance_offset(&h, &b, "analytics", GlobalSeq::new(5));
    advance_offset(&h, &b, "search-index", GlobalSeq::new(7));

    let reader = h.db.reader().expect("open a reader");
    let listed = projection::list_offsets(&reader).expect("list the watermarks");

    assert_eq!(
        listed
            .iter()
            .map(|o| o.projector.as_str())
            .collect::<Vec<_>>(),
        vec!["analytics", "search-index", "vector-index"],
        "listed by projector name, not by write order"
    );
    assert_eq!(
        listed.iter().map(|o| o.last_global_seq).collect::<Vec<_>>(),
        vec![GlobalSeq::new(5), GlobalSeq::new(7), GlobalSeq::new(3)],
        "each projector keeps its own position"
    );
}

#[test]
fn resetting_an_offset_makes_the_projector_rebuild_from_the_beginning() {
    // Projections are derived and safe to drop. Dropping one projector's
    // watermark sends it back to the start of the ledger, leaves every other
    // projector alone, and costs no canonical fact.
    let h = Harness::new();
    let b = h.bootstrap();
    advance_offset(&h, &b, "search-index", GlobalSeq::new(12));
    advance_offset(&h, &b, "vector-index", GlobalSeq::new(12));

    assert!(
        reset_offset(&h, "search-index"),
        "a recorded watermark was removed"
    );

    {
        let reader = h.db.reader().expect("open a reader");
        assert!(
            projection::get_offset(&reader, "search-index")
                .expect("query the table")
                .is_none(),
            "a reset projector is back at the beginning of the ledger"
        );
        assert_eq!(
            projection::get_offset(&reader, "vector-index")
                .expect("query the table")
                .expect("the other projector is untouched")
                .last_global_seq,
            GlobalSeq::new(12),
            "resetting one projection must not disturb another"
        );
    }

    assert!(
        !reset_offset(&h, "search-index"),
        "resetting a projector with no row is a no-op, so a rebuild is safe to re-run"
    );

    // The rebuild then writes a *lower* watermark than the one it had, which the
    // upsert accepts as a normal advance rather than a conflict.
    advance_offset(&h, &b, "search-index", GlobalSeq::FIRST);
    let reader = h.db.reader().expect("open a reader");
    assert_eq!(
        projection::get_offset(&reader, "search-index")
            .expect("read the watermark")
            .expect("the rebuild recorded progress")
            .last_global_seq,
        GlobalSeq::FIRST,
        "a rebuilding projector may rewind its watermark"
    );
}

#[test]
fn the_provider_diagnostic_identifiers_round_trip_and_stay_optional() {
    // Domain model an invocation `provider_request_id` and
    // `provider_response_id`. They exist for support and diagnostics; nothing
    // reads them to reconstruct state, so they must round-trip when a provider
    // supplies them and be entirely ordinary when it does not.
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);

    let demand = a_demand(&h, &b, turn_id);
    commit_demand(&h, &b, &demand).expect("commit the demand");
    let route = a_route(&h);
    commit_route(&h, &b, turn_id, &route).expect("commit the route");
    let manifest = a_manifest(&h, &b, turn_id, &demand, &route);
    commit_manifest(&h, &b, &manifest).expect("commit the manifest");

    let mut invocation = an_invocation(&h, &route, &manifest, None);
    invocation.provider_request_id = Some("req_abc123".into());
    invocation.provider_response_id = Some("resp_def456".into());
    commit_invocation(&h, &b, &invocation).expect("commit the invocation");

    let reader = h.db.reader().expect("open a reader");
    let stored = inference::get_invocation(&reader, invocation.id)
        .expect("read it back")
        .expect("it was committed");
    assert_eq!(stored.provider_request_id.as_deref(), Some("req_abc123"));
    assert_eq!(stored.provider_response_id.as_deref(), Some("resp_def456"));
    assert_eq!(stored, invocation, "every field round trips");

    // A provider that reports neither is not a degraded case.
    let plain = an_invocation(&h, &route, &manifest, None);
    commit_invocation(&h, &b, &plain).expect("commit an invocation with no provider ids");
    let stored_plain = inference::get_invocation(&reader, plain.id)
        .expect("read it back")
        .expect("it was committed");
    assert_eq!(stored_plain.provider_request_id, None);
    assert_eq!(stored_plain.provider_response_id, None);
}

/// A plain-text artifact request, for the schema blobs below.
fn text(kind: ArtifactKind) -> PutRequest {
    PutRequest::new(kind, "application/schema+json")
}

/// Record an invocation that was validated against `schema`.
///
/// The whole chain, because an invocation has a route decision and a context
/// manifest behind it and the retention invariant is about the real row.
fn record_invocation_with_schema(
    h: &Harness,
    b: &Bootstrap,
    turn_id: TurnId,
    schema: ArtifactId,
) -> InvocationId {
    let pass = commit_pass(h, b, turn_id, None);
    let reader = h.db.reader().unwrap();
    let started = inference::get_invocation(&reader, pass.invocation.id)
        .unwrap()
        .unwrap();
    let validated = InferenceInvocation {
        id: h.world.next_id(),
        structured_output_mechanism: Some(StructuredOutputMechanism::ProviderConstrained),
        output_schema_artifact_ref: Some(schema),
        output_schema_digest: Some("blake3:feedface".to_owned()),
        ..started
    };
    let id = validated.id;
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::inference(id),
                h.now(),
                DomainEvent::InferenceInvocationStarted(
                    oath_core::event::InferenceInvocationStarted {
                        invocation_id: id,
                        route_decision_id: validated.route_decision_id,
                        context_manifest_id: validated.context_manifest_id,
                        attempt_index: 1,
                        retry_of_invocation_id: None,
                        continues_invocation_id: None,
                        retry_reason: None,
                        admitted: None,
                    },
                ),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .agent(b.agent_id)
            .build(),
            vec![StateMutation::InsertInferenceInvocation(Box::new(
                validated,
            ))],
        )
        .expect("record an invocation validated against a schema");
    id
}

#[test]
fn an_output_schema_an_invocation_was_validated_against_is_not_collectable() {
    // Re-validating an old invocation is the reason the reference exists, so
    // collecting the schema out from under it would leave a record claiming a
    // validation nobody can reproduce. The invariant is stated about the
    // invocation being retained, so this drives it through the invocation row
    // rather than through the completion event's reference.
    let h = Harness::new();
    let b = h.bootstrap();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));

    let orphan = h
        .artifacts
        .put(b"{\"type\":\"object\"}", text(ArtifactKind::Blob))
        .unwrap();
    let schema = h
        .artifacts
        .put(
            b"{\"type\":\"object\",\"required\":[\"answer\"]}",
            text(ArtifactKind::Blob),
        )
        .unwrap();

    let before: Vec<_> = catalog
        .collectable(100)
        .unwrap()
        .iter()
        .map(|c| c.artifact_id)
        .collect();
    assert!(
        before.contains(&schema.id),
        "with no invocation naming it, a schema blob is an ordinary orphan"
    );

    let turn_id = common::turn_id(&h.world);
    record_invocation_with_schema(&h, &b, turn_id, schema.id);

    let ids: Vec<_> = catalog
        .collectable(100)
        .unwrap()
        .iter()
        .map(|c| c.artifact_id)
        .collect();
    assert!(
        ids.contains(&orphan.id),
        "an unreferenced blob is still collectable"
    );
    assert!(
        !ids.contains(&schema.id),
        "but the one an invocation was validated against is retained"
    );
}

#[test]
fn purging_an_output_schema_leaves_the_invocation_and_its_reference_intact() {
    // Explicit deletion and retention policy may still take the schema's
    // content. What must not happen is a cascade or a dangling reference: the
    // invocation stays, its reference still resolves to the artifact record,
    // the digest says what it *was* validated against, and only the bytes are
    // gone.
    let h = Harness::new();
    let b = h.bootstrap();
    let catalog = SqliteArtifactCatalog::new(std::sync::Arc::clone(&h.db));
    let schema = h
        .artifacts
        .put(b"{\"type\":\"object\"}", text(ArtifactKind::Blob))
        .unwrap();
    let turn_id = common::turn_id(&h.world);
    let invocation_id = record_invocation_with_schema(&h, &b, turn_id, schema.id);

    let purged = h
        .artifacts
        .purge_content(schema.id)
        .expect("an explicit purge succeeds");
    assert_eq!(purged.content_state, ArtifactContentState::Purged);

    let reader = h.db.reader().unwrap();
    let stored = inference::get_invocation(&reader, invocation_id)
        .expect("read")
        .expect("the invocation survives its schema's content");
    assert_eq!(
        stored.output_schema_artifact_ref,
        Some(schema.id),
        "the reference is kept, not nulled out"
    );
    assert!(
        stored.output_schema_digest.is_some(),
        "and so is the digest, which is what still identifies the contract"
    );
    let record = ArtifactCatalog::get(&catalog, schema.id)
        .expect("a lookup succeeds")
        .expect("the reference still resolves to the artifact record");
    assert_eq!(record.digest, schema.digest, "the record keeps its digest");
    assert_eq!(record.content_state, ArtifactContentState::Purged);
    assert!(record.purged_at.is_some());
    assert!(
        matches!(
            h.artifacts.get(schema.id),
            Err(oath_store::StoreError::ArtifactPurged { .. })
        ),
        "the content reports as unavailable"
    );

    // Deleting the record would leave the invocation pointing at nothing, so
    // the store refuses it while the invocation is retained.
    assert!(matches!(
        catalog.forget(schema.id),
        Err(oath_store::StoreError::InvalidTransition { .. })
    ));
}

/// Close one invocation `status`, its last error `error_class`.
fn commit_closing(
    h: &Harness,
    b: &Bootstrap,
    invocation_id: InvocationId,
    status: InvocationStatus,
    usage: Usage,
    error_class: Option<oath_core::inference::RetryReason>,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::inference(invocation_id),
            h.now(),
            DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                invocation_id,
                finish_reason: FinishReason::Error,
                usage,
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: None,
                billing: None,
                goes_on: false,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::CompleteInferenceInvocation {
            invocation_id,
            status,
            usage,
            finish_reason: Some(FinishReason::Error),
            structured_output_mechanism: None,
            error_class,
            reasoning_carried: None,
            billing: None,
        }],
    )
}

// The last attempt of a chain, which no retry names, still records why it
// failed, and only a failed attempt carries an error class.
#[test]
fn a_failed_attempt_records_its_error_class_and_no_other_attempt_carries_one() {
    let h = Harness::new();
    let b = h.bootstrap();
    let failed = commit_pass(&h, &b, common::turn_id(&h.world), None);
    commit_closing(
        &h,
        &b,
        failed.invocation.id,
        InvocationStatus::Failed,
        Usage::default(),
        Some(oath_core::inference::RetryReason::Overloaded),
    )
    .unwrap();
    let stored = inference::get_invocation(&h.db.reader().unwrap(), failed.invocation.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.error_class,
        Some(oath_core::inference::RetryReason::Overloaded)
    );

    let completed = commit_pass(&h, &b, common::turn_id(&h.world), None);
    assert!(
        commit_closing(
            &h,
            &b,
            completed.invocation.id,
            InvocationStatus::Completed,
            Usage::default(),
            Some(oath_core::inference::RetryReason::Overloaded),
        )
        .is_err(),
        "a completed attempt has no error class"
    );
}

// A cost the host computed from a configured price says so, beside token counts
// the provider reported.
#[test]
fn a_computed_cost_keeps_its_source_beside_reported_tokens() {
    let h = Harness::new();
    let b = h.bootstrap();
    let pass = commit_pass(&h, &b, common::turn_id(&h.world), None);
    let usage = Usage {
        input_tokens: 1_000,
        output_tokens: 200,
        reasoning_tokens: None,
        thinking_tokens: None,
        cached_input_tokens: None,
        cache_write_tokens: None,
        lasting_cache_write_tokens: None,
        sound_millis: None,
        price_percent: None,
        cost_micros: Some(6_000),
        cost_source: Some(oath_core::inference::CostSource::Price),
        provider_reported: true,
        searches: None,
    };
    commit_closing(
        &h,
        &b,
        pass.invocation.id,
        InvocationStatus::Failed,
        usage,
        Some(oath_core::inference::RetryReason::Timeout),
    )
    .unwrap();
    let stored = inference::get_invocation(&h.db.reader().unwrap(), pass.invocation.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.usage, usage);
}

// A decision after a failure records the step order it was made at.
#[test]
fn a_fallback_decision_keeps_the_step_it_was_made_at() {
    let h = Harness::new();
    let b = h.bootstrap();
    let mut route = a_route(&h);
    route.fallback_step = Some(oath_core::inference::FallbackStep::SameModelProvider);
    commit_route(&h, &b, common::turn_id(&h.world), &route).unwrap();
    assert_eq!(
        inference::get_route(&h.db.reader().unwrap(), route.id)
            .unwrap()
            .unwrap(),
        route
    );
}

/// Close one invocation completed, having carried `counts` of its turn's
/// reasoning.
fn commit_carrying(
    h: &Harness,
    b: &Bootstrap,
    invocation_id: InvocationId,
    counts: Option<oath_core::inference::ReasoningCarriedCounts>,
) -> StoreResult<EventEnvelope> {
    h.writer.commit(
        NewEvent::builder(
            StreamRef::inference(invocation_id),
            h.now(),
            DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                invocation_id,
                finish_reason: FinishReason::ToolCall,
                usage: Usage::default(),
                structured_output_mechanism: None,
                error_class: None,
                reasoning_carried: counts,
                billing: None,
                goes_on: false,
            }),
        )
        .id(h.world.next_id())
        .session(b.session_id)
        .agent(b.agent_id)
        .build(),
        vec![StateMutation::CompleteInferenceInvocation {
            invocation_id,
            status: InvocationStatus::Completed,
            usage: Usage::default(),
            finish_reason: Some(FinishReason::ToolCall),
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: counts,
            billing: None,
        }],
    )
}

// An invocation records how much of its turn's reasoning it carried and how
// much its provider set aside, as counts, on its row and on its completion
// alike; one that carried none records none, and its completion says nothing of
// it; the table refuses counts that break their rules, and a row that holds
// such counts anyway reads as damage, never as a count.
#[test]
fn an_invocation_records_the_reasoning_it_carried_as_counts_and_refuses_broken_ones() {
    use oath_core::inference::ReasoningCarriedCounts;
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    let carried = commit_pass(&h, &b, common::turn_id(&h.world), None);
    let counts = ReasoningCarriedCounts::new(3, 1);
    let completion = commit_carrying(&h, &b, carried.invocation.id, counts).unwrap();
    let stored = inference::get_invocation(&h.db.reader().unwrap(), carried.invocation.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.reasoning_carried, counts);
    let read = store.read_one(completion.id).unwrap().unwrap();
    let DomainEvent::InferenceInvocationCompleted(read) = read.payload else {
        panic!("the completion reads back as itself");
    };
    assert_eq!(read.reasoning_carried, counts, "the ledger says as the row");

    let none = commit_pass(&h, &b, common::turn_id(&h.world), None);
    let completion = commit_carrying(&h, &b, none.invocation.id, None).unwrap();
    let stored = inference::get_invocation(&h.db.reader().unwrap(), none.invocation.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.reasoning_carried, None);
    let read = store.read_one(completion.id).unwrap().unwrap();
    let payload = serde_json::to_value(&read.payload).unwrap();
    assert!(
        !payload.to_string().contains("reasoning_carried"),
        "absent, not null: {payload}"
    );

    let raw = rusqlite::Connection::open(h.db.path()).unwrap();
    let set = |carried: Option<i64>, withheld: Option<i64>| {
        raw.execute(
            "UPDATE inference_invocations
             SET reasoning_items_carried = ?1, reasoning_items_withheld = ?2
             WHERE id = ?3",
            rusqlite::params![carried, withheld, none.invocation.id.to_string()],
        )
    };
    for (carried, withheld) in [
        (Some(0), Some(0)),
        (Some(2), Some(3)),
        (Some(2), Some(-1)),
        (Some(2), None),
        (None, Some(0)),
    ] {
        assert!(
            set(carried, withheld).is_err(),
            "{carried:?} carried, {withheld:?} withheld is refused"
        );
    }
    set(Some(2), Some(2)).expect("every item withheld is a count");

    raw.pragma_update(None, "ignore_check_constraints", "ON")
        .unwrap();
    set(Some(2), Some(3)).unwrap();
    assert!(
        matches!(
            inference::get_invocation(&h.db.reader().unwrap(), none.invocation.id),
            Err(StoreError::CorruptRow { .. })
        ),
        "more withheld than carried is damage"
    );
    set(None, Some(1)).unwrap();
    assert!(
        matches!(
            inference::get_invocation(&h.db.reader().unwrap(), none.invocation.id),
            Err(StoreError::CorruptRow { .. })
        ),
        "a count without the one it is part of is damage"
    );
}
