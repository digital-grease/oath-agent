//! The records adds: models and deployments found by their configured names,
//! capability claims with a subject, route leases, a session's pin, a failed
//! attempt's error class and a decision's fallback step. Each is written through
//! the event writer and read back whole.

use crate::common;

use common::{Bootstrap, Harness};

use oath_core::event::{
    DomainEvent, InferenceCapabilityRecorded, InferenceCapabilityWithdrawn,
    InferenceDeploymentRecorded, InferenceDeploymentUnavailable, InferenceModelRecorded, NewEvent,
    RouteLeaseEnded, RouteLeaseStarted, SessionRoutePinned, SessionRouteUnpinned, StreamRef,
};
use oath_core::ids::{DeploymentId, ModelId, RouteLeaseId};
use oath_core::inference::{
    CapabilityClaim, CapabilityClaimSource, ClaimSubject, DeploymentDescriptor, DeploymentStatus,
    LeaseEndReason, Modality, ModelDescriptor, ModelLifecycle, PolicyTag, Pricing, ProviderKind,
    RouteLease, WorkloadClass, WorkloadScore,
};
use oath_core::session::{RoutePin, RoutePinKind};
use oath_store::repository::{catalog, session};
use oath_store::{StateMutation, StoreError};

fn commit(
    h: &Harness,
    stream: StreamRef,
    payload: DomainEvent,
    mutations: Vec<StateMutation>,
) -> Result<(), StoreError> {
    h.writer
        .commit(
            NewEvent::builder(stream, h.now(), payload)
                .id(h.world.next_id())
                .build(),
            mutations,
        )
        .map(|_| ())
}

fn model(h: &Harness, name: &str) -> ModelDescriptor {
    ModelDescriptor {
        id: h.world.next_id(),
        name: name.into(),
        family: "claude".into(),
        version: "4".into(),
        provider_agnostic_name: Some("frontier-4".into()),
        modalities: vec![Modality::Text, Modality::Image],
        context_limit: 200_000,
        output_limit: 16_000,
        capability_claims: Vec::new(),
        benchmark_scores: vec![WorkloadScore {
            workload_class: WorkloadClass::AgentForeground,
            score: 120,
        }],
        lifecycle_status: ModelLifecycle::Active,
        config_digest: Some("blake3:aa".into()),
    }
}

fn deployment(h: &Harness, name: &str, model_id: ModelId) -> DeploymentDescriptor {
    DeploymentDescriptor {
        id: h.world.next_id(),
        name: name.into(),
        model_id,
        provider: ProviderKind::OpenaiCompatible,
        provider_model: "qwen2.5-coder-32b".into(),
        endpoint: "http://192.168.1.20:8000/v1".into(),
        region: None,
        credential_binding_id: None,
        credential_pool_id: None,
        service_tier: None,
        context_override: Some(32_768),
        slots: Some(1),
        local_network: true,
        pricing: Some(Pricing {
            effective_from: h.now(),
            input_micros_per_mtok: 0,
            output_micros_per_mtok: 0,
            cached_input_micros_per_mtok: None,
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        }),
        policy_tags: vec![PolicyTag::Lan],
        workloads: vec![WorkloadClass::MemoryExtraction],
        status: DeploymentStatus::Available,
        config_digest: Some("blake3:bb".into()),
    }
}

fn record_model(h: &Harness, model: &ModelDescriptor) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::system(),
        DomainEvent::InferenceModelRecorded(InferenceModelRecorded {
            model: model.clone(),
        }),
        vec![StateMutation::RecordModel(Box::new(model.clone()))],
    )
}

fn record_deployment(h: &Harness, deployment: &DeploymentDescriptor) -> Result<(), StoreError> {
    declare_deployment(h, deployment, Vec::new())
}

fn declare_deployment(
    h: &Harness,
    deployment: &DeploymentDescriptor,
    declared_claims: Vec<CapabilityClaim>,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::system(),
        DomainEvent::InferenceDeploymentRecorded(InferenceDeploymentRecorded {
            deployment: deployment.clone(),
            declared_claims: declared_claims.clone(),
        }),
        vec![StateMutation::RecordDeployment {
            deployment: Box::new(deployment.clone()),
            declared_claims,
        }],
    )
}

fn record_claim(h: &Harness, claim: &CapabilityClaim) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::system(),
        DomainEvent::InferenceCapabilityRecorded(InferenceCapabilityRecorded {
            claim: claim.clone(),
        }),
        vec![StateMutation::RecordCapabilityClaim(Box::new(
            claim.clone(),
        ))],
    )
}

fn claim(
    subject: ClaimSubject,
    capability: &str,
    source: CapabilityClaimSource,
    h: &Harness,
) -> CapabilityClaim {
    CapabilityClaim {
        subject,
        capability: capability.into(),
        value: serde_json::Value::Bool(true),
        source,
        observed_at: h.now(),
        test_version: (source == CapabilityClaimSource::Verified).then(|| "contracts-1".into()),
    }
}

fn catalogued(h: &Harness) -> (ModelDescriptor, DeploymentDescriptor) {
    let m = model(h, "frontier");
    record_model(h, &m).unwrap();
    let d = deployment(h, "homelab", m.id);
    record_deployment(h, &d).unwrap();
    (m, d)
}

fn lease(h: &Harness, b: &Bootstrap, m: &ModelDescriptor, d: &DeploymentDescriptor) -> RouteLease {
    RouteLease {
        id: h.world.next_id(),
        session_id: b.session_id,
        agent_id: Some(b.agent_id),
        task_id: Some(b.task_id),
        workload_class: WorkloadClass::AgentForeground,
        model_id: m.id,
        deployment_id: d.id,
        started_at: h.now(),
        ended_at: None,
        end_reason: None,
    }
}

fn start(h: &Harness, lease: &RouteLease) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::session(lease.session_id),
        DomainEvent::RouteLeaseStarted(RouteLeaseStarted {
            lease: lease.clone(),
        }),
        vec![StateMutation::StartRouteLease(Box::new(lease.clone()))],
    )
}

fn end(
    h: &Harness,
    b: &Bootstrap,
    lease_id: RouteLeaseId,
    reason: LeaseEndReason,
) -> Result<(), StoreError> {
    commit(
        h,
        StreamRef::session(b.session_id),
        DomainEvent::RouteLeaseEnded(RouteLeaseEnded { lease_id, reason }),
        vec![StateMutation::EndRouteLease { lease_id, reason }],
    )
}

// A model and a deployment are records found by their configured names, every
// field kept, so a route decision names something a later host can read.
#[test]
fn a_model_and_a_deployment_round_trip_whole_and_are_found_by_name() {
    let h = Harness::new();
    let (m, d) = catalogued(&h);
    let reader = h.db.reader().unwrap();
    assert_eq!(
        catalog::find_model(&reader, "frontier").unwrap(),
        Some(m.clone())
    );
    assert_eq!(catalog::get_model(&reader, m.id).unwrap(), Some(m.clone()));
    assert_eq!(
        catalog::find_deployment(&reader, "homelab").unwrap(),
        Some(d.clone())
    );
    assert_eq!(
        catalog::get_deployment(&reader, d.id).unwrap(),
        Some(d.clone())
    );
    assert_eq!(catalog::list_models(&reader).unwrap(), vec![m]);
    assert_eq!(catalog::list_deployments(&reader).unwrap(), vec![d]);
    assert_eq!(catalog::find_model(&reader, "absent").unwrap(), None);
}

// A changed declaration records the same identity again, so its history is the
// ledger's and its id never moves.
#[test]
fn a_declaration_recorded_again_keeps_its_identity_and_takes_its_new_values() {
    let h = Harness::new();
    let (_, mut d) = catalogued(&h);
    d.endpoint = "https://gpu.example/v1".into();
    d.local_network = false;
    d.policy_tags = vec![PolicyTag::Cloud];
    d.config_digest = Some("blake3:cc".into());
    record_deployment(&h, &d).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        catalog::find_deployment(&reader, "homelab").unwrap(),
        Some(d)
    );
    assert_eq!(catalog::list_deployments(&reader).unwrap().len(), 1);
}

// A name is a deployment's identity within a host, so a second record cannot
// take one another holds.
#[test]
fn a_name_another_deployment_holds_is_refused() {
    let h = Harness::new();
    let (m, _) = catalogued(&h);
    let twin = deployment(&h, "homelab", m.id);
    assert!(matches!(
        record_deployment(&h, &twin),
        Err(StoreError::AlreadyExists { .. })
    ));
}

// A deployment serves a model the catalog holds.
#[test]
fn a_deployment_of_an_unrecorded_model_is_refused() {
    let h = Harness::new();
    let orphan = deployment(&h, "orphan", h.world.next_id());
    assert!(matches!(
        record_deployment(&h, &orphan),
        Err(StoreError::MissingReference { .. })
    ));
}

// A deployment no longer declared is kept, unavailable, so what chose it stays
// explicable.
#[test]
fn a_deployment_no_longer_declared_is_kept_unavailable() {
    let h = Harness::new();
    let (_, d) = catalogued(&h);
    commit(
        &h,
        StreamRef::system(),
        DomainEvent::InferenceDeploymentUnavailable(InferenceDeploymentUnavailable {
            deployment_id: d.id,
            name: d.name.clone(),
        }),
        vec![StateMutation::MarkDeploymentUnavailable(d.id)],
    )
    .unwrap();
    let kept = catalog::get_deployment(&h.db.reader().unwrap(), d.id)
        .unwrap()
        .unwrap();
    assert_eq!(kept.status, DeploymentStatus::Unavailable);
    assert_eq!(kept.endpoint, d.endpoint);
    let unknown: DeploymentId = h.world.next_id();
    assert!(matches!(
        commit(
            &h,
            StreamRef::system(),
            DomainEvent::InferenceDeploymentUnavailable(InferenceDeploymentUnavailable {
                deployment_id: unknown,
                name: "absent".into(),
            }),
            vec![StateMutation::MarkDeploymentUnavailable(unknown)],
        ),
        Err(StoreError::NotFound { .. })
    ));
}

// A claim has a subject and a source. A model's claims are read onto it and a
// deployment's are not; a later probe replaces an earlier finding of the same
// capability, and never a declaration or a verification beside it.
#[test]
fn claims_keep_their_subject_and_source_and_a_finding_replaces_only_its_own() {
    let h = Harness::new();
    let (m, d) = catalogued(&h);
    let of_model = ClaimSubject::Model { model_id: m.id };
    let of_deployment = ClaimSubject::Deployment {
        deployment_id: d.id,
    };
    record_claim(
        &h,
        &claim(of_model, "tools", CapabilityClaimSource::Declared, &h),
    )
    .unwrap();
    record_claim(
        &h,
        &claim(
            of_deployment,
            "tools",
            CapabilityClaimSource::Discovered,
            &h,
        ),
    )
    .unwrap();
    record_claim(
        &h,
        &claim(of_deployment, "tools", CapabilityClaimSource::Verified, &h),
    )
    .unwrap();
    let mut again = claim(
        of_deployment,
        "tools",
        CapabilityClaimSource::Discovered,
        &h,
    );
    again.value = serde_json::Value::Bool(false);
    record_claim(&h, &again).unwrap();

    let reader = h.db.reader().unwrap();
    let on_model = catalog::find_model(&reader, "frontier")
        .unwrap()
        .unwrap()
        .capability_claims;
    assert_eq!(on_model.len(), 1);
    assert_eq!(on_model[0].subject, of_model);
    let on_deployment = catalog::claims(&reader, of_deployment).unwrap();
    assert_eq!(
        on_deployment
            .iter()
            .map(|c| (c.source, c.value.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                CapabilityClaimSource::Discovered,
                serde_json::Value::Bool(false)
            ),
            (
                CapabilityClaimSource::Verified,
                serde_json::Value::Bool(true)
            ),
        ],
        "strongest last, and the second finding replaced the first"
    );
    assert_eq!(
        on_deployment[1].test_version.as_deref(),
        Some("contracts-1")
    );
}

// A declaration says all it claims. Recording a model or a deployment again
// replaces its declared claims, so one taken out of the file is no longer
// claimed, and leaves a probe's finding as it was.
#[test]
fn a_declaration_recorded_again_replaces_its_claims_and_keeps_a_probes() {
    let h = Harness::new();
    let mut m = model(&h, "frontier");
    let of_model = ClaimSubject::Model { model_id: m.id };
    m.capability_claims = vec![
        claim(of_model, "tools", CapabilityClaimSource::Declared, &h),
        claim(of_model, "reasoning", CapabilityClaimSource::Declared, &h),
    ];
    record_model(&h, &m).unwrap();
    let d = deployment(&h, "homelab", m.id);
    let of_deployment = ClaimSubject::Deployment {
        deployment_id: d.id,
    };
    declare_deployment(
        &h,
        &d,
        vec![claim(
            of_deployment,
            "tools",
            CapabilityClaimSource::Declared,
            &h,
        )],
    )
    .unwrap();
    record_claim(
        &h,
        &claim(
            of_deployment,
            "structured_output",
            CapabilityClaimSource::Discovered,
            &h,
        ),
    )
    .unwrap();

    m.capability_claims.truncate(1);
    record_model(&h, &m).unwrap();
    record_deployment(&h, &d).unwrap();

    let reader = h.db.reader().unwrap();
    let on_model = catalog::find_model(&reader, "frontier")
        .unwrap()
        .unwrap()
        .capability_claims;
    assert_eq!(
        on_model
            .iter()
            .map(|c| c.capability.as_str())
            .collect::<Vec<_>>(),
        ["tools"]
    );
    let on_deployment = catalog::claims(&reader, of_deployment).unwrap();
    assert_eq!(
        on_deployment
            .iter()
            .map(|c| (c.capability.as_str(), c.source))
            .collect::<Vec<_>>(),
        [("structured_output", CapabilityClaimSource::Discovered)]
    );
}

// A declaration claims only of what it declares, and only as a declaration; a
// probe's finding travels by its own event.
#[test]
fn a_declaration_claiming_of_another_subject_or_as_a_finding_is_refused() {
    let h = Harness::new();
    let (m, d) = catalogued(&h);
    let other = ClaimSubject::Model { model_id: m.id };
    assert!(matches!(
        declare_deployment(
            &h,
            &d,
            vec![claim(other, "tools", CapabilityClaimSource::Declared, &h)]
        ),
        Err(StoreError::Domain(_))
    ));
    let own = ClaimSubject::Deployment {
        deployment_id: d.id,
    };
    assert!(matches!(
        declare_deployment(
            &h,
            &d,
            vec![claim(own, "tools", CapabilityClaimSource::Discovered, &h)]
        ),
        Err(StoreError::Domain(_))
    ));
}

// A live deployment names the model its provider is asked for.
#[test]
fn a_live_deployment_without_its_providers_model_name_is_refused() {
    let h = Harness::new();
    let (m, _) = catalogued(&h);
    let mut unnamed = deployment(&h, "unnamed", m.id);
    unnamed.provider_model = String::new();
    assert!(record_deployment(&h, &unnamed).is_err());
    unnamed.provider = ProviderKind::Scripted;
    record_deployment(&h, &unnamed).unwrap();
}

// Only a contract suite's pass is verified, and it names the suite.
#[test]
fn a_verified_claim_names_its_suite_and_no_other_does() {
    let h = Harness::new();
    let (m, _) = catalogued(&h);
    let subject = ClaimSubject::Model { model_id: m.id };
    let mut unnamed = claim(subject, "tools", CapabilityClaimSource::Verified, &h);
    unnamed.test_version = None;
    assert!(matches!(
        record_claim(&h, &unnamed),
        Err(StoreError::Domain(_))
    ));
    let mut named = claim(subject, "tools", CapabilityClaimSource::Declared, &h);
    named.test_version = Some("contracts-1".into());
    assert!(matches!(
        record_claim(&h, &named),
        Err(StoreError::Domain(_))
    ));
}

// A lease begins open, ends once with its reason, and an agent's open lease for
// its task is found.
#[test]
fn a_lease_begins_open_and_ends_once_with_its_reason() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (m, d) = catalogued(&h);
    let held = lease(&h, &b, &m, &d);
    start(&h, &held).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        catalog::open_lease_for(
            &reader,
            b.session_id,
            Some(b.agent_id),
            Some(b.task_id),
            WorkloadClass::AgentForeground
        )
        .unwrap(),
        Some(held.clone())
    );
    assert_eq!(catalog::open_leases(&reader).unwrap(), vec![held.clone()]);
    drop(reader);

    end(&h, &b, held.id, LeaseEndReason::BetterRoute).unwrap();
    let ended = catalog::get_lease(&h.db.reader().unwrap(), held.id)
        .unwrap()
        .unwrap();
    assert_eq!(ended.end_reason, Some(LeaseEndReason::BetterRoute));
    assert!(ended.ended_at.is_some());
    assert!(
        catalog::open_leases(&h.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        end(&h, &b, held.id, LeaseEndReason::TaskEnded),
        Err(StoreError::NotFound { .. })
    ));
}

// The curator's lease names no agent, and is found per workload, never mistaken
// for an agent's.
#[test]
fn the_curators_lease_is_its_own_per_workload() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (m, d) = catalogued(&h);
    let mut curator = lease(&h, &b, &m, &d);
    curator.agent_id = None;
    curator.task_id = None;
    curator.workload_class = WorkloadClass::MemoryExtraction;
    start(&h, &curator).unwrap();
    let reader = h.db.reader().unwrap();
    assert_eq!(
        catalog::open_lease_for(
            &reader,
            b.session_id,
            None,
            None,
            WorkloadClass::MemoryExtraction
        )
        .unwrap(),
        Some(curator)
    );
    assert_eq!(
        catalog::open_lease_for(
            &reader,
            b.session_id,
            Some(b.agent_id),
            Some(b.task_id),
            WorkloadClass::MemoryExtraction
        )
        .unwrap(),
        None
    );
}

// A lease begins open: one recorded as already ended is refused.
#[test]
fn a_lease_recorded_as_ended_is_refused() {
    let h = Harness::new();
    let b = h.bootstrap();
    let (m, d) = catalogued(&h);
    let mut closed = lease(&h, &b, &m, &d);
    closed.ended_at = Some(h.now());
    closed.end_reason = Some(LeaseEndReason::TaskEnded);
    assert!(matches!(start(&h, &closed), Err(StoreError::Domain(_))));
}

// A pin is the session's, set and cleared by a person, and survives a read.
#[test]
fn a_sessions_pin_is_set_and_cleared() {
    let h = Harness::new();
    let b = h.bootstrap();
    let pin = RoutePin {
        kind: RoutePinKind::Provider,
        target: "openai".into(),
        principal_id: b.principal_id,
        set_at: h.now(),
    };
    commit(
        &h,
        StreamRef::session(b.session_id),
        DomainEvent::SessionRoutePinned(SessionRoutePinned {
            session_id: b.session_id,
            pin: pin.clone(),
        }),
        vec![StateMutation::SetSessionRoutePin {
            session_id: b.session_id,
            pin: Some(Box::new(pin.clone())),
        }],
    )
    .unwrap();
    let pinned = session::get(&h.db.reader().unwrap(), b.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(pinned.route_pin, Some(pin));
    commit(
        &h,
        StreamRef::session(b.session_id),
        DomainEvent::SessionRouteUnpinned(SessionRouteUnpinned {
            session_id: b.session_id,
            unpinned_by: b.principal_id,
        }),
        vec![StateMutation::SetSessionRoutePin {
            session_id: b.session_id,
            pin: None,
        }],
    )
    .unwrap();
    let unpinned = session::get(&h.db.reader().unwrap(), b.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(unpinned.route_pin, None);
    assert_eq!(unpinned.version, pinned.version, "a pin is not versioned");
}

// A verification is withdrawn alone, with its event, leaving the subject's
// declaration and finding as they were; withdrawing one not held is refused,
// and records nothing.
#[test]
fn a_verified_claim_is_withdrawn_alone_and_only_where_held() {
    let h = Harness::new();
    let (_, d) = catalogued(&h);
    let subject = ClaimSubject::Deployment {
        deployment_id: d.id,
    };
    for source in [
        CapabilityClaimSource::Discovered,
        CapabilityClaimSource::Verified,
    ] {
        record_claim(&h, &claim(subject, "tools", source, &h)).unwrap();
    }
    let withdraw = |h: &Harness| {
        commit(
            h,
            StreamRef::system(),
            DomainEvent::InferenceCapabilityWithdrawn(InferenceCapabilityWithdrawn {
                subject,
                capability: "tools".into(),
                test_version: "contracts-2".into(),
            }),
            vec![StateMutation::WithdrawVerifiedClaim {
                subject,
                capability: "tools".into(),
            }],
        )
    };
    withdraw(&h).unwrap();
    let held = catalog::claims(&h.db.reader().unwrap(), subject).unwrap();
    assert_eq!(
        held.iter().map(|c| c.source).collect::<Vec<_>>(),
        vec![CapabilityClaimSource::Discovered]
    );
    assert!(matches!(withdraw(&h), Err(StoreError::NotFound { .. })));
    assert_eq!(
        catalog::claims(&h.db.reader().unwrap(), subject)
            .unwrap()
            .len(),
        1
    );
}
