//! Structured output, end to end.
//!
//! Three acceptance criteria for it:
//!
//! - a structured value's provenance is distinguishable in the durable record,
//!   and both production paths pass the same host validation;
//! - a candidate that cannot natively honour a requested schema is excluded
//!   from routing unless policy permits fallback parsing, and an untrusted
//!   workspace cannot grant that permission to itself;
//! - a structured value that fails validation does not become the
//!   deliverable, the turn fails, and the invocation that produced it is still
//!   `COMPLETED`.
//!
//! Plus s of 2026-09-30: a schema-bearing turn that finishes without a valid
//! value fails as `MISSING`, a valid value is recorded and completes nothing,
//! and every output-contract failure is recorded.

use std::sync::Arc;

use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    PolicySetting,
};
use oath_core::event::{
    DomainEvent, EventEnvelope, GlobalSeq, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{InvocationId, SessionId};
use oath_core::inference::{InvocationStatus, OutputRejectionReason, StructuredOutputMechanism};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::task::TaskStateField;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, InitialTask, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, TurnOutcome, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Harness {
    _dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    runtime: InProcessSessionRuntime,
}

impl Harness {
    /// A runtime over `turns`, on a deployment that can or cannot constrain
    /// its output natively.
    fn new(turns: &[serde_json::Value], native: bool) -> Self {
        Self::within(turns, native, None)
    }

    /// As [`Harness::new`], every turn bounded by `limits` where given.
    fn within(
        turns: &[serde_json::Value],
        native: bool,
        limits: Option<oath_runtime::TurnLimits>,
    ) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "pub fn one() -> u8 { 1 }\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let script = serde_json::json!({ "turns": turns, "structured_output": native }).to_string();
        let config = RuntimeConfig::new(&workspace, ModelSource::Scripted { script })
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(tool_capabilities())
            .unwrap();
        let config = match limits {
            Some(limits) => config.with_limits(limits),
            None => config,
        };
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock,
            config,
        )
        .unwrap();
        Self {
            _dir: dir,
            db,
            writer,
            artifacts,
            runtime,
        }
    }

    fn open(&self) -> SessionId {
        block_on(self.runtime.create_session_with(
            None,
            InitialTask::new("count the files").with_result_schema(schema()),
        ))
        .unwrap()
    }

    fn run(&self, session: SessionId) -> TurnOutcome {
        block_on(
            self.runtime
                .prompt(session, "count them", Cancellation::new()),
        )
        .unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    /// A policy rule about fallback parsing, from `source`, trusted or not.
    fn permit_fallback(&self, source: PolicyLayer, trusted: bool) {
        let rule = PolicyRule {
            id: oath_core::ids::PolicyRuleId::generate(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::Allow,
            matcher: PolicyMatcher::Setting {
                setting: PolicySetting::StructuredOutputFallbackParsing,
            },
            constraints: GrantConstraints::default(),
            source,
            priority: 0,
            trusted,
            approved_by: None,
            provenance: None,
            created_at: Timestamp::UNIX_EPOCH,
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    Timestamp::UNIX_EPOCH,
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    fn invocations(&self) -> Vec<oath_core::inference::InferenceInvocation> {
        self.events()
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::InferenceInvocationStarted(s) => Some(s.invocation_id),
                _ => None,
            })
            .map(|id: InvocationId| {
                inference::get_invocation(&self.db.reader().unwrap(), id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    fn rejection(&self) -> Option<oath_core::event::InferenceOutputRejected> {
        self.events().into_iter().find_map(|e| match e.payload {
            DomainEvent::InferenceOutputRejected(r) => Some(r),
            _ => None,
        })
    }

    fn deliverable(&self) -> Option<oath_core::event::TaskDeliverableProduced> {
        self.events().into_iter().find_map(|e| match e.payload {
            DomainEvent::TaskDeliverableProduced(d) => Some(d),
            _ => None,
        })
    }

    fn json_artifact(&self, id: oath_core::ids::ArtifactId) -> serde_json::Value {
        serde_json::from_slice(&self.artifacts.get(id).unwrap()).unwrap()
    }
}

fn schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": { "count": { "type": "integer" } },
        "required": ["count"],
        "additionalProperties": false
    })
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn structured(value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "STRUCTURED_OUTPUT", "value": value }]
    })
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn tool_call() -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": "inspect.file",
            "arguments": serde_json::json!({ "path": "src/lib.rs" }).to_string()
        }]
    })
}

// ── A value that validates ────────────────────────────────────────────────

#[test]
fn a_constrained_value_that_validates_is_the_deliverable_and_completes_nothing() {
    // (2026-09-30): recorded, with its provenance, and the task is not
    // completed by it.
    let h = Harness::new(&[structured(serde_json::json!({ "count": 3 }))], true);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_ne!(outcome.task_status, oath_core::task::TaskStatus::Completed);

    let delivered = h.deliverable().expect("the deliverable is recorded");
    assert_eq!(
        delivered.mechanism,
        StructuredOutputMechanism::ProviderConstrained
    );
    assert_eq!(
        h.json_artifact(delivered.deliverable_ref),
        serde_json::json!({ "count": 3 })
    );

    let records = block_on(h.runtime.snapshot(session)).unwrap();
    let state = records.state.unwrap();
    assert_eq!(state.deliverable_ref, Some(delivered.deliverable_ref));

    // Set by `task.state.updated`, caused by the deliverable event.
    let events = h.events();
    let produced = events
        .iter()
        .position(|e| matches!(e.payload, DomainEvent::TaskDeliverableProduced(_)))
        .unwrap();
    let updated = events[produced + 1..]
        .iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::TaskStateUpdated(u)
            if u.changed == vec![TaskStateField::DeliverableRef])
        })
        .expect("the reference is set by task.state.updated");
    assert_eq!(updated.causation_id, Some(events[produced].id));

    // Provenance on the invocation, and the exact schema beside it.
    let invocation = &h.invocations()[0];
    assert_eq!(invocation.status, InvocationStatus::Completed);
    assert_eq!(
        invocation.structured_output_mechanism,
        Some(StructuredOutputMechanism::ProviderConstrained)
    );
    let schema_ref = invocation
        .output_schema_artifact_ref
        .expect("the schema is kept");
    assert_eq!(h.json_artifact(schema_ref), schema());
    assert!(invocation.output_schema_digest.is_some());
}

#[test]
fn a_parsed_value_that_validates_is_the_deliverable_and_says_how_it_was_made() {
    // Both production paths, distinguishable in the durable record.
    let h = Harness::new(
        &[text("Here you are:\n```json\n{\"count\": 7}\n```")],
        false,
    );
    h.permit_fallback(PolicyLayer::User, true);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let delivered = h.deliverable().expect("the deliverable is recorded");
    assert_eq!(
        delivered.mechanism,
        StructuredOutputMechanism::FallbackParsed
    );
    assert_eq!(
        h.json_artifact(delivered.deliverable_ref),
        serde_json::json!({ "count": 7 })
    );
    assert_eq!(
        h.invocations()[0].structured_output_mechanism,
        Some(StructuredOutputMechanism::FallbackParsed)
    );
}

#[test]
fn tools_may_run_before_the_value_arrives() {
    // Every invocation requests the schema; a turn can call tools and deliver.
    // The tool-calling invocation produced no value and records no mechanism.
    let h = Harness::new(
        &[tool_call(), structured(serde_json::json!({ "count": 1 }))],
        true,
    );
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    assert_eq!(outcome.tool_calls, 1);
    let invocations = h.invocations();
    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[0].structured_output_mechanism, None);
    assert_eq!(
        invocations[1].structured_output_mechanism,
        Some(StructuredOutputMechanism::ProviderConstrained)
    );
    assert!(
        invocations
            .iter()
            .all(|i| i.output_schema_artifact_ref.is_some()),
        "every invocation of the turn requested the schema"
    );
}

// ── A value that does not ─────────────────────────────────────────────────

fn assert_rejected(h: &Harness, outcome: &TurnOutcome, reason: OutputRejectionReason) {
    assert_eq!(
        outcome.outcome,
        LoopOutcome::Failed,
        "{:?}",
        outcome.failure
    );
    assert_eq!(outcome.status, TurnStatus::Failed);
    let rejection = h.rejection().expect("the failure is recorded");
    assert_eq!(rejection.reason, reason);
    assert!(h.deliverable().is_none(), "never a deliverable");
    // The provider answered: its invocation is not rewritten as a failure.
    let last = h.invocations().pop().unwrap();
    assert_eq!(last.status, InvocationStatus::Completed);
    assert_eq!(rejection.invocation_id, last.id);
}

#[test]
fn a_constrained_value_that_fails_validation_fails_the_turn_and_not_the_invocation() {
    // Acceptance.
    let h = Harness::new(&[structured(serde_json::json!({ "count": "three" }))], true);
    let session = h.open();
    let outcome = h.run(session);
    assert_rejected(&h, &outcome, OutputRejectionReason::ValueRejected);

    let rejection = h.rejection().unwrap();
    assert!(rejection.detail.contains("/count"), "{}", rejection.detail);
    // Kept for diagnosis, never as a result.
    let raw = rejection.raw_value_ref.expect("the raw value is kept");
    assert_eq!(
        h.json_artifact(raw),
        serde_json::json!({ "count": "three" })
    );
    let state = block_on(h.runtime.snapshot(session))
        .unwrap()
        .state
        .unwrap();
    assert_eq!(state.deliverable_ref, None);
    // The mechanism is absent "when a schema was requested and the result did
    // not satisfy it". Neither mechanism is recorded for a rejected value: not
    // FALLBACK_PARSED, because no fallback occurred, and not
    // PROVIDER_CONSTRAINED, because nothing was produced that a client may be
    // told about.
    assert_eq!(h.invocations()[0].structured_output_mechanism, None);
}

#[test]
fn a_parsed_value_meets_the_same_validation_as_a_constrained_one() {
    // Both paths, one validator.
    let h = Harness::new(&[text("{\"count\": \"three\"}")], false);
    h.permit_fallback(PolicyLayer::User, true);
    let session = h.open();
    let outcome = h.run(session);
    assert_rejected(&h, &outcome, OutputRejectionReason::ValueRejected);
    assert_eq!(h.invocations()[0].structured_output_mechanism, None);
}

#[test]
fn an_answer_with_nothing_to_parse_is_not_parseable() {
    let h = Harness::new(&[text("There are three files.")], false);
    h.permit_fallback(PolicyLayer::User, true);
    let session = h.open();
    let outcome = h.run(session);
    assert_rejected(&h, &outcome, OutputRejectionReason::NotParseable);
    assert_eq!(
        h.invocations()[0].structured_output_mechanism,
        None,
        "nothing was produced, so no mechanism produced it"
    );
}

/// An answer cut off at its output limit holding `items`.
fn cut_off(items: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "LENGTH", "items": items })
}

// A structured answer cut off is continued before the output contract judges
// it, a value and a fallback route's text alike, so a value that then arrives
// whole is the deliverable; nothing of the cut-off answer is judged, rejected
// or recorded as produced.
#[test]
fn a_structured_answer_cut_off_is_continued_before_its_contract_is_judged() {
    for (native, first) in [
        // A value cut off is not the deliverable even where it would pass.
        (
            true,
            cut_off(serde_json::json!([{ "kind": "STRUCTURED_OUTPUT", "value": { "count": 7 } }])),
        ),
        (
            false,
            cut_off(serde_json::json!([{ "kind": "ASSISTANT_TEXT", "text": "{\"count\": 3" }])),
        ),
    ] {
        let second = if native {
            structured(serde_json::json!({ "count": 3 }))
        } else {
            text("{\"count\": 3}")
        };
        let h = Harness::new(&[first, second], native);
        if !native {
            h.permit_fallback(PolicyLayer::User, true);
        }
        let session = h.open();
        let outcome = h.run(session);
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{native}: {:?}",
            outcome.failure
        );
        assert!(
            h.rejection().is_none(),
            "{native}: the cut-off answer was never judged"
        );
        let delivered = h
            .deliverable()
            .expect("the continuation's value is delivered");
        assert_eq!(
            h.json_artifact(delivered.deliverable_ref),
            serde_json::json!({ "count": 3 }),
            "{native}: the continuation's value, not the cut-off one"
        );
        let invocations = h.invocations();
        assert_eq!(invocations.len(), 2);
        assert_eq!(invocations[0].structured_output_mechanism, None, "{native}");
    }
}

// Only a second structured answer cut off fails the turn, saying so, and never
// as a `MISSING` value.
#[test]
fn two_structured_answers_cut_off_fail_for_being_cut_off_and_never_as_missing() {
    let h = Harness::new(
        &[
            cut_off(serde_json::json!([{ "kind": "STRUCTURED_OUTPUT", "value": { "count": 3 } }])),
            cut_off(serde_json::json!([{ "kind": "STRUCTURED_OUTPUT", "value": { "count": 3 } }])),
        ],
        true,
    );
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert!(
        outcome
            .failure
            .as_deref()
            .unwrap_or_default()
            .contains("cut off"),
        "{:?}",
        outcome.failure
    );
    assert!(h.rejection().is_none(), "not a missing value");
    assert!(h.deliverable().is_none());
}

#[test]
fn a_schema_bearing_turn_that_finishes_without_a_value_fails_as_missing() {
    // Decided 2026-09-30.
    let h = Harness::new(&[text("There are three files.")], true);
    let session = h.open();
    let outcome = h.run(session);
    assert_rejected(&h, &outcome, OutputRejectionReason::Missing);
}

#[test]
fn a_native_route_is_never_parsed_instead() {
    // No silent downgrade. JSON in a native route's text is not a structured
    // value.
    let h = Harness::new(&[text("{\"count\": 3}")], true);
    let session = h.open();
    let outcome = h.run(session);
    assert_rejected(&h, &outcome, OutputRejectionReason::Missing);
}

#[test]
fn a_refusal_on_a_schema_bearing_task_is_still_a_refusal() {
    // Declining is an answer, not a missing value.
    let h = Harness::new(
        &[serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "STOP",
            "items": [{ "kind": "REFUSAL", "message": "I will not count those." }]
        })],
        true,
    );
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Refused);
    assert!(h.rejection().is_none());
}

#[test]
fn a_refusal_on_a_fallback_route_is_not_parsed_for_a_value() {
    // Nothing is parsed out of a refusal, on either route. Parsing it would
    // turn a decline into a NOT_PARSEABLE output-contract failure.
    let h = Harness::new(
        &[serde_json::json!({
            "kind": "RESPOND",
            "finish_reason": "STOP",
            "items": [{ "kind": "REFUSAL", "message": "I will not count those." }]
        })],
        false,
    );
    h.permit_fallback(PolicyLayer::User, true);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Refused);
    assert!(h.rejection().is_none());
}

// ── Routing and policy ────────────────────────────────────────────────────

#[test]
fn a_route_that_cannot_constrain_output_is_excluded_without_permission() {
    // Acceptance: excluded unless policy permits fallback parsing.
    let h = Harness::new(&[text("{\"count\": 3}")], false);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    let failure = outcome.failure.unwrap_or_default();
    assert!(failure.contains("no deployment"), "{failure}");
    assert!(h.invocations().is_empty(), "nothing was invoked");
}

#[test]
fn an_untrusted_workspace_cannot_permit_fallback_parsing_for_itself() {
    // Acceptance: an untrusted rule's ALLOW is ignored.
    let h = Harness::new(&[text("{\"count\": 3}")], false);
    h.permit_fallback(PolicyLayer::Workspace, false);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert!(h.invocations().is_empty(), "the route stayed excluded");
}

#[test]
fn even_a_trusted_project_cannot_permit_fallback_parsing_for_itself() {
    // Project configuration cannot enable fallback parsing for itself, trusted
    // or not; a person's policy can.
    let h = Harness::new(&[text("{\"count\": 3}")], false);
    h.permit_fallback(PolicyLayer::Workspace, true);
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::Failed);
    assert!(h.invocations().is_empty(), "the route stayed excluded");
}

#[test]
fn a_schema_that_is_not_draft_2020_12_is_refused_when_the_task_is_made() {
    // A malformed contract is the caller's problem, reported as a schema
    // problem rather than discovered at the model's first answer.
    let h = Harness::new(&[], true);
    let refused = block_on(h.runtime.create_session_with(
        None,
        InitialTask::new("count").with_result_schema(serde_json::json!({ "type": 42 })),
    ))
    .unwrap_err();
    assert!(
        matches!(refused, RuntimeError::Configuration(_)),
        "{refused}"
    );
}

#[test]
fn a_schema_whose_reference_cannot_be_resolved_is_refused_when_the_task_is_made() {
    // The meta-schema accepts both of these; neither can be used, and the
    // model must not be called to find that out.
    let h = Harness::new(&[], true);
    for schema in [
        serde_json::json!({ "$ref": "#/$defs/missing" }),
        serde_json::json!({ "$ref": "https://example.invalid/schema.json" }),
    ] {
        let refused = block_on(h.runtime.create_session_with(
            None,
            InitialTask::new("count").with_result_schema(schema.clone()),
        ))
        .unwrap_err();
        assert!(
            matches!(refused, RuntimeError::Configuration(_)),
            "{schema}: {refused}"
        );
    }
}

// A turn whose task has a result schema is given no last call past its
// tool-call limit: every answer it gives is read as its value, and on a route
// that parses a value from text an answer saying where it stopped would fail as
// one. It ends where its calls passed the limit, stopped by it.
#[test]
fn a_schema_bearing_turn_past_its_tool_call_limit_ends_there_without_a_last_call() {
    let h = Harness::within(
        &[
            tool_call(),
            tool_call(),
            text("I read src/lib.rs; the count is still to do."),
        ],
        true,
        Some(oath_runtime::TurnLimits {
            max_tool_calls: Some(1),
            ..oath_runtime::TurnLimits::default()
        }),
    );
    let session = h.open();
    let outcome = h.run(session);
    assert_eq!(outcome.outcome, LoopOutcome::BudgetExhausted, "{outcome:?}");
    assert!(
        outcome
            .failure
            .as_deref()
            .unwrap()
            .contains("tool calls reached its limit of 1"),
        "{outcome:?}"
    );
    assert_eq!(outcome.model_calls, 2, "no last call was made");
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::InferenceOutputRejected(_))),
        "nothing was read as a value and rejected"
    );
}
