//! Every event that can name an artifact is one whose references the ledger
//! records, so the one reference walk keeps what it names.
//!
//! The walk reads an event's references from `event_artifact_refs`, the
//! union of what the event declared and what
//! `DomainEvent::referenced_artifacts` finds in its payload. A new event
//! whose payload can hold an artifact's identity, found here from the
//! events' own JSON Schema, fails this file until it is listed, which is
//! the reminder to teach `referenced_artifacts` what it names; core's
//! `every_artifact_a_payload_names_is_among_its_referenced_artifacts`
//! checks each sample's every field.

use std::collections::BTreeSet;

use serde_json::Value;

/// The events whose payload can name an artifact, each of which
/// `referenced_artifacts` reads.
const REFERENCING: &[&str] = &[
    "agent.message.sent",
    "agent.result.recorded",
    "approval.requested",
    "changeset.created",
    // A verdict's evidence, its runs' output.
    "changeset.verified",
    "context.checkpoint.created",
    "inference.output.rejected",
    "integration.card.recorded",
    "kernel.display.produced",
    "kernel.environment.recorded",
    "kernel.snapshot.created",
    "memory.created",
    "memory.proposal.created",
    "memory.recalled",
    "operation.completed",
    "process.ended",
    // What an agent program said, reported or was told, past what an event holds.
    "program_task.person_message.sent",
    "program_task.reported",
    "program_task.said",
    "remote_task.ended",
    "runtime.checkpoint.created",
    "session.assistant_message.completed",
    "session.assistant_progress.recorded",
    "session.question.answered",
    "session.user_message.received",
    // What a change of settings would be, and what undoes it.
    "setting.applied",
    "setting.begun",
    "setting.proposed",
    "task.deliverable.produced",
    "tool.call.requested",
    "turn.message.received",
    "working_memory.item.created",
    "workspace.created",
    // A restore's plan and its difference.
    "workspace.restore.started",
    "workspace.restored",
];

/// Events whose payload can name an artifact the walk reads elsewhere, with
/// where.
const READ_ELSEWHERE: &[(&str, &str)] = &[(
    "memory.evidence.added",
    "a memory's evidence, read from memory_evidence, which only a session's deletion changes",
)];

/// Whether `value` can hold an artifact's identity, through any schema it
/// refers to.
fn reaches(
    defs: &serde_json::Map<String, Value>,
    value: &Value,
    seen: &mut BTreeSet<String>,
) -> bool {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(target)) = map.get("$ref") {
                let name = target.rsplit('/').next().unwrap_or_default().to_owned();
                if name == "ArtifactId" || name == "ContentRef" {
                    return true;
                }
                if seen.insert(name.clone())
                    && let Some(def) = defs.get(&name)
                    && reaches(defs, def, seen)
                {
                    return true;
                }
            }
            map.values().any(|v| reaches(defs, v, seen))
        }
        Value::Array(items) => items.iter().any(|v| reaches(defs, v, seen)),
        _ => false,
    }
}

// A schema test fails when a new referencing event appears without the walk
// knowing it.
#[test]
fn every_event_that_can_name_an_artifact_is_one_the_ledger_records_references_for() {
    let schema =
        serde_json::to_value(schemars::schema_for!(oath_core::event::DomainEvent)).unwrap();
    let defs = schema["$defs"].as_object().cloned().unwrap_or_default();
    let variants = schema["oneOf"].as_array().cloned().unwrap_or_default();
    assert!(variants.len() > 100, "the events' schema was read");
    let mut naming = BTreeSet::new();
    for variant in &variants {
        let name = variant["properties"]["type"]["const"]
            .as_str()
            .or_else(|| variant["properties"]["type"]["enum"][0].as_str())
            .expect("each variant names its type");
        if reaches(&defs, &variant["properties"]["data"], &mut BTreeSet::new()) {
            naming.insert(name.to_owned());
        }
    }
    let known: BTreeSet<String> = REFERENCING
        .iter()
        .copied()
        .chain(READ_ELSEWHERE.iter().map(|(name, _)| *name))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        naming, known,
        "an event that can name an artifact the walk does not know, or a listed one that no \
         longer can: teach DomainEvent::referenced_artifacts and this list"
    );
}
