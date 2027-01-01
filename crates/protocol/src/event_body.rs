//! What a durable event *says* on the wire.
//!
//! [`crate::event_name`] decides what an event is called; this decides what it
//! carries. Both exist for the same rule:
//!
//! > Any domain vocabulary that crosses this boundary is a **wire vocabulary,
//! > converted from the domain one.** It is not the domain enum itself.
//! >
//! > A domain-internal state added later MUST NOT silently become a public
//! > contract value.
//!
//! Serializing a `DomainEvent` and sending its `data` half would satisfy neither
//! sentence. Every payload struct's field names would be public the moment they
//! compiled, every enum inside one would be the domain enum, and a field added
//! to a payload in later work would reach every client with nobody having decided.
//! `crate::dto` goes to some trouble to prevent exactly that for the *response* path,
//! with copied vocabularies and exhaustive `From` impls; an unconverted event path would
//! leave the boundary open at the other end.
//!
//! So each exposed event is projected by hand below. The projection is small on purpose:
//! a client is told what happened and which durable objects it concerns, and the
//! host keeps its bookkeeping. `TaskStateUpdated.version` is the sharpest case —
//! it is the optimistic-concurrency counter, the same field `dto::SessionSummary`
//! deliberately drops, and a client that reasoned about it would be reasoning
//! about a host internal.
//!
//! # Vocabularies
//!
//! Nothing here invents one. Where a domain enum crosses, it crosses as the
//! protocol-owned type in [`crate::dto`], through an exhaustive `From` that the
//! compiler will not let drift, and it reaches the generated schema with every
//! other published vocabulary. These used to be string literals chosen by
//! matches in this file, which meant `TaskStatus` had two independent spellings
//! on one wire, one of them in no schema and checked by nothing. For a converted
//! vocabulary; it does not ask for two.
//!
//! Nor is there an arm for an event [`crate::event_name::WITHHELD`] withholds.
//! A withheld event never reaches this function, so a body for one would be a
//! projection nothing calls and no test covers, sitting ready to publish fields
//! that were reviewed and kept off the wire. Exposing such an event later means
//! writing its body then, deliberately, which is the same edit for anyway.

use oath_core::event::{ContentRef, DomainEvent};
use serde_json::{Value, json};

/// The body of the wire frame for a transient event: `agent.output.delta`'s,
/// the call's identity and the text it carried, so a client can tell one
/// attempt's text from another's, and can drop what a call's durable completion
/// supersedes. `None` for a transient event this build sends no client.
#[must_use]
pub fn transient_body(
    event: &oath_core::event::TransientEvent,
) -> Option<(crate::event_name::PublicEvent, Value)> {
    match event {
        oath_core::event::TransientEvent::ModelTextDelta(delta) => Some((
            crate::event_name::PublicEvent::AgentOutputDelta,
            json!({
                "agent_id": delta.agent_id,
                "invocation_id": delta.invocation_id,
                "text": delta.text,
            }),
        )),
        oath_core::event::TransientEvent::ModelThinkingDelta(delta) => Some((
            crate::event_name::PublicEvent::AgentThinkingDelta,
            json!({
                "agent_id": delta.agent_id,
                "invocation_id": delta.invocation_id,
                "said": crate::dto::Thinking::from(delta.said),
                "text": delta.text,
            }),
        )),
        oath_core::event::TransientEvent::OperationOutput(output) => Some((
            crate::event_name::PublicEvent::OperationOutput,
            json!({
                "operation_id": output.operation_id,
                "text": output.text,
            }),
        )),
        _ => None,
    }
}

/// The body of the wire frame for `envelope`: its event's [`body`], for
/// `operation.completed` the artifacts the operation produced, which its
/// envelope declares rather than its payload, so a client can fetch a patch's
/// diff, and for what the person said its `message_id`, by which other events
/// name it.
#[must_use]
pub fn envelope_body(envelope: &oath_core::event::EventEnvelope) -> Option<Value> {
    let mut data = body(&envelope.payload)?;
    if let DomainEvent::OperationCompleted(_) = &envelope.payload {
        data["artifacts"] = envelope
            .artifact_refs
            .iter()
            .map(|reference| json!(reference.artifact_id))
            .collect();
    }
    if envelope.payload.said_by_the_person().is_some() {
        data["message_id"] = json!(envelope.id);
    }
    Some(data)
}

/// `body`, `event`'s frame's, with what the call it is about sends, when
/// `event` is an `approval.requested` that stalls an operation and
/// `requested` is that operation's `tool.call.requested`: its `arguments`,
/// as the snapshot's pending approval carries them, so the question a client
/// is sent says what will actually be sent. The event's own payload is
/// unchanged, the ledger already holding the arguments; the caller reads
/// `requested` from it, since this function reads nothing. Any other event's
/// body, and a record of another operation, are left as they are.
pub fn join_arguments(
    event: &DomainEvent,
    body: &mut Value,
    requested: Option<&oath_core::event::ToolCallRequested>,
) {
    if let DomainEvent::ApprovalRequested(asked) = event
        && let Some(arguments) =
            crate::dto::ApprovalArguments::joined(asked.operation_id, requested)
    {
        body["arguments"] = serde_json::to_value(arguments).unwrap_or(Value::Null);
    }
}

/// `body`, `event`'s frame's, with what each answer to it reaches, when
/// `event` is an `approval.requested`: `reach`, as the snapshot's pending
/// approval carries it ([`crate::dto::PendingApproval::with_reach`]), so
/// the question a client is sent says what each answer would make before
/// the person chooses one. `standing` is the scope a standing rule answering it
/// would apply to, which the caller reads from the store, since this function
/// reads nothing. Any other event's body is left as it is.
pub fn join_reach(
    event: &DomainEvent,
    body: &mut Value,
    standing: &oath_core::capability::ResourceScope,
) {
    if let DomainEvent::ApprovalRequested(asked) = event {
        let taint = asked.taint;
        let reach = crate::dto::ApprovalReach::of_each(
            |answer| {
                oath_core::capability::answer_offered_for(&asked.capability, taint, answer.into())
            },
            &crate::dto::describe_resource(&asked.resource_scope, None),
            &crate::dto::describe_resource(standing, None),
        );
        body["reach"] = serde_json::to_value(reach).unwrap_or(Value::Null);
    }
}

/// `body`, a model call's end's, with how full its window was, `context`, where that is known: what
/// it was sent against `context_limit`, which the caller reads from the store by its manifest.
pub fn join_window(event: &DomainEvent, body: &mut Value, context_limit: u64) {
    if let DomainEvent::InferenceInvocationCompleted(completed) = event
        && let Some(fill) = window_of(completed, context_limit)
    {
        body["context"] = json!({
            "input_tokens": fill.input_tokens,
            "context_limit": fill.context_limit,
        });
    }
}

/// `body`, a task's state's, with what its agent says of its work, as it is when the frame is made: each such frame has
/// the whole of it, so the last is what is so.
pub fn join_progress(body: &mut Value, progress: &crate::dto::ProgressSummary) {
    if let Value::Object(fields) = body {
        fields.insert("progress".to_owned(), json!(progress));
    }
}

/// `body`, a completed call's, with what it was served by: its `model`, by the name its person configured, and how
/// hard that was asked to think, which a client shows of a worker it shows apart.
pub fn join_served(body: &mut Value, model: &str, level: oath_core::inference::ReasoningIntensity) {
    if let Value::Object(fields) = body {
        fields.insert("model".to_owned(), json!(model));
        let level = crate::dto::ReasoningEffort::from(level);
        fields.insert("reasoning".to_owned(), json!(level));
    }
}

/// How full a window of `context_limit` a call left; none for one that sent nothing, or of no known
/// window.
#[must_use]
pub fn window_of(
    completed: &oath_core::event::InferenceInvocationCompleted,
    context_limit: u64,
) -> Option<crate::dto::ContextFillSummary> {
    let usage = &completed.usage;
    let counts = usage.contributed(Some(completed.finish_reason)) && context_limit > 0;
    counts.then(|| crate::dto::ContextFillSummary {
        input_tokens: usage
            .input_tokens
            .saturating_add(usage.cached_input_tokens.unwrap_or(0))
            .saturating_add(usage.cache_write_tokens.unwrap_or(0)),
        context_limit,
    })
}

/// `body`, a frame's, with whose work it is about, where it is an agent
/// program's: `program`, its configured name, and `program_task_id`, so a client
/// shows what a program does, its calls among it, under its own name. The
/// caller reads both from the store by the event's task, since this function
/// reads nothing.
///
/// `objective`, the first words of what the task is for, goes with
/// `program_task.created` alone.
pub fn join_program(
    event: &DomainEvent,
    body: &mut Value,
    program_task_id: oath_core::ids::ProgramTaskId,
    program: &str,
    objective: &str,
) {
    if let Value::Object(fields) = body {
        fields.insert("program".to_owned(), json!(program));
        fields.insert("program_task_id".to_owned(), json!(program_task_id));
        if matches!(event, DomainEvent::ProgramTaskCreated(_)) {
            fields.insert("objective".to_owned(), json!(objective));
        }
    }
}

/// `body`, the beginning of a worker's, a child agent's or an agent program's, with what it was given to do,
/// the `profile` a child was made from, and the `folder` of its own, where it has one: what a client shows it
/// by, apart from the agent that gave it its task. The caller reads them, since this function reads nothing.
pub fn join_assignment(
    body: &mut Value,
    assignment: &crate::dto::AssignmentSummary,
    profile: Option<&str>,
    folder: Option<&str>,
) {
    if let Value::Object(fields) = body {
        fields.insert("assignment".to_owned(), json!(assignment));
        fields.extend(profile.map(|profile| ("profile".to_owned(), json!(profile))));
        fields.extend(folder.map(|folder| ("folder".to_owned(), json!(folder))));
    }
}

/// What a person said, and what came with it.
fn said(received: &oath_core::event::UserMessageReceived) -> Value {
    let mut body = json!({
        "content": content(&received.content),
    });
    // What the person's editor attached, each by its artifact, the
    // URI the editor gave it and its media type; absent when nothing
    // was.
    if !received.attachments.is_empty() {
        body["attachments"] = received
            .attachments
            .iter()
            .map(|attachment| {
                json!({
                    "artifact_id": attachment.artifact_id,
                    "uri": attachment.uri,
                    "media_type": attachment.media_type,
                })
            })
            .collect();
    }
    // The files the person gave with it; absent when none was.
    if !received.files.is_empty() {
        body["files"] = given_files(&received.files);
    }
    // The MCP prompt the person invoked, their words, and the
    // artifacts its server's answer is in, never the answer's text;
    // absent when none was.
    if let Some(invocation) = &received.integration_prompt {
        let mut invoked = json!({
            "integration_id": invocation.integration_id,
            "prompt": invocation.prompt,
            "arguments": invocation.arguments,
        });
        if let Some(answer) = &received.integration_prompt_answer {
            invoked["answer"] = json!({
                "artifact_id": answer.content.artifact_id(),
                "media": answer.media,
                "messages": answer.messages,
            });
        }
        body["integration_prompt"] = invoked;
    }
    body
}

/// The body of the wire frame for `event`, or `None` if it has no projection.
///
/// `None` rather than an empty object. An empty object is a body, and sending
/// one under a real event name tells a client the event happened and carried
/// nothing, which is a different claim from "this build has no projection for
/// it". Returning `None` makes the missing arm something a caller has to handle
/// and something the registry check in
/// `scripts/check_public_conformance.py` can see: an exposed event whose
/// body fell through would otherwise ship silently.
#[must_use]
pub fn body(event: &DomainEvent) -> Option<Value> {
    match event {
        DomainEvent::SessionCreated(created) => Some(json!({
            "session_id": created.session_id,
            "principal_id": created.principal_id,
            "forked_from": created.parent_session_id,
        })),
        DomainEvent::UserMessageReceived(received) => Some(said(received)),
        DomainEvent::TurnMessageReceived(received) => {
            let mut body = said(&received.message);
            body["turn_id"] = json!(received.turn_id);
            if received.now {
                body["now"] = json!(true);
            }
            Some(body)
        }
        DomainEvent::TurnMessageHeard(heard) => Some(json!({
            "turn_id": heard.turn_id,
            "messages": heard.messages,
            "after": heard.after,
        })),
        DomainEvent::TurnMessageWithdrawn(withdrawn) => Some(json!({
            "turn_id": withdrawn.turn_id,
            "message": withdrawn.message,
        })),
        // What it answers, by the `message_id` of what the person said, where that is what began it.
        DomainEvent::TurnStarted(started) => Some(json!({
            "turn_id": started.turn_id,
            "answers": started.trigger_event_id,
        })),
        DomainEvent::InferenceInvocationCompleted(completed) => Some(json!({
            "invocation_id": completed.invocation_id,
            "finish_reason": crate::dto::FinishReason::from(completed.finish_reason),
            "usage": {
                "input_tokens": completed.usage.input_tokens,
                "output_tokens": completed.usage.output_tokens,
                "reasoning_tokens": completed.usage.reasoning_tokens,
                "thinking_tokens": completed.usage.thinking_tokens,
                // What a provider's cache read and wrote, apart from the
                // fresh input, so a client sums every input token sent as a
                // turn's usage says it; null where not reported.
                "cached_input_tokens": completed.usage.cached_input_tokens,
                "cache_write_tokens": completed.usage.cache_write_tokens,
                "cost_micros": completed.usage.cost_micros,
                "provider_reported": completed.usage.provider_reported,
                // Whether the call has a price: a client sums a session's
                // cost as the turn's is summed, "not priced" and "plan"
                // told apart from a cost.
                "priced": crate::dto::Priced::from(oath_core::session::Priced::of(&completed.usage)),
            },
            // The class a failed call ended with, absent for one that did
            // not fail: a retry is told by its class, never as several
            // completions.
            "error_class": completed.error_class.map(crate::dto::ProviderErrorClass::from),
            // Absent from the frame when absent from the event: a client that
            // sees no mechanism is being told no structured value was produced,
            // which is different from being told one was produced some default
            // way.
            "structured_output_mechanism": completed
                .structured_output_mechanism
                .map(crate::dto::StructuredOutputMechanism::from),
            // How much of its turn's reasoning the call carried and how much
            // its provider set aside, counts alone, absent where it carried
            // none.
            "reasoning_carried": completed.reasoning_carried.map(|counts| json!({
                "items": counts.items(),
                "withheld": counts.withheld(),
            })),
            // What is known of what the call was billed: `AT_MOST` where it
            // may have cost more than its usage says. Absent on a call
            // recorded before billing was.
            "billing": completed.billing.map(crate::dto::Billing::from),
            // Whether the next call goes on with its answer, so that what was
            // shown of it stays and the next call's text follows it.
            "goes_on": completed.goes_on.then_some(true),
        })),
        DomainEvent::InferenceWaiting(waiting) => Some(json!({
            "deployment": waiting.deployment,
            "error_class": crate::dto::ProviderErrorClass::from(waiting.error_class),
            "until": waiting.until,
        })),
        DomainEvent::InferenceRefused(refused) => Some(json!({
            "invocation_id": refused.invocation_id,
            "model": refused.model,
            "blocked": refused.blocked,
            "category": refused.category,
            "message": refused.message,
            "answered_by": refused.answered_by,
        })),
        DomainEvent::SandboxCoverChanged(changed) => {
            serde_json::to_value(crate::dto::CoverChanged::from(changed)).ok()
        }
        DomainEvent::SettingProposed(proposed) => Some(json!({
            "proposal": proposed.number,
            "keys": proposed.keys,
            "reach": crate::dto::SettingReach::from(proposed.reach),
            "needs": crate::dto::SettingNeeds::from(proposed.needs),
        })),
        DomainEvent::SettingApplied(applied) => Some(json!({
            "proposal": applied.number,
            "keys": applied.keys,
            "by": crate::dto::SettingAct::from(applied.by),
            "taken_up": applied.taken_up,
        })),
        DomainEvent::SettingUndone(undone) => Some(json!({
            "proposal": undone.number,
            "keys": undone.keys,
            "taken_up": undone.taken_up,
        })),
        DomainEvent::SettingDismissed(dismissed) => Some(json!({
            "proposal": dismissed.number,
            "why": crate::dto::SettingDismissal::from(dismissed.why),
        })),
        DomainEvent::InferenceNoted(noted) => {
            use crate::dto::ServingNoteKind as Kind;
            use oath_core::inference::ServingNote as Note;
            let kind = match noted.note {
                Note::ReasoningNotCarried => Kind::ReasoningNotCarried,
                Note::CallsAsText => Kind::CallsAsText,
                Note::LongPrompt { .. } => Kind::LongPrompt,
                Note::OrdinarySpeed { .. } => Kind::OrdinarySpeed,
                Note::SettingRefused { .. } => Kind::SettingRefused,
                Note::RanElsewhere => Kind::RanElsewhere,
            };
            let mut body = json!({
                "deployment": noted.deployment,
                "note": kind,
                "over_input_tokens": null,
            });
            match noted.note {
                Note::LongPrompt { over_input_tokens } => {
                    body["over_input_tokens"] = json!(over_input_tokens);
                }
                Note::OrdinarySpeed { for_now } => body["for_now"] = json!(for_now),
                Note::SettingRefused { setting } => body["setting"] = json!(setting.key()),
                Note::ReasoningNotCarried | Note::CallsAsText | Note::RanElsewhere => {}
            }
            Some(body)
        }
        DomainEvent::ToolCallRequested(requested) => Some(json!({
            "operation_id": requested.operation_id,
            "tool_name": requested.tool_name,
            "arguments": content(&requested.arguments),
        })),
        DomainEvent::OperationStarted(started) => Some(json!({
            "operation_id": started.operation_id,
            "kind": started.kind,
        })),
        DomainEvent::OperationCompleted(completed) => Some(json!({
            "operation_id": completed.operation_id,
            "observation": content(&completed.observation),
        })),
        DomainEvent::OperationFailed(failed) => Some(json!({
            "operation_id": failed.operation_id,
            // The status, not an assumption of failure: and the payload's own
            // note keep `UNKNOWN` from collapsing into "failed", and a client
            // that showed both the same way would be telling a person an
            // ambiguous outcome had definitely not happened.
            "status": crate::dto::OperationState::from(failed.status),
            "error": failed.error,
        })),
        // The design endings: a reason in the host's words, as
        // `operation.failed` carries an error.
        DomainEvent::OperationCancelled(cancelled) => Some(json!({
            "operation_id": cancelled.operation_id,
            "reason": cancelled.reason,
        })),
        DomainEvent::OperationUnknown(unknown) => Some(json!({
            "operation_id": unknown.operation_id,
            "reason": unknown.reason,
        })),
        // A question as a person is shown it, what the snapshot's pending
        // approval says, but for the extension's record, which a client reads
        // there; never a principal, a grant or a host path.
        DomainEvent::ApprovalRequested(requested) => {
            let mut body = json!({
                "approval_id": requested.approval_id,
                "operation_id": requested.operation_id,
                "agent_id": requested.requesting_agent_id,
                "task_id": requested.task_id,
                "capability": requested.capability.to_string(),
                "resource": crate::dto::describe_resource(&requested.resource_scope, None),
                "reason": requested.reason,
                "risk": crate::dto::ApprovalRiskLevel::from(requested.risk),
                "expires_at": requested.expires_at,
                "extension_id": requested.extension_id,
            });
            // The taint it is asked for, so a client offers its person the
            // answers the host takes for it: once, for the task, or no. Its
            // source is named in the reason, and in the snapshot's pending
            // question.
            if let Some(kind) = requested.taint {
                body["taint"] = json!(crate::dto::TaintKind::from(kind));
            }
            Some(body)
        }
        // How it ended, and through which client a person answered it.
        DomainEvent::ApprovalGranted(granted) => Some(json!({
            "approval_id": granted.approval_id,
            "resolution": crate::dto::ApprovalAnswer::from(granted.resolution),
            "resolved_via": granted.resolved_via,
        })),
        DomainEvent::ApprovalDenied(denied) => Some(json!({
            "approval_id": denied.approval_id,
            "resolved_via": denied.resolved_via,
        })),
        DomainEvent::ApprovalExpired(expired) => Some(json!({
            "approval_id": expired.approval_id,
        })),
        DomainEvent::ApprovalCancelled(cancelled) => Some(json!({
            "approval_id": cancelled.approval_id,
        })),
        DomainEvent::OperationResolved(resolved) => Some(json!({
            "operation_id": resolved.operation_id,
            "resolution": crate::dto::OperationResolution::from(resolved.resolution),
        })),
        DomainEvent::TaskStateUpdated(updated) => Some(json!({
            "task_id": updated.task_id,
            "status": crate::dto::TaskState::from(updated.status),
            "changed": updated.changed.iter().copied().map(crate::dto::TaskField::from).collect::<Vec<_>>(),
        })),
        // The message, and that it was cut off and by what when it was, so
        // every client shows it as cut off; absent when it was not.
        DomainEvent::AssistantMessageCompleted(completed) => {
            let mut body = json!({
                "content": content(&completed.content),
            });
            if completed.cut_off {
                body["cut_off"] = json!(true);
                if let Some(by) = completed.cut_by {
                    body["cut_by"] = json!(crate::dto::CutBy::from(by));
                }
            }
            // Shown as that call's progress as it arrived.
            if let Some(call) = completed.progress_of {
                body["progress_of"] = json!(call);
            }
            // What it took from the files it was shown, and where, so a person goes to
            // the page; absent where it took nothing.
            if !completed.citations.is_empty() {
                body["citations"] = completed
                    .citations
                    .iter()
                    .map(|cited| json!(crate::dto::CitedSource::from(cited)))
                    .collect();
            }
            Some(body)
        }
        DomainEvent::AssistantProgressRecorded(recorded) => Some(json!({
            "invocation_id": recorded.invocation_id,
            "content": content(&recorded.content),
        })),
        DomainEvent::TurnCompleted(completed) => {
            let mut body = json!({
                "turn_id": completed.turn_id,
                // Both axes, because them as two: the lifecycle state the turn
                // reached, and why it stopped. Sending one would collapse the
                // distinction the decision exists to keep.
                "status": crate::dto::TurnState::from(completed.status),
                "outcome": crate::dto::TurnOutcome::from(completed.outcome),
            });
            // Why it ended and what it used, each absent when the turn has
            // none: its attempts named by their deployment's configured name
            // and never its identity, every vocabulary converted.
            if let Some(ending) = &completed.ending {
                body["ending"] = json!(crate::dto::TurnEndingSummary::from(ending));
            }
            if let Some(usage) = &completed.usage {
                body["usage"] = json!(crate::dto::TurnUsageSummary::from(usage));
            }
            Some(body)
        }
        DomainEvent::TurnWaiting(waiting) => Some(json!({
            "turn_id": waiting.turn_id,
            "approval_ids": waiting.approval_ids,
            // The children a join waits for, read from the snapshot's `agents`
            // as approvals are from its questions.
            "agent_ids": waiting.agent_ids,
            // The question a child's turn waits to have answered.
            "message_id": waiting.message_id,
            // The remote tasks a join waits for, additive.
            "remote_task_ids": waiting.remote_task_ids,
            // The program agents' tasks it waits for, additive.
            "program_task_ids": waiting.program_task_ids,
            // The background processes a `process.wait` waits for, the
            // question a root's turn waits to have answered, and whether it
            // waits on its session's pause, each additive, read from the
            // snapshot as the others are.
            "process_ids": waiting.process_ids,
            "question_id": waiting.question_id,
            "paused": waiting.paused,
            // The MCP integration a held call waits to have signed, additive,
            // its pending sign-in read from the snapshot as the others' are.
            "integration_id": waiting.integration_id,
        })),
        DomainEvent::SessionClosed(closed) => Some(json!({
            "session_id": closed.session_id,
        })),
        // A session's lifecycle: the session and, for an archive, the status it
        // keeps and an unarchive restores, converted. No principal: who acted
        // is the host's record.
        DomainEvent::SessionPaused(paused) => Some(json!({
            "session_id": paused.session_id,
        })),
        DomainEvent::SessionResumed(resumed) => Some(json!({
            "session_id": resumed.session_id,
        })),
        DomainEvent::SessionArchived(archived) => Some(json!({
            "session_id": archived.session_id,
            "archived_from": crate::dto::SessionState::from(archived.archived_from),
        })),
        DomainEvent::SessionUnarchived(unarchived) => Some(json!({
            "session_id": unarchived.session_id,
            "restored": crate::dto::SessionState::from(unarchived.restored),
        })),
        // What it is called now, and whose word its last change was: a title
        // its agent gives under one its person gave changes nothing shown.
        DomainEvent::SessionTitleSet(set) => Some(json!({
            "session_id": set.session_id,
            "title": set.called,
            "given_by": crate::dto::TitledBy::from(set.given_by),
        })),
        // What a person set of the session, as its snapshot has each: none
        // where they returned it to the host's.
        DomainEvent::SessionRoutePinned(pinned) => Some(json!({
            "session_id": pinned.session_id,
            "route_pin": crate::dto::RoutePinSummary::from_domain(&pinned.pin),
        })),
        DomainEvent::SessionRouteUnpinned(unpinned) => Some(json!({
            "session_id": unpinned.session_id,
            "route_pin": null,
        })),
        DomainEvent::SessionReasoningSet(set) => Some(json!({
            "session_id": set.session_id,
            "level": set.level.map(crate::dto::ReasoningEffort::from),
        })),
        DomainEvent::SessionSpeedSet(set) => Some(json!({
            "session_id": set.session_id,
            "speed": set.speed.map(crate::dto::CallSpeed::from),
        })),
        // The session alone: the ledger ranges a deletion removed are
        // `global_seq`, which is not a public value, and the deletion carries
        // nothing the session held.
        DomainEvent::SessionDeleted(deleted) => Some(json!({
            "session_id": deleted.session_id,
        })),
        // The question's words and the choices offered, and the person's
        // answer: they are words between the agent and the person, bounded
        // and inline, which a client puts in front of the person.
        DomainEvent::PersonQuestionAsked(asked) => Some(json!({
            "question_id": asked.question_id,
            "task_id": asked.task_id,
            "agent_id": asked.agent_id,
            "question": asked.question,
            "choices": asked.choices,
        })),
        DomainEvent::PersonQuestionAnswered(answered) => {
            let mut body = json!({
                "question_id": answered.question_id,
                "answer": answered.answer,
            });
            if !answered.files.is_empty() {
                body["files"] = given_files(&answered.files);
            }
            if answered.declined {
                body["declined"] = json!(true);
            }
            Some(body)
        }
        DomainEvent::PersonQuestionWithdrawn(withdrawn) => Some(json!({
            "question_id": withdrawn.question_id,
        })),
        // What an execution displayed: the operation it is, which display, each
        // representation's media type, size and artifact, and the plain-text
        // form as the event bounds it. Not the kernel, whose identity is the
        // host's and whose other events are withheld. The media type is closed
        // list, the same strings on the wire as in the ledger. A task's taint:
        // the task, the kind, converted and spelled spells it, the private
        // integration and the read it descends from, and the task it passed
        // from when another's. Never what was read. A prompt its person invoked
        // names no operation, and its body none.
        DomainEvent::TaskTainted(tainted) => {
            let mut body = json!({
                "task_id": tainted.task_id,
                "kind": match tainted.kind {
                    oath_core::task::TaintKind::PrivateData => "PRIVATE_DATA",
                },
            });
            match &tainted.source {
                oath_core::task::TaintSource::Integration(id) => {
                    body["integration_id"] = json!(id);
                }
                oath_core::task::TaintSource::Site(site) => body["site"] = json!(site),
            }
            if let Some(operation) = tainted.operation_id {
                body["operation_id"] = json!(operation);
            }
            if let Some(from) = tainted.from_task_id {
                body["from_task_id"] = json!(from);
            }
            Some(body)
        }
        // A task its daemon did not continue by itself: the task, the
        // interrupted turn, the reason, converted, how long its host was down
        // where that was measured, and how many turns in a row. Nothing of the
        // host.
        DomainEvent::TaskContinuationHeld(held) => {
            let mut body = json!({
                "task_id": held.task_id,
                "turn_id": held.turn_id,
                "reason": crate::dto::ContinuationHeldReason::from(held.reason),
                "in_a_row": held.in_a_row,
            });
            if let Some(down) = held.down_seconds {
                body["down_seconds"] = json!(down);
            }
            // The backup a restored store came from, by when it was taken: the
            // person's own backup, no path.
            if let Some(taken) = held.backup_taken_at {
                body["backup_taken_at"] = json!(taken);
            }
            Some(body)
        }
        // A call held for its person's sign-in: the integration, the held
        // call's operation, its turn and agent, its tool by local name, and
        // whether it came from code. Never a token, an address or a scope's
        // consent text, which a sign-in shows the person itself.
        DomainEvent::IntegrationSignInRequested(requested) => Some(json!({
            "integration_id": requested.integration_id,
            "operation_id": requested.operation_id,
            "turn_id": requested.turn_id,
            "agent_id": requested.agent_id,
            "tool": requested.tool,
            "from_code": requested.from_code,
        })),
        // A person's decline: the integration and the session's calls it
        // ended, so a client takes each down. Not who declined, which a
        // client presenting the call has no use for.
        DomainEvent::IntegrationSignInDeclined(declined) => Some(json!({
            "integration_id": declined.integration_id,
            "operation_ids": declined.operation_ids,
        })),
        DomainEvent::KernelDisplayProduced(display) => {
            let mut body = json!({
                "operation_id": display.operation_id,
                "index": display.index,
                "representations": display
                    .representations
                    .iter()
                    .map(|r| json!({
                        "media_type": r.media_type.as_str(),
                        "size": r.size,
                        "artifact_id": r.artifact_id,
                    }))
                    .collect::<Vec<_>>(),
            });
            if let Some(text) = &display.text {
                body["text"] = json!(text);
            }
            Some(body)
        }
        // Identities only: what the person is asked, and the words they asked
        // to have remembered, are in the snapshot and never in a frame, which a
        // forget could not reach.
        DomainEvent::MemoryScopeQuestionRaised(raised) => Some(json!({
            "question_id": raised.question_id,
            "proposal_id": raised.proposal_id,
        })),
        DomainEvent::MemoryScopeQuestionAnswered(answered) => Some(json!({
            "question_id": answered.question_id,
            "answer": crate::dto::ScopeAnswer::from(answered.answer),
        })),
        DomainEvent::MemoryScopeQuestionWithdrawn(withdrawn) => Some(json!({
            "question_id": withdrawn.question_id,
        })),
        // That compaction happened, how far it reaches, and the artifact that holds
        // what was kept of the conversation, which its person may read.
        DomainEvent::ContextCheckpointCreated(created) => Some(json!({
            "checkpoint_id": created.checkpoint_id,
            "sequence": created.sequence,
            "covered_through_event_id": created.covered_through_event_id,
            "body_artifact_id": created.body_artifact_id,
        })),
        // That a child started and where it sits; its contract and budget are
        // read through `agent.inspect`. A restart names the lost child it
        // replaces, and only a restart carries it.
        DomainEvent::AgentAdmitted(admitted) => {
            let mut body = json!({
                "agent_id": admitted.agent_id,
                "task_id": admitted.task_id,
                "parent_agent_id": admitted.parent_agent_id,
                "root_agent_id": admitted.root_agent_id,
                "depth": admitted.depth,
            });
            if let Some(lost) = admitted.restart_of {
                body["restart_of"] = json!(lost);
            }
            Some(body)
        }
        DomainEvent::AgentEnded(ended) => Some(json!({
            "agent_id": ended.agent_id,
            "status": crate::dto::AgentState::from(ended.status.agent_status()),
        })),
        // A verifier's verdict, so a client can show a change set verified;
        // the change set itself is read through `changeset.inspect`.
        DomainEvent::ChangeSetVerified(verified) => Some(json!({
            "verification_id": verified.verification_id,
            "changeset_id": verified.changeset_id,
            "verifier_agent_id": verified.verifier_agent_id,
            "program_task_id": verified.program_task_id,
            "result_id": verified.result_id,
            "verdict": crate::dto::Verification::from(verified.verdict),
        })),
        // A message with its body, which is bounded and inline.
        DomainEvent::AgentMessageSent(sent) => Some(json!({
            "message_id": sent.message_id,
            "from_agent_id": sent.from_agent_id,
            "to_agent_id": sent.to_agent_id,
            "task_id": sent.task_id,
            "type": crate::dto::MessageKind::from(sent.r#type),
            "body": sent.body,
            "references": sent
                .references
                .iter()
                .map(crate::dto::MessageReferenceSummary::from)
                .collect::<Vec<_>>(),
            "in_reply_to": sent.in_reply_to,
            "priority": crate::dto::MessageUrgency::from(sent.priority),
        })),
        // An extension's identity, never its location: a project's is a host
        // path. A class this build cannot name on the wire has no body, which
        // the caller reports rather than inventing one.
        // ── An agent program's task ─────────────────────────────────────────
        // What it was given and how far it is; the call that gave it says the
        // rest. Its name is the caller's to join, since the record names its
        // configuration.
        DomainEvent::ProgramTaskCreated(created) => {
            let task = &created.program_task;
            Some(json!({
                "program_task_id": task.id,
                "task_id": task.task_id,
                "role": crate::dto::ProgramRoleName::from(task.role),
                "model": task.model,
                "effort": task.effort,
                "continues": task.continues,
                "not_run": created.not_run,
                "limits": crate::dto::ProgramLimitsSummary::from(task.limits),
            }))
        }
        DomainEvent::ProgramTaskStarted(started) => Some(json!({
            "program_task_id": started.program_task_id,
            "run": started.run,
        })),
        DomainEvent::ProgramConversationOpened(opened) => Some(json!({
            "program_task_id": opened.program_task_id,
            "model": opened.model,
            "effort": opened.effort,
            "program_version": opened.program_version,
        })),
        DomainEvent::ProgramSaid(said) => Some(json!({
            "program_task_id": said.program_task_id,
            "content": content(&said.content),
        })),
        DomainEvent::ProgramPlanned(planned) => Some(json!({
            "program_task_id": planned.program_task_id,
            "entries": planned
                .entries
                .iter()
                .map(|entry| json!({
                    "title": entry.title,
                    "status": crate::dto::ProgramPlanState::from(entry.status),
                }))
                .collect::<Vec<_>>(),
        })),
        DomainEvent::ProgramStepBegan(began) => Some(json!({
            "program_task_id": began.program_task_id,
            "kind": crate::dto::ProgramStepName::from(began.kind),
            "title": began.title,
        })),
        DomainEvent::ProgramStepEnded(ended) => Some(json!({
            "program_task_id": ended.program_task_id,
            "kind": crate::dto::ProgramStepName::from(ended.step.kind),
            "title": ended.step.title,
            "failed": ended.step.failed,
            "began": ended.began,
        })),
        DomainEvent::ProgramQuestionSettled(settled) => Some(json!({
            "program_task_id": settled.program_task_id,
            "message_id": settled.message_id,
            "answered": settled.answered,
        })),
        DomainEvent::ProgramMessageReceived(received) => Some(json!({
            "program_task_id": received.program_task_id,
            "message_id": received.message_id,
            "to_agent_id": received.to_agent_id,
            "type": crate::dto::MessageKind::from(received.r#type),
            "body": received.body,
            "in_reply_to": received.in_reply_to,
            "from_host": received.from_host,
        })),
        DomainEvent::ProgramMessageSent(sent) => Some(json!({
            "program_task_id": sent.program_task_id,
            "message_id": sent.message_id,
            "from_agent_id": sent.from_agent_id,
            "type": crate::dto::MessageKind::from(sent.r#type),
            "body": sent.body,
            "in_reply_to": sent.in_reply_to,
        })),
        DomainEvent::ProgramPersonMessageSent(sent) => Some(json!({
            "program_task_id": sent.program_task_id,
            "content": content(&sent.content),
        })),
        DomainEvent::ProgramTaskPaused(paused) => Some(json!({
            "program_task_id": paused.program_task_id,
            "pause": crate::dto::ProgramPauseSummary::from(paused.pause),
            "worked_ms": paused.worked_ms,
            "used": paused.report.as_ref().map(crate::dto::ProgramUseSummary::from),
        })),
        DomainEvent::ProgramTaskExtended(extended) => Some(json!({
            "program_task_id": extended.program_task_id,
            "limits": crate::dto::ProgramLimitsSummary::from(extended.limits),
            "model": extended.model,
            "effort": extended.effort,
            "goes_on": extended.goes_on.map(crate::dto::ProgramGoesOnName::from),
        })),
        DomainEvent::ProgramTaskEnded(ended) => Some(json!({
            "program_task_id": ended.program_task_id,
            "state": crate::dto::ProgramTaskState::from(ended.ending),
            "worked_ms": ended.worked_ms,
            "used": ended.report.as_ref().map(crate::dto::ProgramUseSummary::from),
        })),
        DomainEvent::ExtensionInstalled(installed) => extension(
            installed.extension_id,
            &installed.identity,
            json!({ "source": crate::dto::ExtensionOrigin::from(installed.source) }),
        ),
        DomainEvent::ExtensionEnabled(enabled) => {
            extension(enabled.extension_id, &enabled.identity, json!({}))
        }
        DomainEvent::ExtensionDisabled(disabled) => {
            extension(disabled.extension_id, &disabled.identity, json!({}))
        }
        // That an agent took up a skill; its body reaches the agent's context,
        // never a client.
        DomainEvent::SkillActivated(activated) => extension(
            activated.extension_id,
            &activated.identity,
            json!({ "agent_id": activated.agent_id, "task_id": activated.task_id }),
        ),
        // A span's restore point, as it is taken: identities and counts, so
        // a client says when a turn's folder is kept in part or not at all,
        // or a large ignored directory left out, and never a path's content
        // or digest: how many it did not keep, and those by why, so a client
        // says why a point is partial. Which directories it left out is in
        // `session.restore_points`.
        DomainEvent::RestorePointTaken(taken) => {
            let mut body = json!({
                "restore_point_id": taken.restore_point_id,
                "coverage": crate::dto::RestoreCoverage::from(taken.coverage),
                "kept": taken.kept,
                "not_kept": taken.not_kept.values().sum::<u64>(),
                "not_kept_by": counted(taken.not_kept.iter().map(|(why, count)| {
                    (crate::dto::NotKeptReason::from(*why), *count)
                })),
                "left_out": taken.left_out,
            });
            if let Some(turn) = taken.turn_id {
                body["turn_id"] = json!(turn);
            }
            if let Some(restore) = taken.restore_id {
                body["restore_id"] = json!(restore);
            }
            Some(body)
        }
        // And as it closes: how many paths its span changed, by kind and by
        // who could have made each change.
        DomainEvent::RestorePointClosed(closed) => Some(json!({
            "restore_point_id": closed.restore_point_id,
            "changed": closed.changes.by_writer.values().sum::<u64>(),
            "by_kind": counted(closed.changes.by_kind.iter().map(|(kind, count)| {
                (crate::dto::RestoreEntryKind::from(*kind), *count)
            })),
            "by_writer": counted(closed.changes.by_writer.iter().map(|(writer, count)| {
                (crate::dto::RestoreWriter::from(*writer), *count)
            })),
        })),
        // A person's restore as it begins: what it undoes, how many restore
        // points and paths, and the fork it will continue in; never the
        // plan's digest or its artifact, which the person who asked was
        // shown.
        DomainEvent::RestoreStarted(started) => {
            let mut body = json!({
                "restore_id": started.restore_id,
                "target": crate::dto::UndoTarget::from(started.target),
                "points": started.points,
                "restores": started.restores,
                "leaves": started.leaves,
            });
            if let Some(checkpoint) = started.checkpoint_id {
                body["checkpoint_id"] = json!(checkpoint);
            }
            if let Some(fork) = started.fork_session_id {
                body["fork_session_id"] = json!(fork);
            }
            Some(body)
        }
        // Its completion: the counts by disposition, how many instruction
        // files it wrote, its difference's artifact, the one artifact a
        // restore's frame names, and the session the conversation
        // continues in.
        DomainEvent::WorkspaceRestored(restored) => {
            let mut body = json!({
                "restore_id": restored.restore_id,
                "dispositions": counted(restored.dispositions.iter().map(|(d, count)| {
                    (crate::dto::RestoreDisposition::from(*d), *count)
                })),
                "instruction_files": restored.instruction_files_written,
                "continued_in": restored.continued_in,
            });
            if let Some(diff) = restored.diff_artifact_id {
                body["diff_artifact_id"] = json!(diff);
            }
            Some(body)
        }
        // Its rollback: the path that changed, when one did, and the host's
        // words for why.
        DomainEvent::RestoreRolledBack(rolled) => {
            let mut body = json!({
                "restore_id": rolled.restore_id,
                "reason": rolled.reason,
            });
            if let Some(path) = &rolled.path {
                body["path"] = json!(path);
            }
            Some(body)
        }
        // Not a catch-all that invents a body: an event with no arm here has no
        // wire projection, and the caller is told so rather than shown `{}`.
        _ => None,
    }
}

/// Counts keyed by a wire vocabulary's spelling, as a frame carries them.
fn counted<K: serde::Serialize>(counts: impl Iterator<Item = (K, u64)>) -> Value {
    let mut map = serde_json::Map::new();
    for (key, count) in counts {
        if let Ok(Value::String(key)) = serde_json::to_value(key) {
            map.insert(key, json!(count));
        }
    }
    Value::Object(map)
}

/// An extension's id and identity, with `more` merged in, or `None` for a
/// class with no wire value.
fn extension(
    extension_id: oath_core::ids::ExtensionId,
    identity: &oath_core::extension::ExtensionIdentity,
    more: Value,
) -> Option<Value> {
    let class = crate::dto::ExtensionKind::try_from(identity.class).ok()?;
    let mut body = json!({
        "extension_id": extension_id,
        "class": class,
        "publisher": identity.publisher,
        "name": identity.name,
        "version": identity.version,
        "digest": identity.digest.to_string(),
    });
    if let (Value::Object(body), Value::Object(more)) = (&mut body, more) {
        body.extend(more);
    }
    Some(body)
}

/// Content, inline or referenced.
///
/// Bulk content is an artifact id and a bounded description, never the content
/// itself.
fn content(reference: &ContentRef) -> Value {
    match reference {
        ContentRef::Inline { text, .. } => json!({ "text": text }),
        ContentRef::Artifact {
            artifact_id,
            digest_text,
            ..
        } => json!({ "artifact_id": artifact_id, "preview": digest_text }),
    }
}

/// The files a person gave, as the wire names them.
fn given_files(files: &[oath_core::event::GivenFile]) -> Value {
    files
        .iter()
        .map(|file| {
            let mut given = json!({
                "artifact_id": file.artifact_id,
                "name": file.name,
                "media_type": file.media_type,
            });
            // One that had a password is kept without it, and shown by its name alone.
            if file.was_locked {
                given["was_locked"] = json!(true);
            }
            given
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{TaskStateUpdated, TurnCompleted};
    use oath_core::ids::{TaskId, TurnId};
    use oath_core::session::{LoopOutcome, TurnStatus};
    use oath_core::task::{TaskStateField, TaskStatus};

    // A file that had a password is said to have had one, since it is kept without it and is to be
    // shown again to nobody; of any other nothing is said.
    #[test]
    fn a_given_file_that_had_a_password_says_so() {
        let file = |was_locked| oath_core::event::GivenFile {
            artifact_id: oath_core::ids::ArtifactId::generate(),
            name: "plan.pdf".into(),
            media_type: "application/pdf".into(),
            path: Some("/home/ada/plan.pdf".into()),
            was_locked,
        };
        let shown = given_files(&[file(true), file(false)]);
        assert_eq!(shown[0]["was_locked"], true);
        assert!(shown[1].get("was_locked").is_none(), "{shown}");
        assert!(!shown.to_string().contains("/home/ada"), "{shown}");
    }

    // A person's message names the MCP prompt they invoked, their words, and
    // the artifacts its server's answer is kept in, never the answer's text.
    #[test]
    fn a_messages_prompt_is_named_with_its_answers_artifacts_and_never_its_text() {
        let artifact = oath_core::ids::ArtifactId::generate();
        let image = oath_core::ids::ArtifactId::generate();
        let integration = oath_core::ids::ExtensionId::generate();
        let event = DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
            files: Vec::new(),
            content: oath_core::event::ContentRef::inline("").unwrap(),
            attachments: Vec::new(),
            integration_prompt: Some(oath_core::extension::IntegrationPromptInvocation {
                integration_id: integration,
                prompt: "triage".into(),
                arguments: [("issue".to_owned(), "42".to_owned())].into(),
            }),
            integration_prompt_answer: Some(oath_core::event::IntegrationPromptAnswer {
                content: oath_core::event::ContentRef::artifact(
                    artifact,
                    "the server's secret words",
                )
                .unwrap(),
                media: vec![image],
                messages: 2,
            }),
        });
        let body = body(&event).unwrap();
        assert_eq!(
            body["integration_prompt"],
            json!({
                "integration_id": integration, "prompt": "triage",
                "arguments": {"issue": "42"},
                "answer": {"artifact_id": artifact, "media": [image], "messages": 2},
            })
        );
        assert!(!body.to_string().contains("secret words"));
    }

    #[test]
    fn the_optimistic_version_does_not_reach_a_client() {
        // The same field `dto::SessionSummary` drops, for the same reason: it is
        // how the host detects a concurrent write, and a client reasoning about
        // it would be reasoning about a host internal.
        let event = DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: TaskId::generate(),
            status: TaskStatus::Running,
            version: 7,
            changed: vec![TaskStateField::Status],
        });
        let body = body(&event).expect("an exposed event has a body");
        let object = body.as_object().unwrap();
        assert!(!object.contains_key("version"));
        assert_eq!(object["status"], "RUNNING");
        assert_eq!(object["changed"][0], "STATUS");
    }

    #[test]
    fn a_turn_carries_both_axes_of_how_it_ended() {
        // A status and an outcome, never one standing in for the other.
        let event = DomainEvent::TurnCompleted(TurnCompleted {
            turn_id: TurnId::generate(),
            status: TurnStatus::Failed,
            outcome: LoopOutcome::BudgetExhausted,
            ending: None,
            usage: None,
        });
        let body = body(&event).expect("an exposed event has a body");
        assert_eq!(body["status"], "FAILED");
        assert_eq!(body["outcome"], "BUDGET_EXHAUSTED");
    }

    // A failed call's frame names its class, so a retry is told by it, and each
    // call's usage says whether it has a price, a plan's told from a cost and a
    // cost from none.
    #[test]
    fn a_calls_frame_names_its_failures_class_and_whether_it_has_a_price() {
        let completed = |finish, cost, source, class| {
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    finish_reason: finish,
                    usage: oath_core::inference::Usage {
                        cost_micros: cost,
                        cost_source: source,
                        ..oath_core::inference::Usage::default()
                    },
                    structured_output_mechanism: None,
                    error_class: class,
                    reasoning_carried: None,
                    billing: None,
                    goes_on: false,
                },
            )
        };
        use oath_core::inference::{CostSource, FinishReason, RetryReason};
        let failed = body(&completed(
            FinishReason::Error,
            None,
            None,
            Some(RetryReason::RateLimit),
        ))
        .unwrap();
        assert_eq!(failed["error_class"], "RATE_LIMIT");
        assert_eq!(failed["usage"]["priced"], "UNPRICED");
        let answered = body(&completed(
            FinishReason::Stop,
            Some(7),
            Some(CostSource::Price),
            None,
        ))
        .unwrap();
        assert!(answered["error_class"].is_null(), "{answered}");
        assert_eq!(answered["usage"]["priced"], "PRICED");
        let plan = body(&completed(
            FinishReason::Stop,
            Some(0),
            Some(CostSource::Plan),
            None,
        ))
        .unwrap();
        assert_eq!(plan["usage"]["priced"], "PLAN");
    }

    // A call's frame carries what a provider's cache read and wrote beside its
    // fresh input, so a client sums what was sent as a turn's usage says it;
    // null where the provider reported none.
    #[test]
    fn a_calls_frame_carries_what_a_cache_read_and_wrote() {
        let completed = |cached, written| {
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    finish_reason: oath_core::inference::FinishReason::Stop,
                    usage: oath_core::inference::Usage {
                        input_tokens: 117,
                        output_tokens: 4,
                        cached_input_tokens: cached,
                        cache_write_tokens: written,
                        ..oath_core::inference::Usage::default()
                    },
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing: None,
                    goes_on: false,
                },
            )
        };
        let frame = body(&completed(Some(9_800), Some(120))).unwrap();
        assert_eq!(frame["usage"]["input_tokens"], 117);
        assert_eq!(frame["usage"]["cached_input_tokens"], 9_800);
        assert_eq!(frame["usage"]["cache_write_tokens"], 120);
        let frame = body(&completed(None, None)).unwrap();
        assert!(frame["usage"]["cached_input_tokens"].is_null(), "{frame}");
        assert!(frame["usage"]["cache_write_tokens"].is_null(), "{frame}");
    }

    // A call's frame says how much of its turn's reasoning it carried and how
    // much its provider set aside, as counts, and is silent where it carried
    // none.
    #[test]
    fn a_calls_frame_counts_the_reasoning_it_carried_and_names_none_of_it() {
        let completed = |carried| {
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    finish_reason: oath_core::inference::FinishReason::ToolCall,
                    usage: oath_core::inference::Usage::default(),
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: carried,
                    billing: None,
                    goes_on: false,
                },
            )
        };
        let carried = body(&completed(
            oath_core::inference::ReasoningCarriedCounts::new(3, 1),
        ))
        .unwrap();
        assert_eq!(
            carried["reasoning_carried"],
            json!({ "items": 3, "withheld": 1 })
        );
        let none = body(&completed(None)).unwrap();
        assert!(none["reasoning_carried"].is_null(), "{none}");
    }

    // A call's frame says what is known of what it was billed, in the wire's
    // words, and is silent on a call recorded before billing was.
    #[test]
    fn a_calls_frame_says_what_it_was_billed() {
        let completed = |billing| {
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    finish_reason: oath_core::inference::FinishReason::Error,
                    usage: oath_core::inference::Usage::default(),
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing,
                    goes_on: false,
                },
            )
        };
        for (billing, said) in [
            (oath_core::inference::Billing::Reported, "REPORTED"),
            (oath_core::inference::Billing::NotSent, "NOT_SENT"),
            (oath_core::inference::Billing::AtMost, "AT_MOST"),
        ] {
            let frame = body(&completed(Some(billing))).unwrap();
            assert_eq!(frame["billing"], json!(said));
        }
        let before = body(&completed(None)).unwrap();
        assert!(before["billing"].is_null(), "{before}");
    }

    #[test]
    fn the_structured_output_mechanism_crosses_as_a_wire_vocabulary() {
        // The design exposes provenance so a consumer can tell how a value was
        // produced. Crosses as a converted vocabulary, not as the domain enum,
        // which is why `dto::StructuredOutputMechanism` exists and why adding a
        // domain variant is a compile error over there.
        let completed = |mechanism| {
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id: oath_core::ids::InvocationId::generate(),
                    finish_reason: oath_core::inference::FinishReason::Stop,
                    usage: oath_core::inference::Usage::default(),
                    structured_output_mechanism: mechanism,
                    error_class: None,
                    reasoning_carried: None,
                    billing: None,
                    goes_on: false,
                },
            )
        };

        let parsed = body(&completed(Some(
            oath_core::inference::StructuredOutputMechanism::FallbackParsed,
        )))
        .expect("an exposed event has a body");
        assert_eq!(parsed["structured_output_mechanism"], "FALLBACK_PARSED");

        let constrained = body(&completed(Some(
            oath_core::inference::StructuredOutputMechanism::ProviderConstrained,
        )))
        .expect("an exposed event has a body");
        assert_eq!(
            constrained["structured_output_mechanism"],
            "PROVIDER_CONSTRAINED"
        );

        // Absent, not defaulted. A client seeing no mechanism is being told no
        // structured value was produced, which is a different claim from one
        // produced some default way.
        let none = body(&completed(None)).expect("an exposed event has a body");
        assert!(none["structured_output_mechanism"].is_null());
    }

    #[test]
    fn a_payload_field_added_later_does_not_reach_a_client_by_itself() {
        // The projection is by hand and by name. Serializing the domain payload
        // would put every field it ever gains on the wire the moment it
        // compiled, which is what the design forbids. Nothing here enumerates a
        // struct, so nothing here can widen on its own.
        let event = DomainEvent::TaskStateUpdated(TaskStateUpdated {
            task_id: TaskId::generate(),
            status: TaskStatus::Running,
            version: 1,
            changed: Vec::new(),
        });
        let body = body(&event).expect("an exposed event has a body");
        let keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["task_id", "status", "changed"]);
    }

    fn installed(class: oath_core::extension::ExtensionClass) -> DomainEvent {
        DomainEvent::ExtensionInstalled(oath_core::event::ExtensionInstalled {
            extension_id: oath_core::ids::ExtensionId::generate(),
            identity: oath_core::extension::ExtensionIdentity {
                class,
                publisher: "acme".into(),
                name: "tracker".into(),
                version: "1.0.0".into(),
                digest: oath_core::artifact::ContentDigest::new(
                    oath_core::artifact::DigestAlgorithm::Blake3,
                    vec![3; 32],
                )
                .unwrap(),
            },
            source: oath_core::extension::ExtensionSource::Project,
            cause: oath_core::event::InstallCause::Discovered,
        })
    }

    // An extension event says what the extension is and never where it lives,
    // since a project's location is a host path; and why it was found is the
    // host's, not a client's.
    #[test]
    fn an_extension_event_names_its_identity_and_never_its_location() {
        let body = body(&installed(
            oath_core::extension::ExtensionClass::ExternalIntegration,
        ))
        .expect("an exposed event has a body");
        let keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "extension_id",
                "class",
                "publisher",
                "name",
                "version",
                "digest",
                "source"
            ]
        );
        assert_eq!(body["class"], "EXTERNAL_INTEGRATION");
        assert_eq!(body["source"], "PROJECT");
    }

    // A runtime plugin has a wire class since it is stored, so its installing
    // and enabling show to a client as any extension's do, by its class.
    #[test]
    fn a_runtime_plugins_event_shows_its_class() {
        let shown = body(&installed(
            oath_core::extension::ExtensionClass::RuntimePlugin,
        ))
        .expect("a plugin's event has a body");
        assert_eq!(shown["class"], "RUNTIME_PLUGIN");
    }
}
