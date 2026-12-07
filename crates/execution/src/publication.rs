//! What a publish rests on: the built-in evidence rule.
//!
//! A verifier's pass still reviews a change set, but a person's standing answer
//! publishes one without asking only when the pass has evidence: a check the
//! host bound to a command its verifier ran in its view, which exited 0. For an
//! agent's publish of a change set whose latest verdict is a pass without any,
//! the broker turns every verdict but a `DENY` into the evidence rule's
//! question ([`oath_core::capability::BUILT_IN_EVIDENCE_RULE`]), as it does a
//! tainted task's send ([`crate::taint`]), and lets only a person's answer,
//! allowing, to a question asked for that publish's own operation answer it,
//! whatever the answer made. `check_verified` holds the rule again at the write
//! ([`crate::isolation::WorkspaceService::publish_verified`]).
//!
//! Decided here, from the request and the store alone, so the broker's
//! decision, its preview and its account of what is held, and the write,
//! decide it the same way.

use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::ids::{ChangeSetId, OperationId};
use oath_core::workspace::ChangeSetVerification;
use oath_store::repository::{approval, changeset};
use oath_store::{Database, StoreResult};

use crate::broker::{CapabilityRequest, Publication};

/// Whether `request` is the evidence rule's: a `workspace.publish` of a
/// change set whose latest verdict is not a pass with evidence, as an
/// agent's act, that its person has not answered. A person's own publish is
/// their act, and never the rule's. A request naming no change set is not
/// either: the journaled write, which recovery and its own tests call,
/// publishes nothing verified, and every publish of a verified change set is
/// held to the rule at its write, whatever its request named, so a caller that
/// forgot to name one is refused there and never publishes unasked. A store
/// that cannot be read is an error, which the broker refuses.
///
/// # Errors
///
/// Returns the store's error.
pub fn unevidenced(db: &Database, request: &CapabilityRequest) -> StoreResult<bool> {
    if request.capability.to_string() != "workspace.publish" {
        return Ok(false);
    }
    match request.publishing {
        None
        | Some(Publication {
            by_person: true, ..
        }) => Ok(false),
        Some(Publication { changeset_id, .. }) => Ok(!latest_is_evidenced(db, changeset_id)?
            && !answered_for(db, request.operation.map(|o| o.operation_id))?),
    }
}

/// Whether `changeset_id`'s latest verdict is a pass with evidence.
///
/// # Errors
///
/// Returns the store's error.
pub fn latest_is_evidenced(db: &Database, changeset_id: ChangeSetId) -> StoreResult<bool> {
    Ok(latest(db, changeset_id)?.is_some_and(|v| v.is_evidenced()))
}

/// `changeset_id`'s latest verdict, if it has one.
///
/// # Errors
///
/// Returns the store's error.
pub fn latest(
    db: &Database,
    changeset_id: ChangeSetId,
) -> StoreResult<Option<ChangeSetVerification>> {
    Ok(changeset::verifications(&db.reader()?, changeset_id)?.pop())
}

/// Whether a person answered, allowing, a question asked for the publish
/// `operation` is: whatever the answer's scope, and whatever it made, a grant
/// or a standing rule, it answers the evidence rule for that publish alone. An
/// answer to a question asked for another operation does not, so no answer
/// outlives the publish it was given for. No operation, no answer.
///
/// # Errors
///
/// Returns the store's error.
pub fn answered_for(db: &Database, operation: Option<OperationId>) -> StoreResult<bool> {
    let Some(operation) = operation else {
        return Ok(false);
    };
    Ok(approval::list_for_operation(&db.reader()?, operation)?
        .iter()
        .any(|asked| {
            asked.status == ApprovalStatus::Resolved
                && asked.resolved_by.is_some()
                && asked
                    .resolution
                    .is_some_and(|answer| answer != ApprovalResolution::Denied)
        }))
}
