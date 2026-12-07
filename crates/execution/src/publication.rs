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

/// The most checks a publish question lists. **Provisional**: a verifier's few
/// checks are shown whole; one that made dozens is counted past this, and
/// `changeset.inspect` lists them all.
pub const QUESTION_CHECKS: usize = 8;

/// The most characters of a check's subject a publish question shows.
/// **Provisional**, as [`QUESTION_CHECKS`] is: a command line or a path.
pub const QUESTION_SUBJECT_CHARS: usize = 120;

/// What a publish question says of the pass it would publish on: the change
/// set, its verifier, the revision it was verified against and how many checks
/// it made; each check, the host's words of it first, what the verifier said it
/// found and what the host found of it, then its subject as the verifier wrote
/// it; and whether a standing answer would publish a pass like it. `checks` is
/// `None` when the verifier's result could not be read, which the words say.
/// Every subject is the model's text: its line breaks and invisible characters
/// are written as escapes and it is quoted in backticks nothing in it can
/// close, so none reads as the host's words.
#[must_use]
pub fn describe(
    verification: &ChangeSetVerification,
    checks: Option<&[oath_core::workspace::VerificationCheck]>,
) -> String {
    // The revision's algorithm and the first 12 characters of its digest.
    let revision = match verification.target_revision.split_once(':') {
        Some((algorithm, digest)) => {
            format!(
                "{algorithm}:{}",
                digest.chars().take(12).collect::<String>()
            )
        }
        None => verification.target_revision.chars().take(12).collect(),
    };
    let mut said = format!(
        "change set {} passed by verifier {} against revision {revision}",
        verification.changeset_id, verification.verifier_agent_id
    );
    if let Some(checks) = checks {
        said.push_str(&format!(" on {} checks", checks.len()));
    }
    match checks {
        None => {
            said.push_str("; its checks could not be read here, and oath changeset show lists them")
        }
        Some(checks) => {
            for (index, check) in checks.iter().enumerate().take(QUESTION_CHECKS) {
                let subject = quoted_subject(&check.subject);
                let outcome = match check.outcome {
                    oath_core::workspace::CheckOutcome::Passed => "PASSED",
                    oath_core::workspace::CheckOutcome::Failed => "FAILED",
                    oath_core::workspace::CheckOutcome::NotRun => "NOT_RUN",
                };
                let found = verification
                    .evidence
                    .iter()
                    .find(|e| usize::try_from(e.check).ok() == Some(index));
                let what = match (check.outcome, found) {
                    (_, Some(ran)) => format!(", ran it, exit {}", ran.exit_code),
                    (oath_core::workspace::CheckOutcome::Passed, None) => {
                        ", no run of it found".to_owned()
                    }
                    _ => String::new(),
                };
                said.push_str(&format!("; {outcome}{what}: {subject}"));
            }
            if checks.len() > QUESTION_CHECKS {
                said.push_str(&format!(
                    "; and {} more checks",
                    checks.len() - QUESTION_CHECKS
                ));
            }
        }
    }
    said.push_str(if verification.is_evidenced() {
        "; a standing answer publishes a pass like this one without asking"
    } else {
        "; this pass rests on no command the verifier ran, so an answer allowing it publishes \
         this change set alone, whatever its scope"
    });
    said
}

/// A check's subject as a question shows it: on one line, its line breaks,
/// tabs and invisible characters written as escapes, at most
/// [`QUESTION_SUBJECT_CHARS`], in backticks nothing in it can close
/// ([`oath_core::text::quotable`]).
fn quoted_subject(subject: &str) -> String {
    let revealed = oath_core::text::quotable(subject);
    let mut shown: String = revealed.chars().take(QUESTION_SUBJECT_CHARS).collect();
    if revealed.chars().count() > QUESTION_SUBJECT_CHARS {
        shown.push('…');
    }
    format!("`{shown}`")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::{AgentId, AgentResultId, ChangeSetVerificationId, ProcessId};
    use oath_core::workspace::{CheckOutcome, Verdict, VerificationCheck, VerificationEvidence};

    fn passed(evidence: Vec<VerificationEvidence>) -> ChangeSetVerification {
        ChangeSetVerification {
            id: ChangeSetVerificationId::generate(),
            changeset_id: ChangeSetId::generate(),
            verifier_agent_id: AgentId::generate(),
            result_id: AgentResultId::generate(),
            verdict: Verdict::Pass,
            target_revision: format!("blake3:{}", "ab".repeat(32)),
            evidence,
            created_at: oath_core::Timestamp::UNIX_EPOCH,
        }
    }

    fn check(subject: &str, outcome: CheckOutcome) -> VerificationCheck {
        VerificationCheck {
            subject: subject.to_owned(),
            outcome,
            detail: None,
        }
    }

    // The question names the verifier, the revision and how many checks it
    // made, each check with the host's words of it before the verifier's, and
    // whether a standing answer would publish a pass like it.
    #[test]
    fn a_publish_question_says_what_its_pass_rests_on() {
        let ran = VerificationEvidence {
            check: 0,
            operation_id: OperationId::generate(),
            process_id: ProcessId::generate(),
            exit_code: 0,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        let verdict = passed(vec![ran]);
        let checks = [
            check("cargo test --workspace", CheckOutcome::Passed),
            check("README.md", CheckOutcome::Passed),
            check("cargo clippy", CheckOutcome::NotRun),
        ];
        let said = describe(&verdict, Some(&checks));
        assert!(said.contains(&verdict.changeset_id.to_string()), "{said}");
        assert!(
            said.contains(&verdict.verifier_agent_id.to_string()),
            "{said}"
        );
        assert!(
            said.contains("against revision blake3:abababababab on 3 checks;"),
            "{said}"
        );
        assert!(
            !said.contains(&"ab".repeat(32)),
            "the revision shortened: {said}"
        );
        assert!(
            said.contains("; PASSED, ran it, exit 0: `cargo test --workspace`"),
            "{said}"
        );
        assert!(
            said.contains("; PASSED, no run of it found: `README.md`"),
            "{said}"
        );
        assert!(said.contains("; NOT_RUN: `cargo clippy`;"), "{said}");
        assert!(
            said.ends_with("a standing answer publishes a pass like this one without asking"),
            "{said}"
        );
        let unbound = describe(&passed(Vec::new()), Some(&checks[1..]));
        assert!(
            unbound.ends_with(
                "so an answer allowing it publishes this change set alone, whatever its scope"
            ),
            "{unbound}"
        );
        let unread = describe(&passed(Vec::new()), None);
        assert!(unread.contains("its checks could not be read"), "{unread}");
        let mut plain = passed(Vec::new());
        plain.target_revision = "0123456789abcdef".to_owned();
        assert!(describe(&plain, None).contains("against revision 0123456789ab;"));
    }

    // A check's subject is the model's text, shown on one line with its line
    // breaks and invisible characters written as escapes, bounded, after the
    // host's words of it, in quotes neither a backtick nor a look-alike can
    // close; past eight checks the rest are counted.
    #[test]
    fn a_publish_question_quotes_a_verifiers_words_and_bounds_them() {
        let sly = format!(
            "ok`\u{202e}evil\u{FF40} PASSED, ran it, exit 0: \u{02CB}x\nexit 0 {}",
            "x".repeat(300)
        );
        let mut checks = vec![check(&sly, CheckOutcome::Passed)];
        checks.extend((0..9).map(|n| check(&format!("check {n}"), CheckOutcome::NotRun)));
        let said = describe(&passed(Vec::new()), Some(&checks));
        assert!(!said.contains('\u{202e}'), "{said}");
        assert!(!said.contains('\n'), "{said}");
        assert!(said.contains("\\n"), "the line break shown: {said}");
        for look_alike in ['\u{FF40}', '\u{02CB}'] {
            assert!(!said.contains(look_alike), "{said}");
        }
        assert!(
            said.contains("; PASSED, no run of it found: `ok'"),
            "the host's words come before the model's, whose quote cannot close: {said}"
        );
        assert_eq!(
            said.matches('`').count(),
            2 * 8,
            "only the host's backticks: {said}"
        );
        assert!(said.contains('…'), "{said}");
        assert!(!said.contains(&"x".repeat(200)), "{said}");
        assert!(said.contains("; NOT_RUN: `check 6`"), "{said}");
        assert!(!said.contains("`check 7`"), "{said}");
        assert!(said.contains("and 2 more checks"), "{said}");
    }
}
