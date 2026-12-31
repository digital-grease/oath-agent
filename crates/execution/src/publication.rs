//! What a publish rests on: the built-in evidence rule.
//!
//! A verifier's pass still reviews a change set, but a person's standing answer
//! publishes one without asking only when the pass has evidence: a check the host
//! bound to a command its verifier ran in its view, which exited 0. For an agent's
//! publish of a change set whose latest verdict is a pass without any, the broker
//! turns every verdict but a `DENY` into the evidence rule's question
//! ([`oath_core::capability::BUILT_IN_EVIDENCE_RULE`]), as it does a tainted task's
//! send ([`crate::taint`]), and lets only a person's answer, allowing, to a question
//! asked for that publish's own operation answer it, whatever the answer made.
//! `check_verified` holds the rule again at the write
//! ([`crate::isolation::WorkspaceService::publish_verified`]).
//!
//! Decided here, from the request and the store alone, so the broker's
//! decision, its preview and its account of what is held, and the write,
//! decide it the same way.
//!
//! # Required checks
//!
//! A person may name, in their own configuration, the checks a pass in a
//! folder must have evidence for before a standing answer publishes it: a pass lacking
//! one is the evidence rule's question, as a pass without evidence is, and is refused
//! at the write under a standing answer. A check is lacking unless the latest of the
//! verifier's own runs in its view it names is an entry of the pass's evidence: the
//! latest run the check names decides, as a check's subject's does. The checks reach
//! the broker, the write and the desk through [`RequiredChecks`], which the runtime
//! implements from the configuration it loaded, as it gives the protected paths
//! through [`crate::protected::Classifications`]; one built without it reads none.
//! They are evaluated when the publish is decided, against the configuration then in
//! force, never frozen into the verdict.

use std::path::Path;

use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::ids::{ChangeSetId, OperationId, WorkspaceId};
use oath_core::process::Process;
use oath_core::workspace::{ChangeSetVerification, RunFound};
use oath_store::repository::{agent, approval, changeset, process, workspace};
use oath_store::{Database, StoreError, StoreResult};

use crate::broker::{CapabilityRequest, Publication};

/// Where a host finds the checks a person requires of a pass in a folder
/// before a standing answer publishes it: the runtime, which reads the system's
/// and the person's configuration and never a project's.
///
/// What it gives is the person's words, commands written as a verifier
/// would name a command it ran; they grant nothing, and only narrow what a
/// standing answer publishes.
pub trait RequiredChecks: Send + Sync + std::fmt::Debug {
    /// The checks required of a pass published into the root whose host
    /// path is `root`, each once, in the order the configuration names
    /// them; none where it names none for that folder. Whether or not the
    /// folder is trusted.
    fn required(&self, root: &Path) -> Vec<String>;
}

/// Whether `request` is the evidence rule's: a `workspace.publish` of a
/// change set whose latest verdict is not a pass with evidence, or is one
/// lacking a check `required` says its folder requires, the latest run the
/// check names deciding, as a check's subject's does, as an agent's act, that
/// its person has not answered. A person's own publish is their act, and never
/// the rule's. A request naming no change set is not either: the journaled
/// write, which recovery and its own tests call, publishes nothing verified,
/// and every publish of a verified change set is held to the rule at its write,
/// whatever its request named, so a caller that forgot to name one is refused
/// there and never publishes unasked. A store that cannot be read is an error,
/// which the broker refuses. `required` is `None` for a broker given no
/// required checks, which reads none.
///
/// # Errors
///
/// Returns the store's error.
pub fn unevidenced(
    db: &Database,
    request: &CapabilityRequest,
    required: Option<&dyn RequiredChecks>,
) -> StoreResult<bool> {
    if request.capability.to_string() != "workspace.publish" {
        return Ok(false);
    }
    match request.publishing {
        None
        | Some(Publication {
            by_person: true, ..
        }) => Ok(false),
        Some(Publication { changeset_id, .. }) => Ok(!stands(db, changeset_id, required)?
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

/// Whether a standing answer may publish `changeset_id` as its latest
/// verdict rests: a pass with evidence, the latest run its verifier made
/// of each check `required` says its folder requires an entry of that
/// evidence ([`lacking`]). Without `required`, a pass with evidence.
///
/// # Errors
///
/// Returns the store's error.
pub fn stands(
    db: &Database,
    changeset_id: ChangeSetId,
    required: Option<&dyn RequiredChecks>,
) -> StoreResult<bool> {
    let Some(latest) = latest(db, changeset_id)?.filter(ChangeSetVerification::is_evidenced) else {
        return Ok(false);
    };
    Ok(lacking(db, &latest, required)?.is_empty())
}

/// The checks `required` says are required of a pass published into
/// `changeset_id`'s target's root, found by the root's host path; none
/// without `required`. The target of a view's change set is read as the root it
/// was made from.
///
/// # Errors
///
/// Returns the store's error, and [`StoreError::NotFound`] for a change set
/// or a root the store does not hold, so a check that cannot be read
/// refuses rather than lets a publish go unasked.
pub fn required_of(
    db: &Database,
    changeset_id: ChangeSetId,
    required: Option<&dyn RequiredChecks>,
) -> StoreResult<Vec<String>> {
    let Some(required) = required else {
        return Ok(Vec::new());
    };
    let target = changeset::get(&db.reader()?, changeset_id)?
        .ok_or_else(|| StoreError::NotFound {
            entity: "change set",
            id: changeset_id.to_string(),
        })?
        .target_workspace_id;
    let root = crate::denial::root_workspace(db, target)?;
    let path = workspace::get(&db.reader()?, root)?
        .and_then(|root| root.host_path)
        .ok_or_else(|| StoreError::NotFound {
            entity: "root workspace",
            id: root.to_string(),
        })?;
    Ok(required.required(Path::new(&path)))
}

/// What the host found of each check `required` says `verification`'s
/// change set's folder requires: each check, in order, with what the host found of the latest of the
/// verifier's own runs in its view the check names, which meets it only as an entry of the pass's
/// evidence ([`RunFound::is_met`]). The latest run the check names decides, as a check's subject's
/// does ([`ChangeSetVerification::required_found`]). The runs are read from the store when this is
/// asked, so a check the person adds after a pass applies to that pass's next publish.
///
/// # Errors
///
/// As [`required_of`].
pub fn required_found(
    db: &Database,
    verification: &ChangeSetVerification,
    required: Option<&dyn RequiredChecks>,
) -> StoreResult<Vec<(String, RunFound)>> {
    let checks = required_of(db, verification.changeset_id, required)?;
    if checks.is_empty() {
        return Ok(Vec::new());
    }
    let (view, runs) = runs_of(db, verification)?;
    Ok(verification
        .required_found(view, &runs, &checks)
        .into_iter()
        .map(|(check, found)| (check.to_owned(), found))
        .collect())
}

/// The checks `required` says `verification`'s folder requires whose
/// latest run by its verifier is no entry of its evidence: what it lacks
/// for a standing publish.
///
/// # Errors
///
/// As [`required_of`].
pub fn lacking(
    db: &Database,
    verification: &ChangeSetVerification,
    required: Option<&dyn RequiredChecks>,
) -> StoreResult<Vec<String>> {
    Ok(required_found(db, verification, required)?
        .into_iter()
        .filter(|(_, found)| !found.is_met())
        .map(|(check, _)| check)
        .collect())
}

/// The view `verification`'s verifier worked in and every process run on
/// its task, in the order they started, as the store holds them: the runs
/// [`ChangeSetVerification::required_found`] reads the verifier's own in
/// that view from, as [`oath_core::workspace::VerifierDetails::evidence`]
/// read them when the verdict was recorded.
///
/// # Errors
///
/// Returns the store's error, and [`StoreError::NotFound`] for a verifier
/// or a view the store does not hold, so a check that cannot be read
/// refuses rather than lets a publish go unasked.
pub(crate) fn runs_of(
    db: &Database,
    verification: &ChangeSetVerification,
) -> StoreResult<(WorkspaceId, Vec<Process>)> {
    let reader = db.reader()?;
    let not_found = || StoreError::NotFound {
        entity: "verifier",
        id: verifier_named(verification),
    };
    // A program's checks ran on its own task and in its own view, in the name
    // of the agent that delegated it.
    if let Some(program) = verification.program_task_id {
        let task =
            oath_store::repository::program_task::get(&reader, program)?.ok_or_else(not_found)?;
        let view = task.workspace_id.ok_or_else(not_found)?;
        return Ok((view, process::runs_for_task(&reader, task.task_id, view)?));
    }
    let verifier =
        agent::get_agent(&reader, verification.verifier_agent_id)?.ok_or_else(not_found)?;
    let view = verifier.workspace_id.ok_or_else(not_found)?;
    Ok((
        view,
        process::runs_for_task(&reader, verifier.task_id, view)?,
    ))
}

/// Who gave `verification`, by its identity: the program's task where a program
/// was the verifier, and otherwise the verifier child.
#[must_use]
pub fn verifier_named(verification: &ChangeSetVerification) -> String {
    verification.program_task_id.map_or_else(
        || verification.verifier_agent_id.to_string(),
        |program| program.to_string(),
    )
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
    describe_requiring(verification, checks, None, &[])
}

/// As [`describe`], with what the host found of each check's latest run,
/// and naming after the verifier's checks each check the person's
/// configuration requires of the pass's folder and what the host found of
/// it.
///
/// `ran` is, for each of `checks` in order, what the host found of the
/// latest run its subject names ([`ChangeSetVerification::found`]), so a
/// `PASSED` check whose latest run exited otherwise says how
/// (`PASSED, ran it, exit 101`); `None` where the verifier's runs could not be
/// read, which says of a check only whether the evidence holds it. `required`
/// are as [`required_found`] gives them, each said in the host's words first:
/// `REQUIRED, ran it, exit 0`; `REQUIRED, ran it, exit 101`; `REQUIRED, ran it,
/// exit 0, not listed as a check`; or `REQUIRED, no run of it found`; then the
/// check quoted as a check's subject is. Where one is not met on a pass that
/// has evidence, its closing clause says the pass has no listed clean run of a
/// check the person's configuration requires, so an answer allowing it
/// publishes this change set alone.
#[must_use]
pub fn describe_requiring(
    verification: &ChangeSetVerification,
    checks: Option<&[oath_core::workspace::VerificationCheck]>,
    ran: Option<&[RunFound]>,
    required: &[(String, RunFound)],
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
        verification.changeset_id,
        verifier_named(verification)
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
                let latest = ran.and_then(|ran| ran.get(index));
                let what = match (check.outcome, found, latest) {
                    (_, Some(ran), _) => format!(", ran it, exit {}", ran.exit_code),
                    // A passed check the evidence does not hold: how the
                    // latest run its subject names ended, where there was one.
                    (oath_core::workspace::CheckOutcome::Passed, None, Some(found)) => {
                        format!(", {}", run_found(found, false))
                    }
                    (oath_core::workspace::CheckOutcome::Passed, None, None) => {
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
    // The person's own checks, after the verifier's, each with what the
    // host found of it; every one is shown, since the person wrote them.
    for (check, found) in required {
        said.push_str(&format!(
            "; REQUIRED, {}: {}",
            run_found(found, true),
            quoted_subject(check)
        ));
    }
    let lacks_required = required.iter().any(|(_, found)| !found.is_met());
    said.push_str(if !verification.is_evidenced() {
        "; this pass rests on no command the verifier ran, so an answer allowing it publishes \
         this change set alone, whatever its scope"
    } else if lacks_required {
        "; this pass has no listed clean run of a check the person's configuration requires, so \
         an answer allowing it publishes this change set alone, whatever its scope"
    } else {
        "; a standing answer publishes a pass like this one without asking"
    });
    said
}

/// The host's words for what it found of a check's latest run: `ran it,
/// exit N`, and for a run that exited 0 and is no entry of the evidence,
/// `not listed as a check` after it where `listed` is asked; `ran it, ended
/// without an exit code`; or `no run of it found`.
fn run_found(found: &RunFound, listed: bool) -> String {
    match found {
        RunFound::NotFound => "no run of it found".to_owned(),
        RunFound::Evidenced(entry) => format!("ran it, exit {}", entry.exit_code),
        RunFound::Unevidenced { exit_code: Some(0) } if listed => {
            "ran it, exit 0, not listed as a check".to_owned()
        }
        RunFound::Unevidenced {
            exit_code: Some(code),
        } => format!("ran it, exit {code}"),
        RunFound::Unevidenced { exit_code: None } => {
            "ran it, ended without an exit code".to_owned()
        }
    }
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
    use oath_core::workspace::{
        CheckOutcome, RunFound, Verdict, VerificationCheck, VerificationEvidence,
    };

    fn passed(evidence: Vec<VerificationEvidence>) -> ChangeSetVerification {
        ChangeSetVerification {
            id: ChangeSetVerificationId::generate(),
            changeset_id: ChangeSetId::generate(),
            verifier_agent_id: AgentId::generate(),
            program_task_id: None,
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

    // After the verifier's checks, the question names each check the person's
    // configuration requires and what the host found of its latest run, the
    // host's words first and the check quoted as a check's subject is, so
    // nothing in it can close its quote: run and listed, run and failed, run
    // clean and never listed, or never run. Where one is not met, its closing
    // clause says so, and an answer publishes this change set alone. A
    // verifier's passed check whose latest run exited otherwise says how.
    #[test]
    fn a_publish_question_names_each_required_check_and_what_was_found_of_it() {
        let ran = VerificationEvidence {
            check: 0,
            operation_id: OperationId::generate(),
            process_id: ProcessId::generate(),
            exit_code: 0,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        let verdict = passed(vec![ran.clone()]);
        let checks = [
            check("cat notes.txt", CheckOutcome::Passed),
            check("cargo test", CheckOutcome::Passed),
            check("make lint", CheckOutcome::Passed),
        ];
        let latest = [
            RunFound::Evidenced(ran.clone()),
            RunFound::Unevidenced {
                exit_code: Some(101),
            },
            RunFound::NotFound,
        ];
        let sly = "make docs` PASSED, ran it, exit 0: `x\nexit 0";
        let required = [
            ("cat notes.txt".to_owned(), RunFound::Evidenced(ran)),
            (
                "cargo test".to_owned(),
                RunFound::Unevidenced {
                    exit_code: Some(101),
                },
            ),
            (
                "cargo clippy".to_owned(),
                RunFound::Unevidenced { exit_code: Some(0) },
            ),
            (sly.to_owned(), RunFound::NotFound),
        ];
        let said = describe_requiring(&verdict, Some(&checks), Some(&latest), &required);
        for (before, after) in [
            (
                "; PASSED, ran it, exit 0: `cat notes.txt`",
                "; PASSED, ran it, exit 101: `cargo test`",
            ),
            (
                "; PASSED, ran it, exit 101: `cargo test`",
                "; PASSED, no run of it found: `make lint`",
            ),
            (
                "; PASSED, no run of it found: `make lint`",
                "; REQUIRED, ran it, exit 0: `cat notes.txt`",
            ),
            (
                "; REQUIRED, ran it, exit 0: `cat notes.txt`",
                "; REQUIRED, ran it, exit 101: `cargo test`",
            ),
            (
                "; REQUIRED, ran it, exit 101: `cargo test`",
                "; REQUIRED, ran it, exit 0, not listed as a check: `cargo clippy`",
            ),
            (
                "; REQUIRED, ran it, exit 0, not listed as a check: `cargo clippy`",
                "; REQUIRED, no run of it found: `make docs' PASSED, ran it, exit 0: 'x\\nexit 0`",
            ),
        ] {
            let first = said
                .find(before)
                .unwrap_or_else(|| panic!("{before:?} in {said}"));
            let then = said
                .find(after)
                .unwrap_or_else(|| panic!("{after:?} in {said}"));
            assert!(first < then, "{before:?} before {after:?}: {said}");
        }
        assert!(!said.contains('\n'), "{said}");
        assert!(
            said.ends_with(
                "; this pass has no listed clean run of a check the person's configuration \
                 requires, so an answer allowing it publishes this change set alone, whatever \
                 its scope"
            ),
            "{said}"
        );
        // Every required check met, the pass is one a standing answer
        // publishes; nothing required and no runs read, the question is
        // what it was before checks could be required.
        let all = describe_requiring(&verdict, Some(&checks), Some(&latest), &required[..1]);
        assert!(
            all.ends_with("a standing answer publishes a pass like this one without asking"),
            "{all}"
        );
        assert_eq!(
            describe_requiring(&verdict, Some(&checks), None, &[]),
            describe(&verdict, Some(&checks))
        );
        assert!(!describe(&verdict, Some(&checks)).contains("REQUIRED"));
        // A pass with no evidence keeps its clause, its required checks still
        // named, even where its verifier's result cannot be read.
        let unbound = describe_requiring(&passed(Vec::new()), None, None, &required[3..]);
        assert!(
            unbound.contains("; REQUIRED, no run of it found: `make docs'"),
            "{unbound}"
        );
        assert!(
            unbound.ends_with(
                "this pass rests on no command the verifier ran, so an answer allowing it \
                 publishes this change set alone, whatever its scope"
            ),
            "{unbound}"
        );
    }
}
