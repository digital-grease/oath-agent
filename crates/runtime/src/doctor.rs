//! The runtime's half of `oath doctor`: what a host's recovery would change,
//! foreseen by the rules recovery itself uses, beside the store's checks in
//! [`oath_store::doctor`].
//!
//! - every operation a stopped host left unsettled, and what recovery
//!   would settle it as ([`crate::recovery::foresee`]); one a waiting turn
//!   holds, which is information;
//! - every `UNKNOWN` no person has resolved, information unless `--strict`;
//! - every grant the sweep would mark ([`crate::grant_sweep::judge`]);
//! - the temporaries an interrupted publish left beside its paths, which
//!   are information.
//!
//! Nothing here writes, and no event is recorded.

use std::path::Path;
use std::sync::Arc;

use oath_core::capability::GrantSweep;
use oath_core::operation::Settlement;
use oath_core::time::Timestamp;
use oath_store::Database;
use oath_store::artifact::ArtifactStore;
use oath_store::doctor::{Finding, FindingKind, Findings, Repair};
use oath_store::repository::{changeset as changeset_repo, workspace as workspace_repo};

use crate::error::RuntimeResult;

/// Add what recovery would change to `findings`, judged at `now`.
///
/// # Errors
///
/// Returns the store's error when a check could not look.
pub fn examine(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
    now: Timestamp,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    publish_temporaries(db, state_dir, findings)?;
    operations(db, artifacts, state_dir, findings)?;
    grants(db, now, findings)?;
    Ok(())
}

fn publish_temporaries(
    db: &Database,
    state_dir: &Path,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    let reader = db.reader()?;
    for journal in changeset_repo::list_open_journals(&reader)? {
        let (Some(changeset), Some(target)) = (
            changeset_repo::get(&reader, journal.changeset_id)?,
            workspace_repo::get(&reader, journal.target_workspace_id)?,
        ) else {
            continue;
        };
        let dir = oath_execution::isolation::workspace_directory(state_dir, &target);
        // A target that cannot be opened has no temporaries to list; the
        // journal itself is the finding.
        let Ok(found) = oath_execution::isolation::publish_temporaries(
            &dir,
            changeset.file_changes.iter().map(|c| c.path.as_str()),
        ) else {
            continue;
        };
        for path in found {
            findings.push(Finding::new(
                FindingKind::PublishTemporary,
                dir.join(&path).display().to_string(),
                format!(
                    "publish journal {}'s interrupted write left it; recovery removes it when \
                     it finishes or undoes the publish",
                    journal.id
                ),
                Some(Repair::Recover),
            ));
        }
    }
    Ok(())
}

fn operations(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    for foreseen in crate::recovery::foresee(db, artifacts, state_dir)? {
        let subject = format!("operation {} {}", foreseen.operation.id, foreseen.described);
        let finding = match (foreseen.settlement, foreseen.journal_open) {
            (_, true) => Finding::new(
                FindingKind::OperationUnsettled,
                subject,
                foreseen.why,
                Some(Repair::Recover),
            ),
            (Settlement::Leave, false) => {
                Finding::new(FindingKind::OperationHeld, subject, foreseen.why, None)
            }
            (settlement, false) => Finding::new(
                FindingKind::OperationUnsettled,
                subject,
                format!(
                    "recovery would settle it {}: {}",
                    settled_as(settlement),
                    foreseen.why
                ),
                Some(Repair::Recover),
            ),
        };
        findings.push(finding);
    }
    let events = oath_store::SqliteEventStore::new(
        Arc::clone(db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    for unknown in crate::inspect::unknown_operations(db, &events, artifacts, None)? {
        let described = crate::interruption::described(
            unknown.tool.as_deref().unwrap_or(&unknown.kind),
            unknown.target.as_deref(),
        );
        findings.push(Finding::new(
            FindingKind::OperationUnknown,
            format!("operation {} {described}", unknown.operation_id),
            format!(
                "{} A person settles it with `oath operation resolve`.",
                unknown
                    .reason
                    .unwrap_or_else(|| "Its outcome is unknown.".to_owned())
            ),
            None,
        ));
    }
    Ok(())
}

fn settled_as(settlement: Settlement) -> &'static str {
    match settlement {
        Settlement::Leave => "nothing",
        Settlement::Cancelled => "CANCELLED",
        Settlement::Completed => "COMPLETED",
        Settlement::Failed => "FAILED",
        Settlement::Unknown => "UNKNOWN",
    }
}

fn grants(db: &Database, now: Timestamp, findings: &mut Findings) -> RuntimeResult<()> {
    for judged in crate::grant_sweep::judge(db, now)? {
        let grant = &judged.grant;
        findings.push(Finding::new(
            match judged.verdict {
                GrantSweep::Expire => FindingKind::GrantLapsed,
                GrantSweep::Invalidate(_) => FindingKind::GrantToSweep,
            },
            format!("grant {} {}", grant.id, grant.capability),
            match judged.verdict {
                GrantSweep::Expire => "its time has passed; the sweep marks it EXPIRED".to_owned(),
                GrantSweep::Invalidate(reason) => {
                    format!("the sweep marks it INVALID: {reason}")
                }
            },
            Some(Repair::Recover),
        ));
    }
    Ok(())
}
