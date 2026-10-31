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
//!   are information;
//! - every sandbox's cgroup no live host owns on this machine, which is
//!   information, and which the next host's start ends: doctor reads it and
//!   never ends or changes it;
//! - every folder's kernel environment not on this host as recorded, made
//!   for another runtime (information), missing or altered (defects), and
//!   every one a killed `oath python add` left half made, which is
//!   information and the next start's work.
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
    orphaned_sandboxes(findings);
    kernel_environments(db, artifacts, state_dir, findings)?;
    Ok(())
}

/// Every folder's current kernel environment that is not on this host as
/// recorded, and every staging directory a killed `oath python add` left.
/// Nothing is changed: a missing or altered environment is made again only by a
/// person, who alone reaches the network for it, and a staging directory is
/// removed by the next start.
fn kernel_environments(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    data_dir: &Path,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    use oath_execution::python::kernel_env::{KernelEnvironments, OnHost};
    let environments = KernelEnvironments::new(data_dir);
    let reader = db.reader()?;
    for record in oath_store::repository::kernel_environment::list_current(&reader)? {
        let (Some(digest), Some(lock)) = (&record.digest, record.lock_artifact_id) else {
            continue;
        };
        let folder = workspace_repo::get(&reader, record.workspace_id)?
            .and_then(|root| root.host_path)
            .unwrap_or_else(|| record.workspace_id.to_string());
        // A lock that cannot be read is the artifact checks' finding.
        let Ok(bytes) = artifacts.get(lock) else {
            continue;
        };
        let subject = format!("kernel environment {} of {folder}", record.id);
        let again = format!("`oath python add` in {folder} makes it again");
        let finding = match environments.on_host(digest, &bytes) {
            OnHost::Made(_) => continue,
            OnHost::OtherRuntime => Finding::new(
                FindingKind::KernelEnvironmentOtherRuntime,
                subject,
                format!(
                    "made for another Python runtime, so the folder's kernels run without it; \
                     {again}"
                ),
                None,
            ),
            OnHost::Missing => Finding::new(
                FindingKind::KernelEnvironmentMissing,
                subject,
                format!(
                    "its directory {} is not there whole, so the folder's kernels run \
                     without it; {again}",
                    environments.dir_of(digest).display()
                ),
                None,
            ),
            OnHost::Altered => Finding::new(
                FindingKind::KernelEnvironmentAltered,
                subject,
                format!(
                    "its directory {} holds another list than was recorded, so the folder's \
                     kernels run without it; {again}",
                    environments.dir_of(digest).display()
                ),
                None,
            ),
        };
        findings.push(finding);
    }
    for dir in environments.dead_builders(&oath_execution::sandbox::orphans::Proc) {
        findings.push(Finding::new(
            FindingKind::KernelEnvironmentTemporary,
            dir.display().to_string(),
            "a folder's environment a killed `oath python add` left half made, nothing \
             recorded; the next host's start removes it"
                .to_owned(),
            Some(Repair::Recover),
        ));
    }
    Ok(())
}

/// Every sandbox's cgroup no live host owns, as recovery's step 4 would find
/// it, each information. The machine's cgroups are not the store's, so one
/// that cannot be read is said in the log and is not a failure to look at
/// the store.
fn orphaned_sandboxes(findings: &mut Findings) {
    #[cfg(target_os = "linux")]
    match oath_execution::sandbox::orphans::orphaned_sandboxes() {
        Ok(found) => {
            for orphan in found {
                findings.push(orphan_finding(&orphan));
            }
        }
        Err(why) => tracing::warn!(%why, "the machine's sandbox cgroups could not be read"),
    }
    #[cfg(not(target_os = "linux"))]
    let _ = findings;
}

#[cfg(target_os = "linux")]
fn orphan_finding(orphan: &oath_execution::sandbox::orphans::Orphan) -> Finding {
    use oath_execution::sandbox::orphans::Owner;
    let whose = match &orphan.owner {
        Owner::DeadHost { pid, start, .. } => format!(
            "left by the host that ran as process {pid}, started {start} clock ticks after boot, \
             which is gone"
        ),
        Owner::Predecessor => {
            "left in this host's own delegated cgroup by a previous host".to_owned()
        }
    };
    let running = match orphan.processes {
        0 => "nothing runs in it".to_owned(),
        1 => "1 process still runs in it".to_owned(),
        n => format!("{n} processes still run in it"),
    };
    Finding::new(
        FindingKind::SandboxOrphaned,
        orphan.cgroup.display().to_string(),
        format!(
            "a sandbox no live host owns, {whose}; {running}. The next host's start ends and \
             removes it"
        ),
        Some(Repair::Recover),
    )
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
