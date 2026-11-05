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
//!   information and the next start's work;
//! - every remote MCP server's session kept in the host's state directory
//!   for an integration whose configuration is gone, which is information:
//!   signing out is the person's;
//! - the artifacts nothing references, which is information: those the
//!   collection at the next starts would remove, past its grace; those
//!   within it, expected; and those it examined while something referenced
//!   them, which no start examines again;
//! - a kernel without Landlock's restriction on connecting to a named
//!   socket, which is information: a socket a program outside a sandbox
//!   makes in its folder after its launch is reachable from it, the
//!   residual;
//! - each root of the host's data, state and runtime directories open to
//!   another user, a link or another user's, which is information: a
//!   host's start tightens one open to others and refuses the rest, and
//!   doctor changes none.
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
    unreferenced_artifacts(db, now, findings)?;
    socket_restriction(oath_execution::sandbox::landlock::probe(), findings);
    host_roots(state_dir, findings);
    if let Ok(state) = oath_execution::account::StateDirectory::host() {
        mcp_sessions(db, &state, findings)?;
    }
    Ok(())
}

/// The roots of the host's own directories, `data_dir`, the host's state
/// directory and its runtime directory where the platform names one, each
/// as [`oath_store::doctor::host_roots`] judges it (`data_directory_exposed`,
/// information). Nothing is changed.
pub fn host_roots(data_dir: &Path, findings: &mut Findings) {
    use oath_store::doctor::HostRoot;
    let state = oath_execution::account::StateDirectory::host().ok();
    let runtime = oath_store::paths::runtime_dir(None, data_dir);
    let mut roots = vec![HostRoot {
        name: "the data directory",
        dir: data_dir,
    }];
    if let Some(state) = &state {
        roots.push(HostRoot {
            name: "the state directory",
            dir: state.root(),
        });
    }
    if runtime != data_dir {
        roots.push(HostRoot {
            name: "the runtime directory",
            dir: &runtime,
        });
    }
    oath_store::doctor::host_roots(&roots, findings);
}

/// What `probe`, the running kernel's answer, says of Landlock's
/// restriction on connecting to a named socket: nothing where it is
/// offered, and where it is not, one finding saying a socket made in a
/// folder after a sandbox's launch is reachable from it until it ends
/// (`socket_restriction_unavailable`, information). Nothing is changed.
pub fn socket_restriction(
    probe: oath_execution::sandbox::landlock::Probe,
    findings: &mut Findings,
) {
    use oath_execution::sandbox::landlock::{Probe, SOCKET_RESTRICTION_ABI};
    if probe == Probe::Offered {
        return;
    }
    findings.push(Finding::new(
        FindingKind::SocketRestrictionUnavailable,
        "the running kernel",
        format!(
            "it offers no Landlock restriction on connecting to a named Unix socket (Landlock \
             ABI {SOCKET_RESTRICTION_ABI}, Linux 7.1 and later), so a socket a program outside \
             a sandbox makes in its folder after the sandbox's launch is reachable from it until \
             it ends; one there at launch is masked whatever the kernel. Each sandbox's spec \
             names this as landlock UNAVAILABLE"
        ),
        None,
    ));
}

/// The artifacts nothing references and nothing pins, at `now`, as the
/// collection at a host's start would find them
/// ([`oath_store::artifact::collection::foresee`]): one finding for those a
/// start would remove, one for those within the grace, and one for those no
/// start examines again, each with how many, their bytes and the oldest.
/// Nothing is removed.
///
/// # Errors
///
/// Returns the store's error when the artifacts or what references them
/// cannot be read.
pub fn unreferenced_artifacts(
    db: &Database,
    now: Timestamp,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    use oath_store::artifact::collection::{BATCH, GRACE, Tally, foresee};
    let foreseen = foresee(&db.reader()?, now)?;
    let said = |tally: &Tally| {
        format!(
            "{} record(s), {} byte(s), the oldest stored at {}",
            tally.count,
            tally.bytes,
            tally
                .oldest
                .map_or_else(|| "an unknown time".to_owned(), |t| t.to_rfc3339())
        )
    };
    let hours = GRACE.as_secs() / 3600;
    if foreseen.to_remove.count > 0 {
        findings.push(Finding::new(
            FindingKind::ArtifactUnreferenced,
            "artifacts past the grace",
            format!(
                "{}: nothing references them and they were stored more than {hours} hours ago; \
                 a host's start removes them, record and content, at most {BATCH} a start, \
                 oldest first",
                said(&foreseen.to_remove)
            ),
            Some(Repair::Recover),
        ));
    }
    if foreseen.within_grace.count > 0 {
        findings.push(Finding::new(
            FindingKind::ArtifactUnreferenced,
            "artifacts within the grace",
            format!(
                "{}: nothing references them yet, which is expected within {hours} hours of \
                 their storing, a host having stopped before the record naming them or a \
                 command still writing it; a start past the grace removes them if nothing \
                 names them by then",
                said(&foreseen.within_grace)
            ),
            None,
        ));
    }
    if foreseen.passed_over.count > 0 {
        findings.push(Finding::new(
            FindingKind::ArtifactUnreferenced,
            "artifacts the collection passed",
            format!(
                "{}: nothing references them now, and a start examined them while something \
                 did, so no start examines them again",
                said(&foreseen.passed_over)
            ),
            None,
        ));
    }
    Ok(())
}

/// Every MCP session kept in `state` whose integration's configuration is
/// gone: no integration recorded for its extension, the configuration file
/// no longer where it was read, or a configuration that no longer names an
/// active `OAUTH` binding of it. Its tokens are never read, and nothing is
/// changed.
///
/// # Errors
///
/// Returns the store's error when the records cannot be read.
pub fn mcp_sessions(
    db: &Database,
    state: &oath_execution::account::StateDirectory,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    use oath_execution::oauth_session::McpSessionRecord;
    // The keyring is never asked: a record says where its tokens are, and
    // doctor reads records alone.
    let store = oath_execution::account::SignInStore::new(
        state.clone(),
        Arc::new(oath_execution::credential::SecretServiceKeyring::new()),
        oath_execution::oauth_session::MCP_SESSIONS,
    );
    let records: Vec<McpSessionRecord> = match store.list() {
        Ok(records) => records,
        Err(error) => {
            // The state directory is the person's, not the store's: one that
            // cannot be read is said in the log, not a failure to look.
            tracing::info!(%error, "the MCP sessions could not be read");
            return Ok(());
        }
    };
    let reader = db.reader()?;
    for record in records {
        let Ok(id) = record.extension_id.parse::<oath_core::ids::ExtensionId>() else {
            continue;
        };
        let configured = oath_store::repository::extension::get(&reader, id)?
            .filter(|extension| Path::new(&extension.location).exists())
            .is_some()
            && oath_store::repository::extension::get_integration(&reader, id)?
                .and_then(|integration| integration.config.credential)
                .map(|binding| oath_store::repository::credential::find(&reader, &binding))
                .transpose()?
                .flatten()
                .is_some_and(|binding| {
                    binding.status == oath_core::inference::CredentialStatus::Active
                        && binding.credential_type == oath_core::inference::CredentialType::OAuth
                        && binding.provider_or_integration == record.integration
                });
        if configured {
            continue;
        }
        findings.push(Finding::new(
            FindingKind::McpSessionOrphaned,
            format!("MCP session of integration {} ({id})", record.integration),
            format!(
                "kept in {} for an integration whose configuration is gone; {}",
                store.directory().display(),
                if record.tokens.is_some() {
                    "it is still signed in: revoke oath-agent's access at the server, then \
                     remove its files to forget it"
                } else {
                    "it is signed out, and its files may be removed"
                }
            ),
            None,
        ));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    // A kernel without Landlock's restriction on named sockets, as the probe
    // answers, is one finding, information, naming the ABI and the residual;
    // one offering it is none.
    #[test]
    fn a_kernel_without_the_socket_restriction_is_said_and_one_with_it_is_not() {
        use oath_execution::sandbox::landlock::Probe;
        let mut offered = Findings::default();
        socket_restriction(Probe::Offered, &mut offered);
        assert!(offered.into_vec().is_empty());
        let mut unavailable = Findings::default();
        socket_restriction(Probe::Unavailable, &mut unavailable);
        let found = unavailable.into_vec();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, FindingKind::SocketRestrictionUnavailable);
        assert_eq!(found[0].kind.label(), "socket_restriction_unavailable");
        assert_eq!(
            found[0].kind.weight(true),
            oath_store::doctor::Weight::Information
        );
        assert!(
            found[0].detail.contains("Landlock ABI 9")
                && found[0].detail.contains("after the sandbox's launch"),
            "{}",
            found[0].detail
        );
        assert_eq!(found[0].repair, None);
    }
}
