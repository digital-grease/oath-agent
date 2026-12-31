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
//!   doctor changes none;
//! - the managed Python runtime, a folder's kernel environment or a skill's
//!   environment holding files that are `uv`'s cache's own, made before
//!   every install copied, which is information: the host makes it again,
//!   whole, the next time it is used, and doctor changes nothing
//!   (`environment_linked_to_cache`);
//! - every deployment whose server refused, in the last [`SERVED_LESS`], part
//!   of how its turns are sent, which is information: a host asks for it again
//!   once it restarts (`deployment_serves_less`);
//! - every restore journal a stopped host left unsettled, a defect, with
//!   how many of its paths stand written as read from the folder and each
//!   temporary that waits for the person (`restore_open`).
//!
//! Nothing here writes, and no event is recorded.
//!
//! The machine's checks, which run beside a serving daemon as well, are
//! [`environment`]'s.

pub mod environment;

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

/// Add what recovery would change to `findings`, judged at `now`, every
/// workspace service it builds holding `required`, as every one the runtime
/// builds does.
///
/// # Errors
///
/// Returns the store's error when a check could not look.
pub fn examine(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
    now: Timestamp,
    required: &crate::required_checks::VerifySettings,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    publish_temporaries(db, state_dir, findings)?;
    operations(db, artifacts, state_dir, findings)?;
    grants(db, now, findings)?;
    orphaned_sandboxes(findings);
    kernel_environments(db, artifacts, state_dir, findings)?;
    environments_linked_to_cache(db, artifacts, state_dir, findings)?;
    unreferenced_artifacts(db, now, findings)?;
    deployments_that_serve_less(db, now, findings)?;
    socket_restriction(oath_execution::sandbox::landlock::probe(), findings);
    host_roots(state_dir, findings);
    if let Ok(state) = oath_execution::account::StateDirectory::host() {
        mcp_sessions(db, &state, findings)?;
    }
    restore_open(db, artifacts, state_dir, required, findings)?;
    Ok(())
}

/// How long ago a deployment may have been told to serve less and still be
/// said to. **Provisional**: a server corrected since is not named for long,
/// and one used only now and then is not missed.
pub const SERVED_LESS: std::time::Duration = std::time::Duration::from_secs(14 * 24 * 60 * 60);

/// Every deployment whose server refused part of how its turns are sent, by
/// what a call last learned of each (`deployment_serves_less`, information).
///
/// # Errors
///
/// Returns the store's error when what was learned cannot be read.
pub fn deployments_that_serve_less(
    db: &Arc<Database>,
    now: Timestamp,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    use oath_core::event::{DomainEvent, EventType};
    use oath_core::inference::ServingNote;
    use oath_store::EventStore as _;
    let events = oath_store::SqliteEventStore::new(
        Arc::clone(db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let learned = events.read(&oath_store::EventQuery {
        event_type: Some(
            EventType::new("inference.noted").expect("a built-in event type name is valid"),
        ),
        ..oath_store::EventQuery::default()
    })?;
    let mut last = std::collections::BTreeMap::new();
    for event in learned {
        let DomainEvent::InferenceNoted(noted) = event.payload else {
            continue;
        };
        let less = match noted.note {
            ServingNote::ReasoningNotCarried => {
                "refused the reasoning a turn carries from one call to the next, so its turns \
                 think again at every call"
            }
            ServingNote::CallsAsText => {
                "refused a turn's calls as calls while its model reasons, so each is written out \
                 as text with its result"
            }
            ServingNote::OrdinarySpeed { for_now: false } => {
                "refused a faster speed, so its calls go at the ordinary one"
            }
            ServingNote::SettingRefused { setting } => match setting {
                oath_core::inference::ServedSetting::Verbosity => {
                    "refused `verbosity`, so its calls go without it"
                }
                oath_core::inference::ServedSetting::ReasoningMode => {
                    "refused `reasoning_mode`, so its calls go without it"
                }
                oath_core::inference::ServedSetting::Identify => {
                    "refused `identify`, so its calls say nobody"
                }
            },
            ServingNote::RanElsewhere => "ran a call elsewhere than `inference_geo` says",
            // What a call costs or how soon it comes, not what a deployment does without.
            ServingNote::LongPrompt { .. } | ServingNote::OrdinarySpeed { for_now: true } => {
                continue;
            }
        };
        if now.saturating_duration_since(event.recorded_at) <= SERVED_LESS {
            last.insert((noted.deployment, less), event.recorded_at);
        }
    }
    for ((deployment, less), at) in last {
        let name = oath_core::text::reveal(&deployment).into_owned();
        findings.push(Finding::new(
            FindingKind::DeploymentServesLess,
            format!("deployment {name}"),
            format!(
                "its server {less}, last on {}; `oath model probe {name}` checks what it takes, \
                 and a host asks for it again once it restarts",
                at.to_rfc3339()
            ),
            None,
        ));
    }
    Ok(())
}

/// Every restore journal a stopped host left unsettled, `OPEN` or
/// `ROLLING_BACK` (`restore_open`, a defect): naming the session, the restore,
/// its state, how many of its paths stand written as read from the folder by
/// the engine's own judgment, and each temporary that waits for the person,
/// which a host's start completes or rolls back, or leaves for the person. Its
/// folder refuses turns and prompts until it is settled. A folder that cannot
/// be read is said. Nothing is changed: the judgment writes nothing, though
/// taking the folder's locks may make their lock files.
///
/// # Errors
///
/// Returns the store's error when the journals cannot be read.
pub fn restore_open(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
    required: &crate::required_checks::VerifySettings,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    let unsettled = oath_store::repository::restore::unsettled_journals(&db.reader()?)?;
    for journal in unsettled {
        let paths = oath_store::repository::restore::journal_paths(&db.reader()?, journal.id)?;
        let read = match judge_restore(db, artifacts, state_dir, &journal, required) {
            Ok((written, held)) => {
                let mut read = format!(
                    "{written} of its {} paths stand written as read from the folder",
                    paths.len()
                );
                for held in held {
                    read.push_str(&format!(
                        "; {} waits for the person{}",
                        held.temporary,
                        held.path
                            .map(|path| format!(" (its path {path})"))
                            .unwrap_or_default()
                    ));
                }
                read
            }
            Err(error) => format!(
                "its folder could not be read ({error}), so a host's start leaves it until \
                 one reaches the folder"
            ),
        };
        findings.push(Finding::new(
            FindingKind::RestoreOpen,
            format!("restore {}", journal.id),
            format!(
                "session {}'s restore of its folder is {}{}: {read}; a host's start completes \
                 or rolls it back, and the folder refuses turns and prompts until it is settled",
                journal.session_id,
                match journal.status {
                    oath_core::restore::RestoreJournalStatus::RollingBack => "rolling back",
                    _ => "open",
                },
                match journal.folder_outcome {
                    Some(oath_core::restore::FolderOutcome::Written) => ", its folder written",
                    Some(oath_core::restore::FolderOutcome::PutBack) => ", its folder put back",
                    None => "",
                },
            ),
            Some(Repair::Recover),
        ));
    }
    Ok(())
}

/// What `journal`'s folder holds, judged by the engine's own rules without
/// acting: how many of its paths stand written, in an interim state or put
/// back, and each temporary that is someone's.
fn judge_restore(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
    journal: &oath_core::restore::RestoreJournal,
    required: &crate::required_checks::VerifySettings,
) -> RuntimeResult<(
    usize,
    Vec<oath_execution::isolation::restore::engine::HeldTemporary>,
)> {
    use oath_execution::isolation::restore::engine::{PathState, RestoreFolder, TemporaryVerdict};
    let (plan, paths) = crate::restores::stored_plan(db, artifacts, journal)?;
    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(oath_core::time::SystemClock);
    let store = Arc::new(oath_store::restore::RestoreStore::open_existing(
        oath_store::paths::restore_root(state_dir),
        Arc::clone(db),
        Arc::clone(&clock),
    ));
    let catalog: Arc<dyn ArtifactStore> =
        Arc::new(oath_store::artifact::LocalCasArtifactStore::open_existing(
            oath_store::paths::artifact_root(state_dir),
            Arc::clone(db),
            Arc::clone(&clock),
        ));
    let writer = Arc::new(oath_store::EventWriter::new(
        Arc::clone(db),
        Arc::clone(&clock),
        1,
    ));
    let service = crate::required_checks::workspace_service(
        db, &writer, &catalog, &clock, state_dir, required,
    )
    .map_err(oath_execution::isolation::WorkspaceError::from)?
    .with_restore_store(store);
    let own = service.own_state(journal)?;
    let locks = service.lock_folder(journal.workspace_id)?;
    let judged = service.judge_restore(
        &locks,
        RestoreFolder {
            journal,
            plan: &plan,
            paths: &paths,
            own: own.as_ref(),
        },
    )?;
    let written = judged
        .paths
        .iter()
        .filter(|judged| {
            matches!(
                judged.state,
                PathState::Written | PathState::Interim(_) | PathState::PutBack
            )
        })
        .count();
    let held = judged
        .temporaries
        .iter()
        .filter(|temporary| temporary.verdict == TemporaryVerdict::Someones)
        .map(
            |temporary| oath_execution::isolation::restore::engine::HeldTemporary {
                temporary: temporary.temporary.clone(),
                path: temporary.path.clone(),
                why: "someone's".to_owned(),
            },
        )
        .collect();
    Ok((written, held))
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

/// Every environment the host gives a kernel or a skill's runner whose
/// files are `uv`'s cache's own: this build's managed runtime, each folder's
/// current kernel environment made on this host, and each skill's environment
/// made, each judged by [`oath_execution::python::cache_links::linking`], one
/// that cannot be judged reported as linked; `environment_linked_to_cache`,
/// information, naming the environment and what it serves. Nothing is changed.
///
/// # Errors
///
/// Returns the store's error when the folders' records cannot be read.
pub fn environments_linked_to_cache(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    data_dir: &Path,
    findings: &mut Findings,
) -> RuntimeResult<()> {
    use oath_execution::python::cache_links::{Linking, linking};
    use oath_execution::python::kernel_env::{KernelEnvironments, OnHost};
    use oath_execution::python::provision::ManagedPython;
    use oath_execution::python::skill_env::SkillEnvironments;
    let python = ManagedPython::new(data_dir);
    let cache = python.cache();
    let judged = |dir: &Path| match linking(dir, &cache) {
        Ok(Linking::Own) => None,
        Ok(found) => Some(found.to_string()),
        Err(error) => Some(format!(
            "whether its files are uv's cache's could not be read ({error}), so it is taken as \
             linked"
        )),
    };
    let mut linked = |subject: String, dir: &Path, serves: &str| {
        if let Some(why) = judged(dir) {
            findings.push(Finding::new(
                FindingKind::EnvironmentLinkedToCache,
                subject,
                format!(
                    "{why}, at {} (uv's cache is {}), as an environment made before every \
                     install copied may be: a change to one of them would reach the cache and \
                     every environment made from it after; it serves {serves}, and the host \
                     makes it again, whole, the next time it is used",
                    dir.display(),
                    cache.display()
                ),
                None,
            ));
        }
    };
    if let Some(runtime) = python.installed() {
        linked(
            format!("the managed Python runtime {}", runtime.id),
            &runtime.dir,
            "every kernel and every skill's runner",
        );
    }
    let environments = KernelEnvironments::new(data_dir);
    let reader = db.reader()?;
    for record in oath_store::repository::kernel_environment::list_current(&reader)? {
        let (Some(digest), Some(lock)) = (&record.digest, record.lock_artifact_id) else {
            continue;
        };
        let Ok(bytes) = artifacts.get(lock) else {
            continue;
        };
        let OnHost::Made(made) = environments.on_host(digest, &bytes) else {
            continue;
        };
        let folder = workspace_repo::get(&reader, record.workspace_id)?
            .and_then(|root| root.host_path)
            .unwrap_or_else(|| record.workspace_id.to_string());
        linked(
            format!("kernel environment {} of {folder}", record.id),
            &made.dir,
            &format!("the kernels of {folder}"),
        );
    }
    let serving = skills_by_environment(db, data_dir)?;
    for (name, dir) in SkillEnvironments::new(data_dir).made() {
        let serves = serving.get(&name).map_or_else(
            || "no skill or plugin installed now".to_owned(),
            |names| names.join(", "),
        );
        linked(format!("skill environment {name}"), &dir, &serves);
    }
    Ok(())
}

/// The installed executable skills and runtime plugins whose environment
/// each environment's name, its digest's hex, is, by their qualified names,
/// read from each one's installed copy. One whose copy cannot be read is
/// named by nothing.
fn skills_by_environment(
    db: &Database,
    data_dir: &Path,
) -> RuntimeResult<std::collections::BTreeMap<String, Vec<String>>> {
    use oath_core::extension::ExtensionClass;
    let supported: std::collections::BTreeSet<_> =
        oath_execution::SupportedCapabilities::this_build()
            .capabilities()
            .cloned()
            .collect();
    let mut serving: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for record in oath_store::repository::extension::list(&db.reader()?)? {
        let Some(installed) = record.installed_identity else {
            continue;
        };
        let package_dir = oath_extensions::install::package_dir(data_dir, &installed.digest);
        let Ok(package) = oath_execution::package::read_package(
            &package_dir,
            oath_execution::package::PackageLimits::default(),
        ) else {
            continue;
        };
        let digest = match installed.class {
            ExtensionClass::ExecutableSkill => oath_extensions::skill::read(
                &installed.name,
                &package,
                &installed.publisher,
                &supported,
            )
            .ok()
            .and_then(|skill| skill.manifest.map(|manifest| manifest.environment_digest)),
            ExtensionClass::RuntimePlugin => {
                oath_extensions::plugin::read(&installed.name, &package, &installed.publisher)
                    .ok()
                    .and_then(|plugin| plugin.environment_digest)
            }
            _ => None,
        };
        if let Some(digest) = digest {
            let text = digest.to_string();
            let hex = text.rsplit(':').next().unwrap_or_default().to_owned();
            serving.entry(hex).or_default().push(installed.qualified());
        }
    }
    for names in serving.values_mut() {
        names.sort();
        names.dedup();
    }
    Ok(serving)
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

    // A deployment whose server refused part of how its turns are sent is said,
    // once for each part, by what was last learned; what a prompt costs is not
    // that, and what was learned long ago is not said.
    #[test]
    fn a_deployment_that_serves_less_is_named_for_a_fortnight() {
        use oath_core::event::{DomainEvent, InferenceNoted, NewEvent, StreamRef};
        use oath_core::inference::ServingNote;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db"))).unwrap(),
        );
        let start = Timestamp::UNIX_EPOCH;
        let clock = Arc::new(oath_core::time::FixedClock::new(start, 1_000));
        let writer = oath_store::EventWriter::new(Arc::clone(&db), clock, 8);
        for (deployment, note) in [
            ("box", ServingNote::ReasoningNotCarried),
            ("box", ServingNote::ReasoningNotCarried),
            (
                "haiku",
                ServingNote::LongPrompt {
                    over_input_tokens: 100_000,
                },
            ),
        ] {
            writer
                .commit(
                    NewEvent::builder(
                        StreamRef::inference(writer.ids().next()),
                        start,
                        DomainEvent::InferenceNoted(InferenceNoted {
                            deployment: deployment.to_owned(),
                            note,
                        }),
                    )
                    .build(),
                    Vec::new(),
                )
                .unwrap();
        }
        let found = |now| {
            let mut findings = Findings::default();
            deployments_that_serve_less(&db, now, &mut findings).unwrap();
            findings.into_vec()
        };
        let soon = found(start.saturating_add(std::time::Duration::from_secs(60)));
        assert_eq!(soon.len(), 1, "{soon:?}");
        assert_eq!(soon[0].kind, FindingKind::DeploymentServesLess);
        assert_eq!(soon[0].subject, "deployment box");
        assert!(soon[0].detail.contains("oath model probe box"));
        assert!(found(start.saturating_add(SERVED_LESS * 2)).is_empty());
    }

    // This build's managed runtime holding a file that is `uv`'s cache's own
    // inode is one finding, information, naming the runtime, what it serves,
    // and the file; one holding files of its own is none; and doctor changes
    // nothing.
    #[test]
    fn a_runtime_linked_to_uvs_cache_is_named_and_left_as_it_is() {
        use oath_execution::python::provision::ManagedPython;
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let python = data.join("python");
        let runtime = python.join(ManagedPython::runtime_id());
        std::fs::create_dir_all(runtime.join("site")).unwrap();
        std::fs::write(runtime.join("COMPLETE"), "").unwrap();
        std::fs::write(
            runtime.join("MANIFEST"),
            "interpreter=interpreters/cpython/bin/python3\n",
        )
        .unwrap();
        let cached = python.join("cache/archive-v0/abc/module.py");
        std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
        std::fs::write(&cached, "VALUE = 1\n").unwrap();
        std::fs::write(runtime.join("site/own.py"), "OWN = 1\n").unwrap();
        let db = Arc::new(
            Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db"))).unwrap(),
        );
        let clock = Arc::new(oath_core::time::FixedClock::new(
            oath_core::time::Timestamp::UNIX_EPOCH,
            1_000,
        ));
        let artifacts = oath_store::artifact::LocalCasArtifactStore::open(
            dir.path().join("artifacts"),
            Arc::clone(&db),
            clock,
        )
        .unwrap();
        let judge = || {
            let mut findings = Findings::default();
            environments_linked_to_cache(&db, &artifacts, &data, &mut findings).unwrap();
            findings.into_vec()
        };
        assert!(judge().is_empty(), "files of its own");
        std::fs::hard_link(&cached, runtime.join("site/module.py")).unwrap();
        let found = judge();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, FindingKind::EnvironmentLinkedToCache);
        assert_eq!(
            found[0].subject,
            format!("the managed Python runtime {}", ManagedPython::runtime_id())
        );
        assert!(
            found[0]
                .detail
                .contains("1 of its files are uv's cache's own, site/module.py the first by name")
                && found[0]
                    .detail
                    .contains("it serves every kernel and every skill's runner"),
            "{}",
            found[0].detail
        );
        assert_eq!(
            found[0].kind.weight(true),
            oath_store::doctor::Weight::Information
        );
        assert_eq!(found[0].repair, None);
        assert_eq!(
            std::fs::metadata(runtime.join("site/module.py"))
                .unwrap()
                .ino(),
            std::fs::metadata(&cached).unwrap().ino(),
            "doctor changed nothing"
        );
    }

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
