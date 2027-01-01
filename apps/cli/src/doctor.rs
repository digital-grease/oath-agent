//! `oath doctor`: the report of what a stopped host left,
//! and of the machine a host runs on.
//!
//! An embedded command. Its store check takes the data directory's host
//! lock, so it waits for a serving daemon to stop, and it runs no recovery:
//! it looks at the store as its last host left it, which is the only way to
//! see a partial publish before a host's start finishes or undoes it. The
//! store's checks are [`oath_store::doctor`]'s, and what recovery would
//! change is [`oath_runtime::doctor`]'s, by recovery's own rules.
//!
//! The machine's checks ([`environment`]) run always, and beside a serving
//! daemon too: bubblewrap, user namespaces, the cgroup, `prlimit`, `uv`, the
//! keyring and the socket's path, a serving daemon's replaced executable
//! and changed configuration, each configured agent program, each declared
//! deployment with `--deployments`, each agent program asked with `--agents`,
//! and each program `--run` names. Beside a serving daemon
//! doctor runs them alone and says the store's check waits for the daemon
//! to stop, rather than refusing; `--environment` runs them alone anywhere,
//! needing no store. They write nothing, start no daemon and record no
//! event.
//!
//! It exits 0 when it finds no defect, 1 when it finds one, or a program
//! `--run` named does not run, and 2 when it could not look at the store it
//! was asked. `--repair` runs the ordinary recovery a host runs at start, which
//! records what it settles as any start does, and rebuilds memory's derived
//! indexes and the restore store's `holders`, then looks again and reports what
//! is left; it never invents a canonical fact. `--json --redact` writes the
//! report for a bug report: each folder's path a short digest of it, the home
//! `~`, and no credential.

mod environment;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser as _;
use oath_core::time::{Clock as _, SystemClock};
use oath_runtime::SessionRuntime as _;
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::doctor::{ArtifactDepth, Finding, FindingKind, Findings, Rebuilt, Repair, Weight};
use oath_store::{Database, DatabaseConfig, StoreError, paths};

use crate::{Cli, CliError, RunArgs};

/// The exit code for a store with a defect.
const DEFECT: u8 = 1;

/// The exit code for a store `doctor` could not look at.
const COULD_NOT_LOOK: u8 = 2;

#[derive(Debug, clap::Args)]
pub(crate) struct DoctorArgs {
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,

    /// Count an operation whose outcome is unknown, and that no person has
    /// settled, as a defect.
    #[arg(long)]
    strict: bool,

    /// Check each artifact's size rather than reading all its content again.
    #[arg(long)]
    quick: bool,

    /// Repair what can be repaired without inventing anything: run the
    /// recovery a host runs at start, which settles what a stopped host left
    /// and removes its temporaries, and rebuild memory's derived indexes and
    /// the restore store's count of what holds each content. A missing
    /// artifact or restore content, a mismatched digest and a gap in the
    /// event history are reported and never repaired.
    #[arg(long, conflicts_with = "environment")]
    repair: bool,

    /// Check only the machine a host runs on, anywhere, a store or none:
    /// bubblewrap, user namespaces, the cgroup, prlimit, uv, the keyring,
    /// the socket's path, and a serving daemon's executable and
    /// configuration.
    #[arg(long)]
    environment: bool,

    /// Also ask each declared deployment's provider for its model listing,
    /// which no provider charges for, and say which cannot be reached.
    #[arg(long)]
    deployments: bool,

    /// Also run each configured agent program in its sandbox and ask it its
    /// version, whether it is signed in and the models its plan has, which takes
    /// no model and nothing of its plan.
    #[arg(long)]
    agents: bool,

    /// Run PROGRAM's `--version` in a sandbox and say whether it ran; may be
    /// given more than once.
    #[arg(long, value_name = "PROGRAM", value_parser = program_name)]
    run: Vec<String>,

    /// With --json: each folder's path a short digest of it, the home `~`,
    /// and no credential, for a bug report.
    #[arg(long, requires = "json")]
    redact: bool,
}

/// A program `--run` takes: a bare name, never a path.
fn program_name(name: &str) -> Result<String, String> {
    if oath_runtime::doctor::environment::valid_program_name(name) {
        Ok(name.to_owned())
    } else {
        Err(format!(
            "a program's bare name, of letters, digits, '-', '_', '.' and '+', at most {} \
             bytes, looked up on the sandbox's PATH; never a path",
            oath_runtime::doctor::environment::PROGRAM_NAME_MAX
        ))
    }
}

/// What `--repair` did.
#[derive(Debug, Default)]
struct Repaired {
    /// What the host's recovery at start did, and whether it was recorded.
    recovery: oath_core::event::RecoveryCounts,
    recorded: bool,
    /// Artifact temporaries recovery removed.
    temporaries: usize,
    /// Memory's derived indexes, rebuilt.
    index: Option<Rebuilt>,
    /// The restore store's `holders`, rebuilt from each folder's latest
    /// state: how many rows changed.
    holders: Option<u64>,
}

/// What the next host's start settles by ending a record alone, as a host
/// serving mid-turn holds it: a turn running, a model call started, an
/// operation unsettled, a process, a kernel or a runtime plugin's run not
/// ended, and a grant its death leaves to the sweep. A backup taken beside a
/// serving host holds each as that host had it, so in what `oath restore`
/// put in place each is information, said with what the start does, not a
/// defect of what was restored: the restore's `store.restored` already holds
/// every task they leave mid-turn for its person
/// (the unit's judgment). A publish journal or a folder's restore still open
/// stays a defect there: what the start does about either writes to a folder
/// that has moved since the backup. So does a process whose recorded sandbox
/// could write its folder ([`Finding::folder`]): ending it, the start walks
/// that folder and sets aside, in the data directory's quarantine, every nested
/// `.git`, `.oath` and repository its launch did not bind, what the person made
/// there since the backup among them; a process with no writable folder is
/// ended by its record alone and stays information.
const SETTLED_AT_START: [FindingKind; 7] = [
    FindingKind::TurnRunning,
    FindingKind::InvocationStarted,
    FindingKind::OperationUnsettled,
    FindingKind::ProcessUnended,
    FindingKind::KernelUnended,
    FindingKind::PluginRunLive,
    FindingKind::GrantToSweep,
];

/// What `doctor` found.
#[derive(Debug)]
struct Report {
    database: PathBuf,
    strict: bool,
    /// Whether it is `oath restore`'s check of what it put in place, which
    /// weighs what a start settles as information ([`SETTLED_AT_START`]).
    restored: bool,
    findings: Vec<Finding>,
    /// How many of each kind were found, including those past the listing
    /// cap, which `findings` gives as one line.
    totals: BTreeMap<FindingKind, usize>,
    /// How many of each kind's totals write to a folder
    /// ([`Finding::folder`]), listed or not.
    in_folders: BTreeMap<FindingKind, usize>,
    repaired: Option<Repaired>,
}

impl Report {
    fn defects(&self) -> usize {
        self.weighed(Weight::Defect)
    }

    /// How many findings this report weighs `weight`, listed or not: of a
    /// kind a restore's start settles, those writing to a folder are
    /// defects and the rest information ([`SETTLED_AT_START`]).
    fn weighed(&self, weight: Weight) -> usize {
        self.totals
            .iter()
            .map(|(kind, count)| {
                let (defects, information) = if self.restored && SETTLED_AT_START.contains(kind) {
                    let in_folder = self.in_folders.get(kind).copied().unwrap_or(0);
                    (in_folder, count.saturating_sub(in_folder))
                } else {
                    match kind.weight(self.strict) {
                        Weight::Defect => (*count, 0),
                        Weight::Information => (0, *count),
                    }
                };
                match weight {
                    Weight::Defect => defects,
                    Weight::Information => information,
                }
            })
            .sum()
    }

    /// How this report weighs a finding: as doctor does, but for what a
    /// start settles by its record alone in a restore's check.
    fn weight(&self, finding: &Finding) -> Weight {
        if self.settled_at_start(finding) {
            Weight::Information
        } else {
            finding.kind.weight(self.strict)
        }
    }

    fn settled_at_start(&self, finding: &Finding) -> bool {
        self.restored && SETTLED_AT_START.contains(&finding.kind) && finding.folder.is_none()
    }

    /// Whether, in a restore's check, settling `finding` writes to a folder
    /// the person has gone on using since the backup: one naming its
    /// folder, and a folder's restore, the runtime's, always.
    fn restored_folder(&self, finding: &Finding) -> bool {
        self.restored && (finding.folder.is_some() || finding.kind == FindingKind::RestoreOpen)
    }
}

/// What the next host's start does to a restored store's folder in settling
/// `finding`, said before any host starts: it settles against the folder as it
/// is now, which has moved on since the backup.
fn restored_folder_note(finding: &Finding) -> String {
    let folder = finding.folder.as_deref();
    let unchanged = "writing only files unchanged since the backup and leaving every file \
                     changed since as it is";
    match finding.kind {
        FindingKind::ProcessUnended => "the store was restored, so what you made in that folder \
             since the backup is among what is set aside; look at it before you start a host"
            .to_owned(),
        FindingKind::JournalOpen => format!(
            "the store was restored: the next host's start finishes or undoes this publish in \
             {} as it is now, {unchanged}; look at it before you start a host",
            folder.unwrap_or("its target")
        ),
        FindingKind::RestoreOpen => format!(
            "the store was restored: the next host's start completes or rolls back this restore \
             in its folder as it is now, {unchanged}; look at it before you start a host"
        ),
        _ => format!(
            "the store was restored: the next host's start writes to {} as it is now; look at it \
             before you start a host",
            folder.unwrap_or("its folder")
        ),
    }
}

/// Run `oath doctor`, returning its exit code.
pub(crate) fn run(cli: &Cli, args: &DoctorArgs) -> u8 {
    if args.run.len() > environment::MOST_PROGRAMS {
        eprintln!(
            "oath doctor: --run names {} programs, more than the {} one look runs",
            args.run.len(),
            environment::MOST_PROGRAMS
        );
        return COULD_NOT_LOOK;
    }
    // The store's check waits for a serving daemon; the machine's runs
    // beside it.
    let serving = crate::serving_daemon(cli);
    let store = if args.environment {
        Store::NotAsked
    } else if let Some(endpoint) = &serving {
        Store::Waits(endpoint.describe())
    } else {
        // Before the machine's, whose trivial sandbox takes this process's
        // cgroup, so the orphans the store's check counts are read as a host
        // that has not looked for its own.
        match look(cli, args) {
            Ok(report) => Store::Looked(Box::new(report)),
            Err(error) => Store::CouldNotLook(error.to_string()),
        }
    };
    let machine = environment::look(cli, args, serving.as_ref());
    let code = match &store {
        Store::CouldNotLook(_) => COULD_NOT_LOOK,
        // A repair asked for and not made is not a look.
        Store::Waits(_) if args.repair => COULD_NOT_LOOK,
        Store::Looked(report) if report.defects() > 0 => DEFECT,
        _ if machine.fails() => DEFECT,
        _ => 0,
    };
    if args.json {
        let mut value = match &store {
            Store::Looked(report) => report_json(report),
            Store::CouldNotLook(why) => serde_json::json!({ "could_not_look": why }),
            Store::Waits(endpoint) => serde_json::json!({ "store_waits": waits(endpoint) }),
            Store::NotAsked => serde_json::json!({}),
        };
        value["machine"] = environment::json(&machine);
        if args.redact {
            redaction(cli, &store, serving.as_ref()).apply(&mut value);
        }
        println!("{value}");
    } else {
        environment::print_text(&machine);
        match &store {
            Store::Looked(report) => print_text(report),
            Store::Waits(endpoint) => println!("store        {}", waits(endpoint)),
            Store::CouldNotLook(_) | Store::NotAsked => {}
        }
    }
    if let Store::CouldNotLook(error) = &store {
        eprintln!("oath doctor: could not look: {error}");
    }
    if let (Store::Waits(_), true) = (&store, args.repair) {
        eprintln!("oath doctor: --repair needs the daemon stopped: `oath daemon stop`");
    }
    code
}

/// What became of the store's check.
enum Store {
    /// `--environment`: not asked for.
    NotAsked,
    /// A daemon serves at this endpoint, so its lock is held.
    Waits(String),
    Looked(Box<Report>),
    CouldNotLook(String),
}

/// What the store's check waiting for a serving daemon is said as.
fn waits(endpoint: &str) -> String {
    format!(
        "a daemon serves at {endpoint}, so the store's check, which reads the state a stopped \
         host left, waits: `oath daemon stop`, then `oath doctor`"
    )
}

/// `--redact`'s, for this report: the folders the store records, the
/// current one and those a serving daemon names, and the person's home.
fn redaction(
    cli: &Cli,
    store: &Store,
    serving: Option<&oath_protocol::transport::Endpoint>,
) -> environment::Redaction {
    let mut folders: Vec<String> = Vec::new();
    if let Ok(here) = std::env::current_dir() {
        folders.push(here.display().to_string());
        if let Ok(real) = here.canonicalize() {
            folders.push(real.display().to_string());
        }
    }
    // Read only where the store's check read it: beside a serving daemon
    // the store is the daemon's, and opened by nothing here.
    if matches!(store, Store::Looked(_))
        && let Some(data_dir) = paths::data_dir(cli.data_dir.clone())
        && let Ok(db) =
            Database::open_existing(DatabaseConfig::new(paths::database_path(&data_dir)))
        && let Ok(reader) = db.reader()
        && let Ok(roots) = oath_store::repository::workspace::root_paths(&reader)
    {
        folders.extend(roots);
    }
    if let Some(endpoint) = serving {
        let request = oath_protocol::command::Request::ConfigInspect(
            oath_protocol::command::ConfigInspectParams {},
        );
        if let Ok(oath_protocol::command::Response::ConfigInspect(result)) =
            crate::call_daemon(endpoint, request)
        {
            folders.extend(environment::folders_of(&result.files));
        }
    }
    environment::Redaction::new(folders, std::env::var_os("HOME").map(PathBuf::from))
}

fn look(cli: &Cli, args: &DoctorArgs) -> Result<Report, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let database = paths::database_path(&data_dir);
    if !database.is_file() {
        return Err(CliError::Store(StoreError::NotFound {
            entity: "database",
            id: database.display().to_string(),
        }));
    }
    crate::refuse_if_a_daemon_is_serving(cli)?;
    // Taken as the data directory is found, so a root open to others is
    // reported rather than tightened first.
    if crate::HOST_LOCK.get().is_none() {
        let lock = oath_daemon::hold_host_lock_as_found(&data_dir).map_err(CliError::Daemon)?;
        let _ = crate::HOST_LOCK.set(lock);
    }
    let depth = if args.quick {
        ArtifactDepth::Sizes
    } else {
        ArtifactDepth::Rehash
    };
    let repaired = if args.repair {
        Some(repair(cli, &data_dir)?)
    } else {
        None
    };
    // Opened as it is: a store at another schema is reported, not migrated,
    // unless `--repair` started a host, which migrated it. A store on a
    // filesystem it refuses to open on is reported as that, with the roots,
    // since nothing else of it can be looked at.
    let db = match Database::open_existing(DatabaseConfig::new(&database)) {
        Ok(db) => Arc::new(db),
        Err(StoreError::UnsafeFilesystem { .. }) => {
            let mut findings = Findings::default();
            oath_store::doctor::filesystem(&data_dir, paths::filesystem_type, &mut findings);
            oath_runtime::doctor::host_roots(&data_dir, &mut findings);
            let totals = findings.totals();
            let in_folders = findings.in_folders();
            return Ok(Report {
                database,
                strict: args.strict,
                restored: false,
                findings: findings.into_vec(),
                totals,
                in_folders,
                repaired,
            });
        }
        Err(StoreError::SchemaMismatch { found, expected }) if found < expected => {
            return Err(CliError::DoctorSchemaBehind { found, expected });
        }
        Err(other) => return Err(CliError::Store(other)),
    };
    let (findings, totals, in_folders) = examine(&db, &data_dir, depth)?;
    Ok(Report {
        database,
        strict: args.strict,
        restored: false,
        findings,
        totals,
        in_folders,
        repaired,
    })
}

/// The store's check alone, as `oath restore` runs it on what it put in
/// place, printed as `oath doctor` prints it; how many defects it found, what
/// the next start settles weighed as information ([`SETTLED_AT_START`]). The
/// restore holds the data directory's lock.
pub(crate) fn check_restored(data_dir: &Path) -> Result<usize, CliError> {
    let database = paths::database_path(data_dir);
    let db = Arc::new(Database::open_existing(DatabaseConfig::new(&database))?);
    let (findings, totals, in_folders) = examine(&db, data_dir, ArtifactDepth::Rehash)?;
    let report = Report {
        database,
        strict: false,
        restored: true,
        findings,
        totals,
        in_folders,
        repaired: None,
    };
    print_text(&report);
    Ok(report.defects())
}

/// What every check found: each finding, each kind's total, and how many
/// of each kind write to a folder.
type Examined = (
    Vec<Finding>,
    BTreeMap<FindingKind, usize>,
    BTreeMap<FindingKind, usize>,
);

/// Every check, the store's and then recovery's.
fn examine(
    db: &Arc<Database>,
    data_dir: &Path,
    depth: ArtifactDepth,
) -> Result<Examined, CliError> {
    let clock = Arc::new(SystemClock);
    let root = paths::artifact_root(data_dir);
    // Opened as it is: a look creates no directory.
    let artifacts = LocalCasArtifactStore::open_existing(&root, Arc::clone(db), clock.clone());
    let mut findings = Findings::default();
    oath_store::doctor::examine(db, &root, depth, &mut findings)?;
    oath_runtime::doctor::examine(
        db,
        &artifacts,
        data_dir,
        clock.now(),
        &crate::config_in_effect().settings.verify,
        &mut findings,
    )?;
    // The restore store's, measured against the person's `[undo]`.
    let undo = crate::config_in_effect().undo.clone();
    oath_store::doctor::restore_store(
        db,
        &paths::restore_root(data_dir),
        depth,
        &oath_store::doctor::RestoreBounds {
            keep_bytes: undo.keep_bytes,
            keep_present_bytes: undo.keep_present_bytes,
        },
        &mut findings,
    )?;
    let totals = findings.totals();
    let in_folders = findings.in_folders();
    Ok((findings.into_vec(), totals, in_folders))
}

/// `--repair`: the ordinary recovery at a host's start, then memory's
/// derived indexes rebuilt.
fn repair(cli: &Cli, data_dir: &Path) -> Result<Repaired, CliError> {
    // Counted before recovery removes them, which it does not count.
    let temporaries = std::fs::read_dir(paths::artifact_root(data_dir).join("tmp"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().is_file())
                .count()
        })
        .unwrap_or(0);
    let (runtime, recovered) = crate::build_host(cli, &host_only())?;
    crate::block_on(async {
        runtime.shutdown().await;
        Ok(())
    })?;
    drop(runtime);
    // Rebuilt whether or not a check would find it wrong: it is derived,
    // cheap to write again, and a rebuild is what proves it whole.
    let db = Arc::new(Database::open_existing(DatabaseConfig::new(
        paths::database_path(data_dir),
    ))?);
    let index = oath_store::doctor::rebuild_memory_index(&db)?;
    // And the restore store's `holders`, derived from each folder's latest
    // state, the same way.
    let holders = oath_store::doctor::rebuild_restore_holders(&db, &paths::restore_root(data_dir))?;
    Ok(Repaired {
        recovery: recovered.counts,
        recorded: recovered.completed.is_some(),
        temporaries,
        index: Some(index),
        holders: Some(holders),
    })
}

/// The host's arguments as a command with none given would have them: a
/// host that runs no turn needs no model and grants nothing.
pub(crate) fn host_only() -> RunArgs {
    #[derive(clap::Parser)]
    struct Defaults {
        #[command(flatten)]
        run: RunArgs,
    }
    Defaults::parse_from(["oath"]).run
}

fn repair_note(repair: Repair) -> &'static str {
    match repair {
        Repair::RemoveTemporary => "--repair removes it",
        Repair::RebuildIndex => "--repair rebuilds the index",
        Repair::Recover => "--repair runs a host's recovery, which settles it",
    }
}

fn print_text(report: &Report) {
    println!("database  {}", report.database.display());
    if let Some(repaired) = &report.repaired {
        print_repaired(repaired);
    }
    for finding in &report.findings {
        println!(
            "{:<11}  {}  {}",
            report.weight(finding).label(),
            finding.kind.label(),
            finding.subject
        );
        println!("             {}", finding.detail);
        if report.settled_at_start(finding) {
            println!(
                "             (the next host's start settles it, and a task it leaves \
                 mid-turn waits for you: the store was restored)"
            );
        } else if report.restored_folder(finding) {
            println!("             ({})", restored_folder_note(finding));
        } else if let (Some(repair), None) = (finding.repair, &report.repaired) {
            println!("             ({})", repair_note(repair));
        }
    }
    let defects = report.defects();
    let information = report.weighed(Weight::Information);
    match (defects, information) {
        (0, 0) => println!("no defects, nothing to report"),
        (0, information) => println!("no defects; {information} for information"),
        (defects, 0) => println!("{defects} defect(s)"),
        (defects, information) => {
            println!("{defects} defect(s); {information} for information");
        }
    }
}

fn print_repaired(repaired: &Repaired) {
    let counts = serde_json::to_value(repaired.recovery).unwrap_or_default();
    let done: Vec<String> = counts
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(what, n)| match n.as_u64() {
            Some(n) if n > 0 => Some(format!("{} {n}", what.replace('_', " "))),
            _ => None,
        })
        .collect();
    if done.is_empty() {
        println!("recovery  found nothing to settle");
    } else {
        println!("recovery  {}", done.join(", "));
    }
    if repaired.temporaries > 0 {
        println!(
            "removed   {} artifact temporar{}",
            repaired.temporaries,
            if repaired.temporaries == 1 {
                "y"
            } else {
                "ies"
            }
        );
    }
    if let Some(index) = repaired.index {
        println!(
            "rebuilt   memory's text index, {} row(s); {} stale vector(s) removed",
            index.text_rows, index.vectors_removed
        );
    }
    if let Some(holders) = repaired.holders.filter(|holders| *holders > 0) {
        println!("rebuilt   the restore store's holders, {holders} row(s)");
    }
}

fn report_json(report: &Report) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "kind": finding.kind.label(),
                "weight": report.weight(finding).label(),
                "subject": finding.subject,
                "detail": finding.detail,
                "repair": finding.repair.map(Repair::label),
            })
        })
        .collect();
    let repaired = report.repaired.as_ref().map(|repaired| {
        serde_json::json!({
            "recovery": repaired.recovery,
            "recovery_recorded": repaired.recorded,
            "artifact_temporaries_removed": repaired.temporaries,
            "index": repaired.index.map(|index| serde_json::json!({
                "text_rows": index.text_rows,
                "vectors_removed": index.vectors_removed,
            })),
            "restore_holders_rebuilt": repaired.holders,
        })
    });
    serde_json::json!({
        "database": report.database.display().to_string(),
        "strict": report.strict,
        "defects": report.defects(),
        "information": report.weighed(Weight::Information),
        "findings": findings,
        "repaired": repaired,
    })
}
