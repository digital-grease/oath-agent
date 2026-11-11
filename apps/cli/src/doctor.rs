//! `oath doctor`: the report of what a stopped host left
//! (items 9 and 20).
//!
//! An embedded command. It takes the data directory's host lock, so it is
//! refused while a daemon serves or another command works there, and it runs
//! no recovery: it looks at the store as its last host left it, which is the
//! only way to see a partial publish before a host's start finishes or undoes
//! it. The store's checks are [`oath_store::doctor`]'s, and what recovery
//! would change is [`oath_runtime::doctor`]'s, by recovery's own rules.
//!
//! It exits 0 when it finds no defect, 1 when it finds one, and 2 when it
//! could not look. `--repair` runs the ordinary recovery a host runs at start,
//! which records what it settles as any start does, and rebuilds memory's
//! derived indexes and the restore store's `holders`, then looks again and
//! reports what is left; it never invents a canonical fact.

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
    #[arg(long)]
    repair: bool,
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

/// What `doctor` found.
#[derive(Debug)]
struct Report {
    database: PathBuf,
    strict: bool,
    findings: Vec<Finding>,
    /// How many of each kind were found, including those past the listing
    /// cap, which `findings` gives as one line.
    totals: BTreeMap<FindingKind, usize>,
    repaired: Option<Repaired>,
}

impl Report {
    fn defects(&self) -> usize {
        self.weighed(Weight::Defect)
    }

    fn weighed(&self, weight: Weight) -> usize {
        self.totals
            .iter()
            .filter(|(kind, _)| kind.weight(self.strict) == weight)
            .map(|(_, count)| count)
            .sum()
    }
}

/// Run `oath doctor`, returning its exit code.
pub(crate) fn run(cli: &Cli, args: &DoctorArgs) -> u8 {
    match look(cli, args) {
        Ok(report) => {
            if args.json {
                print_json(&report);
            } else {
                print_text(&report);
            }
            if report.defects() > 0 { DEFECT } else { 0 }
        }
        Err(error) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({ "could_not_look": error.to_string() })
                );
            }
            eprintln!("oath doctor: could not look: {error}");
            COULD_NOT_LOOK
        }
    }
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
            return Ok(Report {
                database,
                strict: args.strict,
                findings: findings.into_vec(),
                totals,
                repaired,
            });
        }
        Err(StoreError::SchemaMismatch { found, expected }) if found < expected => {
            return Err(CliError::DoctorSchemaBehind { found, expected });
        }
        Err(other) => return Err(CliError::Store(other)),
    };
    let (findings, totals) = examine(&db, &data_dir, depth)?;
    Ok(Report {
        database,
        strict: args.strict,
        findings,
        totals,
        repaired,
    })
}

/// Every check, the store's and then recovery's.
fn examine(
    db: &Arc<Database>,
    data_dir: &Path,
    depth: ArtifactDepth,
) -> Result<(Vec<Finding>, BTreeMap<FindingKind, usize>), CliError> {
    let clock = Arc::new(SystemClock);
    let root = paths::artifact_root(data_dir);
    // Opened as it is: a look creates no directory.
    let artifacts = LocalCasArtifactStore::open_existing(&root, Arc::clone(db), clock.clone());
    let mut findings = Findings::default();
    oath_store::doctor::examine(db, &root, depth, &mut findings)?;
    oath_runtime::doctor::examine(db, &artifacts, data_dir, clock.now(), &mut findings)?;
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
    Ok((findings.into_vec(), totals))
}

/// `--repair`: the ordinary recovery at a host's start, then memory's
/// derived indexes rebuilt (item 9).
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
fn host_only() -> RunArgs {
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
            finding.kind.weight(report.strict).label(),
            finding.kind.label(),
            finding.subject
        );
        println!("             {}", finding.detail);
        if let (Some(repair), None) = (finding.repair, &report.repaired) {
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

fn print_json(report: &Report) {
    let findings: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "kind": finding.kind.label(),
                "weight": finding.kind.weight(report.strict).label(),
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
    println!(
        "{}",
        serde_json::json!({
            "database": report.database.display().to_string(),
            "strict": report.strict,
            "defects": report.defects(),
            "information": report.weighed(Weight::Information),
            "findings": findings,
            "repaired": repaired,
        })
    );
}
