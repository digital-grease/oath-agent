//! `oath python add`, `remove` and `packages`: a person's packages for a
//! folder's kernels.
//!
//! A person's act at their terminal, run in this process as the local user
//! by being it: no client protocol method carries it, so neither a daemon's
//! client nor an agent can, and `--daemon` or `--socket` change nothing here. A
//! daemon serving the folder is not told: it reads the folder's record at each
//! execution, so the next execution of every session working there sees the
//! change. Nothing here needs the host lock, so packages can be added while a
//! daemon serves.
//!
//! `-r` reads a file the person names, and only then: a repository's file
//! installs nothing on its own.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::kernel_environment::{Requirement, parse_requirements_file};
use oath_core::time::SystemClock;
use oath_runtime::kernel_environments::{
    EnvironmentState, FolderPackages, FolderPackagesView, PackageSource, Recorded,
};
use oath_store::EventWriter;
use oath_store::artifact::LocalCasArtifactStore;

use crate::{Cli, CliError, paths};

/// The requirements `given` and the files `files` name, each checked; the
/// first that is refused refuses the command, saying why.
fn requirements(given: &[String], files: &[PathBuf]) -> Result<Vec<Requirement>, CliError> {
    let mut out = Vec::new();
    for text in given {
        let requirement = Requirement::parse(text).map_err(|why| {
            CliError::Runtime(oath_runtime::RuntimeError::Refused(format!(
                "`{text}` is refused: {why}"
            )))
        })?;
        out.push(requirement);
    }
    for file in files {
        let text = std::fs::read_to_string(file).map_err(|source| CliError::Io {
            what: format!("reading {}", file.display()),
            source,
        })?;
        let found = parse_requirements_file(&text).map_err(|refused| {
            CliError::Runtime(oath_runtime::RuntimeError::Refused(format!(
                "{}: {refused}",
                file.display()
            )))
        })?;
        out.extend(found);
    }
    Ok(out)
}

fn host(cli: &Cli, workspace: &Path) -> Result<FolderPackages, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let db = Arc::new(crate::open_database(cli)?);
    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 16));
    let artifacts = Arc::new(
        LocalCasArtifactStore::open(
            paths::artifact_root(&data_dir),
            Arc::clone(&db),
            Arc::clone(&clock),
        )
        .map_err(CliError::Store)?,
    );
    // The folders no session may work in, as this host's sessions are
    // refused them: none has packages.
    let config = crate::runtime_config(workspace, oath_runtime::ModelSource::Configured, &[])?
        .with_python(&data_dir)
        .with_state_dir(&data_dir);
    let reserved = oath_runtime::roots::reserved_for(&config);
    Ok(FolderPackages::new(
        db, writer, artifacts, clock, &data_dir, reserved,
    ))
}

fn source(wheels: Option<&Path>) -> PackageSource {
    wheels.map_or(PackageSource::Index, |dir| {
        PackageSource::Wheels(dir.to_path_buf())
    })
}

/// `oath python add`.
pub(crate) fn add(
    cli: &Cli,
    given: &[String],
    files: &[PathBuf],
    workspace: &Path,
    wheels: Option<&Path>,
) -> Result<(), CliError> {
    let wanted = requirements(given, files)?;
    let host = host(cli, workspace)?;
    host.folder(workspace)?;
    eprintln!("resolving and installing the folder's packages with uv");
    let recorded = host.add(
        oath_core::principal::LOCAL_USER,
        workspace,
        &wanted,
        &source(wheels),
    )?;
    print_recorded(&recorded);
    Ok(())
}

/// `oath python remove`.
pub(crate) fn remove(
    cli: &Cli,
    names: &[String],
    workspace: &Path,
    wheels: Option<&Path>,
) -> Result<(), CliError> {
    let host = host(cli, workspace)?;
    let recorded = host.remove(
        oath_core::principal::LOCAL_USER,
        workspace,
        names,
        &source(wheels),
    )?;
    print_recorded(&recorded);
    Ok(())
}

/// `oath python packages`.
pub(crate) fn packages(cli: &Cli, workspace: &Path) -> Result<(), CliError> {
    let view = host(cli, workspace)?.packages(workspace)?;
    print_view(&view);
    Ok(())
}

fn print_recorded(recorded: &Recorded) {
    let record = &recorded.record;
    println!("folder    {}", recorded.folder.display());
    if record.requirements.is_empty() {
        println!("packages  none: the folder's kernels see the runtime's packages alone");
    } else {
        println!("packages  {}", record.requirements.join(", "));
    }
    if let Some(digest) = &record.digest {
        println!("digest    {digest}");
    }
    // Whether `uv` installed anything, so a person, and a test, can tell an
    // environment made now from one found in place.
    if recorded.lock.is_some() {
        if recorded.built {
            println!("made      now, for this runtime");
        } else {
            println!("made      already: found in place for this runtime, nothing installed");
        }
    }
    if recorded.changed {
        println!(
            "recorded  {}: each session working here gets a new kernel, its namespace restored, \
             at its next execution",
            record.id
        );
    } else if recorded.built {
        println!(
            "unchanged: the folder already has exactly these; their environment, not on this \
             host as recorded, was made again"
        );
    } else {
        println!("unchanged: the folder already has exactly these, made for this runtime");
    }
    if let Some(lock) = &recorded.lock {
        print_pins(lock);
    }
}

fn print_view(view: &FolderPackagesView) {
    println!("folder    {}", view.folder.display());
    let Some(record) = view
        .record
        .as_ref()
        .filter(|record| !record.requirements.is_empty())
    else {
        println!("packages  none: the folder's kernels see the runtime's packages alone");
        return;
    };
    println!("packages  {}", record.requirements.join(", "));
    if let Some(digest) = &record.digest {
        println!("digest    {digest}");
    }
    println!(
        "added     by {} at {}",
        record.recorded_by,
        record.recorded_at.to_rfc3339()
    );
    if let Some(state) = view.state {
        let word = match state {
            EnvironmentState::Made => "made",
            EnvironmentState::OtherRuntime => "other runtime",
            EnvironmentState::Missing => "missing",
            EnvironmentState::Altered => "altered",
            EnvironmentState::LockUnreadable => "unreadable",
        };
        println!("state     {word}: {}", state.describe());
    }
    if let Some(lock) = &view.lock {
        print_pins(lock);
    }
}

/// Each package the lock pins, a line each, without its hashes.
fn print_pins(lock: &str) {
    for line in lock.lines() {
        let line = line.trim().trim_end_matches('\\').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("--") {
            continue;
        }
        println!("locked    {line}");
    }
}

/// What `oath status` and `oath daemon status` say of the host's live
/// kernels: each kernel the store records running, which a host's start ends
/// `HOST_LOST` when its predecessor left one, so the rows are the running
/// host's alone; read only while the data directory's lock names a running
/// host, and with the bounds the person's and the system's `config.toml` give.
/// No client protocol method lists a daemon's kernels, and this adds none, a
/// choice: the store's current state is what a person is shown. Each line's
/// label is padded to `width`, as the command's other lines are.
pub(crate) fn live_kernel_lines(data_dir: &Path, width: usize) -> Vec<String> {
    let label = format!("{:width$}", "kernels");
    let indent = " ".repeat(width);
    let bounds = crate::config_in_effect().settings.python;
    let bounds = format!(
        "at most {} at once, each ended after {} minutes unused",
        bounds.max_kernels, bounds.idle_minutes
    );
    if !oath_daemon::HostRecord::read(data_dir).is_some_and(|record| record.is_running()) {
        return vec![format!("{label}none live: no host is running ({bounds})")];
    }
    let running = oath_store::Database::open_existing(oath_store::DatabaseConfig::new(
        paths::database_path(data_dir),
    ))
    .and_then(|db| oath_store::repository::kernel::list_running(&db.reader()?));
    let running = match running {
        Ok(running) => running,
        Err(error) => return vec![format!("{label}not read ({error})")],
    };
    let mut lines = vec![format!("{label}{} live, {bounds}", running.len())];
    for kernel in running {
        lines.push(format!(
            "{indent}{} of {}, since {}",
            kernel.id,
            kernel.session_id,
            kernel.started_at.to_rfc3339()
        ));
    }
    lines
}
