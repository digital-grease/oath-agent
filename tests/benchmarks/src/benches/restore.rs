//! Tenth: a restore point's scans of a folder, each with its record, as a person's
//! host takes and closes a root turn's span.
//!
//! The scans are the host's own: a runtime keeping restore points takes
//! and closes each span through `oath_runtime`'s own code
//! (`InProcessSessionRuntime::measured_span`), its folder's locks, its walk,
//! its content stored, and its one last commit with
//! `workspace.restore_point.taken` or `closed`, so what is timed is what a
//! turn's runner waits for. The dimensions:
//!
//! - **a folder's first scan, with its record**: every kept file read and
//!   stored, the large ignored directory measured;
//! - **a span's two scans, with their records**: the scan that takes its
//!   restore point and the scan that closes it, timed together, after the
//!   fixture's changed files were rewritten between them; which holds them under one
//!   second together on the benchmark's machine and counts the files they read,
//!   exactly the changed ones;
//! - **a span's opening scan** and **its closing scan**, each alone, the
//!   close with its change list and who could have made each change;
//! - **the expiry pass after a close**, one and bounded, which a turn's
//!   end waits for once its span is closed.
//!
//! The fixture: a folder that is a repository with one commit, at the full
//! size 50,000 kept files of 200 bytes in 1,000 directories, Git tracking
//! every one, and at the smoke size 500 in 50; beside them a large ignored
//! directory, `target/`, of 5,000 files at the full size and 2,500 at the
//! smoke size, past the 2,000 entries an ignored directory is kept within,
//! and a `.gitignore` naming it; and, between a span's two scans, 200 files
//! rewritten with new content of the same size at the full size, 20 at the
//! smoke size. The scans run with the host's own bounds (`ScanBounds::HOST`)
//! and secret paths' built-in rules.
//!
//! **Each span waits one tick before its close.** A file is judged
//! unchanged by its identity and times only where it changed more than the
//! scan tick, one second, before the scan that last recorded it began; a file
//! rewritten less than a tick before a close would be read again by the next span's
//! opening too. So each span's rewrites are made a tick and a little more before its
//! closing scan begins, outside the time measured, and the fixture is left as long
//! before its first scan.
//!
//! **What is counted.** Each scan says how many files it read; a span's
//! opening must read none and its close exactly the files rewritten, or
//! the benchmark fails rather than report a time for other work. Built
//! with the crate's `fault-injection` feature, each read is also counted
//! at the failpoint `restore_point.file_read`, own count, and each measure of an
//! ignored directory at `isolation.listed`'s subject `restore-measure`, which only
//! the first scan may reach (`tests/restore_point.rs`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::eval::BenchmarkSize;
use oath_core::ids::{SessionId, TurnId};
use oath_core::time::{Clock, SystemClock};
use oath_runtime::restore_points::{MeasuredSpan, UndoSettings};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime as _,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter};

use super::world::answers;
use super::{Measured, runtime, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture's version.
const FIXTURE: u32 = 1;

/// What each kept file holds, before and after a rewrite: 200 bytes.
const FILE_BYTES: usize = 200;

/// A tick of the scan and a little more (module documentation).
const TICK_AND_MORE: Duration = Duration::from_millis(1_100);

/// The fixture's shape at a size: kept directories, kept files in each,
/// entries of the large ignored directory, and files rewritten in a span.
const fn shape(size: BenchmarkSize) -> (usize, usize, usize, usize) {
    sized(size, (50, 10, 2_500, 20), (1_000, 50, 5_000, 200))
}

/// What one span measured: its two scans' times, and what each read.
#[derive(Debug, Clone, Copy)]
pub struct SpanMeasure {
    /// The opening scan, with its record.
    pub opening: Duration,
    /// The closing scan, with its record and change list.
    pub closing: Duration,
    /// The expiry pass that follows the close.
    pub expiry: Duration,
    /// Files the opening scan read.
    pub opening_read: u64,
    /// Files the closing scan read.
    pub closing_read: u64,
}

pub(super) fn run(size: BenchmarkSize, dir: &Path) -> BenchResult<Measured> {
    let spans: usize = sized(size, 3, 10);
    let (_, _, _, changed) = shape(size);
    let mut lab = Lab::new(dir, size)?;
    let (first, first_read) = lab.first_scan()?;
    let kept = lab.kept.len() as u64;
    // Every kept file and `.gitignore`, and nothing of what Git ignores.
    if first_read != kept + 1 {
        return Err(BenchError(format!(
            "the first scan read {first_read} files of {} kept",
            kept + 1
        )));
    }
    let mut measured = Vec::with_capacity(spans);
    for round in 0..spans {
        let span = lab.span(round)?;
        if span.opening_read != 0 || span.closing_read != changed as u64 {
            return Err(BenchError(format!(
                "a span's scans read {} and {} files, not none and the {changed} rewritten",
                span.opening_read, span.closing_read
            )));
        }
        measured.push(span);
    }
    Ok(Measured::of(
        FIXTURE,
        vec![
            Dimension::of_durations("a folder's first scan, with its record", &[first]),
            Dimension::of_durations(
                &format!("a span's two scans, with their records, {changed} files rewritten"),
                &measured
                    .iter()
                    .map(|span| span.opening + span.closing)
                    .collect::<Vec<_>>(),
            ),
            Dimension::of_durations(
                "a span's opening scan, with its record",
                &measured.iter().map(|span| span.opening).collect::<Vec<_>>(),
            ),
            Dimension::of_durations(
                "a span's closing scan, with its record and change list",
                &measured.iter().map(|span| span.closing).collect::<Vec<_>>(),
            ),
            Dimension::of_durations(
                "the expiry pass after a close",
                &measured.iter().map(|span| span.expiry).collect::<Vec<_>>(),
            ),
        ],
    ))
}

/// A host keeping restore points over the fixture's folder, a session in
/// it and one turn of the session's, whose spans are measured.
pub struct Lab {
    /// The folder, canonical.
    pub folder: PathBuf,
    runtime: InProcessSessionRuntime,
    session_id: SessionId,
    turn_id: TurnId,
    /// Every kept file, by its path in the folder.
    pub kept: Vec<PathBuf>,
    changed: usize,
    _rt: tokio::runtime::Runtime,
}

impl std::fmt::Debug for Lab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lab")
            .field("folder", &self.folder)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl Lab {
    /// The fixture at `size` in `dir`, and a host over it.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the fixture cannot be made, Git is not
    /// there to make its repository, or the host cannot start.
    pub fn new(dir: &Path, size: BenchmarkSize) -> BenchResult<Self> {
        let (directories, files, ignored, changed) = shape(size);
        let folder = dir.join("folder");
        let kept = populate(&folder, directories, files, ignored)?;
        let folder = std::fs::canonicalize(&folder)
            .map_err(|e| BenchError::from_cause("the fixture's folder", e))?;
        commit(&folder)?;
        let fail =
            |what: &'static str| move |e: oath_store::StoreError| BenchError::from_cause(what, e);
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.join("state.db"))).map_err(fail("a store"))?,
        );
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(dir.join("artifacts"), Arc::clone(&db), Arc::clone(&clock))
                .map_err(fail("an artifact store"))?,
        );
        // The host's own `[undo]`, its turns taking none of their own: the
        // spans measured are the benchmark's.
        let settings = UndoSettings {
            enabled: false,
            ..UndoSettings::host()
        };
        let rt = runtime()?;
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            writer,
            artifacts,
            clock,
            RuntimeConfig::new(&folder, ModelSource::Scripted { script: answers(1) })
                .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
                .with_state_dir(dir.join("state"))
                .with_undo(settings),
        )
        .map_err(|e| BenchError::from_cause("a runtime", e))?;
        let session_id = rt
            .block_on(runtime.create_session("benchmark"))
            .map_err(|e| BenchError::from_cause("a session", e))?;
        rt.block_on(runtime.prompt(session_id, "a turn", Cancellation::new()))
            .map_err(|e| BenchError::from_cause("a turn", e))?;
        let reader = db.reader().map_err(fail("a reader"))?;
        let turn_id = oath_store::repository::session::list_turns(&reader, session_id)
            .map_err(fail("the session's turns"))?
            .first()
            .map(|turn| turn.id)
            .ok_or_else(|| BenchError("the turn was not recorded".to_owned()))?;
        Ok(Self {
            folder,
            runtime,
            session_id,
            turn_id,
            kept,
            changed,
            _rt: rt,
        })
    }

    /// The folder's first scan, with its record, the fixture left a tick
    /// before it: how long, and how many files it read. Its span is closed
    /// a tick after, outside the time measured, so the first measured
    /// span's opening reads none.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where the host could not record it.
    pub fn first_scan(&mut self) -> BenchResult<(Duration, u64)> {
        std::thread::sleep(TICK_AND_MORE);
        let started = Instant::now();
        let span = self.open()?;
        let first = started.elapsed();
        std::thread::sleep(TICK_AND_MORE);
        span.close()
            .ok_or_else(|| BenchError("the first span was not closed".to_owned()))?;
        Ok((first, span.read()))
    }

    /// One measured span, the `round`th: its opening scan, the fixture's
    /// files rewritten, a tick, its closing scan, then the expiry pass.
    ///
    /// # Errors
    ///
    /// Returns [`BenchError`] where a scan could not be recorded or a file
    /// rewritten.
    pub fn span(&mut self, round: usize) -> BenchResult<SpanMeasure> {
        let started = Instant::now();
        let span = self.open()?;
        let opening = started.elapsed();
        self.rewrite(round)?;
        std::thread::sleep(TICK_AND_MORE);
        let started = Instant::now();
        let closing_read = span
            .close()
            .ok_or_else(|| BenchError("a span was not closed".to_owned()))?;
        let closing = started.elapsed();
        let started = Instant::now();
        span.expire();
        let expiry = started.elapsed();
        Ok(SpanMeasure {
            opening,
            closing,
            expiry,
            opening_read: span.read(),
            closing_read,
        })
    }

    fn open(&self) -> BenchResult<MeasuredSpan> {
        let span = self
            .runtime
            .measured_span(self.session_id, self.turn_id)
            .map_err(|e| BenchError::from_cause("a restore point", e))?;
        if !span.recorded() {
            return Err(BenchError(
                "a restore point was recorded with nothing".to_owned(),
            ));
        }
        Ok(span)
    }

    /// Rewrite the fixture's changed files for `round`, each with new
    /// content of the same size, spread over the folder.
    fn rewrite(&self, round: usize) -> BenchResult<()> {
        let step = (self.kept.len() / self.changed).max(1);
        for (n, path) in self
            .kept
            .iter()
            .step_by(step)
            .take(self.changed)
            .enumerate()
        {
            std::fs::write(self.folder.join(path), content(round + 1, n))
                .map_err(|e| BenchError::from_cause("a rewritten file", e))?;
        }
        Ok(())
    }
}

/// A kept file's 200 bytes: its generation and its number, then filler.
fn content(generation: usize, n: usize) -> Vec<u8> {
    let mut bytes = format!("// generation {generation}, file {n}\n").into_bytes();
    bytes.resize(FILE_BYTES - 1, b'x');
    bytes.push(b'\n');
    bytes
}

/// Make the fixture's folder at `root`: `directories` kept directories of
/// `files` files each, a `target/` of `ignored` files and a `.gitignore`
/// naming it. Returns every kept file's path in the folder.
fn populate(
    root: &Path,
    directories: usize,
    files: usize,
    ignored: usize,
) -> BenchResult<Vec<PathBuf>> {
    let fail = |e: std::io::Error| BenchError::from_cause("the fixture's folder", e);
    let mut kept = Vec::with_capacity(directories * files);
    for d in 0..directories {
        let dir = PathBuf::from(format!("crate{:02}/src/module{d:04}", d % 20));
        std::fs::create_dir_all(root.join(&dir)).map_err(fail)?;
        for f in 0..files {
            let path = dir.join(format!("file{f:03}.rs"));
            std::fs::write(root.join(&path), content(0, d * files + f)).map_err(fail)?;
            kept.push(path);
        }
    }
    let target = root.join("target/debug/deps");
    std::fs::create_dir_all(&target).map_err(fail)?;
    for n in 0..ignored {
        std::fs::write(target.join(format!("unit{n:05}.o")), [b'o'; 64]).map_err(fail)?;
    }
    std::fs::write(root.join(".gitignore"), "/target/\n").map_err(fail)?;
    Ok(kept)
}

/// Make `folder` a repository with one commit of everything it keeps.
fn commit(folder: &Path) -> BenchResult<()> {
    for args in [
        &["init", "-q"][..],
        &["add", "-A"],
        &[
            "-c",
            "user.name=benchmark",
            "-c",
            "user.email=benchmark@example.invalid",
            "commit",
            "-q",
            "-m",
            "the fixture",
        ],
    ] {
        let output = Command::new("git")
            .args(args)
            .current_dir(folder)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .map_err(|e| BenchError::from_cause("git, to make the fixture's repository", e))?;
        if !output.status.success() {
            return Err(BenchError(format!(
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
    }
    Ok(())
}
