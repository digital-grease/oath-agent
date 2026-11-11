//! The daemon's log: a file of its own, rotated, bounded in what it writes
//! per second, and never holding a credential.
//!
//! A daemon, however it was started, writes its log to
//! `$XDG_STATE_HOME/oath/log/daemon.log`, the directory `0700` and the file
//! `0600`, the person's alone, and never to its standard output, which an
//! editor's adapter sends nowhere ([`RotatingLog`]). The file is rotated
//! past [`DAEMON_LOG_BOUNDS`]' size, `daemon.log.1` the newest of the kept
//! ones; a loop of warnings writes at most its bound of lines a second, the
//! rest counted and the count written once the second is over, so a log
//! cannot fill the disk.
//!
//! Every line, the file's and a command's standard error's alike
//! ([`crate::init_tracing`]), passes through `oath_core::secret::redact` and, where
//! the host gives one, the scrubber of every credential value its resolver
//! has handed out ([`Scrub`]), as a process's output does.

use std::io::{Read as _, Seek as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How large, how many, and how fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogBounds {
    /// The file is rotated before a line would take it past this.
    pub file_bytes: u64,
    /// How many rotated files are kept beside it, `.1` the newest.
    pub files_kept: u32,
    /// The most lines written in one second; the rest are counted.
    pub lines_per_second: u32,
    /// The longest line written, past which it is cut.
    pub line_bytes: usize,
}

/// The daemon's bounds.
///
/// **Provisional**: 10 MiB a file and five kept, a busy week's warnings and
/// starts in 60 MiB at most; 1,000 lines a second, far past what a working
/// daemon logs and short of what a loop of warnings writes; and a line cut at
/// 16 KiB, since one event is a line a person reads and a longer one is a
/// payload, which belongs in an artifact.
pub const DAEMON_LOG_BOUNDS: LogBounds = LogBounds {
    file_bytes: 10 * 1024 * 1024,
    files_kept: 5,
    lines_per_second: 1_000,
    line_bytes: 16 * 1024,
};

/// What the daemon's file takes unless `OATH_LOG` or `--log` says
/// otherwise: `info` and above from this project's crates, every one of
/// whose targets begins `oath`, and `warn` from every dependency.
/// **Provisional**.
pub const DAEMON_FILTER: &str = "warn,oath=info";

/// The file's name in its directory.
pub const DAEMON_LOG: &str = "daemon.log";

/// What a line passes through after `oath_core::secret::redact`: the host's
/// scrubber of every credential value its resolver has handed out.
pub type Scrub = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// A monotonic clock, for the bound per second: the time since some fixed
/// point.
pub type Ticks = Arc<dyn Fn() -> Duration + Send + Sync>;

/// `bytes`, one event as the formatter wrote it, as it may be written: read
/// as UTF-8, its credentials redacted and scrubbed, cut at `line_bytes`,
/// ending in one newline.
#[must_use]
pub fn clean(bytes: &[u8], scrub: Option<&Scrub>, line_bytes: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let redacted = oath_core::secret::redact(&text);
    let mut line = match scrub {
        Some(scrub) => scrub(&redacted),
        None => redacted.into_owned(),
    };
    let body_end = line.trim_end_matches('\n').len();
    line.truncate(body_end);
    if line.len() > line_bytes {
        let mut cut = line_bytes;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
        line.push_str(" [cut]");
    }
    line.push('\n');
    line
}

/// The daemon's log file: rotated, bounded per second, redacted.
pub struct RotatingLog {
    path: PathBuf,
    bounds: LogBounds,
    scrub: Option<Scrub>,
    ticks: Ticks,
    state: Mutex<State>,
}

impl std::fmt::Debug for RotatingLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingLog")
            .field("path", &self.path)
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

struct State {
    file: Option<std::fs::File>,
    size: u64,
    second: Option<u64>,
    lines: u32,
    dropped: u64,
}

impl RotatingLog {
    /// The log at `path`, its directory made `0700` and the file `0600`
    /// where they are not there, appended to where it is.
    ///
    /// # Errors
    ///
    /// When the directory or the file cannot be made or opened, or either
    /// is a link or another user's, which is refused rather than written
    /// through.
    pub fn open(path: &Path, bounds: LogBounds, scrub: Option<Scrub>) -> std::io::Result<Self> {
        let file = open_private(path)?;
        let size = file.metadata()?.len();
        let start = std::time::Instant::now();
        Ok(Self {
            path: path.to_owned(),
            bounds,
            scrub,
            ticks: Arc::new(move || start.elapsed()),
            state: Mutex::new(State {
                file: Some(file),
                size,
                second: None,
                lines: 0,
                dropped: 0,
            }),
        })
    }

    /// The same, its bound per second kept by `ticks`: for a test.
    #[must_use]
    pub fn with_ticks(mut self, ticks: Ticks) -> Self {
        self.ticks = ticks;
        self
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write one event, as [`clean`] makes it, within the bounds.
    pub fn record(&self, bytes: &[u8]) {
        let line = clean(bytes, self.scrub.as_ref(), self.bounds.line_bytes);
        let second = (self.ticks)().as_secs();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.second != Some(second) {
            self.write_dropped(&mut state);
            state.second = Some(second);
            state.lines = 0;
        }
        if state.lines >= self.bounds.lines_per_second {
            state.dropped += 1;
            return;
        }
        state.lines += 1;
        self.write(&mut state, &line);
    }

    /// Write the count of lines dropped in the current second, if any: what
    /// a second's end does, and a daemon's end.
    pub fn flush_dropped(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.write_dropped(&mut state);
    }

    fn write_dropped(&self, state: &mut State) {
        if state.dropped == 0 {
            return;
        }
        let line = format!(
            "{}  WARN oath_telemetry::log: {} log lines were dropped, past the bound of {} \
             a second\n",
            oath_core::time::Clock::now(&oath_core::time::SystemClock).to_rfc3339(),
            state.dropped,
            self.bounds.lines_per_second
        );
        state.dropped = 0;
        self.write(state, &line);
    }

    fn write(&self, state: &mut State, line: &str) {
        let length = line.len() as u64;
        if state.size > 0 && state.size.saturating_add(length) > self.bounds.file_bytes {
            state.file = None;
            rotate(&self.path, self.bounds.files_kept);
            match open_private(&self.path) {
                Ok(file) => {
                    state.file = Some(file);
                    state.size = 0;
                }
                Err(error) => {
                    // Nowhere else to say it: a log that cannot be written
                    // is said once on standard error, never on standard
                    // output.
                    let _ = writeln!(
                        std::io::stderr(),
                        "oath: the log {} could not be opened again: {error}",
                        self.path.display()
                    );
                    return;
                }
            }
        }
        if let Some(file) = state.file.as_mut()
            && file.write_all(line.as_bytes()).is_ok()
        {
            state.size = state.size.saturating_add(length);
        }
    }
}

/// `path`'s rotated name `n`: `daemon.log.n`.
#[must_use]
pub fn rotated(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// Each kept file moved one older, the oldest past `kept` removed, and the
/// file itself made `.1`.
fn rotate(path: &Path, kept: u32) {
    if kept == 0 {
        let _ = std::fs::remove_file(path);
        return;
    }
    let _ = std::fs::remove_file(rotated(path, kept));
    for n in (1..kept).rev() {
        let _ = std::fs::rename(rotated(path, n), rotated(path, n + 1));
    }
    let _ = std::fs::rename(path, rotated(path, 1));
}

/// `path`'s directory, made `0700` where it is not there and tightened to
/// it where it is the person's, and the file itself, opened to append,
/// made `0600`: either refused when it is a link or another user's.
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    let refused = |what: &Path, why: &str| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} {why}", what.display()),
        )
    };
    let user = rustix::process::geteuid().as_raw();
    let dir = path
        .parent()
        .ok_or_else(|| refused(path, "has no directory"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let found = std::fs::symlink_metadata(dir)?;
    if !found.is_dir() {
        return Err(refused(dir, "is a link or not a directory, never followed"));
    }
    if found.uid() != user {
        return Err(refused(dir, "is another user's"));
    }
    if found.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(refused(path, "is not a regular file"));
    }
    if opened.uid() != user {
        return Err(refused(path, "is another user's"));
    }
    if opened.mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// A [`tracing_subscriber::fmt::MakeWriter`] writing each event to a
/// [`RotatingLog`].
#[derive(Debug, Clone)]
pub struct LogWriter(pub Arc<RotatingLog>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = Event<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        Event {
            to: To::File(&self.0),
            bytes: Vec::new(),
        }
    }
}

/// A [`tracing_subscriber::fmt::MakeWriter`] writing each event to standard
/// error, redacted and scrubbed as the file's are.
#[derive(Clone)]
pub struct StderrWriter(pub Option<Scrub>);

impl std::fmt::Debug for StderrWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StderrWriter").finish_non_exhaustive()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for StderrWriter {
    type Writer = Event<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        Event {
            to: To::Stderr(self.0.as_ref()),
            bytes: Vec::new(),
        }
    }
}

enum To<'a> {
    File(&'a RotatingLog),
    Stderr(Option<&'a Scrub>),
}

/// One event, as the formatter writes it, kept whole until it is done and
/// then written as one line.
pub struct Event<'a> {
    to: To<'a>,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Event")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl std::io::Write for Event<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Event<'_> {
    fn drop(&mut self) {
        if self.bytes.is_empty() {
            return;
        }
        match self.to {
            To::File(log) => log.record(&self.bytes),
            To::Stderr(scrub) => {
                let line = clean(&self.bytes, scrub, DAEMON_LOG_BOUNDS.line_bytes);
                let _ = std::io::stderr().write_all(line.as_bytes());
            }
        }
    }
}

/// The last `lines` lines of the log at `path`, its rotated files read
/// where it holds fewer, oldest first.
///
/// # Errors
///
/// When the log cannot be read; one that is not there is no lines.
pub fn tail(path: &Path, lines: usize) -> std::io::Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut n = 0;
    loop {
        let file = if n == 0 {
            path.to_owned()
        } else {
            rotated(path, n)
        };
        let text = match read_private(&file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        };
        let mut these: Vec<String> = text.lines().map(str::to_owned).collect();
        let wanted = lines.saturating_sub(out.len());
        let from = these.len().saturating_sub(wanted);
        these.drain(..from);
        these.append(&mut out);
        out = these;
        if out.len() >= lines || n >= DAEMON_LOG_BOUNDS.files_kept {
            break;
        }
        n += 1;
    }
    Ok(out)
}

fn read_private(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The log at `path` read as it grows, across its rotations: what `oath
/// daemon log --follow` prints.
#[derive(Debug)]
pub struct Follow {
    path: PathBuf,
    file: Option<std::fs::File>,
    position: u64,
}

impl Follow {
    /// Follow `path` from its end as it is now.
    #[must_use]
    pub fn from_end(path: &Path) -> Self {
        let file = std::fs::File::open(path).ok();
        let position = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map_or(0, |m| m.len());
        Self {
            path: path.to_owned(),
            file,
            position,
        }
    }

    /// Follow `path` from `position`.
    #[must_use]
    pub fn from(path: &Path, position: u64) -> Self {
        Self {
            path: path.to_owned(),
            file: std::fs::File::open(path).ok(),
            position,
        }
    }

    /// What was written since the last call: the rest of a file rotated
    /// away, then the new file's from its start.
    ///
    /// # Errors
    ///
    /// When the file cannot be read.
    pub fn read_more(&mut self) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(file) = self.file.as_mut() {
            file.seek(std::io::SeekFrom::Start(self.position))?;
            let read = file.read_to_end(&mut out)?;
            self.position += read as u64;
        }
        let current = std::fs::metadata(&self.path).ok();
        let held = self.file.as_ref().and_then(|f| f.metadata().ok());
        let replaced = match (&current, &held) {
            (Some(now), Some(held)) => now.ino() != held.ino() || now.dev() != held.dev(),
            (Some(_), None) => true,
            _ => false,
        };
        if replaced {
            self.file = std::fs::File::open(&self.path).ok();
            self.position = 0;
            if let Some(file) = self.file.as_mut() {
                let read = file.read_to_end(&mut out)?;
                self.position = read as u64;
            }
        }
        Ok(out)
    }
}

/// The length of the log at `path` now, 0 where there is none: where a
/// start's own lines begin.
#[must_use]
pub fn length(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn ticks() -> (Arc<AtomicU64>, Ticks) {
        let now = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&now);
        (
            now,
            Arc::new(move || Duration::from_millis(read.load(Ordering::SeqCst))),
        )
    }

    fn total(path: &Path, kept: u32) -> (u64, usize) {
        let mut bytes = 0;
        let mut files = 0;
        for n in 0..=kept + 1 {
            let file = if n == 0 {
                path.to_owned()
            } else {
                rotated(path, n)
            };
            if let Ok(meta) = std::fs::metadata(&file) {
                bytes += meta.len();
                files += 1;
            }
        }
        (bytes, files)
    }

    // A busy soak, a loop of warnings far past the bound, is kept under the
    // file's size, the files kept and the lines a second; what is dropped is
    // counted, once, when its second is over.
    #[test]
    fn a_busy_soak_is_kept_under_its_bounds_and_counts_what_it_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log").join(DAEMON_LOG);
        let bounds = LogBounds {
            file_bytes: 4 * 1024,
            files_kept: 2,
            lines_per_second: 50,
            line_bytes: 200,
        };
        let (now, clock) = ticks();
        let log = RotatingLog::open(&path, bounds, None)
            .unwrap()
            .with_ticks(clock);
        let line = format!("WARN oath_runtime: a loop {}\n", "x".repeat(60));
        for second in 0..20u64 {
            now.store(second * 1000, Ordering::SeqCst);
            for _ in 0..500 {
                log.record(line.as_bytes());
            }
        }
        log.flush_dropped();
        let (bytes, files) = total(&path, bounds.files_kept);
        assert!(files <= 3, "the file and two kept: {files}");
        assert!(
            bytes <= bounds.file_bytes * 3,
            "{bytes} past three files of {}",
            bounds.file_bytes
        );
        assert!(!rotated(&path, 3).exists(), "no more than two kept");
        let current = std::fs::read_to_string(&path).unwrap();
        assert!(current.len() as u64 <= bounds.file_bytes);
        assert!(
            current.contains("450 log lines were dropped, past the bound of 50 a second"),
            "{current}"
        );
        // Within any one second, no more than its bound were written.
        let written = tail(&path, 10_000)
            .unwrap()
            .into_iter()
            .filter(|l| l.contains("a loop"))
            .count();
        assert!(written <= 50 * 20, "{written}");
    }

    // The directory is `0700` and the file `0600`, the person's alone; a link
    // where the file belongs is refused, never written through; a long line is
    // cut.
    #[test]
    fn the_log_is_the_persons_alone_and_a_link_is_never_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("log").join(DAEMON_LOG);
        let log = RotatingLog::open(&path, DAEMON_LOG_BOUNDS, None).unwrap();
        log.record(format!("{}\n", "y".repeat(40_000)).as_bytes());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(mode(&path), 0o600);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.len() <= DAEMON_LOG_BOUNDS.line_bytes + 8, "cut");
        assert!(written.ends_with(" [cut]\n"));

        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        let linked = dir.path().join("linked").join(DAEMON_LOG);
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &linked).unwrap();
        assert!(RotatingLog::open(&linked, DAEMON_LOG_BOUNDS, None).is_err());
        let loose = dir.path().join("loose");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        RotatingLog::open(&loose.join(DAEMON_LOG), DAEMON_LOG_BOUNDS, None).unwrap();
        assert_eq!(mode(&loose), 0o700, "tightened");
        // A log left open to others is the person's alone again.
        let left = dir.path().join("left").join(DAEMON_LOG);
        std::fs::create_dir_all(left.parent().unwrap()).unwrap();
        std::fs::write(&left, "").unwrap();
        std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o644)).unwrap();
        RotatingLog::open(&left, DAEMON_LOG_BOUNDS, None).unwrap();
        assert_eq!(mode(&left), 0o600, "tightened");
        let dir_link = dir.path().join("dirlink");
        std::os::unix::fs::symlink(&loose, &dir_link).unwrap();
        assert!(RotatingLog::open(&dir_link.join(DAEMON_LOG), DAEMON_LOG_BOUNDS, None).is_err());
    }

    // No line holds a credential, by the secret gate's patterns and by the
    // host's scrubber of what its resolver handed out.
    #[test]
    fn a_line_never_holds_a_credential() {
        let scrub: Scrub =
            Arc::new(|text: &str| text.replace("hunter2-value", "[secret redacted]"));
        let line = clean(
            b"WARN oath_inference: the call failed: key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789 and hunter2-value\n",
            Some(&scrub),
            1024,
        );
        assert!(!line.contains("sk-ant-api03"), "{line}");
        assert!(!line.contains("hunter2-value"), "{line}");
        assert!(line.ends_with('\n') && !line.ends_with("\n\n"));
    }

    /// Set for this binary run again as a command, by the test below.
    const STDERR_HELPER: &str = "OATH_TELEMETRY_TEST_STDERR_HELPER";

    /// What the command logs: a key the secret gate knows, a value only the
    /// host's scrubber knows, and a field far past the line's bound.
    const LOGGED_KEY: &str = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789";

    // This binary run again as a command, by the test below: its tracing
    // installed as `oath`'s is, standard error its only writer, and two
    // warnings written through it.
    #[test]
    #[ignore = "run by a_commands_standard_error_is_redacted_scrubbed_and_cut"]
    fn a_commands_standard_error_helper() {
        if std::env::var_os(STDERR_HELPER).is_none() {
            return;
        }
        let scrub: Scrub =
            Arc::new(|text: &str| text.replace("hunter2-value", "[secret redacted]"));
        crate::init_tracing_scrubbed("warn", Some(scrub));
        tracing::warn!("the call failed: key {LOGGED_KEY} and hunter2-value");
        tracing::warn!(long = %"z".repeat(40_000), "a long line");
    }

    // A command's log on standard error passes through the secret gate and the
    // host's scrubber as the daemon's file does, and a line past the bound is
    // cut. The command is this binary run again, so what it wrote to its
    // standard error is read whole.
    #[test]
    fn a_commands_standard_error_is_redacted_scrubbed_and_cut() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "log::tests::a_commands_standard_error_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(STDERR_HELPER, "1")
            .env_remove(crate::subscriber::FILTER_ENV)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{:?}\n{stderr}", output.status);
        assert!(
            stderr.contains("the call failed"),
            "the helper ran: {stderr}"
        );
        assert!(!stderr.contains(LOGGED_KEY), "{stderr}");
        assert!(!stderr.contains("sk-ant-api03"), "{stderr}");
        assert!(stderr.contains("[secret redacted"), "{stderr}");
        assert!(!stderr.contains("hunter2-value"), "{stderr}");
        let long = stderr
            .lines()
            .find(|l| l.contains("a long line"))
            .unwrap_or_else(|| panic!("no long line: {stderr}"));
        assert!(long.ends_with(" [cut]"), "{}", &long[long.len() - 40..]);
        assert!(
            long.len() <= DAEMON_LOG_BOUNDS.line_bytes + " [cut]".len(),
            "{} bytes",
            long.len()
        );
    }

    // `oath daemon log` reads the newest lines across the rotated files, and
    // following it reads on across a rotation.
    #[test]
    fn the_tail_and_a_follow_read_across_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DAEMON_LOG);
        let bounds = LogBounds {
            file_bytes: 64,
            files_kept: 3,
            lines_per_second: 1_000,
            line_bytes: 100,
        };
        let log = RotatingLog::open(&path, bounds, None).unwrap();
        let mut follow = Follow::from_end(&path);
        for n in 0..10 {
            log.record(format!("line {n:02} of the log\n").as_bytes());
        }
        let lines = tail(&path, 4).unwrap();
        assert_eq!(
            lines,
            [
                "line 06 of the log",
                "line 07 of the log",
                "line 08 of the log",
                "line 09 of the log"
            ]
        );
        let mut followed = String::new();
        for _ in 0..12 {
            followed.push_str(&String::from_utf8(follow.read_more().unwrap()).unwrap());
        }
        assert!(followed.ends_with("line 09 of the log\n"), "{followed}");
        assert!(tail(&dir.path().join("none"), 5).unwrap().is_empty());
    }
}
