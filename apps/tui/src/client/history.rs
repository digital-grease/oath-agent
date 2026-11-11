//! The prompts the client has sent, kept across clients.
//!
//! Every prompt and command the person sends is kept in
//! `$XDG_STATE_HOME/oath/shell_history` ([`FILE_NAME`]), the latest
//! `[shell] history` of them, 1,000 unless it says otherwise, and none at
//! all with `history = 0`. The file is the person's alone: `0600` in a
//! directory `0700`, both theirs, never reached through a link; a file or a
//! directory another user could read or write is not read and not written,
//! the client keeping this run's prompts in memory alone and saying why.
//! It is one prompt a line, each written as a JSON string, so a prompt of
//! several lines is one entry. The client reads no other file but the
//! ones `:edit` makes.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

/// The history file's name, in the state directory (`$XDG_STATE_HOME/oath`).
pub const FILE_NAME: &str = "shell_history";

/// The longest prompt the history keeps, in bytes; a longer one is sent
/// and not kept.
///
/// **Provisional**: a prompt the history recalls is one a person types or
/// pastes again; past 64 KiB it is a document, which `:edit` composes, and
/// a bound keeps the file a size a client reads at every start.
pub const ENTRY_BYTES: usize = 64 * 1024;

/// How much of the file's end a client reads, in bytes.
///
/// **Provisional**: the latest 1,000 prompts of ordinary length are well
/// under a megabyte; sixteen hold the bound of [`ENTRY_BYTES`] many times
/// over, and a file grown past it by clients running at once is read from
/// its latest lines.
pub const READ_BYTES: u64 = 16 * 1024 * 1024;

/// Why the history cannot be kept in its file.
#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    /// Reading, writing or making it failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The file or its directory is not the person's alone.
    #[error("{0} is not yours alone (it must be yours, its mode 0600 in a directory 0700)")]
    Exposed(String),
}

/// The directory a history file is in, made `0700` when it is not there,
/// and refused when it is not the person's alone.
fn secured_dir(path: &Path) -> Result<(), HistoryError> {
    let dir = path
        .parent()
        .ok_or_else(|| HistoryError::Exposed(path.display().to_string()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let held = std::fs::symlink_metadata(dir)?;
    if !held.is_dir()
        || held.uid() != rustix::process::geteuid().as_raw()
        || held.mode() & 0o077 != 0
    {
        return Err(HistoryError::Exposed(dir.display().to_string()));
    }
    Ok(())
}

/// `path` opened as `options` say, never through a link, and refused
/// unless it is a file of the person's own that no one else can read.
fn open(path: &Path, options: &mut OpenOptions) -> Result<File, HistoryError> {
    secured_dir(path)?;
    let file = options
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)?;
    let held = file.metadata()?;
    if !held.is_file()
        || held.uid() != rustix::process::geteuid().as_raw()
        || held.mode() & 0o077 != 0
    {
        return Err(HistoryError::Exposed(path.display().to_string()));
    }
    Ok(file)
}

/// The latest `limit` prompts in the history file at `path`, oldest first;
/// none when it is not there. A file holding more than `limit` is written
/// again with the latest alone, so it does not grow without end.
///
/// # Errors
///
/// When it cannot be read, or is not the person's alone.
pub fn load(path: &Path, limit: usize) -> Result<Vec<String>, HistoryError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut file = match open(path, OpenOptions::new().read(true)) {
        Ok(file) => file,
        Err(HistoryError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let size = file.metadata()?.len();
    let skipped = size.saturating_sub(READ_BYTES);
    file.seek(SeekFrom::Start(skipped))?;
    let mut bytes = Vec::new();
    file.take(READ_BYTES).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    // A read begun inside the file starts inside a line.
    if skipped > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let mut entries: Vec<String> = lines
        .iter()
        .filter_map(|line| serde_json::from_str::<String>(line).ok())
        .collect();
    let read = entries.len();
    if read > limit {
        entries.drain(..read - limit);
    }
    if read > limit || skipped > 0 {
        rewrite(path, &entries)?;
    }
    Ok(entries)
}

/// The history file written whole with `entries`, by a file beside it
/// renamed over it, so a failure leaves the old one.
fn rewrite(path: &Path, entries: &[String]) -> Result<(), HistoryError> {
    let beside = path.with_file_name(format!("{FILE_NAME}.{}.new", std::process::id()));
    let _ = std::fs::remove_file(&beside);
    let mut file = open(&beside, OpenOptions::new().write(true).create_new(true))?;
    let mut text = String::new();
    for entry in entries {
        text.push_str(&serde_json::to_string(entry).map_err(std::io::Error::other)?);
        text.push('\n');
    }
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&beside, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    Ok(written?)
}

/// `entry` added at the history file's end, in one write, so two clients
/// appending at once each keep their line whole; one longer than
/// [`ENTRY_BYTES`] is not kept.
///
/// # Errors
///
/// When it cannot be written, or is not the person's alone.
pub fn append(path: &Path, entry: &str) -> Result<(), HistoryError> {
    if entry.len() > ENTRY_BYTES {
        return Ok(());
    }
    let mut file = open(path, OpenOptions::new().append(true).create(true))?;
    let mut line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
    line.push('\n');
    file.write_all(line.as_bytes())?;
    Ok(())
}

/// The history file emptied (`:history clear`).
///
/// # Errors
///
/// When it cannot be written, or is not the person's alone.
pub fn clear(path: &Path) -> Result<(), HistoryError> {
    match open(path, OpenOptions::new().write(true).truncate(true)) {
        Ok(_) => Ok(()),
        Err(HistoryError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
