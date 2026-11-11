//! The person's editor, run from the client: a prompt composed in it
//! (`:edit`, Ctrl-X Ctrl-E) and a changed file opened in it at its line
//! (`o`, `:open`).
//!
//! A prompt is composed in `$VISUAL`, else `$EDITOR`, else `vi`, on a file
//! `0600` in the runtime directory holding the buffer, made new so a name
//! planted there is never written through, and removed once read. A file
//! is opened with `[shell] open`, a program and its arguments with
//! `{path}` and `{line}` in them, run without a shell; with none, with
//! `$VISUAL`, else `$EDITOR`, else `vi`, given `+{line} {path}`, the form
//! vi, Vim, Neovim, nano and Emacs take. The path is the session's folder
//! joined with the path the tool call named, refused when it resolves,
//! links followed, anywhere outside the folder. Nothing here runs a
//! program: [`super`]'s loop does, having left the screen.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The longest prompt a composed file sends, in bytes.
///
/// **Provisional**: a prompt read from standard input is bounded at 1 MiB; a
/// composed one is the same prompt by another way in.
pub const COMPOSED_BYTES: u64 = 1024 * 1024;

/// The editor a prompt is composed in, from `$VISUAL` and `$EDITOR` as
/// the command line read them: the first that is set and not blank, else
/// `vi`, split at its spaces into a program and its arguments (an editor
/// named with its flags, `code --wait`, as a shell would split it).
#[must_use]
pub fn editor(visual: Option<&OsString>, editor: Option<&OsString>) -> Vec<OsString> {
    let named = [visual, editor]
        .into_iter()
        .flatten()
        .find(|named| named.to_str().is_none_or(|text| !text.trim().is_empty()));
    match named {
        Some(named) => match named.to_str() {
            Some(text) => text.split_whitespace().map(OsString::from).collect(),
            // A name that is not text is one program, unsplit.
            None => vec![named.clone()],
        },
        None => vec![OsString::from("vi")],
    }
}

/// The command a changed file at `path`, its `line`, is opened with:
/// `[shell] open` with its placeholders filled, else the editor of
/// [`editor`] with `+{line} {path}`.
///
/// # Errors
///
/// When `[shell] open` names no `{path}`, so the file would not be opened,
/// or the path is not text and must fill a placeholder.
pub fn open_command(
    open: Option<&[String]>,
    visual: Option<&OsString>,
    editor_named: Option<&OsString>,
    path: &Path,
    line: u32,
) -> Result<Vec<OsString>, String> {
    let Some(open) = open else {
        let mut command = editor(visual, editor_named);
        command.push(OsString::from(format!("+{line}")));
        command.push(path.as_os_str().to_owned());
        return Ok(command);
    };
    if !open.iter().any(|argument| argument.contains("{path}")) {
        return Err(
            "`[shell] open` names no `{path}`, so the file would not be opened: add it where \
             the editor takes the file"
                .to_owned(),
        );
    }
    let text = path
        .to_str()
        .ok_or_else(|| "the file's path is not text, and `[shell] open` writes it".to_owned())?;
    Ok(open
        .iter()
        .map(|argument| {
            OsString::from(
                argument
                    .replace("{path}", text)
                    .replace("{line}", &line.to_string()),
            )
        })
        .collect())
}

/// The file `path` names in the session's `folder`, links followed:
/// refused when it is not there or resolves anywhere outside the folder.
///
/// # Errors
///
/// What the person is told instead of the file opening.
pub fn resolve_in(folder: Option<&str>, path: &str) -> Result<PathBuf, String> {
    let shown = oath_core::text::reveal(path).into_owned();
    let Some(folder) = folder else {
        return Err(format!(
            "{shown} is not opened: this session works in no folder of this host"
        ));
    };
    let root = std::fs::canonicalize(folder).map_err(|error| {
        format!(
            "{shown} is not opened: the session's folder {} cannot be read: {error}",
            oath_core::text::reveal(folder)
        )
    })?;
    let resolved = std::fs::canonicalize(root.join(path))
        .map_err(|error| format!("{shown} is not opened: {error}"))?;
    if !resolved.starts_with(&root) {
        return Err(format!(
            "{shown} is not opened: it resolves outside the session's folder"
        ));
    }
    Ok(resolved)
}

/// A file of the person's own in `dir`, made new and `0600` in a
/// directory `0700`, holding `text`: what an editor composes a prompt in.
///
/// # Errors
///
/// When the directory cannot be made or the file written.
pub fn compose_file(dir: &Path, text: &str) -> std::io::Result<PathBuf> {
    static MADE: AtomicU64 = AtomicU64::new(0);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let path = dir.join(format!(
        "prompt-{}-{}.txt",
        std::process::id(),
        MADE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(text.as_bytes())?;
    Ok(path)
}

/// What a composed file came to: its prompt, or why nothing is sent. The
/// file is removed either way.
///
/// # Errors
///
/// Why nothing is sent: the file gone or not a file, too long, or not
/// text.
pub fn composed(path: &Path) -> Result<Option<String>, String> {
    let read = (|| {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other("it is not a file"));
        }
        let mut bytes = Vec::new();
        file.take(COMPOSED_BYTES + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    })();
    let _ = std::fs::remove_file(path);
    let bytes = read.map_err(|error| format!("nothing sent: the composed file: {error}"))?;
    if bytes.len() as u64 > COMPOSED_BYTES {
        return Err(format!(
            "nothing sent: the composed prompt is past {} bytes",
            COMPOSED_BYTES
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| "nothing sent: the composed prompt is not text".to_owned())?;
    let text = text.trim_end_matches(['\n', '\r']);
    Ok((!text.trim().is_empty()).then(|| text.to_owned()))
}
