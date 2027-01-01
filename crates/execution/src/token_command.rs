//! A person's program that prints a token, run by the host, and the file a
//! platform keeps one in ([`read_file`]).
//!
//! A deployment with no key may name a program that prints the identity token
//! to exchange, or the access itself
//! ([`oath_core::inference::TokenCommand`]). It is the one program whose output
//! the host takes as a credential, and what makes that acceptable is this:
//!
//! - **The person or the system named it**, in their `credentials.toml`; a
//!   project's file is never read for one, and nothing an agent holds or calls
//!   reaches it.
//! - **It is run as written**, an argument list and no shell, its program a
//!   bare name found in the system's directories or an absolute path, from `/`,
//!   its standard input empty.
//! - **It is told little**: the host's fixed environment
//!   ([`crate::host_environment`]) and the variables its binding names, so an
//!   unrelated secret of the host's does not reach it.
//! - **It is bounded**: ended with its process group past [`COMMAND_WAIT`], or
//!   past [`MAX_PRINTED_BYTES`] of output.
//! - **What it prints is a secret** from the moment it is read: in no error, no
//!   record and no log line. What it says on standard error is told to the
//!   person when it fails, one line of it, bounded and through the secret gate.
//!
//! It runs outside every sandbox, as the person's notifier does, since it is
//! the person's own; the notifier is told no credential's variable and its
//! output is discarded, so neither stands for the other.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};

use oath_core::inference::TokenCommand;

use crate::credential::Secret;
use crate::host_environment::{self, HOST_PATH};

/// How long a token command may run before it is ended.
///
/// **Provisional**: a cloud's command line starts in about a second and makes a
/// call or two; thirty seconds covers a slow network, and is what the exchange
/// after it is given.
pub const COMMAND_WAIT: Duration = Duration::from_secs(30);

/// The most of a token command's standard output read: the largest identity
/// token that can be exchanged, and room for the line's end.
pub const MAX_PRINTED_BYTES: usize = 16 * 1024 + 2;

/// The most of its standard error kept, for the one line told.
const MAX_COMPLAINT_BYTES: usize = 8 * 1024;

/// The most of that line told, and the longest word of it: a longer one is a
/// token or a document, not something to read.
const MAX_COMPLAINT_CHARS: usize = 300;
const MAX_WORD_CHARS: usize = 100;

/// Why a token command gave no token. Never carries what it printed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// It could not be run, failed, or printed no token: a person puts it
    /// right.
    #[error("{0}")]
    Failed(String),
    /// It ran past its bound: it may be tried again.
    #[error("{0}")]
    OutOfTime(String),
}

/// Where `program` is: itself, when it is a path, or the first of the
/// system's directories that holds it.
///
/// # Errors
///
/// Returns why it is nowhere the host looks.
pub fn find(program: &str) -> Result<PathBuf, CommandError> {
    let executable = |path: &Path| {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.starts_with('/') {
        let path = PathBuf::from(program);
        if executable(&path) {
            return Ok(path);
        }
        return Err(CommandError::Failed(format!(
            "`{program}` is not an executable file"
        )));
    }
    HOST_PATH
        .split(':')
        .map(|dir| Path::new(dir).join(program))
        .find(|path| executable(path))
        .ok_or_else(|| {
            CommandError::Failed(format!(
                "`{program}` is not in {HOST_PATH}, where the host looks whatever your shell's \
                 PATH says: name it by its full path"
            ))
        })
}

/// Whether `command`'s program is there to run, without running it.
///
/// # Errors
///
/// Returns why it is not.
pub fn check(command: &TokenCommand) -> Result<PathBuf, CommandError> {
    let program = command
        .command
        .first()
        .ok_or_else(|| CommandError::Failed("the binding names no program".to_owned()))?;
    find(program)
}

/// The variables `command` is given of `current`, the host's own.
#[must_use]
pub fn environment(
    command: &TokenCommand,
    current: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    host_environment::kept(current, |name| {
        command.environment_kept.iter().any(|kept| kept == name)
    })
}

/// Run `command` with `environment`, ended past `wait`, and take what it
/// prints as one token: one line of visible characters, the space around it
/// dropped.
///
/// # Errors
///
/// Returns [`CommandError`], which names the program and nothing it printed on
/// its standard output.
pub async fn run(
    command: &TokenCommand,
    environment: Vec<(OsString, OsString)>,
    wait: Duration,
) -> Result<Secret, CommandError> {
    let printed = run_text(command, environment, wait).await?;
    token(printed.expose_to_send().as_bytes())
        .map_err(|why| CommandError::Failed(format!("`{}` printed {why}", command.command[0])))
}

/// As [`run`], all it prints, which may say more of a token than the token: a cloud's own
/// tools print JSON.
///
/// # Errors
///
/// As [`run`]'s, and where it prints nothing or what is no text.
pub async fn run_text(
    command: &TokenCommand,
    environment: Vec<(OsString, OsString)>,
    wait: Duration,
) -> Result<Secret, CommandError> {
    let program = check(command)?;
    let named = &command.command[0];
    let missing: Vec<&str> = command
        .environment_kept
        .iter()
        .map(String::as_str)
        .filter(|name| !environment.iter().any(|(set, _)| set == name))
        .collect();
    let failed = |why: String| {
        let unset = if missing.is_empty() {
            String::new()
        } else {
            format!(
                "; {} not set where the host runs, which keeps no shell's variables",
                match missing.as_slice() {
                    [one] => format!("`{one}` is"),
                    many => format!("`{}` are", many.join("`, `")),
                }
            )
        };
        CommandError::Failed(format!("`{named}` {why}{unset}"))
    };
    let mut child = tokio::process::Command::new(program);
    child
        .args(&command.command[1..])
        .env_clear()
        .envs(environment.iter().map(|(k, v)| (k, v)))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = child
        .spawn()
        .map_err(|error| failed(format!("could not be started: {error}")))?;
    // The group is ended while its leader is not yet reaped, so the group
    // signalled is this one and no other that came to have its number.
    let group = child.id();
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let ran = tokio::time::timeout(wait, async {
        let (printed, complaint) = tokio::join!(
            async {
                let printed = up_to(stdout, MAX_PRINTED_BYTES + 1).await;
                if printed.len() > MAX_PRINTED_BYTES {
                    // Ended now, or it would wait for a reader that has gone.
                    end(group);
                }
                printed
            },
            complaint(stderr)
        );
        (printed, complaint, child.wait().await)
    })
    .await;
    let Ok((printed, complaint, status)) = ran else {
        end(group);
        let _ = child.wait().await;
        return Err(CommandError::OutOfTime(format!(
            "`{named}` ran past {} seconds and was ended",
            wait.as_secs_f64()
        )));
    };
    if printed.len() > MAX_PRINTED_BYTES {
        return Err(failed(
            "printed more than a token is, 16 KiB at most".to_owned(),
        ));
    }
    let status = status.map_err(|error| failed(format!("could not be waited for: {error}")))?;
    if !status.success() {
        return Err(failed(format!(
            "failed ({status}){}",
            told(&complaint).map_or_else(String::new, |line| format!(": {line}"))
        )));
    }
    match std::str::from_utf8(&printed).map(str::trim) {
        Ok("") => Err(failed("printed nothing".to_owned())),
        Ok(text) => Ok(Secret::new(text.to_owned())),
        Err(_) => Err(failed("printed what is not text".to_owned())),
    }
}

/// End every process of the group `leader` leads.
fn end(leader: Option<u32>) {
    if let Some(leader) = leader
        .and_then(|id| i32::try_from(id).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(leader, rustix::process::Signal::KILL);
    }
}

/// What `from` gives, up to `limit` bytes, kept where it is wiped.
async fn up_to(from: Option<impl AsyncRead + Unpin>, limit: usize) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(limit));
    if let Some(from) = from {
        let _ = from.take(limit as u64).read_to_end(&mut out).await;
    }
    out
}

/// The end of what `from` gives, the last [`MAX_COMPLAINT_BYTES`] of it,
/// all of it read so its writer never waits for a reader.
async fn complaint(from: Option<impl AsyncRead + Unpin>) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut from) = from else {
        return kept;
    };
    let mut chunk = [0u8; 1024];
    while let Ok(read @ 1..) = from.read(&mut chunk).await {
        kept.extend_from_slice(&chunk[..read]);
        if kept.len() > 2 * MAX_COMPLAINT_BYTES {
            kept.drain(..kept.len() - MAX_COMPLAINT_BYTES);
        }
    }
    kept
}

/// The one line of a program's standard error a person is told: its last
/// that says anything, no control character, no word long enough to be a token,
/// bounded and through the secret gate.
fn told(complaint: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(complaint);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    let line: Vec<String> = line
        .split_whitespace()
        .map(|word| {
            let word: String = word.chars().filter(|c| !c.is_control()).collect();
            if word.chars().count() > MAX_WORD_CHARS {
                "[...]".to_owned()
            } else {
                word
            }
        })
        .collect();
    let line: String = line.join(" ").chars().take(MAX_COMPLAINT_CHARS).collect();
    (!line.is_empty()).then(|| oath_core::secret::redact(&line).into_owned())
}

/// `printed` as one token.
///
/// # Errors
///
/// Returns what it is instead, quoting nothing of it.
pub fn token(printed: &[u8]) -> Result<Secret, &'static str> {
    let text = std::str::from_utf8(printed).map_err(|_| "what is not text")?;
    let text = text.trim();
    if text.is_empty() {
        return Err("nothing");
    }
    if text.starts_with(['{', '[']) {
        return Err(
            "JSON, where the token alone is wanted: ask it for the token, as text \
                    (`--query ... --output text`, `--access-token` and the like)",
        );
    }
    if !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("more than one token");
    }
    Ok(Secret::new(text.to_owned()))
}

/// The one token the file at `path` holds. Its links are followed, since a
/// cluster projects a token through two; what they end at is a regular file,
/// opened without waiting, so a FIFO holds nothing up. Whose it is, and who may
/// read it, is its platform's to say.
///
/// # Errors
///
/// Returns why it gives none, quoting nothing of it.
pub fn read_file(path: &Path) -> Result<Secret, String> {
    let text = read_text(path, MAX_PRINTED_BYTES)?;
    token(text.expose_to_send().as_bytes()).map_err(|why| format!("holds {why}"))
}

/// All the file at `path` holds, at most `most` bytes, opened as [`read_file`] opens one.
///
/// # Errors
///
/// Returns why it gives none, quoting nothing of it.
pub fn read_text(path: &Path, most: usize) -> Result<Secret, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(|e| format!("cannot be read: {e}"))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("is not a file".to_owned());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(most + 1));
    file.take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot be read: {e}"))?;
    if bytes.len() > most {
        return Err(format!(
            "holds more than a token is, {} KiB at most",
            most / 1024
        ));
    }
    std::str::from_utf8(&bytes)
        .map(|text| Secret::new(text.to_owned()))
        .map_err(|_| "holds what is not text".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A token's file is read through its links, as a cluster projects it, to
    // the regular file they end at; a FIFO, a device, a directory and a file
    // past a token's size give none, and none holds the host up.
    #[test]
    fn a_tokens_file_is_read_through_its_links_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::create_dir(at("..2026")).unwrap();
        std::fs::write(at("..2026/token"), "a.b.c\n").unwrap();
        std::os::unix::fs::symlink("..2026", at("..data")).unwrap();
        std::os::unix::fs::symlink("..data/token", at("token")).unwrap();
        assert_eq!(read_file(&at("token")).unwrap().expose_to_send(), "a.b.c");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            at("fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        std::fs::write(at("large"), "S".repeat(20_000)).unwrap();
        std::fs::write(at("two"), "SEEKRET other").unwrap();
        std::fs::write(at("empty"), "").unwrap();
        for refused in [
            at("fifo"),
            at("large"),
            at("two"),
            at("empty"),
            at("..data"),
            at("absent"),
            PathBuf::from("/dev/zero"),
        ] {
            let why = read_file(&refused).unwrap_err();
            assert!(
                !why.contains("SEEKRET") && !why.contains("SSSS"),
                "{}: {why}",
                refused.display()
            );
        }
    }

    fn command(words: &[&str]) -> TokenCommand {
        TokenCommand {
            command: words.iter().map(|&w| w.to_owned()).collect(),
            environment_kept: Vec::new(),
        }
    }

    fn shell(script: &str) -> TokenCommand {
        command(&["sh", "-c", script])
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter()
            .map(|&(name, value)| (name.into(), value.into()))
            .collect()
    }

    async fn printed(command: &TokenCommand) -> Result<String, String> {
        run(
            command,
            environment(command, pairs(&[("HOME", "/home/p")])),
            COMMAND_WAIT,
        )
        .await
        .map(|secret| secret.expose_to_send().to_owned())
        .map_err(|error| error.to_string())
    }

    // What a program prints is one token, the space around it dropped; more
    // than one, a document, or nothing is refused, and no refusal quotes it.
    #[tokio::test]
    async fn a_token_command_prints_one_token_and_no_refusal_quotes_it() {
        assert_eq!(
            printed(&command(&["echo", "a.b.c"])).await.unwrap(),
            "a.b.c"
        );
        assert_eq!(
            printed(&shell("printf '\\n  a.b.c \\n\\n'")).await.unwrap(),
            "a.b.c"
        );
        for script in [
            "true",
            "echo SEEKRET other",
            "printf 'SEEKRET\\nother\\n'",
            "echo '{\"access_token\": \"SEEKRET\"}'",
            "printf '\\377SEEKRET'",
            "head -c 20000 /dev/zero | tr '\\0' 'S'",
            "echo SEEKRET; exit 3",
        ] {
            let error = printed(&shell(script)).await.unwrap_err();
            assert!(!error.contains("SEEKRET"), "{script}: {error}");
            assert!(!error.contains("SSSS"), "{script}: {error}");
            assert!(error.starts_with("`sh` "), "{script}: {error}");
        }
    }

    // It is run as written: a shell's characters are its arguments' own, its
    // program is the system's or named by its whole path, and one that is not
    // there is refused saying where the host looks.
    #[tokio::test]
    async fn a_token_command_is_no_shells_line() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("ran");
        let line = format!("$(touch${{IFS}}{0});touch,{0}", mark.display());
        assert_eq!(printed(&command(&["echo", &line])).await.unwrap(), line);
        assert!(!mark.exists());
        let absent = printed(&command(&["oath-no-such-program"]))
            .await
            .unwrap_err();
        assert!(absent.contains(HOST_PATH), "{absent}");
        let plain = dir.path().join("plain");
        std::fs::write(&plain, "#!/bin/sh\necho x\n").unwrap();
        let error = printed(&command(&[plain.to_str().unwrap()]))
            .await
            .unwrap_err();
        assert!(error.contains("not an executable"), "{error}");
        assert!(check(&command(&["sh"])).is_ok());
        assert!(check(&command(&[])).is_err());
    }

    // It is given the host's fixed environment and the variables its binding
    // names, no other of the host's among them, and runs from `/` with nothing
    // on its standard input.
    #[tokio::test]
    async fn a_token_command_is_told_the_variables_its_binding_names_alone() {
        let mut asked = shell("echo \"$AWS_PROFILE,$HOME,$PATH,$ANTHROPIC_API_KEY,$PWD,$(cat)\"");
        asked.environment_kept = vec!["AWS_PROFILE".into()];
        let host = pairs(&[
            ("AWS_PROFILE", "work"),
            ("HOME", "/home/p"),
            ("PATH", "/home/p/evil"),
            ("ANTHROPIC_API_KEY", "sk-other"),
            ("LD_PRELOAD", "/evil.so"),
        ]);
        let given = environment(&asked, host);
        assert_eq!(
            given,
            pairs(&[
                ("AWS_PROFILE", "work"),
                ("HOME", "/home/p"),
                ("PATH", HOST_PATH)
            ])
        );
        let said = run(&asked, given, COMMAND_WAIT).await.unwrap();
        assert_eq!(
            said.expose_to_send(),
            format!("work,/home/p,{HOST_PATH},,/,")
        );
    }

    // A failure tells the last line the program said, no token of it, and the
    // variables its binding names that are not set here.
    #[tokio::test]
    async fn a_failure_tells_the_programs_last_line_and_what_is_not_set() {
        let jwt = format!("eyJ{0}.eyJ{0}.{0}", "a1B2".repeat(20));
        let mut asked = shell(&format!(
            "echo first >&2; echo 'Unable to locate credentials {jwt}' >&2; echo >&2; exit 255"
        ));
        asked.environment_kept = vec!["AWS_PROFILE".into()];
        let error = printed(&asked).await.unwrap_err();
        assert!(
            error.contains("Unable to locate credentials [...]"),
            "{error}"
        );
        assert!(
            !error.contains("first") && !error.contains("eyJ"),
            "{error}"
        );
        assert!(error.contains("`AWS_PROFILE` is not set"), "{error}");
        // A flood on standard error neither stalls it nor is kept.
        let flood =
            shell("head -c 3000000 /dev/zero | tr '\\0' 'x' >&2; echo >&2; echo end >&2; exit 1");
        let error = printed(&flood).await.unwrap_err();
        assert!(error.ends_with(": end"), "{error}");
    }

    // One that hangs is ended at its bound with every process it started, and
    // is told as an outage, which is tried again.
    #[tokio::test]
    async fn a_token_command_that_hangs_is_ended_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        let hangs = shell(&format!("sleep 600 & echo $! > {}; wait", pid.display()));
        let error = run(&hangs, environment(&hangs, []), Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(matches!(error, CommandError::OutOfTime(_)), "{error:?}");
        let child: i32 = std::fs::read_to_string(&pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let child = rustix::process::Pid::from_raw(child).unwrap();
        for _ in 0..200 {
            if rustix::process::test_kill_process(child).is_err() {
                return;
            }
            // Killed and not yet reaped by its new parent.
            if std::fs::read_to_string(format!("/proc/{}/stat", child.as_raw_nonzero()))
                .is_ok_and(|stat| stat.contains(") Z "))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the program it started still runs");
    }
}
