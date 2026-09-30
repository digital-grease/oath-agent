//! One-shot process execution.
//!
//! The design defines `exec` and asks for the argument-vector form as the
//! preferred API; in the first batch to implement.
//!
//! # What does not do
//!
//! No sandbox. The design requires two enforcement planes and only one of them —
//! the capability broker — exists, which is where places the Linux sandbox
//! backend and the process supervisor. A caller reaching this code has been
//! authorized for `process.exec` and the child then runs with the host's own
//! privileges. That is sequencing, not an oversight, and it is why
//! `process.exec` is a grant a host mints deliberately rather than one an agent
//! holds by default.
//!
//! What this build *does* do is refuse to make the gap wider than:
//!
//! * the child's environment is constructed rather than inherited, so a host
//!   secret in the parent's environment does not reach it. And the secret
//!   sanitization own the real version; passing the whole parent environment in
//!   the meantime would be a leak this milestone introduced rather than one it
//!   inherited;
//! * `env_refs` and `grants` parameters are absent, because the first needs the
//!   secret broker and the second needs the approval path;
//! * String-shell form is absent. It is "semantically distinct", and the
//!   distinction is that a shell re-parses its argument — which is a different
//!   security question, taken deliberately or not at all;
//! * long-running and interactive processes are absent: a one-shot child that is
//!   waited for has no lifecycle to supervise.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use oath_core::artifact::ArtifactKind;
use oath_core::capability::Capability;
use oath_store::artifact::ArtifactStore;
use serde::{Deserialize, Serialize};

use super::{Authorization, CapabilityContext, ResultPayload, classify, truncate_on_char_boundary};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::workspace::WorkspaceRoot;

/// How long a child runs when the caller names no limit.
///
/// **Provisional.** `exec` a `timeout?` and no default. Two minutes is long
/// enough for a test suite of the size the milestone acceptance scenario
/// describes and short enough that a hung child does not hold a session open
/// indefinitely. A caller that needs longer says so.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

/// The longest timeout a caller may ask for.
///
/// **Provisional.** A bound on the bound: without one, `timeout_ms` is a way for
/// a tool argument to pin a session worker for as long as it likes.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// How much of each stream the summary quotes.
///
/// **Provisional.** Response has a `summary` and `important_ranges`; deciding
/// which ranges of a build log matter is a judgement no rule in the suite makes,
/// so this build quotes the tail — where a failing command puts its error — and
/// leaves the full text in an artifact.
pub const SUMMARY_TAIL_BYTES: usize = 512;

/// A request to run one process to completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    /// The program and its arguments. The first element is the program.
    ///
    /// A vector rather than a string: prefers it, and it is the form that has
    /// no quoting rules to get wrong.
    pub argv: Vec<String>,
    /// The workspace-relative directory to run in. Defaults to the root.
    pub cwd: Option<String>,
    /// How long to allow, in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// What `exec` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    /// The program that ran.
    pub program: String,
    /// The exit status, absent when a signal ended the process or it timed out.
    pub exit_code: Option<i32>,
    /// How long it took, in milliseconds.
    pub duration_ms: u64,
    /// Whether the timeout stopped it.
    pub timed_out: bool,
    /// A bounded human-readable summary.
    pub summary: String,
    /// Standard output, inline or as an artifact.
    pub stdout: ResultPayload,
    /// Standard error, likewise.
    pub stderr: ResultPayload,
}

impl ExecOutcome {
    /// Whether the process reported success.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

/// Running processes, behind the broker.
#[async_trait]
/// Two forms, as for the filesystem: authorize and then run, so the runtime can
/// journal the authorization in between, or both in one call.
pub trait ProcessCapability: Send + Sync + std::fmt::Debug {
    /// Authorize running a process.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses.
    fn authorize_exec(&self, context: &CapabilityContext) -> CapabilityResult<Authorization>;

    /// Run one process to completion, under an authorization.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does not
    /// cover it, [`CapabilityError::Timeout`] if the child outran its limit,
    /// and [`CapabilityError::ProcessFailed`] if it could not be started.
    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
    ) -> CapabilityResult<ExecOutcome>;

    /// Run one process to completion.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses, and otherwise
    /// as [`ProcessCapability::exec_authorized`].
    async fn exec(
        &self,
        context: &CapabilityContext,
        request: &ExecRequest,
    ) -> CapabilityResult<ExecOutcome> {
        let authorization = self.authorize_exec(context)?;
        self.exec_authorized(authorization, request).await
    }
}

fn exec_capability() -> Capability {
    "process.exec"
        .parse()
        .expect("process.exec is a valid capability")
}

/// The local implementation.
#[derive(Debug)]
pub struct LocalProcess {
    root: WorkspaceRoot,
    broker: Arc<dyn CapabilityBroker>,
    artifacts: Arc<dyn ArtifactStore>,
}

impl LocalProcess {
    /// Build a process capability rooted at `root`.
    #[must_use]
    pub fn new(
        root: WorkspaceRoot,
        broker: Arc<dyn CapabilityBroker>,
        artifacts: Arc<dyn ArtifactStore>,
    ) -> Self {
        Self {
            root,
            broker,
            artifacts,
        }
    }
}

/// The most of each stream this build holds in memory.
///
/// **Provisional.** Large results become artifacts and fixes no number, and the
/// artifact is the whole point — but the artifact is built from bytes that were
/// in memory first, so without a cap the only bound on a child's output is the
/// timeout. `head -c 1000000000 /dev/zero` took resident memory from 5 MiB to
/// 962 MiB to show the model two kilobytes. 4 MiB keeps a long build log whole
/// and makes an unbounded producer survivable.
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Read a pipe to EOF, keeping at most `limit` bytes and counting the rest.
///
/// Draining past the cap rather than stopping at it is deliberate: a child whose
/// pipe fills blocks forever and would be killed by the timeout instead of
/// finishing, which turns a chatty command into an ambiguous outcome. The count
/// is returned so the summary can say what was dropped rather than quietly
/// presenting a prefix as the whole.
async fn capture(pipe: Option<impl tokio::io::AsyncRead + Unpin>, limit: usize) -> (Vec<u8>, u64) {
    use tokio::io::AsyncReadExt as _;

    let Some(mut pipe) = pipe else {
        return (Vec::new(), 0);
    };
    let mut kept = Vec::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                total += read as u64;
                if kept.len() < limit {
                    let room = limit - kept.len();
                    kept.extend_from_slice(&buffer[..read.min(room)]);
                }
            }
        }
    }
    (kept, total)
}

/// The environment a child is given.
///
/// Constructed, not inherited. The design owns secret environment sanitization;
/// until it lands, the conservative direction is to pass nothing that was not
/// deliberately chosen. `PATH` is needed to find a program at all, `HOME` and
/// `LANG` because ordinary build tools misbehave without them.
fn child_environment() -> Vec<(String, String)> {
    ["PATH", "HOME", "LANG"]
        .into_iter()
        .filter_map(|name| {
            std::env::var(name)
                .ok()
                .map(|value| (name.to_owned(), value))
        })
        .collect()
}

#[async_trait]
impl ProcessCapability for LocalProcess {
    fn authorize_exec(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[exec_capability()])
    }

    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
    ) -> CapabilityResult<ExecOutcome> {
        authorization.require(&[exec_capability()])?;

        let Some((program, arguments)) = request.argv.split_first() else {
            return Err(CapabilityError::InvalidArguments {
                detail: "argv is empty; the first element is the program".to_owned(),
            });
        };
        if program.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "the program name is empty".to_owned(),
            });
        }
        let timeout_ms = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("timeout must be between 1 and {MAX_TIMEOUT_MS} milliseconds"),
            });
        }
        let cwd = match &request.cwd {
            Some(relative) => self.root.resolve(relative)?,
            None => self.root.path().to_path_buf(),
        };

        let mut command = tokio::process::Command::new(program);
        command
            .args(arguments)
            .current_dir(&cwd)
            .env_clear()
            .envs(child_environment())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let started = Instant::now();
        let mut child = command
            .spawn()
            .map_err(|e| CapabilityError::ProcessFailed {
                detail: format!("could not start {program}: {e}"),
            })?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        // Both pipes are drained concurrently with the wait. Reading one and then
        // the other deadlocks as soon as the child fills the pipe nobody is
        // reading, and waiting before reading deadlocks the same way.
        let run = async {
            tokio::join!(
                capture(stdout_pipe, MAX_CAPTURED_OUTPUT_BYTES),
                capture(stderr_pipe, MAX_CAPTURED_OUTPUT_BYTES),
                child.wait(),
            )
        };
        let waited = tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), run).await;
        let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        let ((out, out_total), (err, err_total), status) = match waited {
            Ok((out, err, Ok(status))) => (out, err, status),
            Ok((_, _, Err(e))) => {
                return Err(CapabilityError::ProcessFailed {
                    detail: format!("{program} could not be waited for: {e}"),
                });
            }
            Err(_) => {
                // Dropping the child signals it, but `kill_on_drop` reaches only
                // the *direct* child: anything it spawned survives, and a
                // descendant can still touch the workspace after this call has
                // returned. That is why a timed-out operation is recorded as
                // `UNKNOWN` rather than `FAILED` — the effect is not known not to
                // have happened. Reaping a whole process tree needs the
                // supervisor.
                return Err(CapabilityError::Timeout {
                    after_ms: timeout_ms,
                });
            }
        };
        let truncated = out_total > out.len() as u64 || err_total > err.len() as u64;

        let stdout = classify(
            &out,
            ArtifactKind::ProcessStdout,
            "text/plain",
            &self.artifacts,
        )?;
        let stderr = classify(
            &err,
            ArtifactKind::ProcessStderr,
            "text/plain",
            &self.artifacts,
        )?;
        let exit_code = status.code();

        let mut summary = summarize(program, exit_code, &out, &err);
        if truncated {
            summary.push_str(&format!(
                "\n(output truncated: {out_total} bytes stdout and {err_total} bytes stderr \
                 were produced; the first {MAX_CAPTURED_OUTPUT_BYTES} of each were kept)"
            ));
        }

        Ok(ExecOutcome {
            program: program.clone(),
            exit_code,
            duration_ms,
            timed_out: false,
            summary,
            stdout,
            stderr,
        })
    }
}

/// A bounded description of how a command went.
///
/// Quotes the *tail* of the streams, because that is where a failing command
/// puts the reason.
fn summarize(program: &str, exit_code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> String {
    let status = match exit_code {
        Some(0) => "succeeded".to_owned(),
        Some(code) => format!("exited {code}"),
        None => "was signalled".to_owned(),
    };
    let mut summary = format!(
        "{program} {status}; {} bytes stdout, {} bytes stderr",
        stdout.len(),
        stderr.len()
    );
    let tail = if stderr.is_empty() { stdout } else { stderr };
    if !tail.is_empty() {
        let text = String::from_utf8_lossy(tail);
        let start = text.len().saturating_sub(SUMMARY_TAIL_BYTES);
        let mut from = start;
        while from < text.len() && !text.is_char_boundary(from) {
            from += 1;
        }
        summary.push('\n');
        summary.push_str(truncate_on_char_boundary(
            text[from..].trim_end(),
            SUMMARY_TAIL_BYTES,
        ));
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_child_environment_is_built_rather_than_inherited() {
        // A host secret in the parent's environment must not reach a child
        // merely because the child was allowed to run. The design owns the real
        // sanitizer; an allowlist is the conservative default until then, and
        // the assertion is that it *is* an allowlist — every name the child
        // receives was chosen here, so a variable nobody chose cannot appear
        // however the parent was started.
        let chosen = child_environment();
        assert!(
            chosen
                .iter()
                .all(|(name, _)| matches!(name.as_str(), "PATH" | "HOME" | "LANG")),
            "an inherited environment would carry names this list does not: {chosen:?}"
        );
        assert!(
            std::env::vars().count() > chosen.len(),
            "the parent's environment is larger than what is passed on"
        );
    }

    #[test]
    fn a_summary_quotes_the_tail_where_the_error_is() {
        let stderr = format!(
            "{}error: the last thing that happened",
            "noise\n".repeat(400)
        );
        let summary = summarize("cargo", Some(101), b"", stderr.as_bytes());
        assert!(summary.contains("exited 101"));
        assert!(summary.contains("the last thing that happened"));
        assert!(summary.len() < stderr.len());
    }

    #[test]
    fn a_summary_of_a_quiet_success_stays_one_line() {
        let summary = summarize("true", Some(0), b"", b"");
        assert!(summary.contains("succeeded"));
        assert!(!summary.contains('\n'));
    }

    #[test]
    fn a_signalled_process_is_not_reported_as_an_exit_code() {
        let summary = summarize("sleep", None, b"", b"");
        assert!(summary.contains("signalled"));
    }

    #[test]
    fn a_multibyte_tail_does_not_split_a_character() {
        let stderr = "é".repeat(2000);
        let summary = summarize("x", Some(1), b"", stderr.as_bytes());
        assert!(summary.is_char_boundary(summary.len()));
    }
}
