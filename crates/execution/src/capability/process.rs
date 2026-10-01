//! One-shot process execution.
//!
//! The design defines `exec` and asks for the argument-vector form as the
//! preferred API; in the first batch to implement.
//!
//! # Two planes
//!
//! The design requires both, both run. The broker authorizes `process.exec`;
//! then the process supervisor runs the command inside an OS sandbox whose view
//! is derived from the grants the agent holds ([`crate::sandbox`]). Authority to
//! run a program is not authority over the host: what the program can see and
//! change is what the agent's filesystem grants would let it see and change,
//! minus `.git`, with no network, no host environment and no host HOME.
//!
//! A host that cannot build the sandbox runs nothing. The refusal is recorded
//! as `sandbox.denied` and returned as [`CapabilityError::SandboxDenied`];
//! there is no unconfined fallback (invariant 7).
//!
//! # What this does not do
//!
//! * `env_refs` and `grants` parameters are absent, because the first needs the
//!   secret broker and the second needs per-process elevation;
//! * String-shell form is absent. It is "semantically distinct", and the
//!   distinction is that a shell re-parses its argument, which is a different
//!   security question, taken deliberately or not at all;
//! * long-running and interactive processes are absent: a one-shot child that is
//!   waited for has no lifecycle beyond the one `process.started` and
//!   `process.ended` record.

use std::sync::Arc;

use async_trait::async_trait;
use oath_core::capability::Capability;
use oath_core::process::CommandLine;
use serde::{Deserialize, Serialize};

use super::{Authorization, CapabilityContext, ResultPayload, truncate_on_char_boundary};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::sandbox::{HOME_TARGET, WORKSPACE_TARGET, WorkspaceAccess, workspace_path};
use crate::supervisor::{Launch, MAX_CAPTURED_OUTPUT_BYTES, ProcessSupervisor};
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

    /// Run one process to completion, under an authorization, ending it early
    /// if `cancel` becomes `true`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does not
    /// cover it, [`CapabilityError::Timeout`] if the child outran its limit,
    /// [`CapabilityError::Cancelled`] if it was ended by a cancellation, and
    /// [`CapabilityError::ProcessFailed`] if it could not be started.
    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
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
        self.exec_authorized(authorization, request, None).await
    }
}

fn exec_capability() -> Capability {
    "process.exec"
        .parse()
        .expect("process.exec is a valid capability")
}

/// The local implementation: authority from the broker, confinement from the
/// supervisor.
#[derive(Debug)]
pub struct LocalProcess {
    root: WorkspaceRoot,
    broker: Arc<dyn CapabilityBroker>,
    supervisor: Arc<ProcessSupervisor>,
}

impl LocalProcess {
    /// Build a process capability rooted at `root`.
    #[must_use]
    pub fn new(
        root: WorkspaceRoot,
        broker: Arc<dyn CapabilityBroker>,
        supervisor: Arc<ProcessSupervisor>,
    ) -> Self {
        Self {
            root,
            broker,
            supervisor,
        }
    }

    /// The directory inside the sandbox that `request.cwd` names.
    fn sandbox_cwd(
        &self,
        request: &ExecRequest,
        access: WorkspaceAccess,
    ) -> CapabilityResult<String> {
        let Some(relative) = &request.cwd else {
            return Ok(match access {
                WorkspaceAccess::Hidden => HOME_TARGET.to_owned(),
                _ => WORKSPACE_TARGET.to_owned(),
            });
        };
        if access == WorkspaceAccess::Hidden {
            return Err(CapabilityError::InvalidArguments {
                detail: "cwd names a workspace directory, and this agent holds no \
                         filesystem.read, so the workspace is not visible to the process"
                    .to_owned(),
            });
        }
        let resolved = self.root.resolve(relative)?;
        if !resolved.is_dir() {
            return Err(CapabilityError::PathNotFound {
                path: relative.clone(),
            });
        }
        let inside = self.root.relativize(&resolved).ok_or_else(|| {
            CapabilityError::PathOutsideWorkspace {
                path: relative.clone(),
            }
        })?;
        Ok(workspace_path(&inside))
    }
}

/// The longest command this build registers, in bytes of program and
/// arguments together.
///
/// **Provisional.** The command is recorded whole in `process.started` and the
/// `processes` row, and an event payload is bounded. 16 KiB is far beyond any
/// command a person would type and a quarter of the payload bound.
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;

#[async_trait]
impl ProcessCapability for LocalProcess {
    fn authorize_exec(&self, context: &CapabilityContext) -> CapabilityResult<Authorization> {
        context.authorize_all(self.broker.as_ref(), &[exec_capability()])
    }

    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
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
        let command_bytes: usize = request.argv.iter().map(String::len).sum();
        if command_bytes > MAX_COMMAND_BYTES {
            return Err(CapabilityError::InvalidArguments {
                detail: format!(
                    "the command is {command_bytes} bytes; the limit is {MAX_COMMAND_BYTES}"
                ),
            });
        }
        let timeout_ms = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("timeout must be between 1 and {MAX_TIMEOUT_MS} milliseconds"),
            });
        }

        let context = *authorization.context();
        let access = WorkspaceAccess::derive(self.broker.as_ref(), &context);
        let cwd = self.sandbox_cwd(request, access)?;

        let supervised = self
            .supervisor
            .run(Launch {
                context: &context,
                access,
                workspace_root: self.root.path(),
                cwd,
                command: CommandLine {
                    program: program.clone(),
                    args: arguments.to_vec(),
                },
                timeout: std::time::Duration::from_millis(timeout_ms),
                cancel,
            })
            .await?;
        if supervised.stopped == Some(crate::supervisor::Stopped::Cancelled) {
            // Ended by the supervisor because the work was cancelled. What it
            // did before then is not known, so like a timeout this is not a
            // failure the record may promise never happened.
            return Err(CapabilityError::Cancelled);
        }
        if supervised.timed_out() {
            // The sandbox, and everything in it, has ended. What it did before
            // it ended is not known, which is why a timed-out operation is
            // `UNKNOWN` rather than `FAILED`.
            return Err(CapabilityError::Timeout {
                after_ms: timeout_ms,
            });
        }

        let (out, err) = &supervised.kept;
        let (out_total, err_total) = supervised.produced;
        let truncated = out_total > out.len() as u64 || err_total > err.len() as u64;
        let mut summary = summarize(program, supervised.exit_code, out, err);
        if truncated {
            summary.push_str(&format!(
                "\n(output truncated: {out_total} bytes stdout and {err_total} bytes stderr \
                 were produced; the first {MAX_CAPTURED_OUTPUT_BYTES} of each were kept)"
            ));
        }

        Ok(ExecOutcome {
            program: program.clone(),
            exit_code: supervised.exit_code,
            duration_ms: supervised.duration_ms,
            timed_out: false,
            summary,
            stdout: supervised.stdout,
            stderr: supervised.stderr,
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
