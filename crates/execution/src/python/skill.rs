//! The host's end of an executable skill's runner.
//!
//! A runner is a short-lived process in the skill's own sandbox, one per
//! invocation, that speaks the kernel's channel: it announces itself, takes one
//! `invoke`, makes host calls, and answers once. This knows the protocol and
//! nothing about authority: what a host call may do is the caller's
//! [`HostCallHandler`]'s to decide and record, as a kernel's calls are.
//!
//! An invocation that runs past its time, or whose work is cancelled, is
//! ended with its whole sandbox; a call in flight then is told to stop and
//! still awaited, so what it did is recorded whole.

use std::time::Duration;

use super::kernel::{HostCallHandler, Kernel, KernelError};
use super::protocol::{FromKernel, HostCallError, ToKernel};
use crate::background::Channelled;

/// How long an invocation may run. **Provisional**: a skill is a unit of work a
/// model waits for; two minutes holds an audit of a large tree and stops one
/// that hangs.
pub const INVOCATION_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a runner that has answered has to end before it is stopped.
/// **Provisional**: it has nothing left to do but exit.
const EXIT_GRACE: Duration = Duration::from_secs(5);

/// How a skill's export failed. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Its module could not be imported for want of what it imports.
    Dependency,
    /// Its code raised.
    Runtime,
    /// What it returned was not JSON, or not what its output schema allows.
    InvalidOutput,
    /// It ran past its time.
    Timeout,
    /// The work it served was cancelled.
    Cancelled,
}

impl FailureKind {
    /// The runner's name for a kind it reports, or `None` for one it does not.
    fn reported(name: &str) -> Option<Self> {
        Some(match name {
            "DEPENDENCY" => Self::Dependency,
            "RUNTIME" => Self::Runtime,
            "INVALID_OUTPUT" => Self::InvalidOutput,
            _ => return None,
        })
    }
}

/// An export's failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What kind.
    pub kind: FailureKind,
    /// The exception's type, if it raised one.
    pub name: String,
    /// What it said, bounded by the runner.
    pub message: String,
    /// Its traceback, bounded by the runner: to be stored, never shown.
    pub traceback: String,
}

/// How an invocation went.
#[derive(Debug, Clone, PartialEq)]
pub struct Invoked {
    /// What the export returned, or how it failed.
    pub outcome: Result<serde_json::Value, Failure>,
    /// How many host calls it made.
    pub host_calls: u32,
}

/// One call of an export.
#[derive(Debug, Clone)]
pub struct Invocation {
    /// The invocation, by the operation it is.
    pub invocation_id: String,
    /// The export's module, dotted.
    pub module: String,
    /// Its function.
    pub function: String,
    /// Its arguments, which its input schema accepted.
    pub arguments: serde_json::Value,
}

/// Run one invocation in a launched runner, answering its host calls
/// through `handler`, ending it past `timeout` or when `cancel` is raised.
/// The runner has ended when this returns.
///
/// # Errors
///
/// Returns [`KernelError`] for a runner that did not announce itself, whose
/// channel failed, or that broke the protocol; it is stopped.
pub async fn invoke(
    channelled: Channelled,
    invocation: Invocation,
    timeout: Duration,
    mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
    handler: &mut dyn HostCallHandler,
) -> Result<Invoked, KernelError> {
    let runner = Kernel::connect(channelled).await?;
    let result = serve(&runner, &invocation, timeout, &mut cancel, handler).await;
    if tokio::time::timeout(EXIT_GRACE, runner.control.ended())
        .await
        .is_err()
        || result.is_err()
    {
        runner.stop().await;
    }
    result
}

async fn serve(
    runner: &Kernel,
    invocation: &Invocation,
    timeout: Duration,
    cancel: &mut Option<tokio::sync::watch::Receiver<bool>>,
    handler: &mut dyn HostCallHandler,
) -> Result<Invoked, KernelError> {
    runner
        .send(&ToKernel::Invoke {
            invocation_id: invocation.invocation_id.clone(),
            module: invocation.module.clone(),
            function: invocation.function.clone(),
            arguments: invocation.arguments.clone(),
        })
        .await?;
    // What the skill prints goes to its runner's standard error, its channel being the host's.
    handler.prints(runner.control.printing());
    let deadline = tokio::time::Instant::now() + timeout;
    let mut host_calls = 0;
    let ended = |kind: FailureKind, host_calls: u32| Invoked {
        outcome: Err(Failure {
            kind,
            name: String::new(),
            message: match kind {
                FailureKind::Timeout => format!("it ran past {}s", timeout.as_secs()),
                _ => "the work it served was cancelled".to_owned(),
            },
            traceback: String::new(),
        }),
        host_calls,
    };
    let mut reader = runner.reader.lock().await;
    loop {
        let frame = {
            let raised = raised(cancel);
            tokio::select! {
                frame = reader.read() => Some(frame?),
                () = tokio::time::sleep_until(deadline) => None,
                () = raised => {
                    runner.stop().await;
                    return Ok(ended(FailureKind::Cancelled, host_calls));
                }
            }
        };
        let Some(frame) = frame else {
            runner.stop().await;
            return Ok(ended(FailureKind::Timeout, host_calls));
        };
        let ours = |id: &str| id == invocation.invocation_id;
        match frame {
            FromKernel::HostCall {
                call_id,
                execution_id,
                service,
                method,
                arguments,
            } => {
                if execution_id.as_deref() != Some(invocation.invocation_id.as_str()) {
                    runner
                        .reply(
                            call_id,
                            Err(HostCallError {
                                kind: "failed".to_owned(),
                                message: "a host call is answered only for the invocation that \
                                          makes it"
                                    .to_owned(),
                            }),
                        )
                        .await?;
                    continue;
                }
                host_calls += 1;
                let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                let call = handler.call(&service, &method, arguments, stop_rx);
                tokio::pin!(call);
                // The call runs inside the invocation's time: past it, or on
                // a cancellation, it is told to stop and still awaited.
                let mut stopped = None;
                let answer = loop {
                    let stopping = *stop_tx.borrow();
                    let raised = raised(cancel);
                    tokio::select! {
                        answer = &mut call => break answer,
                        () = tokio::time::sleep_until(deadline), if !stopping => {
                            stopped = Some(FailureKind::Timeout);
                            let _ = stop_tx.send(true);
                        }
                        () = raised, if !stopping => {
                            stopped = Some(FailureKind::Cancelled);
                            let _ = stop_tx.send(true);
                        }
                    }
                };
                if let Some(kind) = stopped {
                    runner.stop().await;
                    return Ok(ended(kind, host_calls));
                }
                runner.reply(call_id, answer).await?;
            }
            FromKernel::InvocationResult {
                invocation_id,
                value,
            } if ours(&invocation_id) => {
                return Ok(Invoked {
                    outcome: Ok(value),
                    host_calls,
                });
            }
            FromKernel::InvocationError {
                invocation_id,
                kind,
                name,
                message,
                traceback,
            } if ours(&invocation_id) => {
                let kind = FailureKind::reported(&kind).ok_or_else(|| {
                    KernelError::Protocol(format!("a failure of an unknown kind: {kind}"))
                })?;
                return Ok(Invoked {
                    outcome: Err(Failure {
                        kind,
                        name,
                        message,
                        traceback,
                    }),
                    host_calls,
                });
            }
            FromKernel::ProtocolError { detail } => return Err(KernelError::Protocol(detail)),
            other => {
                return Err(KernelError::Protocol(format!(
                    "unexpected during an invocation: {other:?}"
                )));
            }
        }
    }
}

/// Resolves when `cancel` is raised, and never without one.
async fn raised(cancel: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match cancel.as_mut() {
        Some(cancel) => {
            if cancel.wait_for(|raised| *raised).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_kinds_a_runner_reports_are_read_from_it() {
        // A timeout and a cancellation are the host's to say, not the runner's,
        // which runs the skill's code.
        assert_eq!(FailureKind::reported("RUNTIME"), Some(FailureKind::Runtime));
        assert_eq!(
            FailureKind::reported("DEPENDENCY"),
            Some(FailureKind::Dependency)
        );
        assert_eq!(FailureKind::reported("TIMEOUT"), None);
        assert_eq!(FailureKind::reported("CAPABILITY_DENIED"), None);
    }
}
