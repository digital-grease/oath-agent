//! The host's end of a kernel.
//!
//! A [`Kernel`] is a launched kernel process and the channel to it. It knows
//! the protocol and nothing about sessions, events or authority: what a host
//! call may do is the caller's [`HostCallHandler`]'s to decide and record, so
//! the kernel's calls go through exactly the machinery a direct tool's do, and
//! what is recorded about a kernel is the runtime's.
//!
//! # Interrupts
//!
//! A timeout or a cancellation sends `interrupt`, which the kernel raises in
//! the executing code as `KeyboardInterrupt`. A kernel that has not finished
//! the execution [`INTERRUPT_GRACE`] later is unresponsive: the caller stops it
//! and starts another.

use std::time::Duration;

use super::protocol::{
    Catalog, ChannelError, FrameReader, FrameWriter, FromKernel, HostCallError, PROTOCOL_VERSION,
    ToKernel, WireSkipped,
};
use crate::background::{ChannelControl, Channelled};
use oath_core::ids::ProcessId;

/// How long a kernel has to announce itself.
///
/// **Provisional.** IPython imports in well under a second on the development
/// host; ten seconds allows a loaded one, and a kernel slower than that is
/// not going to serve a turn.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an interrupted execution has to finish before its kernel is
/// unresponsive.
///
/// **Provisional.** Long enough for `finally` blocks and a flush; a loop in C
/// that never checks for signals is what it exists to catch.
pub const INTERRUPT_GRACE: Duration = Duration::from_secs(5);

/// The most of each output stream an execution keeps.
///
/// **Provisional**, as the supervisor's
/// [`crate::supervisor::MAX_CAPTURED_OUTPUT_BYTES`] is.
pub const MAX_EXECUTION_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// The size of each piece a document is sent to a kernel in.
const RESTORE_CHUNK_BYTES: usize = 256 * 1024;

/// Why a kernel could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// The channel failed.
    #[error(transparent)]
    Channel(#[from] ChannelError),
    /// It did not announce itself in time, or announced something this host
    /// does not speak.
    #[error("the kernel did not start: {0}")]
    DidNotStart(String),
    /// It did not finish an interrupted execution in time.
    #[error("the kernel did not answer an interrupt within {}s", INTERRUPT_GRACE.as_secs())]
    Unresponsive,
    /// It answered with something that was not the answer asked for.
    #[error("the kernel broke the protocol: {0}")]
    Protocol(String),
}

/// What a kernel announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Its protocol version.
    pub protocol: String,
    /// Its CPython version.
    pub runtime_version: String,
    /// Its package fingerprint.
    pub package_fingerprint: String,
}

/// Why an execution was interrupted, when it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupted {
    /// It ran past its timeout.
    Timeout,
    /// The turn it served was cancelled.
    Cancelled,
}

/// How an execution went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    /// `ok`, `error` or `interrupted`, as the kernel said.
    pub status: String,
    /// Why the host interrupted it, if it did.
    pub interrupted: Option<Interrupted>,
    /// Standard output, up to [`MAX_EXECUTION_OUTPUT_BYTES`].
    pub stdout: String,
    /// Bytes of standard output produced, kept or not.
    pub stdout_total: u64,
    /// Standard error, likewise.
    pub stderr: String,
    /// Bytes of standard error produced.
    pub stderr_total: u64,
    /// The repr of the final expression's value.
    pub result: Option<String>,
    /// The exception, its message and its traceback, when it raised.
    pub error: Option<(String, String, String)>,
    /// The namespace's catalog afterwards.
    pub catalog: Catalog,
    /// How many host calls it made.
    pub host_calls: u32,
}

/// A saved namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// The `oath.kernel.snapshot/1` document.
    pub document: String,
    /// The names saved.
    pub variables: Vec<String>,
    /// The names skipped, with why.
    pub skipped: Vec<WireSkipped>,
    /// The handles the document names, as `(kind, id)`.
    pub handles: Vec<(String, String)>,
}

/// A restore's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The names restored.
    pub restored: Vec<String>,
    /// The names dropped, with why.
    pub dropped: Vec<WireSkipped>,
}

/// What answers the host calls an execution makes.
///
/// The kernel's identity is the handler's, set by whoever made it: nothing
/// a frame says about a session or an agent reaches it.
#[async_trait::async_trait]
pub trait HostCallHandler: Send {
    /// Answer one call.
    async fn call(
        &mut self,
        service: &str,
        method: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, HostCallError>;
}

/// A launched kernel and the channel to it.
#[derive(Debug)]
pub struct Kernel {
    process_id: ProcessId,
    control: std::sync::Arc<ChannelControl>,
    reader: tokio::sync::Mutex<FrameReader>,
    writer: tokio::sync::Mutex<FrameWriter>,
    hello: Hello,
}

impl Kernel {
    /// Wait for a launched kernel to announce itself, and check it speaks
    /// this host's protocol.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::DidNotStart`] for a kernel that says nothing in
    /// time, ends first, or speaks another major version; the kernel is
    /// stopped.
    pub async fn connect(channelled: Channelled) -> Result<Self, KernelError> {
        let Channelled {
            process_id,
            stdin,
            stdout,
            control,
        } = channelled;
        let mut reader = FrameReader::new(stdout);
        let first = tokio::time::timeout(HELLO_TIMEOUT, reader.read()).await;
        let hello = match first {
            Ok(Ok(FromKernel::Hello {
                protocol,
                runtime_version,
                package_fingerprint,
            })) => Hello {
                protocol,
                runtime_version,
                package_fingerprint,
            },
            Ok(Ok(other)) => {
                control.stop();
                return Err(KernelError::DidNotStart(format!(
                    "it spoke before announcing itself: {other:?}"
                )));
            }
            Ok(Err(error)) => {
                control.stop();
                let said = control.stderr_tail(2048);
                return Err(KernelError::DidNotStart(format!(
                    "{error}; it said: {said}"
                )));
            }
            Err(_) => {
                control.stop();
                return Err(KernelError::DidNotStart(
                    "it did not announce itself in time".to_owned(),
                ));
            }
        };
        if major(&hello.protocol) != major(PROTOCOL_VERSION) {
            control.stop();
            return Err(KernelError::DidNotStart(format!(
                "it speaks kernel protocol {}, and this host {PROTOCOL_VERSION}",
                hello.protocol
            )));
        }
        Ok(Self {
            process_id,
            control,
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(FrameWriter::new(stdin)),
            hello,
        })
    }

    /// The process it runs as.
    #[must_use]
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// What it announced.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Whether its process has ended.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.control.ending().is_some()
    }

    async fn send(&self, frame: &ToKernel) -> Result<(), KernelError> {
        Ok(self.writer.lock().await.write(frame).await?)
    }

    /// Run `code`, answering its host calls through `handler`, interrupting
    /// it past `timeout` or when `cancel` is raised.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Unresponsive`] for a kernel that did not finish
    /// an interrupted execution in time, and [`KernelError::Channel`] for one
    /// whose channel failed, which means it ended.
    pub async fn execute(
        &self,
        execution_id: &str,
        code: &str,
        timeout: Duration,
        mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
        handler: &mut dyn HostCallHandler,
    ) -> Result<Execution, KernelError> {
        self.send(&ToKernel::Execute {
            execution_id: execution_id.to_owned(),
            code: code.to_owned(),
        })
        .await?;
        let mut reader = self.reader.lock().await;
        let mut execution = Execution {
            status: String::new(),
            interrupted: None,
            stdout: String::new(),
            stdout_total: 0,
            stderr: String::new(),
            stderr_total: 0,
            result: None,
            error: None,
            catalog: Catalog::default(),
            host_calls: 0,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let mut grace_until: Option<tokio::time::Instant> = None;
        loop {
            let limit = grace_until.unwrap_or(deadline);
            let cancelled = async {
                match cancel.as_mut() {
                    Some(cancel) if grace_until.is_none() => {
                        if cancel.wait_for(|raised| *raised).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    _ => std::future::pending::<()>().await,
                }
            };
            let frame = tokio::select! {
                frame = reader.read() => frame?,
                () = tokio::time::sleep_until(limit) => {
                    if grace_until.is_some() {
                        return Err(KernelError::Unresponsive);
                    }
                    execution.interrupted = Some(Interrupted::Timeout);
                    grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                    self.send(&ToKernel::Interrupt { execution_id: execution_id.to_owned() }).await?;
                    continue;
                }
                () = cancelled => {
                    execution.interrupted = Some(Interrupted::Cancelled);
                    grace_until = Some(tokio::time::Instant::now() + INTERRUPT_GRACE);
                    self.send(&ToKernel::Interrupt { execution_id: execution_id.to_owned() }).await?;
                    continue;
                }
            };
            match frame {
                FromKernel::ExecutionStarted { .. } => {}
                FromKernel::Stdout { text, .. } => {
                    keep(&mut execution.stdout, &mut execution.stdout_total, &text);
                }
                FromKernel::Stderr { text, .. } => {
                    keep(&mut execution.stderr, &mut execution.stderr_total, &text);
                }
                FromKernel::ExecutionResult { repr, .. } => execution.result = Some(repr),
                FromKernel::ExecutionError {
                    name,
                    message,
                    traceback,
                    ..
                } => execution.error = Some((name, message, traceback)),
                FromKernel::ExecutionCompleted {
                    execution_id: done,
                    status,
                    catalog,
                } if done == execution_id => {
                    execution.status = status;
                    execution.catalog = catalog;
                    return Ok(execution);
                }
                FromKernel::HostCall {
                    call_id,
                    service,
                    method,
                    arguments,
                    ..
                } => {
                    execution.host_calls += 1;
                    let answer = if grace_until.is_some() {
                        // Interrupted: nothing more is done on its behalf.
                        Err(HostCallError {
                            kind: "failed".to_owned(),
                            message: "the execution was interrupted".to_owned(),
                        })
                    } else {
                        handler.call(&service, &method, arguments).await
                    };
                    let reply = match answer {
                        Ok(result) => ToKernel::HostCallResult {
                            call_id,
                            ok: true,
                            result: Some(result),
                            error: None,
                        },
                        Err(error) => ToKernel::HostCallResult {
                            call_id,
                            ok: false,
                            result: None,
                            error: Some(error),
                        },
                    };
                    self.send(&reply).await?;
                }
                FromKernel::ProtocolError { detail } => {
                    return Err(KernelError::Protocol(detail));
                }
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during an execution: {other:?}"
                    )));
                }
            }
        }
    }

    /// Save the durable namespace, at most `max_bytes` of it.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Channel`] or [`KernelError::Protocol`].
    pub async fn snapshot(&self, max_bytes: u64) -> Result<Saved, KernelError> {
        let request_id = format!("snapshot_{}", uuid_like());
        self.send(&ToKernel::Snapshot {
            request_id: request_id.clone(),
            max_bytes,
        })
        .await?;
        let mut reader = self.reader.lock().await;
        let mut document = String::new();
        loop {
            match reader.read().await? {
                FromKernel::SnapshotChunk {
                    request_id: r,
                    data,
                } if r == request_id => {
                    document.push_str(&data);
                }
                FromKernel::SnapshotResult {
                    request_id: r,
                    variables,
                    skipped,
                    handles,
                } if r == request_id => {
                    return Ok(Saved {
                        document,
                        variables,
                        skipped,
                        handles,
                    });
                }
                // Output a background subprocess wrote between executions.
                FromKernel::Stdout { .. } | FromKernel::Stderr { .. } => {}
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during a snapshot: {other:?}"
                    )));
                }
            }
        }
    }

    /// Restore `document`, dropping every variable that holds one of
    /// `invalid_handles`.
    ///
    /// # Errors
    ///
    /// Returns [`KernelError::Protocol`] when the kernel could not read the
    /// document, and [`KernelError::Channel`].
    pub async fn restore(
        &self,
        document: &str,
        invalid_handles: Vec<(String, String)>,
    ) -> Result<Restored, KernelError> {
        let request_id = format!("restore_{}", uuid_like());
        let mut start = 0;
        while start < document.len() {
            let mut end = (start + RESTORE_CHUNK_BYTES).min(document.len());
            while !document.is_char_boundary(end) {
                end -= 1;
            }
            self.send(&ToKernel::RestoreChunk {
                request_id: request_id.clone(),
                data: document[start..end].to_owned(),
            })
            .await?;
            start = end;
        }
        self.send(&ToKernel::Restore {
            request_id: request_id.clone(),
            invalid_handles,
        })
        .await?;
        let mut reader = self.reader.lock().await;
        loop {
            match reader.read().await? {
                FromKernel::RestoreResult {
                    request_id: r,
                    restored,
                    dropped,
                    error,
                } if r == request_id => {
                    if let Some(error) = error {
                        return Err(KernelError::Protocol(format!(
                            "the snapshot could not be restored: {error}"
                        )));
                    }
                    return Ok(Restored { restored, dropped });
                }
                FromKernel::Stdout { .. } | FromKernel::Stderr { .. } => {}
                other => {
                    return Err(KernelError::Protocol(format!(
                        "unexpected during a restore: {other:?}"
                    )));
                }
            }
        }
    }

    /// Ask it to end, and end it if it has not within `grace`.
    pub async fn shutdown(&self, grace: Duration) {
        let _ = self.send(&ToKernel::Shutdown).await;
        if tokio::time::timeout(grace, self.control.ended())
            .await
            .is_err()
        {
            self.stop().await;
        }
    }

    /// End it, the whole sandbox, now, and wait for that to be recorded.
    pub async fn stop(&self) {
        self.control.stop();
        let _ = self.control.ended().await;
    }
}

/// Keep `text` in `kept` up to the bound, counting it all.
fn keep(kept: &mut String, total: &mut u64, text: &str) {
    *total += text.len() as u64;
    let room = MAX_EXECUTION_OUTPUT_BYTES.saturating_sub(kept.len());
    if room == 0 {
        return;
    }
    let mut end = text.len().min(room);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    kept.push_str(&text[..end]);
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

/// A request id unique within the process.
fn uuid_like() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
