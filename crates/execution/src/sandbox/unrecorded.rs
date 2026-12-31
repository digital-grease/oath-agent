//! A command the host runs for itself in a sandbox, recording nothing: an
//! evaluation's `COMMAND_EXIT` oracle, run over a copy of the workspace a
//! case's run left.
//!
//! # Confined as an agent's command is
//!
//! The spec is the one the supervisor derives for a command whose agent may
//! write its workspace and holds nothing of its own ([`super::derive_spec`]):
//! the folder writable at [`super::WORKSPACE_TARGET`], its `.git` and `.oath`
//! read-only over it; the host's system layout read-only; a private `/tmp`
//! and home; no network; the backend's constant environment and nothing of
//! the host's; the spec's limits and syscall filter, in a cgroup of its own;
//! and Landlock's restriction as the caller's host found it at its start.
//! The person's toolchain, where the caller gives one, is placed at the
//! launch as the supervisor places it for an agent's command: its folders
//! read-only, their secret paths masked and the masks held until the sandbox
//! ends, its `PATH` entries before the constant, so an evaluation lab's
//! evaluator's command sees what its agent's processes see. The caller gives it
//! without a build cache: an evaluation binds none.
//!
//! A timeout ends the whole sandbox, as the supervisor's does
//! ([`SandboxBackend::stop`]), and what the pipes still hold is read for at
//! most [`crate::supervisor::STOPPED_DRAIN`] more. A command that exits on
//! its own has its sandbox ended too before [`run`] returns, so nothing of
//! it is left running in the folder once the caller has its answer.
//!
//! # What it does not do
//!
//! It registers no process and no sandbox and writes no event: the command is
//! no agent's act, and nothing of it is the ledger's. It walks nothing of
//! the folder: the folder is the caller's own, made for the command alone,
//! so there is no person's protected path in it to bind read-only and no
//! secret path of a person's to mask, and what the command prints reaches
//! no model. A toolchain's folders are walked as any launch walks them,
//! the walk kept by the toolchain the caller gives. A backend
//! that cannot run the command refuses and nothing runs: there is no
//! unconfined fallback.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oath_core::process::{CommandLine, LimitReached, ProcessStatus};
use oath_core::sandbox::SandboxDenialReason;

use super::landlock::Landlock;
use super::toolchain::{self, Toolchain};
use super::{
    HostBindings, MaskFiles, SandboxBackend, SandboxRefusal, SandboxedChild, SystemLayout,
    WORKSPACE_TARGET, WorkspaceAccess, derive_spec, with_landlock, with_toolchain,
};
use crate::secret_paths::SecretRules;

/// The most of each stream's end kept: its last 32 KiB.
///
/// **Provisional.** The design asks for the tail of the output, bounded, and
/// fixes no number. A test runner says what failed, and how many passed, at the
/// end of what it prints; 32 KiB holds a long failure's account whole, and
/// keeps a build that prints megabytes from costing more than that.
pub const TAIL_BYTES: usize = 32 * 1024;

/// One command to run.
#[derive(Debug, Clone, Copy)]
pub struct Unrecorded<'a> {
    /// The folder shown writable at [`WORKSPACE_TARGET`], the command's
    /// working directory: the caller's own, made for this command alone.
    pub folder: &'a Path,
    /// What to run.
    pub command: &'a CommandLine,
    /// How long it may run before its sandbox is ended.
    pub timeout: Duration,
    /// What the caller's host found of Landlock's restriction at its start.
    pub landlock: &'a Landlock,
    /// The person's toolchain, placed at the launch, or none.
    pub toolchain: Option<&'a Arc<Toolchain>>,
}

/// How the command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnrecordedEnd {
    /// It exited with this code. A command a signal ended inside the
    /// sandbox exits, as its launcher passes it on, with 128 and the
    /// signal's number.
    Exited(i32),
    /// The sandbox's launcher was ended by a signal the host did not send,
    /// as the kernel ends a sandbox whole at its memory bound: no exit code
    /// survived.
    Signalled,
    /// It ran past its timeout, and its sandbox was ended.
    TimedOut,
}

/// The end of one stream: its last [`TAIL_BYTES`], and how many it produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tail {
    /// The last bytes it produced.
    pub bytes: Vec<u8>,
    /// How many it produced in all.
    pub produced: u64,
}

/// What a command came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrecordedRun {
    /// How it ended.
    pub end: UnrecordedEnd,
    /// The cgroup limit its sandbox reached, if one did.
    pub limit_reached: Option<LimitReached>,
    /// The end of its standard output.
    pub stdout: Tail,
    /// The end of its standard error.
    pub stderr: Tail,
    /// Each toolchain folder declared and not bound at its launch, and
    /// why: a program from one is then not found, or found without its
    /// files, and the program's own error would not say why.
    pub toolchain_left_out: Vec<(String, String)>,
}

/// Why a command came to no end the host could tell.
#[derive(Debug)]
pub enum UnrecordedError {
    /// The backend would not run it here, and nothing ran: no sandbox on
    /// this host, or the backend refused the spec or the launch.
    Refused(SandboxRefusal),
    /// It was launched and could not be waited for. Its sandbox was ended;
    /// how the command ended cannot be told.
    Lost(String),
}

/// Run `request` under `backend`, recording nothing.
///
/// # Errors
///
/// Returns [`UnrecordedError::Refused`] when nothing ran, and
/// [`UnrecordedError::Lost`] when the command's end could not be told.
pub async fn run(
    backend: &Arc<dyn SandboxBackend>,
    request: Unrecorded<'_>,
) -> Result<UnrecordedRun, UnrecordedError> {
    let layout = SystemLayout::discover();
    let git_metadata = std::fs::symlink_metadata(request.folder.join(".git")).is_ok();
    let mut spec = with_landlock(
        derive_spec(WorkspaceAccess::ReadWrite, git_metadata, &layout),
        request.landlock,
    );
    let reserved = crate::reserved::ReservedDirectories::default();
    // Placed off the async threads: a folder's first walk lists every entry
    // in it, as the supervisor's launch does.
    let placed = match request.toolchain {
        Some(toolchain) => {
            let toolchain = Arc::clone(toolchain);
            let held = reserved.clone();
            Some(
                tokio::task::spawn_blocking(move || {
                    toolchain.place(&Arc::new(SecretRules::built_in()), &held)
                })
                .await
                .map_err(|error| {
                    UnrecordedError::Refused(SandboxRefusal::new(
                        SandboxDenialReason::BackendFailed,
                        format!("the person's toolchain could not be placed: {error}"),
                    ))
                })?,
            )
        }
        None => None,
    };
    let mut masks = None;
    if let Some(placed) = &placed {
        spec = with_toolchain(spec, placed);
        let targets = toolchain::mask_targets(None, Some(placed));
        if !targets.is_empty() {
            masks = Some(MaskFiles::write_targets(&targets, None).map_err(|error| {
                UnrecordedError::Refused(SandboxRefusal::new(
                    SandboxDenialReason::BackendFailed,
                    format!("the masks of the person's toolchain: {error}"),
                ))
            })?);
        }
    }
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        workspace_root: request.folder.to_path_buf(),
        layout,
        python_runtime: None,
        extensions: std::collections::BTreeMap::new(),
        reserved,
        egress: None,
        masks: masks.clone(),
        landlock: request.landlock.step().cloned(),
        toolchain: placed.as_ref().map(toolchain::Placed::binding),
        files: None,
    };
    let prepared = backend
        .prepare(&spec, &bindings)
        .await
        .map_err(UnrecordedError::Refused)?;
    let spawned = backend
        .spawn(
            &prepared,
            oath_core::ids::SandboxId::generate(),
            WORKSPACE_TARGET,
            request.command,
            false,
        )
        .map_err(|error| {
            UnrecordedError::Refused(SandboxRefusal::new(
                SandboxDenialReason::BackendFailed,
                format!("{} could not be launched: {error}", request.command.program),
            ))
        })?;
    let mut child = SandboxedChild::new(spawned, Arc::clone(backend))
        .holding_masks(prepared.masks().cloned().or(masks));
    let waited = supervise(backend.as_ref(), &mut child, request.timeout).await;
    // Ended whole before anything is said of it, however it ended, so
    // nothing of it is left running in the folder.
    backend.stop(&mut child).await;
    let (end, out, err) = waited.map_err(UnrecordedError::Lost)?;
    let (status, code) = match end {
        UnrecordedEnd::Exited(code) => (ProcessStatus::Exited, Some(code)),
        UnrecordedEnd::Signalled => (ProcessStatus::Failed, None),
        UnrecordedEnd::TimedOut => (ProcessStatus::Cancelled, None),
    };
    // What its cgroup counted, read once it has ended: a sandbox the kernel
    // ended at its memory bound says so, as the supervisor's do.
    let (status, code, limit_reached) = child.events().settle(status, code);
    let end = match (status, code) {
        (ProcessStatus::Cancelled, _) => UnrecordedEnd::TimedOut,
        (_, Some(code)) => UnrecordedEnd::Exited(code),
        (_, None) => UnrecordedEnd::Signalled,
    };
    Ok(UnrecordedRun {
        end,
        limit_reached,
        stdout: out,
        stderr: err,
        toolchain_left_out: placed.map(|placed| placed.left_out).unwrap_or_default(),
    })
}

/// Wait for `child` under `timeout`, draining both pipes as it runs, as the
/// supervisor does: reading one and then the other, or waiting before
/// reading, would hold a command that fills a pipe until its timeout.
async fn supervise(
    backend: &dyn SandboxBackend,
    child: &mut SandboxedChild,
    timeout: Duration,
) -> Result<(UnrecordedEnd, Tail, Tail), String> {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out = shared();
    let err = shared();
    let mut reading = std::pin::pin!({
        let (out, err) = (Arc::clone(&out), Arc::clone(&err));
        async move {
            tokio::join!(capture(stdout, out), capture(stderr, err));
        }
    });
    let mut read = false;
    let mut exited = None;
    let waited = {
        let mut wait = std::pin::pin!(child.wait());
        let mut deadline = std::pin::pin!(tokio::time::sleep(timeout));
        loop {
            if read && let Some(exited) = exited.take() {
                break Some(exited);
            }
            tokio::select! {
                () = reading.as_mut(), if !read => read = true,
                waited = wait.as_mut(), if exited.is_none() => exited = Some(waited),
                () = deadline.as_mut() => break None,
            }
        }
    };
    let end = match waited {
        Some(Ok(status)) => status
            .code()
            .map_or(UnrecordedEnd::Signalled, UnrecordedEnd::Exited),
        Some(Err(error)) => return Err(format!("it could not be waited for: {error}")),
        None => {
            // Ended whole, then what its pipes still hold, for a bound: nothing
            // in the sandbox writes once it is gone.
            backend.stop(child).await;
            if !read {
                crate::supervisor::drain_stopped(
                    reading.as_mut(),
                    crate::supervisor::STOPPED_DRAIN,
                )
                .await;
            }
            UnrecordedEnd::TimedOut
        }
    };
    Ok((end, take(&out), take(&err)))
}

/// A stream's end, shared by its reading and the wait, so a stop keeps what
/// was read before it.
type SharedTail = Arc<std::sync::Mutex<Tail>>;

fn shared() -> SharedTail {
    Arc::new(std::sync::Mutex::new(Tail::default()))
}

fn take(tail: &SharedTail) -> Tail {
    let mut tail = tail
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut taken = std::mem::take(&mut *tail);
    keep_last(&mut taken.bytes);
    taken
}

/// Trim `bytes` to its last [`TAIL_BYTES`].
fn keep_last(bytes: &mut Vec<u8>) {
    if bytes.len() > TAIL_BYTES {
        bytes.drain(..bytes.len() - TAIL_BYTES);
    }
}

/// Read a pipe to its end into `into`, keeping its last bytes and counting
/// them all. Read past the bound rather than stopped at it, so a command
/// that prints more than is kept is never held on a full pipe.
async fn capture(pipe: Option<impl tokio::io::AsyncRead + Unpin>, into: SharedTail) {
    use tokio::io::AsyncReadExt as _;

    let Some(mut pipe) = pipe else {
        return;
    };
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut tail = into
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                tail.produced += n as u64;
                tail.bytes.extend_from_slice(&buffer[..n]);
                // Trimmed once it holds twice the bound, so a long stream
                // is not moved for every read.
                if tail.bytes.len() > 2 * TAIL_BYTES {
                    keep_last(&mut tail.bytes);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is kept of a stream is its end, bounded, and every byte it produced
    // is counted, however much it printed.
    #[test]
    fn a_streams_last_bytes_are_kept_to_their_bound_and_every_byte_counted() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut long = vec![b'a'; TAIL_BYTES * 3];
        long.extend_from_slice(b"the end");
        let tail = shared();
        runtime.block_on(capture(Some(long.as_slice()), Arc::clone(&tail)));
        let kept = take(&tail);
        assert_eq!(kept.produced, long.len() as u64);
        assert_eq!(kept.bytes.len(), TAIL_BYTES);
        assert!(kept.bytes.ends_with(b"the end"));

        let short = shared();
        runtime.block_on(capture(Some(&b"all of it"[..]), Arc::clone(&short)));
        assert_eq!(take(&short).bytes, b"all of it");
        let none = shared();
        runtime.block_on(capture(None::<&[u8]>, Arc::clone(&none)));
        assert_eq!(take(&none), Tail::default());
    }
}
