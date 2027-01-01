//! The program that reads a file from outside, in a sandbox of its own.
//!
//! A document, a recording or a picture is a program for whatever reads it, written by
//! whoever made the file. So the host reads none itself: it runs its own executable's
//! hidden subcommand ([`oath_core::look::SUBCOMMAND`]) on a copy of the file, which it is
//! shown read-only and nothing else of the person's: no folder of theirs, no network, no
//! key, no session, and bounds on its memory, its processes and its time. A recording or a
//! video may be gigabytes, and is not copied: the file itself is bound there, read-only,
//! from the handle the host holds ([`ToRead::Open`]). What the
//! program says is read as it says it, no more of it than an answer may be, and held to
//! the form an answer has before any of it is used. One that hangs, that fills its memory
//! or that writes without end is ended, and the file is one that could not be read.
//!
//! It is confined as an agent's command is, by the same spec, filter and restriction. It
//! registers no process and writes no event: it is no act of an agent's, and what comes of
//! it is recorded as the look that asked for it.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oath_core::look::{Answer, Asked, MAX_GIVEN_BYTES, MAX_HEADER_BYTES, SUBCOMMAND};
use oath_core::process::CommandLine;
use oath_core::sandbox::{MountAccess, MountSource, SandboxMount, SandboxSpec};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::executable::HostExecutable;
use super::landlock::Landlock;
use crate::to_read::ToRead;

use super::{
    HostBindings, SandboxBackend, SandboxedChild, SystemLayout, WORKSPACE_TARGET, WorkspaceAccess,
    derive_spec, with_landlock,
};

/// Where the program is in its sandbox.
pub const TARGET: &str = "/opt/oath/bin/oath-look";

/// The most memory it may hold: what it unpacks, what it draws, and what another program
/// of the machine's holds beside it.
///
/// **Provisional.**
pub const MEMORY_BYTES: u64 = 3 << 30;

/// How long it may take.
///
/// **Provisional**: a long document laid out and drawn, or a scan of some forty pages
/// read.
pub const TIMEOUT: Duration = Duration::from_secs(150);

/// How long one that reads a recording or a video may take.
///
/// **Provisional**: ten minutes of a camera's finest video, each frame of it read, and what
/// it is read with ended before that ([`oath_core::look::RECORDING_WITHIN`]).
pub const RECORDING_TIMEOUT: Duration =
    oath_core::look::RECORDING_WITHIN.saturating_add(Duration::from_secs(60));

/// How many run at once: each may hold [`MEMORY_BYTES`].
const AT_ONCE: usize = 3;

/// How many of them read a recording or a video, which may take minutes, so that a document
/// never waits for those.
const RECORDINGS_AT_ONCE: usize = 2;

/// What reads files for a host.
#[derive(Debug, Clone)]
pub struct FileReader {
    backend: Arc<dyn SandboxBackend>,
    executable: HostExecutable,
    landlock: Landlock,
    /// Where each file is copied to be read: a folder of the host's own.
    room: PathBuf,
    turns: Arc<tokio::sync::Semaphore>,
    recordings: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
    recording_timeout: Duration,
}

/// Why a file came to no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReaderError {
    /// This host can run no such program: it has no sandbox.
    #[error("this host has no sandbox to read it in: {0}")]
    Unavailable(String),
    /// It was begun and did not answer.
    #[error("{0}")]
    Unread(String),
}

/// Something that reads files from outside for a host: [`FileReader`], unless a test
/// says.
#[async_trait::async_trait]
pub trait ReadsFiles: Send + Sync + std::fmt::Debug {
    /// What `file` holds of what is `asked`, and what of it is given.
    ///
    /// # Errors
    ///
    /// Returns [`ReaderError`] where nothing answered. A file that would not be read is
    /// an answer.
    async fn read(
        &self,
        file: ToRead,
        asked: &Asked,
    ) -> Result<(Answer, Vec<Vec<u8>>), ReaderError>;
}

#[async_trait::async_trait]
impl ReadsFiles for FileReader {
    async fn read(
        &self,
        file: ToRead,
        asked: &Asked,
    ) -> Result<(Answer, Vec<Vec<u8>>), ReaderError> {
        self.read_in_sandbox(file, asked).await
    }
}

impl FileReader {
    /// One that runs `executable`, the installed binary, under `backend`, each file copied
    /// into a folder of its own below `room` first.
    #[must_use]
    pub fn new(
        backend: Arc<dyn SandboxBackend>,
        executable: HostExecutable,
        landlock: Landlock,
        room: PathBuf,
    ) -> Self {
        Self {
            backend,
            executable,
            landlock,
            room,
            turns: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
            recordings: Arc::new(tokio::sync::Semaphore::new(RECORDINGS_AT_ONCE)),
            timeout: TIMEOUT,
            recording_timeout: RECORDING_TIMEOUT,
        }
    }

    /// The same, ending what takes longer than `timeout`.
    #[must_use]
    pub const fn within(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.recording_timeout = timeout;
        self
    }

    async fn read_in_sandbox(
        &self,
        file: ToRead,
        asked: &Asked,
    ) -> Result<(Answer, Vec<Vec<u8>>), ReaderError> {
        let unavailable = |why: String| ReaderError::Unavailable(why);
        let recorded = oath_core::look::is_a_recording(file.head(), &asked.name);
        let _recording = match recorded {
            true => Some(
                self.recordings
                    .acquire()
                    .await
                    .map_err(|error| unavailable(error.to_string()))?,
            ),
            false => None,
        };
        let timeout = if recorded {
            // What it is read with is told to end before that.
            let left = asked.within.map_or(RECORDING_TIMEOUT, |within| {
                Duration::from_millis(within).saturating_add(Duration::from_secs(60))
            });
            self.recording_timeout.min(left)
        } else {
            self.timeout
        };
        let _turn = self
            .turns
            .acquire()
            .await
            .map_err(|error| unavailable(error.to_string()))?;
        let room = self.room.clone();
        let (bytes, held) = match file {
            ToRead::Bytes(bytes) => (bytes, None),
            // Nothing where the file itself will be.
            ToRead::Open(held) => (Arc::default(), Some(held)),
        };
        let folder = tokio::task::spawn_blocking(move || copied(&room, &bytes))
            .await
            .map_err(|error| unavailable(error.to_string()))?
            .map_err(|error| unavailable(format!("it could not be copied: {error}")))?;
        let layout = SystemLayout::discover();
        let spec = spec(&layout, &self.landlock, held.is_some());
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: Some(self.executable.clone()),
            looked_at: held,
            workspace_root: folder.path().to_path_buf(),
            layout,
            python_runtime: None,
            extensions: std::collections::BTreeMap::new(),
            reserved: crate::reserved::ReservedDirectories::default(),
            egress: None,
            masks: None,
            landlock: self.landlock.step().cloned(),
            toolchain: None,
            files: None,
        };
        let prepared = self
            .backend
            .prepare(&spec, &bindings)
            .await
            .map_err(|refusal| unavailable(refusal.detail))?;
        let command = CommandLine {
            program: TARGET.to_owned(),
            args: vec![SUBCOMMAND.to_owned(), file_target()],
        };
        let spawned = self
            .backend
            .spawn(
                &prepared,
                oath_core::ids::SandboxId::generate(),
                WORKSPACE_TARGET,
                &command,
                true,
            )
            .map_err(|error| unavailable(error.to_string()))?;
        let mut child = SandboxedChild::new(spawned, Arc::clone(&self.backend));
        let asked = serde_json::to_vec(asked).map_err(|error| unavailable(error.to_string()))?;
        let said = tokio::time::timeout(timeout, answered(&mut child, &asked)).await;
        // Ended whole, however it ended, before anything is made of what it said.
        self.backend.stop(&mut child).await;
        drop(folder);
        if child.events().oom_kills > 0 {
            return Err(ReaderError::Unread(format!(
                "reading it took more than the {} GiB of memory a file is read in",
                MEMORY_BYTES >> 30
            )));
        }
        let (said, why) = match said {
            Err(_) => {
                return Err(ReaderError::Unread(format!(
                    "reading it took longer than {} seconds",
                    timeout.as_secs()
                )));
            }
            Ok(Err(why)) => return Err(ReaderError::Unread(why)),
            Ok(Ok(said)) => said,
        };
        tokio::task::spawn_blocking(move || oath_core::look::read(&mut said.as_slice()))
            .await
            .map_err(|error| ReaderError::Unread(error.to_string()))?
            .map_err(|form| {
                tracing::warn!(%form, %why, "a file could not be read");
                ReaderError::Unread("it could not be read: what reads it stopped".to_owned())
            })
    }
}

/// The name a file is read by, whatever its own is.
const FILE: &str = "file";

/// Where it is in its reader's sandbox.
pub(crate) fn file_target() -> String {
    format!("{WORKSPACE_TARGET}/{FILE}")
}

/// `file` alone in a folder of its own below `room`, both the host's user's.
fn copied(room: &std::path::Path, file: &[u8]) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(room)?;
    let folder = tempfile::Builder::new()
        .prefix("look-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(room)?;
    std::fs::write(folder.path().join(FILE), file)?;
    Ok(folder)
}

/// What the program is confined to, the file bound in its place from a handle where it is
/// `held` open.
fn spec(layout: &SystemLayout, landlock: &Landlock, held: bool) -> SandboxSpec {
    let mut spec = derive_spec(WorkspaceAccess::ReadOnly, false, layout);
    if held {
        spec.mounts.push(SandboxMount {
            target: file_target(),
            source: MountSource::LookedAt,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
    }
    spec.mounts.push(SandboxMount {
        target: TARGET.to_owned(),
        source: MountSource::HostBinary,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    spec.limits.memory_max_bytes = Some(
        spec.limits
            .memory_max_bytes
            .map_or(MEMORY_BYTES, |most| most.min(MEMORY_BYTES)),
    );
    spec.limits.max_file_size_bytes = spec.limits.max_file_size_bytes.min(1 << 30);
    with_landlock(spec, landlock)
}

/// Ask the program, and hear what it says: all it said, and the end of what it complained
/// of.
async fn answered(child: &mut SandboxedChild, asked: &[u8]) -> Result<(Vec<u8>, String), String> {
    const MOST: u64 = MAX_GIVEN_BYTES + MAX_HEADER_BYTES as u64 + 64;
    let (Some(mut stdin), Some(stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err("it could not be asked".to_owned());
    };
    let hears = async {
        // One that ended before it was asked says so by what it did not answer.
        let _ = stdin.write_all(asked).await;
        let _ = stdin.shutdown().await;
        drop(stdin);
        let mut said = Vec::new();
        stdout
            .take(MOST + 1)
            .read_to_end(&mut said)
            .await
            .map_err(|error| error.to_string())?;
        if said.len() as u64 > MOST {
            return Err("it said more than an answer may be".to_owned());
        }
        Ok(said)
    };
    let complains = async {
        let mut why = Vec::new();
        let _ = (&mut stderr).take(16 * 1024).read_to_end(&mut why).await;
        // The rest is read and let go, so that it never waits to be heard.
        let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
        String::from_utf8_lossy(&why).into_owned()
    };
    tokio::pin!(hears, complains);
    let mut why = None;
    let said = loop {
        tokio::select! {
            said = &mut hears => break said?,
            said = &mut complains, if why.is_none() => why = Some(said),
        }
    };
    Ok((said, why.unwrap_or_default()))
}
