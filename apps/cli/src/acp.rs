//! `oath acp`'s way to the daemon: its socket, and a daemon started for it
//! where none serves.
//!
//! The daemon it starts is the one `oath daemon run` is, detached from the
//! editor that launched the adapter, so the editor closing ends neither it
//! nor its sessions. It reads `models.toml` as any daemon does, and works by
//! default in the folder the first session the editor opens works in: where the
//! person is working, as `oath daemon run` typed there would.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::envelope::ClientCapability;
use oath_protocol::transport::Endpoint;
use tokio::io::AsyncReadExt;

/// How long a daemon started for the editor has to begin serving.
///
/// **Provisional.** A host recovers what a stopped one left before it
/// serves, which on a large store takes a while; past this, the editor is told
/// why it waits no longer.
const STARTUP: Duration = Duration::from_secs(60);

/// How much of a failed daemon's standard error the editor is told.
///
/// **Provisional.** Two kibibytes: the end of a daemon's error output says
/// why it stopped, and an editor shows the message in a line or a pop-up,
/// not a log.
const ERROR_TAIL_BYTES: usize = 2 * 1024;

/// Reaches the daemon at `endpoint`, starting one if none serves.
#[derive(Debug)]
pub(crate) struct Starting {
    /// The socket.
    pub(crate) endpoint: Endpoint,
    /// The data directory the daemon works in.
    pub(crate) data_dir: PathBuf,
    /// The socket as the command line named it, passed to a daemon started.
    pub(crate) socket: Option<PathBuf>,
    /// The log filter, passed to a daemon started.
    pub(crate) log: String,
}

#[async_trait::async_trait]
impl oath_acp::Connector for Starting {
    async fn connect(
        &self,
        client_name: &str,
        near: Option<&Path>,
    ) -> Result<(Client, EventStream), String> {
        let connect = || {
            Client::connect(
                &self.endpoint,
                client_name,
                vec![ClientCapability::SupportsMarkdown],
            )
        };
        match connect().await {
            Ok(connected) => return Ok(connected),
            // Nothing serves there: start one.
            Err(ClientError::Transport(_)) => {}
            Err(other) => return Err(other.to_string()),
        }
        self.start(near).await?;
        connect().await.map_err(|error| error.to_string())
    }
}

impl Starting {
    /// Start a detached daemon working in `near`, or this process's own
    /// folder, and wait until it serves.
    async fn start(&self, near: Option<&Path>) -> Result<(), String> {
        let Endpoint::UnixSocket(socket) = &self.endpoint else {
            return Err(format!("no daemon serves {}", self.endpoint.describe()));
        };
        let folder = match near {
            Some(folder) => folder.to_path_buf(),
            None => std::env::current_dir()
                .map_err(|error| format!("this process's folder cannot be read: {error}"))?,
        };
        let program = std::env::current_exe()
            .map_err(|error| format!("this program cannot be found to start a daemon: {error}"))?;
        let mut command = tokio::process::Command::new(program);
        command
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--log")
            .arg(&self.log);
        if let Some(socket) = &self.socket {
            command.arg("--socket").arg(socket);
        }
        command
            .args(["daemon", "run", "--detached", "--workspace"])
            .arg(&folder)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // It outlives this adapter by design.
            .kill_on_drop(false);
        let mut child = command
            .spawn()
            .map_err(|error| format!("a daemon could not be started: {error}"))?;
        let said = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let reading = child.stderr.take().map(|mut stderr| {
            let said = Arc::clone(&said);
            tokio::spawn(async move {
                let mut chunk = [0u8; 1024];
                while let Ok(read) = stderr.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    let mut said = said
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    said.extend_from_slice(&chunk[..read]);
                    let over = said.len().saturating_sub(ERROR_TAIL_BYTES);
                    said.drain(..over);
                }
            })
        });
        let deadline = tokio::time::Instant::now() + STARTUP;
        let mut exited = None;
        let outcome = loop {
            if tokio::net::UnixStream::connect(socket).await.is_ok() {
                break Ok(());
            }
            if exited.is_none()
                && let Ok(Some(status)) = child.try_wait()
            {
                exited = Some(status);
                // Another host may hold the data directory, starting as this
                // one tried to: then its socket is waited for. If none does,
                // this one's failure is the answer.
                if let Ok(lock) = oath_daemon::hold_host_lock(&self.data_dir) {
                    drop(lock);
                    break Err(format!(
                        "the daemon started for this editor stopped ({status})"
                    ));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                break Err(format!(
                    "no daemon began serving {} within {} seconds",
                    socket.display(),
                    STARTUP.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        if let Some(reading) = reading {
            // Let what it said before stopping be read in full.
            if exited.is_some() {
                let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
            } else {
                reading.abort();
            }
        }
        if exited.is_none() {
            // Reaped when it exits, so it is never a zombie of this process.
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
        outcome.map_err(|why| {
            let said = said
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let said = String::from_utf8_lossy(&said);
            let said = said.trim();
            if said.is_empty() {
                why
            } else {
                format!("{why}: {said}")
            }
        })
    }
}
