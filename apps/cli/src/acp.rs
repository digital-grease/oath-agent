//! `oath acp`'s way to the daemon: its socket, and a daemon started for it
//! where none serves.
//!
//! The daemon it starts is the one `oath daemon run` is, detached from the
//! editor that launched the adapter, so the editor closing ends neither it
//! nor its sessions. It reads `models.toml` as any daemon does, and works by
//! default in the folder the first session the editor opens works in: where the
//! person is working, as `oath daemon run` typed there would.
//!
//! The start is the one every command that needs a daemon makes
//! (`crate::daemon::Start`): the installed binary with the daemon's fixed
//! environment, or the user service when it is installed and the adapter names
//! no data directory or socket of its own.

use std::path::{Path, PathBuf};

use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::envelope::ClientCapability;
use oath_protocol::transport::Endpoint;

/// Reaches the daemon at `endpoint`, starting one if none serves.
#[derive(Debug)]
pub(crate) struct Starting {
    /// The socket.
    pub(crate) endpoint: Endpoint,
    /// The data directory the daemon works in.
    pub(crate) data_dir: PathBuf,
    /// Whether the command line named it.
    pub(crate) data_dir_named: bool,
    /// The socket as the command line named it, passed to a daemon started.
    pub(crate) socket: Option<PathBuf>,
    /// The log filter the command line named, passed to a daemon started.
    pub(crate) log: Option<String>,
}

#[async_trait::async_trait]
impl oath_acp::Connector for Starting {
    fn put_off(&self) -> Option<PathBuf> {
        crate::accounts::state_root().map(|state| state.join("editor-put-off.json"))
    }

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
    /// folder, and wait until it serves: the start every command that needs
    /// a daemon makes, its fixed environment and, with the user service
    /// installed, through the user manager.
    async fn start(&self, near: Option<&Path>) -> Result<(), String> {
        let folder = match near {
            Some(folder) => folder.to_path_buf(),
            None => std::env::current_dir()
                .map_err(|error| format!("this process's folder cannot be read: {error}"))?,
        };
        crate::daemon::Start {
            endpoint: self.endpoint.clone(),
            data_dir: self.data_dir.clone(),
            data_dir_named: self.data_dir_named,
            socket: self.socket.clone(),
            log: self.log.clone(),
            folder,
        }
        .run()
        .await
        .map_err(|not| {
            not.why
                .replace("started for this", "started for this editor")
        })
    }
}
