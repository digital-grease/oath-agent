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
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::first_run::{self, AccessBy, ModelAccess};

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

    fn ways_in(&self) -> Vec<oath_acp::WayIn> {
        // The rest is there where the files cannot be read: setting up says what is wrong with them.
        let declared = first_run::models_access(&ExtensionDirectories::host());
        let mut ways: Vec<oath_acp::WayIn> = (declared.unwrap_or_default().into_iter())
            .filter_map(way_in)
            .collect();
        ways.push(oath_acp::WayIn {
            id: "setup".to_owned(),
            name: "Set up oath in a terminal".to_owned(),
            description:
                "`oath setup` asks which models answer and how each is reached, by a plan, a \
                          key or an identity, and everything else there is to choose."
                    .to_owned(),
            otherwise: "oath setup".to_owned(),
            by: oath_acp::By::Terminal {
                arguments: vec!["--setup".to_owned()],
            },
        });
        ways
    }

    async fn sign_in(
        &self,
        way: &str,
        opens: &(dyn for<'a> Fn(&'a str) + Send + Sync),
    ) -> Result<(), String> {
        let Some(AccessBy::Plan { account }) = declared_as(way) else {
            return Err(format!("there is no account called {way} to sign in to"));
        };
        let signed =
            crate::accounts::signs_in(&account, crate::accounts::Store::Keyring, &|url, _| {
                opens(url.expose_to_send());
            })
            .await
            .map_err(|error| error.to_string())?;
        if signed.plan {
            Ok(())
        } else {
            Err(
                "you are signed in, but did not let oath use your ChatGPT plan, so nothing is \
                 answered by it: sign in again and allow it"
                    .to_owned(),
            )
        }
    }

    async fn keep_key(&self, way: &str, key: &str) -> Result<bool, String> {
        let Some(AccessBy::Key { service, account }) = declared_as(way) else {
            return Err(format!("there is no key called {way}"));
        };
        let Ok(key) = crate::keys::checked_key(key.to_owned()) else {
            return Ok(false);
        };
        let binding = binding_of(way).to_owned();
        let keep = move || {
            let material = first_run::Secret::new(key);
            first_run::store_key(&binding, &service, &account, &material).map(|_| ())
        };
        tokio::task::spawn_blocking(keep)
            .await
            .map_err(|error| error.to_string())?
            .map(|()| true)
            .map_err(|error| format!("the key could not be kept: {error}"))
    }

    async fn open_page(&self, address: &str) -> bool {
        let address = address.to_owned();
        tokio::task::spawn_blocking(move || crate::accounts::opens(&address))
            .await
            .unwrap_or(false)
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

/// What begins the name of a way in by a binding, before the binding's.
const BY_ACCOUNT: &str = "account:";
const BY_KEY: &str = "key:";

/// The binding of the way in called `way`.
fn binding_of(way: &str) -> &str {
    (way.strip_prefix(BY_ACCOUNT))
        .or_else(|| way.strip_prefix(BY_KEY))
        .unwrap_or(way)
}

/// What the way in called `way` is by, as the files have it now.
fn declared_as(way: &str) -> Option<AccessBy> {
    let declared = first_run::models_access(&ExtensionDirectories::host()).ok()?;
    (declared.into_iter())
        .find(|one| one.binding == binding_of(way))
        .map(|one| one.by)
}

/// `access` as a way in, where a person signs in to it or gives it.
fn way_in(access: ModelAccess) -> Option<oath_acp::WayIn> {
    let uses = access.deployments.join(", ");
    let binding = access.binding;
    Some(match access.by {
        AccessBy::Plan { account } => oath_acp::WayIn {
            id: format!("{BY_ACCOUNT}{binding}"),
            name: if account == crate::accounts::DEFAULT_ACCOUNT {
                "Sign in to ChatGPT".to_owned()
            } else {
                format!("Sign in to ChatGPT as {account}")
            },
            description: format!(
                "Your ChatGPT plan then answers for {uses}. You sign in on OpenAI's own page and let \
                 oath use the plan."
            ),
            otherwise: format!("oath model login --account {account}"),
            by: oath_acp::By::Page,
        },
        AccessBy::Key { .. } => oath_acp::WayIn {
            id: format!("{BY_KEY}{binding}"),
            name: format!("Give the API key {binding}"),
            description: format!("For {uses}. It is kept in your keyring."),
            otherwise: format!("oath model key set {binding}"),
            by: oath_acp::By::Key {
                called: binding,
                uses,
            },
        },
        // Nothing of theirs is typed here.
        AccessBy::KeyElsewhere | AccessBy::Identity => return None,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    fn one(binding: &str, by: AccessBy) -> ModelAccess {
        ModelAccess {
            binding: binding.to_owned(),
            deployments: vec!["sonnet".to_owned(), "opus".to_owned()],
            by,
        }
    }

    fn key() -> AccessBy {
        AccessBy::Key {
            service: "oath".to_owned(),
            account: "anthropic".to_owned(),
        }
    }

    fn plan(account: &str) -> AccessBy {
        AccessBy::Plan {
            account: account.to_owned(),
        }
    }

    // Each account and key a person signs in to or gives is a way in, named for the binding it is; what is theirs to give
    // nowhere here is none.
    #[test]
    fn a_way_in_is_what_a_person_can_give_here() {
        let way = way_in(one("plan", plan("work"))).unwrap();
        assert_eq!(way.id, "account:plan");
        assert_eq!(way.name, "Sign in to ChatGPT as work");
        assert_eq!(way.by, oath_acp::By::Page);
        assert_eq!(binding_of(&way.id), "plan");
        let way = way_in(one("anthropic", key())).unwrap();
        assert_eq!(binding_of(&way.id), "anthropic");
        assert!(matches!(way.by, oath_acp::By::Key { .. }));
        assert!(way_in(one("cloud", AccessBy::Identity)).is_none());
        assert!(way_in(one("env", AccessBy::KeyElsewhere)).is_none());
    }
}
