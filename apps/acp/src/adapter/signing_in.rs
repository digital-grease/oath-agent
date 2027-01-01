//! Signing in from the editor to what answers a person's agents: a provider's own page, a key typed on a page of this
//! computer's, or `oath setup` in a terminal; and saying who is signed in.
//!
//! oath itself asks for no account: its person is the operating system's user. What is signed in to here is
//! what their configuration names. Nothing that is typed or given reaches the editor: it opens an address.

use std::sync::Arc;
use std::time::Duration;

use oath_protocol::client::Client;
use oath_protocol::command::{ModelStatusParams, ModelStatusResult, Request, Response};
use oath_protocol::dto::{CredentialSort, CredentialStanding, SignedIn};
use serde_json::{Value, json};

use super::{Adapter, Reply, Ticket, parse};
use crate::page::{Page, Words};
use crate::rpc::{RpcError, code};
use crate::wire::{AuthAccount, AuthMethod, AuthStatus, AuthenticateRequest};
use crate::{By, WayIn};

/// How long a person is waited for on a page. **Provisional**: one who signs in with a second device has found it
/// by then.
const SIGN_IN_WAIT: Duration = Duration::from_secs(600);

/// How long the accounts are looked up before an answer says that it is not known. **Provisional**: a keyring
/// that is locked asks its person first.
const LOOK_WAIT: Duration = Duration::from_secs(2);

/// A page the person was asked to open.
struct Asked<'a> {
    /// The name it was opened under.
    id: String,
    /// Ends where they decline it, or the request it is beside is cancelled.
    declined: std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
}

/// What the host says of it, as the editor is told it; that nobody can say where it does not.
fn told(access: Option<&ModelStatusResult>) -> AuthStatus {
    let Some(access) = access else {
        return AuthStatus {
            state: "unknown",
            accounts: Vec::new(),
        };
    };
    AuthStatus {
        state: match access.state {
            SignedIn::Yes => "authenticated",
            SignedIn::No | SignedIn::NothingSet => "unauthenticated",
            SignedIn::NotNeeded => "not_required",
            SignedIn::Unknown => "unknown",
        },
        // Those alone that are there to be used.
        accounts: (access.credentials.iter())
            .filter(|one| one.standing == CredentialStanding::Usable)
            .map(|one| AuthAccount {
                label: one.name.clone(),
                description: format!(
                    "{}, for {}",
                    match one.sort {
                        CredentialSort::Plan => "ChatGPT plan",
                        CredentialSort::ApiKey => "API key",
                        CredentialSort::Identity => "cloud identity",
                    },
                    one.deployments.join(", ")
                ),
                active: true,
            })
            .collect(),
    }
}

impl Adapter {
    /// The ways in, as the editor offers them: a command only where it runs one in a terminal, and else the words that
    /// say what to type.
    pub(super) fn auth_methods(&self, in_a_terminal: bool) -> Vec<AuthMethod> {
        (self.connector.ways_in().into_iter())
            .map(|way| {
                let (kind, args) = match way.by {
                    By::Terminal { arguments } if in_a_terminal => {
                        (Some("terminal"), Some(arguments))
                    }
                    By::Terminal { .. } | By::Page | By::Key { .. } => (None, None),
                };
                AuthMethod {
                    id: way.id,
                    name: way.name,
                    description: way.description,
                    kind,
                    args,
                }
            })
            .collect()
    }

    /// `authenticate`: done once the person is signed in.
    pub(super) async fn authenticate(
        self: &Arc<Self>,
        ticket: Ticket,
        params: Value,
    ) -> Result<Reply, RpcError> {
        let request: AuthenticateRequest = parse(params)?;
        let way = (self.connector.ways_in().into_iter())
            .find(|way| way.id == request.method_id)
            .ok_or_else(|| {
                RpcError::invalid_params(format!(
                    "there is no way to sign in called {}",
                    oath_core::text::quoted(&request.method_id)
                ))
            })?;
        match &way.by {
            By::Page => self.by_its_page(ticket, &way).await?,
            By::Key { called, uses } => self.by_a_key(ticket, &way, called, uses).await?,
            By::Terminal { .. } => {
                return Err(RpcError::new(
                    code::AUTH_REQUIRED,
                    format!(
                        "{} is done in a terminal: run `{}`",
                        way.name, way.otherwise
                    ),
                ));
            }
        }
        // The host tries again what was refused before.
        let access = self.access(true).await;
        self.tells_access(told(access.as_ref())).await;
        Ok(Reply::of(&json!({})))
    }

    /// Sign in on the provider's own page, which the editor opens.
    async fn by_its_page(&self, ticket: Ticket, way: &WayIn) -> Result<(), RpcError> {
        let (opens, mut addresses) = tokio::sync::mpsc::unbounded_channel::<String>();
        let open = move |address: &str| {
            let _ = opens.send(address.to_owned());
        };
        let mut signing = self.connector.sign_in(&way.id, &open);
        // One is opened again where the provider asks for it again.
        let mut opened: Option<Asked<'_>> = None;
        let until = tokio::time::Instant::now() + SIGN_IN_WAIT;
        let done = loop {
            tokio::select! {
                biased;
                done = &mut signing => break done.map_err(RpcError::internal),
                Some(address) = addresses.recv() => {
                    let message = format!("{}. {}", way.name, way.description);
                    let asked = self.asks_to_open(ticket, way, &address, &message).await;
                    let before = match asked {
                        Ok(asked) => opened.replace(asked),
                        Err(refused) => break Err(refused),
                    };
                    if let Some(before) = before {
                        self.page_is_over(&before.id).await;
                    }
                }
                () = async {
                    match &mut opened {
                        Some(asked) => (&mut asked.declined).await,
                        None => std::future::pending().await,
                    }
                } => break Err(RpcError::cancelled("the page was not opened, and nobody signed in")),
                () = tokio::time::sleep_until(until) => {
                    break Err(RpcError::internal("nobody signed in on that page in time"));
                }
            }
        };
        if let Some(asked) = opened {
            self.page_is_over(&asked.id).await;
        }
        done
    }

    /// Have a key typed on a page of this computer's, and kept.
    async fn by_a_key(
        &self,
        ticket: Ticket,
        way: &WayIn,
        called: &str,
        uses: &str,
    ) -> Result<(), RpcError> {
        let no_page =
            |error: std::io::Error| RpcError::internal(format!("no page could be opened: {error}"));
        let page = Page::asking(Words::key(called, uses), SIGN_IN_WAIT)
            .await
            .map_err(no_page)?;
        let address = page.address().map_err(no_page)?;
        let message = format!(
            "{}. Type it on a page of this computer's: your editor is not given it.",
            way.name
        );
        let mut asked = match self.asks_to_open(ticket, way, &address, &message).await {
            Ok(asked) => asked,
            Err(refused) => {
                page.ends();
                return Err(refused);
            }
        };
        let until = tokio::time::Instant::now() + SIGN_IN_WAIT;
        let mut last = None;
        let done = loop {
            let typed = tokio::select! {
                typed = page.typed(last.take()) => match typed {
                    Ok(typed) => typed,
                    Err(error) => break Err(no_page(error)),
                },
                () = &mut asked.declined => {
                    break Err(RpcError::cancelled("the page was not opened, and no key was given"));
                }
                () = tokio::time::sleep_until(until) => {
                    break Err(RpcError::internal("no key was typed on that page in time"));
                }
            };
            match self.connector.keep_key(&way.id, typed.password()).await {
                Ok(true) => {
                    typed.right().await;
                    break Ok(());
                }
                Ok(false) => last = Some(typed),
                Err(why) => {
                    typed.nothing_came(&why).await;
                    break Err(RpcError::internal(why));
                }
            }
        };
        self.page_is_over(&asked.id).await;
        page.ends();
        done
    }

    /// Have `address` opened for the person beside the request `ticket`: by the editor where it opens pages, and
    /// else in their browser. What is answered ends where they decline it, or the request is cancelled.
    async fn asks_to_open<'a>(
        &'a self,
        ticket: Ticket,
        way: &WayIn,
        address: &str,
        message: &str,
    ) -> Result<Asked<'a>, RpcError> {
        let id = oath_core::ids::EventId::generate().to_string();
        let (opens_pages, request) = {
            let state = self.state();
            let request = state.arrived.get(&ticket).map(|arrived| arrived.id.clone());
            (state.opens_pages, request)
        };
        if !opens_pages {
            if !self.connector.open_page(address).await {
                return Err(RpcError::internal(format!(
                    "no browser could be opened here: run `{}` in a terminal",
                    way.otherwise
                )));
            }
            return Ok(Asked {
                id,
                declined: Box::pin(self.until_cancelled(ticket)),
            });
        }
        let page = json!({
            "requestId": request,
            "mode": "url",
            "elicitationId": id,
            "url": address,
            "message": message,
        });
        let declined = async move {
            let agreed = (self.asked_until_cancelled(ticket, "elicitation/create", page))
                .await
                .is_some_and(|said| said["action"] == "accept");
            // Agreeing is to open the page, and says nothing of what they did there.
            if agreed {
                self.until_cancelled(ticket).await;
            }
        };
        Ok(Asked {
            id,
            declined: Box::pin(declined),
        })
    }

    /// Who is signed in, as the host says, which makes the calls and knows what each came to; nothing where it does
    /// not. Where somebody has signed in just now, `again`, it tries again what was refused before.
    ///
    /// Boxed, since reaching the host may begin what listens to it, which asks this.
    fn access(
        self: &Arc<Self>,
        again: bool,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<ModelStatusResult>> + Send>> {
        let me = Arc::clone(self);
        Box::pin(async move {
            let client = me.host(None).await.ok()?;
            says(&client, again).await
        })
    }

    /// `auth/status`. Where the host takes longer, as one that asks a locked keyring does, what it comes to is told
    /// after.
    pub(super) async fn auth_status(self: &Arc<Self>) -> AuthStatus {
        let mut looking = tokio::spawn(self.access(false));
        let status = match tokio::time::timeout(LOOK_WAIT, &mut looking).await {
            Ok(access) => told(access.ok().flatten().as_ref()),
            Err(_) => {
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    let access = looking.await.ok().flatten();
                    me.tells_access(told(access.as_ref())).await;
                });
                told(None)
            }
        };
        self.state().told_access = Some(status.clone());
        status
    }

    /// Tell the editor who is signed in, where it was told otherwise: the configuration changed, or a prompt came to what
    /// says another. Beside what else there is to do.
    pub(super) fn access_changed(self: &Arc<Self>) {
        let (me, looks) = (Arc::clone(self), self.access(false));
        tokio::spawn(async move {
            let access = looks.await;
            me.tells_access(told(access.as_ref())).await;
        });
    }

    async fn tells_access(&self, status: AuthStatus) {
        let is_news = {
            let mut state = self.state();
            let is_news = state.told_access.as_ref() != Some(&status);
            state.told_access = Some(status.clone());
            is_news
        };
        if is_news {
            let status = serde_json::to_value(&status).unwrap_or_default();
            self.peer.notify("auth/status_update", status).await;
        }
    }

    /// Refuse a session that nobody could answer, its person having to sign in first: where the host says that
    /// every credential its agents are answered by is absent or was refused.
    pub(super) async fn can_be_answered(&self, client: &Client) -> Result<(), RpcError> {
        let access = tokio::time::timeout(LOOK_WAIT, says(client, false)).await;
        if access.is_ok_and(|access| access.is_some_and(|access| access.state == SignedIn::No)) {
            return Err(RpcError::new(
                code::AUTH_REQUIRED,
                "nobody is signed in to any model that is set up: sign in, or run `oath setup` in a \
                 terminal",
            ));
        }
        Ok(())
    }

    /// `refused`, the host's of a new session, as one that says to sign in where no model is set up at all.
    pub(super) async fn refused_unset(&self, client: &Client, refused: RpcError) -> RpcError {
        let access = says(client, false).await;
        if access.is_some_and(|access| access.state == SignedIn::NothingSet) {
            return RpcError {
                code: code::AUTH_REQUIRED,
                ..refused
            };
        }
        refused
    }

    /// What a prompt came to may say another of who is signed in than the editor was told.
    pub(super) fn learns_access(self: &Arc<Self>, ending: Result<(), &RpcError>) {
        let signed_in = (self.state().told_access.as_ref())
            .is_none_or(|told| matches!(told.state, "authenticated" | "not_required"));
        let looks = match ending {
            Ok(()) => !signed_in,
            Err(error) => error.code == code::AUTH_REQUIRED,
        };
        if looks {
            self.access_changed();
        }
    }
}

/// What the host at `client` says of who is signed in.
async fn says(client: &Client, again: bool) -> Option<ModelStatusResult> {
    let asks = Request::ModelStatus(ModelStatusParams { again });
    match client.call(asks).await {
        Ok(Response::ModelStatus(says)) => Some(says),
        _ => None,
    }
}
