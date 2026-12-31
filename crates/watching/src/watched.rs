//! What is watched: the browsers of a host's agents, or one a person signs in to a site with.

use std::sync::Arc;

use async_trait::async_trait;
use oath_core::ids::{BrowserId, SessionId};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{Request, Response};
use oath_protocol::watching::{
    BrowserGiveBackParams, BrowserGiveBackResult, BrowserInput, BrowserInputParams,
    BrowserInputResult, BrowserListParams, BrowserLookParams, BrowserLookResult,
    BrowserNamedParams, BrowserSummary,
};

/// What a page is of. Each says why it was not done in words for its person.
#[async_trait]
pub trait Watched: Send + Sync + 'static {
    /// What it is being signed in to, said above it, where no agent has it and a person signs in.
    fn signing_in(&self) -> Option<String> {
        None
    }

    /// Those there are.
    async fn list(&self) -> Result<Vec<BrowserSummary>, String>;

    /// One as it is.
    async fn look(
        &self,
        id: BrowserId,
        after: u64,
        wait_ms: u32,
    ) -> Result<BrowserLookResult, String>;

    /// It in their hands.
    async fn take_over(&self, id: BrowserId) -> Result<(), String>;

    /// It given back, `of_mine` being what they said of whether they signed in there without
    /// typing: the site its agent goes on at as them, or the one that is to be said of first.
    async fn give_back(
        &self,
        id: BrowserId,
        of_mine: Option<bool>,
    ) -> Result<BrowserGiveBackResult, String>;

    /// Things done in it by hand, in order.
    async fn input(
        &self,
        id: BrowserId,
        inputs: Vec<BrowserInput>,
    ) -> Result<BrowserInputResult, String>;

    /// It ended.
    async fn end(&self, id: BrowserId) -> Result<(), String>;
}

/// The browsers of a host's agents, asked of it by a client of its.
pub struct Hosts {
    client: Arc<Client>,
    session: Option<SessionId>,
}

impl std::fmt::Debug for Hosts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hosts")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Hosts {
    /// Those of `session`'s agents, or of every session's where none is named.
    #[must_use]
    pub const fn new(client: Arc<Client>, session: Option<SessionId>) -> Self {
        Self { client, session }
    }

    async fn ask(&self, request: Request) -> Result<Response, String> {
        self.client
            .call(request)
            .await
            .map_err(|error| match error {
                ClientError::Server(error) => error.message,
                other => other.to_string(),
            })
    }
}

fn unexpected<T>() -> Result<T, String> {
    Err("the host answered something else".to_owned())
}

#[async_trait]
impl Watched for Hosts {
    async fn list(&self) -> Result<Vec<BrowserSummary>, String> {
        let session_id = self.session;
        match self
            .ask(Request::BrowserList(BrowserListParams { session_id }))
            .await?
        {
            Response::BrowserList(result) => Ok(result.browsers),
            _ => unexpected(),
        }
    }

    async fn look(
        &self,
        browser_id: BrowserId,
        after: u64,
        wait_ms: u32,
    ) -> Result<BrowserLookResult, String> {
        let look = BrowserLookParams {
            browser_id,
            after,
            wait_ms,
        };
        match self.ask(Request::BrowserLook(look)).await? {
            Response::BrowserLook(result) => Ok(result),
            _ => unexpected(),
        }
    }

    async fn take_over(&self, browser_id: BrowserId) -> Result<(), String> {
        let named = BrowserNamedParams { browser_id };
        self.ask(Request::BrowserTakeOver(named)).await.map(|_| ())
    }

    async fn give_back(
        &self,
        browser_id: BrowserId,
        of_mine: Option<bool>,
    ) -> Result<BrowserGiveBackResult, String> {
        let given = BrowserGiveBackParams {
            browser_id,
            of_mine,
        };
        match self.ask(Request::BrowserGiveBack(given)).await? {
            Response::BrowserGiveBack(result) => Ok(result),
            _ => unexpected(),
        }
    }

    async fn input(
        &self,
        browser_id: BrowserId,
        inputs: Vec<BrowserInput>,
    ) -> Result<BrowserInputResult, String> {
        let input = BrowserInputParams { browser_id, inputs };
        match self.ask(Request::BrowserInput(input)).await? {
            Response::BrowserInput(result) => Ok(result),
            _ => unexpected(),
        }
    }

    async fn end(&self, browser_id: BrowserId) -> Result<(), String> {
        let named = BrowserNamedParams { browser_id };
        self.ask(Request::BrowserEnd(named)).await.map(|_| ())
    }
}
