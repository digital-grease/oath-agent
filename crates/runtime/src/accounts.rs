//! A person's ChatGPT accounts, signed in, renewed, signed out.
//!
//! This joins the protocol, `oath_inference::chatgpt`, to the place
//! accounts are kept, `oath_execution::account`:
//!
//! - [`PlanAccount`] is a deployment's [`TokenSource`]: it reads the
//!   account's access at the moment of a call and renews it under the
//!   account's lock when it is about to expire, so two processes never
//!   spend one rotated refresh token;
//! - [`sign_in`] listens on `127.0.0.1`, sends the person's browser to the
//!   issuer, and keeps what comes back once every check holds;
//! - [`sign_out`], [`import`] and [`catalog`] are the rest a person does.
//!
//! No token is logged, recorded or returned to a caller but as a
//! [`Secret`]; the host process alone reads an account.

use std::sync::Arc;
use std::time::Duration;

use oath_core::secret::Secret;
use oath_core::time::{Clock, Timestamp};
use oath_execution::account::{
    AccountError, AccountLock, AccountRecord, AccountStore, AccountTokens, LOCK_WAIT,
    RECORD_VERSION, TokenPlace,
};
use oath_inference::chatgpt::{self, Attempt, Callback, ClientChoice, SignInError};
use oath_inference::credential::{TokenError, TokenSource};
pub use oath_inference::http::HttpTransport;

/// What a command that keeps accounts needs of the crates beneath this one,
/// which the command line does not depend on.
pub use oath_execution::account::{
    AccountRecord as Record, AccountStore as Store, MAX_FILE_BYTES, StateDirectory,
    TokenPlace as Place,
};
pub use oath_inference::chatgpt::{Issuer, PLAN_SCOPE, PlanModel, USAGE_PAGE, new_host_id};

/// The fake issuer, for the command line's tests alone.
#[cfg(feature = "test-issuer")]
pub use oath_inference::chatgpt::testing;

/// The host's HTTPS transport, for a sign-in, a sign-out or a catalog.
///
/// # Errors
///
/// Returns the transport's error when the certificate store cannot be read.
pub fn host_transport() -> Result<Arc<dyn HttpTransport>, oath_inference::http::TransportError> {
    Ok(Arc::new(oath_inference::http::HyperTransport::new()?))
}

/// How long before its access expires an account is renewed. **Provisional**:
/// a token need only be valid when a request reaches OpenAI, so this covers
/// the clocks of this host and the issuer disagreeing and the request's
/// time in flight, and is a small part of the hour an access token lives.
pub const RENEW_BEFORE_SECONDS: i64 = 5 * 60;

/// How long a sign-in waits for the browser to come back. **Provisional**:
/// time to sign in, with a second factor, and consent.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(10 * 60);

/// The most of a callback request read. **Provisional**: a callback's line
/// is a few hundred bytes; a browser's headers fit easily.
pub const MAX_CALLBACK_BYTES: usize = 8 * 1024;

/// How long the listener waits for one connection's request before it
/// answers it with nothing and takes the next. **Provisional**: a browser
/// sends a callback at once; this only keeps a connection that sends
/// nothing from holding the listener.
pub const CALLBACK_READ_WAIT: Duration = Duration::from_secs(10);

fn unix_seconds(at: Timestamp) -> i64 {
    i64::try_from(at.unix_nanos() / 1_000_000_000).unwrap_or(i64::MAX)
}

fn sign_in_again(account: &str) -> String {
    format!("sign in again with `oath model login --account {account}`")
}

/// One account's access, as a deployment on its plan uses it.
#[derive(Clone)]
pub struct PlanAccount {
    store: AccountStore,
    account: String,
    issuer: Issuer,
    transport: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for PlanAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanAccount")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl PlanAccount {
    /// `account`, kept in `store`, renewed at `issuer` over `transport`.
    #[must_use]
    pub fn new(
        store: AccountStore,
        account: impl Into<String>,
        issuer: Issuer,
        transport: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            account: account.into(),
            issuer,
            transport,
            clock,
        }
    }

    fn needs_renewal(&self, record: &AccountRecord) -> bool {
        let now = unix_seconds(self.clock.now());
        let due = record
            .access_expires_at
            .is_none_or(|at| at - now <= RENEW_BEFORE_SECONDS);
        due && record.earliest_refresh_at.is_none_or(|at| now >= at)
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(AccountStore) -> Result<T, AccountError> + Send + 'static,
    ) -> Result<T, TokenError> {
        let store = self.store.clone();
        let account = self.account.clone();
        tokio::task::spawn_blocking(move || work(store))
            .await
            .map_err(|e| TokenError::Unavailable(format!("account {account}: {e}")))?
            .map_err(|e| account_error(&account, e))
    }

    async fn read(&self) -> Result<(AccountRecord, AccountTokens), TokenError> {
        let account = self.account.clone();
        self.blocking(move |store| {
            let record = store
                .read(&account)?
                .ok_or_else(|| AccountError::Unknown(account.clone()))?;
            let tokens = store.tokens(&record)?;
            Ok((record, tokens))
        })
        .await
    }

    async fn renew(&self) -> Result<Secret, TokenError> {
        let account = self.account.clone();
        let lock = self
            .blocking(move |store| store.lock(&account, LOCK_WAIT))
            .await?;
        // Another process may have renewed it while this one waited.
        let (mut record, tokens) = self.read().await?;
        if !self.needs_renewal(&record) {
            return Ok(tokens.access);
        }
        let Some(refresh) = &tokens.refresh else {
            return Err(TokenError::SignedOut(format!(
                "account {} cannot be renewed; {}",
                self.account,
                sign_in_again(&self.account)
            )));
        };
        let renewed = match chatgpt::refresh(
            self.transport.as_ref(),
            &self.issuer,
            &record.client_id,
            refresh,
        )
        .await
        {
            Ok(renewed) => renewed,
            Err(chatgpt::RefreshError::Unavailable(why)) => {
                // The session is kept; a token not yet expired still serves.
                let now = unix_seconds(self.clock.now());
                if record.access_expires_at.is_some_and(|at| at > now) {
                    return Ok(tokens.access);
                }
                return Err(TokenError::Unavailable(why));
            }
            Err(chatgpt::RefreshError::InvalidClient) => {
                // The issued client is gone: the account is forgotten whole,
                // so the next sign-in registers a new one rather than
                // offering the dead client again (OpenAI's errors page).
                let account = self.account.clone();
                let _ = self.blocking(move |store| store.forget(&account)).await;
                return Err(TokenError::SignedOut(format!(
                    "ChatGPT no longer knows the app account {} was signed in with; {}",
                    self.account,
                    sign_in_again(&self.account)
                )));
            }
            Err(ended) => {
                let account = self.account.clone();
                let _ = self.blocking(move |store| store.sign_out(&account)).await;
                return Err(TokenError::SignedOut(format!(
                    "the ChatGPT session of account {} has ended ({ended}); {}",
                    self.account,
                    sign_in_again(&self.account)
                )));
            }
        };
        // The issuer has rotated the refresh token; until the account is
        // written, the one kept here is spent.
        oath_core::failpoint!("account.renewed");
        // The renewal came from the issuer's own token endpoint, so its
        // tokens are kept even when its new ID token cannot be checked now:
        // dropping them would leave only the spent refresh token. One that
        // is checked and does not hold, or names another person, ends the
        // session instead.
        let mut id_token = None;
        if let Some(fresh) = &renewed.id_token {
            match chatgpt::validate_id_token(
                self.transport.as_ref(),
                &self.issuer,
                fresh,
                &record.client_id,
                None,
                unix_seconds(self.clock.now()),
            )
            .await
            {
                Ok(identity) if identity.subject == record.subject => {
                    id_token = Some(Secret::new(fresh.expose_to_send().to_owned()));
                }
                Ok(_) => {
                    return Err(self
                        .end(
                            &record,
                            renewed.refresh.as_ref(),
                            "renewed as another person",
                        )
                        .await);
                }
                Err(chatgpt::SignInError::IdToken(why)) => {
                    return Err(self
                        .end(
                            &record,
                            renewed.refresh.as_ref(),
                            &format!("renewed with an ID token that does not hold ({why})"),
                        )
                        .await);
                }
                Err(unchecked) => {
                    tracing::warn!(account = %self.account, error = %unchecked,
                        "the renewed ID token could not be checked now; the renewal is kept with the account's earlier one");
                }
            }
        }
        let now = self.clock.now();
        record.access_expires_at = Some(
            unix_seconds(now).saturating_add(i64::try_from(renewed.expires_in).unwrap_or(i64::MAX)),
        );
        record.earliest_refresh_at = renewed.earliest_refresh_at;
        if !renewed.scopes.is_empty() {
            record.scopes.clone_from(&renewed.scopes);
        }
        record.saved_at = now.to_rfc3339();
        let access = Secret::new(renewed.access.expose_to_send().to_owned());
        let next = AccountTokens {
            // A renewal that issues no ID token, or one not checked, keeps
            // the earlier one.
            id_token: id_token.or(tokens.id_token),
            access: renewed.access,
            // A rotated refresh token replaces the old; one not rotated is
            // kept, the old still the one the issuer holds.
            refresh: renewed.refresh.or(tokens.refresh),
        };
        let plan = record.scopes.iter().any(|s| s == chatgpt::PLAN_SCOPE);
        self.blocking(move |store| store.save(&record, &next))
            .await?;
        drop(lock);
        if !plan {
            return Err(plan_off(&self.account));
        }
        Ok(access)
    }

    /// End the session of `record` at the issuer, its newest refresh token
    /// `refresh` included, and forget it here; the error that tells the
    /// person why.
    async fn end(&self, record: &AccountRecord, refresh: Option<&Secret>, why: &str) -> TokenError {
        if let Some(refresh) = refresh {
            let _ = chatgpt::revoke(
                self.transport.as_ref(),
                &self.issuer,
                &record.client_id,
                refresh,
            )
            .await;
        }
        let account = self.account.clone();
        let _ = self.blocking(move |store| store.sign_out(&account)).await;
        TokenError::SignedOut(format!(
            "account {} {why}; {}",
            self.account,
            sign_in_again(&self.account)
        ))
    }

    async fn refused(&self, refused: Secret) -> Result<(), TokenError> {
        let account = self.account.clone();
        let _lock = self
            .blocking(move |store| store.lock(&account, LOCK_WAIT))
            .await?;
        let (mut record, tokens) = self.read().await?;
        if tokens.access.expose_to_send() != refused.expose_to_send() {
            // Already renewed by another call or process.
            return Ok(());
        }
        record.access_expires_at = Some(unix_seconds(self.clock.now()));
        self.blocking(move |store| store.save(&record, &tokens))
            .await
    }
}

fn plan_off(account: &str) -> TokenError {
    TokenError::SignedOut(format!(
        "account {account} has not allowed its ChatGPT plan to be used; {}, and allow it",
        sign_in_again(account)
    ))
}

fn account_error(account: &str, error: AccountError) -> TokenError {
    match error {
        AccountError::SignedOut(_) | AccountError::Unknown(_) => TokenError::SignedOut(format!(
            "account {account} is not signed in; {}",
            sign_in_again(account)
        )),
        AccountError::Busy(_) => TokenError::Unavailable(error.to_string()),
        // A file that is not the person's alone, or cannot be read, is not
        // retried into: the person is told.
        other => TokenError::SignedOut(other.to_string()),
    }
}

#[async_trait::async_trait]
impl TokenSource for PlanAccount {
    fn account(&self) -> &str {
        &self.account
    }

    async fn access(&self) -> Result<Secret, TokenError> {
        let (record, tokens) = self.read().await?;
        if !record.scopes.iter().any(|s| s == chatgpt::PLAN_SCOPE) {
            return Err(plan_off(&self.account));
        }
        if self.needs_renewal(&record) {
            return self.renew().await;
        }
        Ok(tokens.access)
    }

    async fn refused(&self, access: &Secret) {
        let access = Secret::new(access.expose_to_send().to_owned());
        if let Err(error) = PlanAccount::refused(self, access).await {
            tracing::warn!(account = %self.account, %error,
                "a refused access token could not be marked for renewal");
        }
    }
}

/// What a person asks of a sign-in.
#[derive(Debug, Clone)]
pub struct SignInRequest {
    /// The account's name.
    pub account: String,
    /// Where its tokens go first; the file when the keyring cannot be used.
    pub place: TokenPlace,
}

/// What a sign-in kept.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// The account's record.
    pub record: AccountRecord,
    /// Whether this was the account's first sign-in on this host.
    pub first: bool,
    /// Whether the person allowed their plan to be used.
    pub plan: bool,
}

/// Why a sign-in did not complete. Never carries a token.
#[derive(Debug, thiserror::Error)]
pub enum SignInFailure {
    /// A step of the protocol failed.
    #[error(transparent)]
    Protocol(#[from] SignInError),
    /// The account could not be kept or read.
    #[error(transparent)]
    Account(#[from] AccountError),
    /// The loopback listener failed.
    #[error("the sign-in's listener failed: {0}")]
    Listener(std::io::Error),
    /// No callback came in time.
    #[error("no sign-in came back within {} minutes", SIGN_IN_WAIT.as_secs() / 60)]
    TimedOut,
    /// A returning sign-in signed in another person.
    #[error(
        "the browser signed in another ChatGPT account than {0}; sign in as that account, or name a new one with `--account`"
    )]
    AnotherPerson(String),
    /// An import named an account still signed in here.
    #[error(
        "account {0} is signed in here; sign it out with `oath model logout {0}` first, or name another with `--account`"
    )]
    SignedIn(String),
    /// The issuer gave no refresh token, so the session could not be kept.
    #[error("the issuer kept no session (no refresh token was given)")]
    NoSession,
}

/// Sign `request.account` in: listen on `127.0.0.1`, hand the
/// authorization URL to `open` (which shows or opens it), wait for the
/// browser to come back, and keep the account once every check holds. `host_id`
/// is this host's identity.
///
/// # Errors
///
/// Returns [`SignInFailure`]; nothing is kept unless every step held.
pub async fn sign_in(
    store: &AccountStore,
    issuer: &Issuer,
    transport: &dyn HttpTransport,
    clock: &dyn Clock,
    host_id: &str,
    request: &SignInRequest,
    open: &(dyn Fn(&Secret) + Send + Sync),
) -> Result<SignedIn, SignInFailure> {
    let previous = store.read(&request.account)?;
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", chatgpt::PREFERRED_PORT)).await
    {
        Ok(listener) => listener,
        Err(_) => tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(SignInFailure::Listener)?,
    };
    let port = listener
        .local_addr()
        .map_err(SignInFailure::Listener)?
        .port();
    let mut client = match &previous {
        // An account whose plan use is off is asked to consent again, which
        // is what signing in again to allow it means (OpenAI's errors page).
        Some(record) => ClientChoice::Returning {
            client_id: record.client_id.clone(),
            consent: !record.scopes.iter().any(|s| s == chatgpt::PLAN_SCOPE),
        },
        None => ClientChoice::Register,
    };
    // A code the issuer refuses is discarded and the person authorizes
    // once more, with the client a registration was just issued, so a
    // refused exchange never registers a second app (OpenAI's sign-in
    // step 4).
    let mut retried = false;
    let (attempt, client_id, tokens) = loop {
        let attempt = Attempt::new(client, port)?;
        open(&attempt.authorization_url(issuer, host_id));
        let callback = tokio::time::timeout(SIGN_IN_WAIT, wait_for_callback(&listener))
            .await
            .map_err(|_| SignInFailure::TimedOut)?
            .map_err(SignInFailure::Listener)?;
        let (client_id, code) = attempt.accept(&callback)?;
        match attempt.exchange(transport, issuer, &client_id, &code).await {
            Ok(tokens) => break (attempt, client_id, tokens),
            Err(SignInError::Issuer {
                code: Some(refused),
                ..
            }) if refused == "invalid_grant" && !retried => {
                retried = true;
                client = ClientChoice::Returning {
                    client_id,
                    consent: false,
                };
            }
            Err(other) => return Err(other.into()),
        }
    };
    drop(listener);
    let id_token = tokens
        .id_token
        .as_ref()
        .ok_or_else(|| SignInError::IdToken("the issuer gave none".to_owned()))?;
    let identity = chatgpt::validate_id_token(
        transport,
        issuer,
        id_token,
        &client_id,
        Some(&attempt.nonce),
        unix_seconds(clock.now()),
    )
    .await?;
    let refresh = tokens.refresh.as_ref().ok_or(SignInFailure::NoSession)?;
    let now = clock.now();
    let plan = tokens.uses_plan();
    let mut record = AccountRecord {
        schema_version: RECORD_VERSION,
        account: request.account.clone(),
        issuer: issuer.issuer.clone(),
        subject: identity.subject.clone(),
        email: identity.email,
        client_id,
        ext_agent_host_id: host_id.to_owned(),
        scopes: tokens.scopes.clone(),
        access_expires_at: Some(
            unix_seconds(now).saturating_add(i64::try_from(tokens.expires_in).unwrap_or(i64::MAX)),
        ),
        earliest_refresh_at: tokens.earliest_refresh_at,
        saved_at: now.to_rfc3339(),
        tokens: None,
    };
    let kept = AccountTokens {
        id_token: Some(Secret::new(id_token.expose_to_send().to_owned())),
        access: Secret::new(tokens.access.expose_to_send().to_owned()),
        refresh: Some(Secret::new(refresh.expose_to_send().to_owned())),
    };
    let record_subject = identity.subject;
    // Under the account's lock, so no renewal in another process writes
    // over this sign-in; the account read again once it is held.
    let lock = hold(store, &request.account).await?;
    let current = store.read(&request.account)?;
    if let Some(record) = &current
        && record.subject != record_subject
    {
        return Err(SignInFailure::AnotherPerson(request.account.clone()));
    }
    let replaced = match &current {
        Some(record) if record.tokens.is_some() => store
            .tokens(record)
            .ok()
            .and_then(|t| t.refresh)
            .map(|refresh| (record.client_id.clone(), refresh)),
        _ => None,
    };
    store.save_anywhere(&mut record, &kept, request.place)?;
    drop(lock);
    // The session this sign-in replaced is ended at the issuer, so no live
    // refresh token is left behind it.
    if let Some((client, refresh)) = replaced {
        let _ = chatgpt::revoke(transport, issuer, &client, &refresh).await;
    }
    Ok(SignedIn {
        record,
        first: previous.is_none(),
        plan,
    })
}

/// Hold `account`'s lock, waiting as renewal does.
async fn hold(store: &AccountStore, account: &str) -> Result<AccountLock, AccountError> {
    let store = store.clone();
    let account = account.to_owned();
    let named = account.clone();
    tokio::task::spawn_blocking(move || store.lock(&account, LOCK_WAIT))
        .await
        .map_err(|e| AccountError::Busy(format!("{named}: {e}")))?
}

/// Read requests on `listener` until one is the callback, answering each:
/// the callback with a page saying the window may be closed, anything else
/// with nothing.
async fn wait_for_callback(listener: &tokio::net::TcpListener) -> std::io::Result<Callback> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let read = tokio::time::timeout(CALLBACK_READ_WAIT, async {
            while buffer.len() < MAX_CALLBACK_BYTES && !buffer.windows(4).any(|w| w == b"\r\n\r\n")
            {
                // Never past the bound, however the request arrives.
                let room = (MAX_CALLBACK_BYTES - buffer.len()).min(chunk.len());
                let n = stream.read(&mut chunk[..room]).await?;
                if n == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..n]);
            }
            Ok::<_, std::io::Error>(())
        })
        .await;
        let line = String::from_utf8_lossy(&buffer);
        let target = line
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("GET "))
            .and_then(|l| l.split(' ').next());
        let callback = match read {
            Ok(Ok(())) => target.and_then(Callback::read),
            _ => None,
        };
        let (status, body) = if callback.is_some() {
            (
                "200 OK",
                "<!doctype html><title>oath-agent</title><p>The sign-in is back with \
                 oath-agent. You can close this window and return to your terminal.</p>",
            )
        } else {
            ("404 Not Found", "")
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
        if let Some(callback) = callback {
            return Ok(callback);
        }
    }
}

/// What signing out did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedOut {
    /// The session was ended at the issuer and forgotten here.
    Revoked,
    /// It was forgotten here, but the issuer could not be told: the person
    /// disconnects the app in ChatGPT's settings.
    ForgottenOnly,
    /// It had no session to end.
    AlreadySignedOut,
}

/// Sign `account` out: end its session at the issuer, then forget its
/// tokens here, keeping its client for a later sign-in.
///
/// # Errors
///
/// Returns [`AccountError`] for an account not kept, or one whose tokens
/// could not be removed.
pub async fn sign_out(
    store: &AccountStore,
    issuer: &Issuer,
    transport: &dyn HttpTransport,
    account: &str,
) -> Result<SignedOut, AccountError> {
    // Under the account's lock, so a renewal in another process cannot
    // write back a session this one ended.
    let _lock = hold(store, account).await?;
    let record = store
        .read(account)?
        .ok_or_else(|| AccountError::Unknown(account.to_owned()))?;
    if record.tokens.is_none() {
        return Ok(SignedOut::AlreadySignedOut);
    }
    let revoked = match store.tokens(&record) {
        Ok(AccountTokens {
            refresh: Some(refresh),
            ..
        }) => chatgpt::revoke(transport, issuer, &record.client_id, &refresh)
            .await
            .is_ok(),
        _ => false,
    };
    store.sign_out(account)?;
    Ok(if revoked {
        SignedOut::Revoked
    } else {
        SignedOut::ForgottenOnly
    })
}

/// The models `account` may use.
///
/// # Errors
///
/// Returns [`TokenError`] when its access cannot be had, and the protocol's
/// error when the API refuses.
pub async fn catalog(account: &PlanAccount) -> Result<Vec<chatgpt::PlanModel>, SignInFailure> {
    let access = account
        .access()
        .await
        .map_err(|e| SignInFailure::Protocol(SignInError::Denied(e.to_string())))?;
    Ok(chatgpt::catalog(account.transport.as_ref(), &account.issuer, &access).await?)
}

/// Keep, as `account`, the credential record OpenAI's self-hosted VM
/// procedure moves: `text`, the record a sign-in on another machine wrote.
/// It keeps this host's identity, never the copied one's.
///
/// # Errors
///
/// Returns [`SignInFailure`] for a record that is not OpenAI's form, names
/// another issuer, or does not allow the plan to be used.
pub fn import(
    store: &AccountStore,
    issuer: &Issuer,
    clock: &dyn Clock,
    host_id: &str,
    account: &str,
    text: &str,
    place: TokenPlace,
) -> Result<AccountRecord, SignInFailure> {
    #[derive(serde::Deserialize)]
    struct Transferred {
        #[serde(default)]
        email: Option<String>,
        issuer: String,
        subject: String,
        client_id: String,
        #[serde(default)]
        id_token: Option<String>,
        access_token: String,
        refresh_token: String,
        #[serde(default)]
        token_type: Option<String>,
        expires_in: i64,
        scopes: Vec<String>,
        saved_at: String,
        // The copied machine's: not kept.
        #[serde(default)]
        #[allow(dead_code)]
        ext_agent_host_id: Option<String>,
    }
    let bad = |why: &str| SignInFailure::Protocol(SignInError::Malformed(why.to_owned()));
    let moved: Transferred = serde_json::from_str(text)
        .map_err(|_| bad("not a Sign in with ChatGPT credential record"))?;
    if moved.issuer != issuer.issuer {
        return Err(bad("the record is another issuer's"));
    }
    if moved
        .token_type
        .as_deref()
        .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
    {
        return Err(bad("the record's token is not a bearer token"));
    }
    if !moved.scopes.iter().any(|s| s == chatgpt::PLAN_SCOPE) {
        return Err(bad("the record does not allow the ChatGPT plan to be used"));
    }
    if moved.client_id == chatgpt::REGISTER_CLIENT || moved.subject.is_empty() {
        return Err(bad("the record names no issued client or person"));
    }
    let saved =
        Timestamp::parse_rfc3339(&moved.saved_at).map_err(|_| bad("its saved_at is not a time"))?;
    // Never over another registration (OpenAI's "Accounts"), nor over a
    // session still signed in here, whose refresh token would be lost
    // unrevoked.
    let _lock = store.lock(account, LOCK_WAIT)?;
    if let Some(kept) = store.read(account)? {
        if kept.subject != moved.subject {
            return Err(SignInFailure::AnotherPerson(account.to_owned()));
        }
        if kept.tokens.is_some() {
            return Err(SignInFailure::SignedIn(account.to_owned()));
        }
    }
    let mut record = AccountRecord {
        schema_version: RECORD_VERSION,
        account: account.to_owned(),
        issuer: moved.issuer,
        subject: moved.subject,
        email: moved.email,
        client_id: moved.client_id,
        ext_agent_host_id: host_id.to_owned(),
        scopes: moved.scopes,
        access_expires_at: Some(unix_seconds(saved).saturating_add(moved.expires_in)),
        earliest_refresh_at: None,
        saved_at: clock.now().to_rfc3339(),
        tokens: None,
    };
    let tokens = AccountTokens {
        id_token: moved.id_token.map(Secret::new),
        access: Secret::new(moved.access_token),
        refresh: Some(Secret::new(moved.refresh_token)),
    };
    store.save_anywhere(&mut record, &tokens, place)?;
    Ok(record)
}

#[cfg(test)]
mod tests;
