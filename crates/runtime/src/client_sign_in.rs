//! A remote MCP server's sign-in, started by a client through the daemon
//! (item 4).
//!
//! The shell and an editor start a sign-in with `integration.sign_in`; the
//! host runs it with the sign-in a person runs at their terminal
//! ([`crate::extensions::ExtensionHost::sign_in_integration`]): discovery,
//! the client, the consent shown, the attempt with PKCE and the resource
//! indicator, a listener on `127.0.0.1` for the one callback, and the
//! session kept once every check holds, `integration.signed_in` recorded,
//! which wakes every call waiting on it. What differs is who opens the
//! address: the client is given it, with what consent shows, and its person
//! opens it. **The host opens nothing by itself**.
//!
//! **One at a time per integration.** A second request while one is in
//! flight is given the same address and consent, not a second attempt: the
//! person may have closed the tab, or a second client may want to show it,
//! and a second listener would leave one of two browsers coming back to
//! nothing ('s judgment). The listener waits [`crate::sign_in::SIGN_IN_WAIT`],
//! bound, and closes after the one callback it reads, a forged or stale one
//! included, which ends the attempt refused; the person may start another.
//!
//! Nothing here holds a token. The address carries the attempt's `state`
//! and PKCE challenge, never its verifier, and is given to the client that
//! asked, never logged or recorded.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use oath_core::ids::{ExtensionId, PrincipalId};
use oath_core::time::{Clock, Timestamp};
use oath_execution::account::TokenPlace;

use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::ExtensionHost;
use crate::mcp_sign_in::{Consent, SignInRequest};

/// A sign-in a client started, as it is given back to it.
#[derive(Clone, PartialEq, Eq)]
pub struct StartedSignIn {
    /// The integration's extension.
    pub integration_id: ExtensionId,
    /// What the person is shown before they open the address: the
    /// integration, its URL, the authorization server and the scopes.
    pub consent: Consent,
    /// The authorization address the person opens in their browser.
    pub address: String,
    /// Until when the host's listener waits for the browser to come back.
    pub waits_until: Timestamp,
    /// Whether this request found the sign-in already in flight, and was
    /// given its address rather than starting another.
    pub already_started: bool,
}

impl std::fmt::Debug for StartedSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The address is the client's to show its person, not a log's.
        f.debug_struct("StartedSignIn")
            .field("integration_id", &self.integration_id)
            .field("consent", &self.consent)
            .field("waits_until", &self.waits_until)
            .field("already_started", &self.already_started)
            .finish_non_exhaustive()
    }
}

/// What a sign-in in flight shows, once its address is known.
type Shown = Option<Result<(Consent, String, Timestamp), String>>;

/// The sign-ins clients started that are in flight, one per integration.
#[derive(Clone, Default)]
pub struct ClientSignIns {
    in_flight: Arc<Mutex<HashMap<ExtensionId, tokio::sync::watch::Receiver<Shown>>>>,
}

impl std::fmt::Debug for ClientSignIns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSignIns").finish_non_exhaustive()
    }
}

impl ClientSignIns {
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<ExtensionId, tokio::sync::watch::Receiver<Shown>>> {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a sign-in of `integration_id` is in flight.
    #[must_use]
    pub fn in_flight(&self, integration_id: ExtensionId) -> bool {
        self.lock().contains_key(&integration_id)
    }

    /// Start `by`'s sign-in of the integration `integration_id`, or join the
    /// one in flight, and return what its person opens and is shown once
    /// the address is known. The sign-in goes on in the background, its
    /// listener waiting for the browser; once it is back and every check holds,
    /// the session is kept and `integration.signed_in` recorded.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for an integration that is not one
    /// that signs in (a local or an editor's server, a project's not
    /// enabled, one whose credential is not an `OAUTH` binding), and the
    /// sign-in's error when it failed before its address was known:
    /// discovery or registration refused, or the configured client's port
    /// taken.
    pub async fn start(
        &self,
        host: &ExtensionHost,
        clock: Arc<dyn Clock>,
        by: PrincipalId,
        integration_id: ExtensionId,
    ) -> RuntimeResult<StartedSignIn> {
        let name = host.integration_name(integration_id).ok_or_else(|| {
            RuntimeError::Refused(format!("no integration {integration_id} is configured"))
        })?;
        // Refused before anything starts, as at the terminal.
        host.oauth_target(&name)?;
        let (mut shown, already_started) = {
            let mut in_flight = self.lock();
            if let Some(shown) = in_flight.get(&integration_id) {
                (shown.clone(), true)
            } else {
                let (tell, shown) = tokio::sync::watch::channel::<Shown>(None);
                in_flight.insert(integration_id, shown.clone());
                drop(in_flight);
                self.run(host.clone(), clock, by, integration_id, name, tell);
                (shown, false)
            }
        };
        let known = shown
            .wait_for(Option::is_some)
            .await
            .map_err(|_| RuntimeError::Refused("the sign-in ended before it began".to_owned()))?
            .clone();
        match known {
            Some(Ok((consent, address, waits_until))) => Ok(StartedSignIn {
                integration_id,
                consent,
                address,
                waits_until,
                already_started,
            }),
            Some(Err(why)) => Err(RuntimeError::Refused(why)),
            None => unreachable!("waited for it to be known"),
        }
    }

    /// Run the sign-in in the background, telling `tell` the address and
    /// consent once known, or why it failed first; and forget it once it
    /// ends, however it ends.
    fn run(
        &self,
        host: ExtensionHost,
        clock: Arc<dyn Clock>,
        by: PrincipalId,
        integration_id: ExtensionId,
        name: String,
        tell: tokio::sync::watch::Sender<Shown>,
    ) {
        let desk = self.clone();
        tokio::spawn(async move {
            let tell = Arc::new(tell);
            let consent: Arc<Mutex<Option<Consent>>> = Arc::default();
            let present = {
                let consent = Arc::clone(&consent);
                move |shown: &Consent| {
                    *consent
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(shown.clone());
                }
            };
            let open = {
                let tell = Arc::clone(&tell);
                let consent = Arc::clone(&consent);
                let clock = Arc::clone(&clock);
                move |address: &oath_core::secret::Secret| {
                    let Some(consent) = consent
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                    else {
                        return;
                    };
                    let waits = i128::try_from(crate::sign_in::SIGN_IN_WAIT.as_nanos())
                        .unwrap_or(i128::MAX);
                    let waits_until =
                        Timestamp::from_unix_nanos(clock.now().unix_nanos().saturating_add(waits))
                            .unwrap_or_else(|_| clock.now());
                    let _ = tell.send(Some(Ok((
                        consent,
                        address.expose_to_send().to_owned(),
                        waits_until,
                    ))));
                }
            };
            let request = SignInRequest::at(TokenPlace::Keyring);
            match host
                .sign_in_integration(&name, by, &request, &present, &open)
                .await
            {
                Ok(signed) => match &signed.withdrawn {
                    // Told to the person by the next question about one of
                    // its calls.
                    Some(withdrawn) => tracing::info!(
                        integration = %name,
                        rules = withdrawn.rules,
                        grants = withdrawn.grants,
                        "a client's sign-in completed as another account, withdrawing the \
                         answers given for it"
                    ),
                    None => tracing::info!(integration = %name, "a client's sign-in completed"),
                },
                Err(error) => {
                    tracing::warn!(%error, integration = %name, "a client's sign-in did not complete");
                    // Failed before its address was known: the client is told.
                    tell.send_if_modified(|shown| {
                        if shown.is_none() {
                            *shown = Some(Err(error.to_string()));
                            true
                        } else {
                            false
                        }
                    });
                }
            }
            let mut in_flight = desk.lock();
            if in_flight
                .get(&integration_id)
                .is_some_and(|shown| shown.same_channel(&tell.subscribe()))
            {
                in_flight.remove(&integration_id);
            }
        });
    }
}
