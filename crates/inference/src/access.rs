//! How a call proves who is calling, whichever provider it goes to.
//!
//! *Who* is a deployment's credential and *where* is its endpoint, and neither says the
//! other: a key, access that is renewed as it is used, or a session a request is signed with
//! ([`Access`]), each sent by one function to every provider. Access refused as it is sent is
//! had again and the call sent once more: what was refused was read by nobody and billed
//! nothing.

use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use oath_core::secret::{CredentialResolver, Secret};
use serde_json::{Value, json};

use crate::aws::{Session, SessionSource};
use crate::credential::{CredentialBinding, TokenError, TokenSource};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{HttpResponse, HttpTransport, Reach, StreamingResponse};
use crate::places::Cloud;
use crate::wire::transport_error;

/// How an adapter gets what each call says of who is calling.
#[derive(Clone)]
pub struct Access {
    kind: Kind,
    /// What every request carries besides: a deployment's `headers`.
    beside: Vec<(HeaderName, HeaderValue)>,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.kind {
            Kind::Key(_) | Kind::Given(_) => "a key",
            Kind::Tokens(_) => "access that is renewed",
            Kind::Signed(_) => "a session that signs",
            Kind::Nobody => "nobody",
        })
    }
}

#[derive(Clone)]
enum Kind {
    /// A key, read by the host's resolver at each call.
    Key(Arc<dyn CredentialResolver>),
    /// A key read already.
    Given(Arc<Secret>),
    /// Access renewed as it is used, asked for at each call.
    Tokens(Arc<dyn TokenSource>),
    /// A session each request is signed with.
    Signed(Arc<dyn SessionSource>),
    /// Nothing: a server that asks nobody.
    Nobody,
}

/// How a provider takes a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyIn {
    /// `Authorization: Bearer`.
    Bearer,
    /// In a header of its own.
    Header(&'static str),
}

/// A call as it is sent, but for who is calling.
pub(crate) struct Call<'a> {
    /// Its credential's, where its server asks for one.
    pub binding: Option<&'a CredentialBinding>,
    pub url: &'a str,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub reach: Reach,
    pub key_in: KeyIn,
}

impl Call<'_> {
    /// Its credential's name.
    fn name(&self) -> &str {
        self.binding.map_or("none", |binding| binding.name.as_str())
    }

    /// Whether it goes to Amazon, whose failures are said its own way.
    fn is_to_amazon(&self) -> bool {
        matches!(crate::places::cloud(self.url), Some(Cloud::Amazon(_)))
    }
}

/// What a call was sent with, which its refusal may be of.
enum Held {
    Token(Secret),
    Session(Arc<Session>),
    Other,
}

/// Why access could not be had, as a failure of a call never sent.
fn not_had(error: TokenError) -> ProviderError {
    match error {
        // A person puts it right; never retried into.
        TokenError::SignedOut(why) => ProviderError::new(ErrorClass::Authentication, why),
        // The issuer could not renew it now: as an outage.
        TokenError::Unavailable(why) => ProviderError::new(ErrorClass::Network, why),
    }
    .not_sent()
}

impl Access {
    const fn of(kind: Kind) -> Self {
        Self {
            kind,
            beside: Vec::new(),
        }
    }

    /// The same, `beside` sent with every request: what its deployment's person has it carry.
    #[must_use]
    pub fn with_headers(mut self, beside: Vec<(HeaderName, HeaderValue)>) -> Self {
        self.beside = beside;
        self
    }

    /// A key, read by `resolver` at each call.
    #[must_use]
    pub fn key(resolver: Arc<dyn CredentialResolver>) -> Self {
        Self::of(Kind::Key(resolver))
    }

    /// The key `key`, for asking a place something before a deployment of it is kept.
    #[must_use]
    pub fn given(key: Secret) -> Self {
        Self::of(Kind::Given(Arc::new(key)))
    }

    /// Access `tokens` gives and renews.
    #[must_use]
    pub fn tokens(tokens: Arc<dyn TokenSource>) -> Self {
        Self::of(Kind::Tokens(tokens))
    }

    /// A session of Amazon's, each request signed with it.
    #[must_use]
    pub fn signed(sessions: Arc<dyn SessionSource>) -> Self {
        Self::of(Kind::Signed(sessions))
    }

    /// None, to a server that asks for none.
    #[must_use]
    pub fn nobody() -> Self {
        Self::of(Kind::Nobody)
    }

    /// Whether what it sends is had again, so a call refused for it may be sent again.
    const fn renews(&self) -> bool {
        matches!(self.kind, Kind::Tokens(_) | Kind::Signed(_))
    }

    /// The headers that say who makes `call`, with `body`, and what they were made of.
    async fn proof(
        &self,
        call: &Call<'_>,
        body: &[u8],
    ) -> Result<(Vec<(HeaderName, HeaderValue)>, Held), ProviderError> {
        let refused = |why: String| ProviderError::new(ErrorClass::Authentication, why).not_sent();
        let shown = |secret: &Secret, key_in| {
            let (name, value) = match key_in {
                KeyIn::Bearer => (
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", secret.expose_to_send()),
                ),
                KeyIn::Header(name) => (
                    HeaderName::from_static(name),
                    secret.expose_to_send().to_owned(),
                ),
            };
            let mut value = HeaderValue::from_str(&value).map_err(|_| {
                refused(format!(
                    "credential binding {} holds material that is not a valid header value",
                    call.name()
                ))
            })?;
            // Kept out of any debug rendering of the request, and out of HPACK's dynamic
            // table on HTTP/2.
            value.set_sensitive(true);
            Ok((name, value))
        };
        match &self.kind {
            Kind::Nobody => Ok((Vec::new(), Held::Other)),
            Kind::Key(resolver) => {
                let Some(binding) = call.binding else {
                    return Ok((Vec::new(), Held::Other));
                };
                let secret = binding
                    .resolve(resolver.as_ref())
                    .map_err(|e| refused(e.to_string()))?;
                Ok((vec![shown(&secret, call.key_in)?], Held::Other))
            }
            Kind::Given(key) => Ok((vec![shown(key, call.key_in)?], Held::Other)),
            Kind::Tokens(tokens) => {
                let secret = tokens.access().await.map_err(not_had)?;
                let mut headers = vec![shown(&secret, KeyIn::Bearer)?];
                if let Some(project) = tokens.quota_project() {
                    let project = HeaderValue::from_str(&project)
                        .map_err(|_| refused("its quota's project is no project".to_owned()))?;
                    headers.push((HeaderName::from_static("x-goog-user-project"), project));
                }
                Ok((headers, Held::Token(secret)))
            }
            Kind::Signed(sessions) => {
                let Some(Cloud::Amazon(scope)) = crate::places::cloud(call.url) else {
                    return Err(refused(format!(
                        "credential binding {} signs requests for Amazon, and this is to none of \
                         its addresses",
                        call.name()
                    )));
                };
                let session = sessions.session().await.map_err(not_had)?;
                let headers = crate::aws::signed(
                    &session,
                    &scope,
                    if body.is_empty() { "GET" } else { "POST" },
                    call.url,
                    &call.headers,
                    body,
                    sessions.now(),
                )
                .map_err(refused)?;
                Ok((headers, Held::Session(session)))
            }
        }
    }

    /// Whether a call sent with `held` and answered `status`, which its provider calls
    /// `code`, is worth sending `again` with other access: it was refused as a credential, and
    /// other could be had. What was refused is told to its source either way.
    ///
    /// # Errors
    ///
    /// Why no other could be had, which says more than the refusal does.
    async fn other(
        &self,
        held: Held,
        status: u16,
        code: Option<&str>,
        again: bool,
    ) -> Result<bool, ProviderError> {
        match (&self.kind, held) {
            (Kind::Tokens(tokens), Held::Token(sent)) if status == 401 => {
                tokens.refused(&sent).await;
                if !again {
                    return Ok(false);
                }
                let other = tokens.access().await.map_err(not_had)?;
                Ok(other.expose_to_send() != sent.expose_to_send())
            }
            (Kind::Signed(sessions), Held::Session(sent))
                if status == 401 || code.is_some_and(crate::aws::session_ended) =>
            {
                sessions.refused(&sent).await;
                if !again {
                    return Ok(false);
                }
                let other = sessions.session().await.map_err(not_had)?;
                Ok(other.access_key_id != sent.access_key_id
                    || other.secret_access_key.expose_to_send()
                        != sent.secret_access_key.expose_to_send())
            }
            _ => Ok(false),
        }
    }

    /// What `url`, a page that lists something, answers, asked as this deployment's calls are
    /// made; `headers` beside.
    ///
    /// # Errors
    ///
    /// Why nothing was asked, or no answer came.
    pub(crate) async fn get(
        &self,
        transport: &dyn HttpTransport,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        reach: Reach,
        key_in: KeyIn,
    ) -> Result<HttpResponse, ProviderError> {
        let call = Call {
            binding: None,
            url,
            headers,
            body: Vec::new(),
            timeout: crate::discovery::DISCOVERY_TIMEOUT,
            reach,
            key_in,
        };
        let (mut headers, _) = self.proof(&call, &[]).await?;
        headers.extend(call.headers.iter().cloned());
        transport
            .get_limited(
                url,
                headers,
                call.timeout,
                reach,
                crate::discovery::MAX_DISCOVERY_BYTES,
            )
            .await
            .map_err(transport_error)
    }

    /// `call`, answered whole.
    pub(crate) async fn send(
        &self,
        transport: &dyn HttpTransport,
        mut call: Call<'_>,
    ) -> Result<HttpResponse, ProviderError> {
        call.headers.extend(self.beside.iter().cloned());
        let mut body = std::mem::take(&mut call.body);
        let mut spare = self.renews().then(|| body.clone());
        loop {
            let (mut headers, held) = self.proof(&call, &body).await?;
            headers.extend(call.headers.iter().cloned());
            let mut response = transport
                .post(call.url, headers, body, call.timeout, call.reach)
                .await
                .map_err(transport_error)?;
            let code = self.read_as_said(&call, &mut response)?;
            let again = self
                .other(held, response.status, code.as_deref(), spare.is_some())
                .await?;
            match spare.take() {
                Some(next) if again => body = next,
                _ => return Ok(response),
            }
        }
    }

    /// `call`, its answer read as it arrives.
    pub(crate) async fn stream(
        &self,
        transport: &dyn HttpTransport,
        mut call: Call<'_>,
    ) -> Result<StreamingResponse, ProviderError> {
        call.headers.extend(self.beside.iter().cloned());
        let mut body = std::mem::take(&mut call.body);
        let mut spare = self.renews().then(|| body.clone());
        loop {
            let (mut headers, held) = self.proof(&call, &body).await?;
            headers.extend(call.headers.iter().cloned());
            let mut response = transport
                .post_streaming(call.url, headers, body, call.timeout, call.reach)
                .await
                .map_err(transport_error)?;
            // What Amazon calls a failure may be in its body alone, which is short.
            let mut code = None;
            if response.status >= 400 && call.is_to_amazon() {
                let mut whole = response
                    .collect()
                    .await
                    .map_err(|e| transport_error(e).reported())?;
                code = self.read_as_said(&call, &mut whole)?;
                response = whole.into();
            }
            let again = self
                .other(held, response.status, code.as_deref(), spare.is_some())
                .await?;
            match spare.take() {
                Some(next) if again => body = next,
                _ => return Ok(response),
            }
        }
    }

    /// What Amazon calls the failure `response` is, its body written as every other
    /// provider's is, so each adapter reads it as it reads its own.
    fn read_as_said(
        &self,
        call: &Call<'_>,
        response: &mut HttpResponse,
    ) -> Result<Option<String>, ProviderError> {
        if response.status < 400 || !call.is_to_amazon() {
            return Ok(None);
        }
        let body: Value = serde_json::from_slice(&response.body).unwrap_or_default();
        let Some(code) = crate::aws::code(response.header("x-amzn-errortype"), &body) else {
            return Ok(None);
        };
        let message = body["message"]
            .as_str()
            .or(body["Message"].as_str())
            .or(body["error"]["message"].as_str())
            .unwrap_or_default()
            .to_owned();
        if let (Kind::Signed(sessions), true) =
            (&self.kind, crate::aws::clock_is_off(&code, &message))
        {
            let theirs = response.header("date").and_then(crate::codes::http_date);
            return Err(ProviderError::new(
                ErrorClass::Authentication,
                format!(
                    "Amazon refused the request's signature for its time: {}. Set this \
                     machine's clock right (`timedatectl set-ntp true`)",
                    clock_said(sessions.now(), theirs)
                ),
            )
            .reported());
        }
        if body["error"].is_null() {
            response.body = json!({ "error": { "type": code, "message": message } })
                .to_string()
                .into_bytes();
        }
        Ok(Some(code))
    }
}

/// A deployment's `headers`, as requests carry them. One that is no header was refused as its
/// file was read.
#[must_use]
pub fn beside(
    headers: &std::collections::BTreeMap<String, String>,
) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            Some((
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(value).ok()?,
            ))
        })
        .collect()
}

/// How far this machine's clock, `ours`, is from `theirs`, in words.
pub(crate) fn clock_said(
    ours: oath_core::time::Timestamp,
    theirs: Option<oath_core::time::Timestamp>,
) -> String {
    let Some(theirs) = theirs else {
        return "this machine's clock is not the provider's".to_owned();
    };
    let apart = (ours.unix_nanos() - theirs.unix_nanos()) / 1_000_000_000;
    if apart.abs() < 30 {
        return "this machine's clock is the provider's to half a minute".to_owned();
    }
    let size = apart.unsigned_abs();
    let size = if size < 120 {
        format!("{size} seconds")
    } else if size < 3_600 {
        format!("{} minutes", size / 60)
    } else {
        let (count, unit) = if size < 86_400 {
            (size / 3_600, "hour")
        } else {
            (size / 86_400, "day")
        };
        format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
    };
    format!(
        "this machine's clock is {size} {} the provider's",
        if apart > 0 { "ahead of" } else { "behind" }
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use oath_core::time::Timestamp;

    use super::*;

    // A computer that keeps its clock in another zone's time is off by hours, and one whose battery
    // has run down by days: each is said as a person would.
    #[test]
    fn how_far_a_clock_is_off_is_said_in_the_largest_unit_it_fills() {
        let epoch = Timestamp::UNIX_EPOCH;
        assert_eq!(
            clock_said(epoch, None),
            "this machine's clock is not the provider's"
        );
        assert_eq!(
            clock_said(epoch, Some(epoch)),
            "this machine's clock is the provider's to half a minute"
        );
        for (seconds, size) in [
            (30, "30 seconds"),
            (119, "119 seconds"),
            (120, "2 minutes"),
            (3_599, "59 minutes"),
            (3_600, "1 hour"),
            (18_000, "5 hours"),
            (86_399, "23 hours"),
            (86_400, "1 day"),
            (172_800, "2 days"),
        ] {
            let later = epoch.saturating_add(Duration::from_secs(seconds));
            assert_eq!(
                clock_said(later, Some(epoch)),
                format!("this machine's clock is {size} ahead of the provider's")
            );
            assert_eq!(
                clock_said(epoch, Some(later)),
                format!("this machine's clock is {size} behind the provider's")
            );
        }
    }
}
