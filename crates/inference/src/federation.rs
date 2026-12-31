//! Anthropic's workload identity federation: an identity token something
//! else issued, exchanged for access that lives minutes or hours.
//!
//! What is here is the exchange, one POST, and what its answers mean. Where
//! the identity token comes from, where the access is kept and when it is
//! exchanged again are the host's, which gives the adapter a
//! [`crate::credential::TokenSource`] over it.
//!
//! - **The identity token goes to one place**, the token endpoint, whatever a
//!   deployment's own endpoint is, and is in no error here.
//! - **It may be spent.** One that names itself by a `jti` is exchanged once,
//!   and one whose exchange was cut off may have been: the endpoint says
//!   neither, only that it refused.
//! - **A refusal says nothing.** Every denial is one `401`, whatever was wrong,
//!   so that nobody can feel out a rule by its answers; the reason is in the
//!   organization's authentication history ([`HISTORY_PAGE`]). A `400` is a
//!   request that names something malformed, and says what.
//!
//! The wire is Anthropic's as its documentation gives it, read 2026-12-22:
//! `https://platform.claude.com/docs/en/manage-claude/wif-reference`.

use std::time::Duration;

use http::HeaderValue;
use oath_core::secret::Secret;
use serde::Deserialize;

use crate::http::{HttpTransport, Reach};

/// Where an identity token is exchanged.
pub const TOKEN_ENDPOINT: &str = "https://api.anthropic.com/v1/oauth/token";

/// Where a person reads why an exchange was refused.
pub const HISTORY_PAGE: &str = "https://platform.claude.com/keys/workload-identity?tab=history";

/// The grant an exchange asks for (RFC 7523).
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The largest identity token the endpoint takes, and so the most the host
/// reads of one.
pub const MAX_IDENTITY_TOKEN_BYTES: usize = 16 * 1024;

/// How long an exchange may take. **Provisional**, as a sign-in's issuer is
/// given: the endpoint answers at once, and thirty seconds covers a slow
/// network.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest access lives, a day, the most a rule may say: an answer that
/// says longer is held to it.
pub const MAX_LIFETIME_SECONDS: u64 = 24 * 60 * 60;

/// The most of the endpoint's words about a malformed request that are told.
const MAX_REASON_CHARS: usize = 300;

/// Whom an exchange is for: identifiers, none of them secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Federation {
    /// The organization.
    pub organization: String,
    /// The federation rule the identity token is judged by.
    pub rule: String,
    /// The rule's service account, where the person names it.
    pub service_account: Option<String>,
    /// The workspace the access is for, where the person names it.
    pub workspace: Option<String>,
}

/// What an exchange gave.
#[derive(Debug)]
pub struct Exchanged {
    /// The access, sent as a bearer.
    pub access: Secret,
    /// How long it lives, in seconds, at most [`MAX_LIFETIME_SECONDS`].
    pub expires_in: u64,
}

/// Why an exchange gave no access. Never carries the identity token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExchangeError {
    /// The identity token was refused, with no reason given.
    #[error("the identity token was refused; Anthropic gives the reason only at {HISTORY_PAGE}")]
    Refused,
    /// Whoever asked was refused, and why.
    #[error("{0}")]
    Denied(String),
    /// The request named something the endpoint does not take, in its words.
    #[error("the token endpoint refused the request: {0}")]
    Invalid(String),
    /// The endpoint could not be reached, was busy or failed: the exchange
    /// may be tried again.
    #[error("the token endpoint did not answer the exchange: {0}")]
    Unavailable(String),
}

#[derive(Deserialize)]
struct Answer {
    access_token: String,
    token_type: Option<String>,
    expires_in: u64,
}

/// Exchange `identity`, an identity token, for access as `federation`, at
/// `endpoint`: [`TOKEN_ENDPOINT`] unless a test's.
///
/// # Errors
///
/// Returns [`ExchangeError`].
pub async fn exchange(
    transport: &dyn HttpTransport,
    endpoint: &str,
    federation: &Federation,
    identity: &Secret,
) -> Result<Exchanged, ExchangeError> {
    let mut body = serde_json::json!({
        "grant_type": GRANT,
        "assertion": identity.expose_to_send(),
        "federation_rule_id": federation.rule,
        "organization_id": federation.organization,
    });
    if let Some(account) = &federation.service_account {
        body["service_account_id"] = account.as_str().into();
    }
    if let Some(workspace) = &federation.workspace {
        body["workspace_id"] = workspace.as_str().into();
    }
    let response = transport
        .post(
            endpoint,
            vec![(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body.to_string().into_bytes(),
            EXCHANGE_TIMEOUT,
            Reach::Anywhere,
        )
        .await
        .map_err(|e| ExchangeError::Unavailable(e.to_string()))?;
    match response.status {
        200 => read(&response.body),
        401 => Err(ExchangeError::Refused),
        status @ (408 | 429 | 500..) => Err(ExchangeError::Unavailable(format!(
            "it answered {status}{}",
            words(&response.body, identity).map_or_else(String::new, |w| format!(" ({w})"))
        ))),
        status => Err(ExchangeError::Invalid(
            words(&response.body, identity).unwrap_or_else(|| format!("it answered {status}")),
        )),
    }
}

/// Where OpenAI exchanges an identity token.
pub const OPENAI_TOKEN_ENDPOINT: &str = "https://auth.openai.com/oauth/token";

/// Exchange `identity`, an identity token the issuer behind `provider` gave, for access as
/// `account`, a service account of OpenAI's, at `endpoint`: [`OPENAI_TOKEN_ENDPOINT`] unless a
/// test's.
///
/// # Errors
///
/// Returns [`ExchangeError`].
pub async fn exchange_at_openai(
    transport: &dyn HttpTransport,
    endpoint: &str,
    provider: &str,
    account: &str,
    identity: &Secret,
) -> Result<Exchanged, ExchangeError> {
    let body = serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "subject_token": identity.expose_to_send(),
        "identity_provider_id": provider,
        "service_account_id": account,
    });
    let response = transport
        .post(
            endpoint,
            vec![(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body.to_string().into_bytes(),
            EXCHANGE_TIMEOUT,
            Reach::Anywhere,
        )
        .await
        .map_err(|e| ExchangeError::Unavailable(e.to_string()))?;
    let said =
        || words(&response.body, identity).map_or_else(String::new, |words| format!(" ({words})"));
    match response.status {
        200 => read(&response.body),
        status @ (408 | 429 | 500..) => Err(ExchangeError::Unavailable(format!(
            "it answered {status}{}",
            said()
        ))),
        status => Err(ExchangeError::Denied(format!(
            "OpenAI refused the identity token, {status}{}; its organization's workload identity \
             settings say which issuer, audience and claims it takes",
            said()
        ))),
    }
}

/// Whether `text` has a JWT's shape: three parts of base64url.
#[must_use]
pub fn is_jwt(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    text.len() <= MAX_IDENTITY_TOKEN_BYTES
        && parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The access of an answer that gives one.
fn read(body: &[u8]) -> Result<Exchanged, ExchangeError> {
    let malformed = |why: &str| ExchangeError::Unavailable(format!("its answer {why}"));
    let answer: Answer =
        serde_json::from_slice(body).map_err(|_| malformed("is not a token response"))?;
    if answer
        .token_type
        .is_some_and(|kind| !kind.eq_ignore_ascii_case("bearer"))
    {
        return Err(malformed("is not a bearer token"));
    }
    if answer.access_token.is_empty() || !answer.access_token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(malformed("holds no token a request can carry"));
    }
    if answer.expires_in == 0 {
        return Err(malformed("holds access that has already expired"));
    }
    Ok(Exchanged {
        access: Secret::new(answer.access_token),
        expires_in: answer.expires_in.min(MAX_LIFETIME_SECONDS),
    })
}

/// The endpoint's own words of an error, on one line, bounded and through the
/// secret gate; nothing where it gave none, or where they quote the identity
/// token back.
fn words(body: &[u8], identity: &Secret) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = value.get("error")?;
    let said = error
        .get("message")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            value
                .get("error_description")
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| error.as_str())?;
    if said.contains(identity.expose_to_send()) {
        return None;
    }
    let line: String = said
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect();
    (!line.is_empty()).then(|| oath_core::secret::redact(&line).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpResponse, TransportError};
    use http::HeaderName;
    use std::sync::Mutex;

    const IDENTITY: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjaSJ9.c2lnbmF0dXJl";

    /// One request: its URL, its headers and its body.
    type Sent = (String, Vec<(HeaderName, HeaderValue)>, Vec<u8>);

    /// A transport that answers one thing and keeps what it was sent.
    #[derive(Debug)]
    struct Answers {
        reply: Result<(u16, String), TransportError>,
        sent: Mutex<Vec<Sent>>,
    }

    impl Answers {
        fn with(status: u16, body: impl ToString) -> Self {
            Self {
                reply: Ok((status, body.to_string())),
                sent: Mutex::default(),
            }
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for Answers {
        async fn post(
            &self,
            url: &str,
            headers: Vec<(HeaderName, HeaderValue)>,
            body: Vec<u8>,
            _timeout: Duration,
            _reach: Reach,
        ) -> Result<HttpResponse, TransportError> {
            self.sent
                .lock()
                .unwrap()
                .push((url.to_owned(), headers, body));
            self.reply.clone().map(|(status, body)| HttpResponse {
                status,
                headers: Vec::new(),
                body: body.into_bytes(),
                peer: None,
            })
        }
    }

    fn federation() -> Federation {
        Federation {
            organization: "01234567-89ab-cdef-0123-456789abcdef".into(),
            rule: "fdrl_01".into(),
            service_account: None,
            workspace: None,
        }
    }

    async fn asked(answers: &Answers, federation: &Federation) -> Result<Exchanged, ExchangeError> {
        exchange(
            answers,
            TOKEN_ENDPOINT,
            federation,
            &Secret::new(IDENTITY.to_owned()),
        )
        .await
    }

    // An exchange is one JSON body holding the identity token and whom it is
    // for, what the person did not name left out, and no credential in a
    // header; its answer is the access and how long it lives.
    #[tokio::test]
    async fn an_exchange_sends_the_identity_token_once_and_reads_the_access() {
        let answers = Answers::with(
            200,
            serde_json::json!({
                "access_token": "sk-ant-oat01-abc", "token_type": "Bearer",
                "expires_in": 600, "scope": "workspace:inference",
            }),
        );
        let got = asked(&answers, &federation()).await.unwrap();
        assert_eq!(got.access.expose_to_send(), "sk-ant-oat01-abc");
        assert_eq!(got.expires_in, 600);
        let mut named = federation();
        named.service_account = Some("svac_01".into());
        named.workspace = Some("wrkspc_01".into());
        asked(&answers, &named).await.unwrap();
        let sent = answers.sent.lock().unwrap();
        let bodies: Vec<serde_json::Value> = sent
            .iter()
            .map(|(url, headers, body)| {
                assert_eq!(url, TOKEN_ENDPOINT);
                assert_eq!(headers.len(), 1, "a content type and nothing else");
                assert!(!format!("{headers:?}").contains(IDENTITY));
                serde_json::from_slice(body).unwrap()
            })
            .collect();
        assert_eq!(
            bodies[0],
            serde_json::json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": IDENTITY,
                "federation_rule_id": "fdrl_01",
                "organization_id": "01234567-89ab-cdef-0123-456789abcdef",
            })
        );
        assert_eq!(bodies[1]["service_account_id"], "svac_01");
        assert_eq!(bodies[1]["workspace_id"], "wrkspc_01");
    }

    // Each answer that gives no access is told as what it is: a denial, which
    // says where its reason is; a malformed request, in the endpoint's words;
    // and an outage, which may be tried again. None quotes the identity token.
    #[tokio::test]
    async fn each_refusal_is_told_as_what_it_is_and_quotes_no_token() {
        let error = |message: &str| {
            serde_json::json!({
                "type": "error", "error": {"type": "invalid_request_error", "message": message},
            })
            .to_string()
        };
        let denied = asked(
            &Answers::with(401, error("Authentication failed")),
            &federation(),
        )
        .await
        .unwrap_err();
        assert_eq!(denied, ExchangeError::Refused);
        assert!(denied.to_string().contains(HISTORY_PAGE));
        let malformed = asked(
            &Answers::with(400, error("workspace_id: must be\na `wrkspc_` id")),
            &federation(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            malformed,
            ExchangeError::Invalid("workspace_id: must be a `wrkspc_` id".into())
        );
        for (status, body) in [
            (400, error(&format!("assertion: {IDENTITY} is malformed"))),
            (403, "<html>".to_owned()),
            (404, String::new()),
        ] {
            let told = asked(&Answers::with(status, body), &federation())
                .await
                .unwrap_err();
            assert_eq!(
                told,
                ExchangeError::Invalid(format!("it answered {status}")),
                "{status}"
            );
        }
        for (status, body) in [
            (429, error("slow down")),
            (500, error("oops")),
            (529, "busy".to_owned()),
            // A `200` that gives nothing a request can carry.
            (200, "<html>".to_owned()),
            (200, r#"{"access_token":"x"}"#.to_owned()),
            (200, r#"{"access_token":"","expires_in":60}"#.to_owned()),
            (200, r#"{"access_token":"a b","expires_in":60}"#.to_owned()),
            (200, r#"{"access_token":"x","expires_in":0}"#.to_owned()),
            (
                200,
                r#"{"access_token":"x","expires_in":60,"token_type":"mac"}"#.to_owned(),
            ),
        ] {
            let told = asked(&Answers::with(status, &body), &federation())
                .await
                .unwrap_err();
            assert!(
                matches!(told, ExchangeError::Unavailable(_)),
                "{status} {body}: {told:?}"
            );
            assert!(!told.to_string().contains(IDENTITY));
        }
        let unreached = Answers {
            reply: Err(TransportError::Connect("no route".into())),
            sent: Mutex::default(),
        };
        assert!(matches!(
            asked(&unreached, &federation()).await.unwrap_err(),
            ExchangeError::Unavailable(_)
        ));
    }

    // An answer that says its access lives for years is held to the longest a
    // rule may give it, so nothing is kept past it.
    #[tokio::test]
    async fn access_said_to_live_past_a_day_is_held_to_one() {
        let answers = Answers::with(
            200,
            serde_json::json!({"access_token": "x", "expires_in": u64::MAX}),
        );
        let got = asked(&answers, &federation()).await.unwrap();
        assert_eq!(got.expires_in, MAX_LIFETIME_SECONDS);
    }
}
