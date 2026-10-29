//! A fake Sign in with ChatGPT issuer, for tests alone: compiled only for
//! this crate's tests and for another's that asks for the `test-issuer`
//! feature, never into a build that serves a person.
//!
//! It answers as OpenAI's issuer does: it checks PKCE, issues a client to a
//! registration, signs ID tokens with a key made for these tests alone, rotates
//! refresh tokens and refuses one spent twice, and lists models. A test plays the
//! browser with [`FakeIssuer::authorize`].

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use http::{HeaderName, HeaderValue};
use oath_core::secret::Secret;

use super::{Issuer, percent_decode};
use crate::http::{HttpResponse, HttpTransport, Reach, TransportError};

/// A 2048-bit RSA key in PKCS #8, made for these tests and signing nothing
/// else.
pub(crate) const TEST_KEY_PKCS8: &[&str] = &[
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCqZzjrnuGCNTNbPXb1vyWi1J7X",
    "wDZASl/NjEJX5Z9GiPg3FZeYcZeLAuHKHeyWhKwrO3Ucq/5L83TfEG4ToFyH13+pB6J7LQz6oPmJ",
    "+i14cRQGlAuorOpTSqNZ54eG45FjzhiZ8U0ecUDC2WZNxrHofaHu7Zv6NlVJp124Fjfl1Dg4cG1Q",
    "qKf37p8uvyxAVjwwkcYQCESEYYfqb/bKCrR1cnxBI8PUuVqvMQYh0pyoaW5yQL4H9tyn7XpWKL1A",
    "IObgcczsHtJ7/mZpzbGXYblkTnruDESTSmeLXOZK8OeIppnsXdexDVKmWO4mL6yrN6UzbrAlx3II",
    "V0YoLpaTXHYZAgMBAAECggEAJbsV4iwrrDBZ9wOw1cC1lWylYEnd6VXeiS2bmglMv2pAJbhI+Rb7",
    "0mq4so92LaziT29Koubdd5VIZUTmzr81BdocWQHJAyOqSkt+/YNw8oh9QeihfT+OYhN2gIdw3ZgB",
    "fxspHNsOc6VpjMtk6OdMSNmak8Q2g4xozZZ6vLJkvaVnr6kzyXwOMOGrfUmaCvJoSz8Hn8TxXUEp",
    "YJi2I76HTkDsyrz47CbGZmSb980fIN4rkADT5Nz4AEAZU6PKHLQu0lMZ8FBD5qZrJcpHn82t5Jjd",
    "Nx/BoF5p1Oc3fnt84ugi4TMTsgtX+pWwvdTDS7eb/RFKjLnvs6z3BOVkX/bQ9QKBgQDR5tiVEUmN",
    "M7KAb1kIHHD+UNg/+sQGFAJVe24pFe2ZKgo3WvIhAjn4evd+EJxnTaios/Kihhmatz4k9dH/yzQD",
    "gx9Yltd5A4uMw4gLUxS/48cFHYVEV8+9Oh3rvzSGp/U1R1lB2RIWdYGjhQw/5fsCb9zEjfUrwP7P",
    "UkGA3ycJBQKBgQDP063TsVe6MZntM8l+ACwe9XvyzWF5NmWmxlAtEv/3ZwMcr9y+C5heEYqZ2xhM",
    "a8IwfAqNGzO7752mpXyrUkf1G3oCxH7wPZPo1KqB4lmMrhsVQ07JS2eAzAVk8CkLIPOff97AJ5aA",
    "eBDEIWDwQdhBq8Djf+0eCDZqx7ern7J1BQKBgHfyrjPJVDm/oDLq7nrHHf8Gnf05xQkgKBFHXrVV",
    "1ZggQQRPEWyxhAUt5/5/aZFS/J2jb3VWoo0aSAYA/8doDMoxBRmv4WRDFV0UY8rs6D+b36BZtU1P",
    "zOP6sRyGAHMuyd5vbl9Ft6Nj9PhH0K83MlC7MfKUmNUvDa3V+J63ZuwtAoGBAKZDRJdNE0/kCq7X",
    "dWUWIjYKUkTmxgpA2IXZtZ65yolUogq7Lq/jetwW0HlR7FiHBO3g7lgA4RyDD+6YCerNgr+2YaAB",
    "L0RnHwNvz5DlUprXVtdl54vmhUFm9xHPiCZdEEoT9FJp2V+hrlgaFAFhy+6Nx1y5pSsXiuFWMbxd",
    "oFk5AoGBAMUpcM//0r4rrHaXsfzWkcCib1CGST01R5LlKRU4/Yp5VtCXhwlf24f1nTiHR9A1eq83",
    "qFMszIjPt6KBmzFnkk3ZZyEhOuCM1oe7TaqNkJeKS4gChHRhgtlHpur13IAhvgX2AOC+3cRVf8EJ",
    "AcjBHAthaPtmwDmFmz93cCR50Fi7",
];
/// Its modulus, base64url.
pub const TEST_KEY_N: &str = "qmc4657hgjUzWz129b8lotSe18A2QEpfzYxCV-WfRoj4NxWXmHGXiwLhyh3sloSsKzt1HKv-S_N03xBuE6Bch9d_qQeiey0M-qD5ifoteHEUBpQLqKzqU0qjWeeHhuORY84YmfFNHnFAwtlmTcax6H2h7u2b-jZVSadduBY35dQ4OHBtUKin9-6fLr8sQFY8MJHGEAhEhGGH6m_2ygq0dXJ8QSPD1LlarzEGIdKcqGluckC-B_bcp-16Vii9QCDm4HHM7B7Se_5mac2xl2G5ZE567gxEk0pni1zmSvDniKaZ7F3XsQ1SpljuJi-sqzelM26wJcdyCFdGKC6Wk1x2GQ";
/// Its exponent, base64url.
pub const TEST_KEY_E: &str = "AQAB";

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `claims` signed with the test key as an RS256 JWT under key id `test`.
#[must_use]
pub fn sign(claims: &serde_json::Value) -> String {
    let header = base64url(br#"{"alg":"RS256","kid":"test","typ":"JWT"}"#);
    let body = base64url(claims.to_string().as_bytes());
    let input = format!("{header}.{body}");
    let der = base64::engine::general_purpose::STANDARD
        .decode(TEST_KEY_PKCS8.concat())
        .expect("the test key decodes");
    let key = ring::signature::RsaKeyPair::from_pkcs8(&der).expect("the test key is a key");
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("the test key signs");
    format!("{input}.{}", base64url(&signature))
}

/// The test key as a JWKS.
#[must_use]
pub fn jwks() -> serde_json::Value {
    serde_json::json!({ "keys": [
        { "kty": "RSA", "kid": "test", "n": TEST_KEY_N, "e": TEST_KEY_E, "alg": "RS256", "use": "sig" }
    ]})
}

/// The fake issuer's endpoints.
#[must_use]
pub fn issuer() -> Issuer {
    Issuer {
        issuer: "https://auth.test".to_owned(),
        authorization: "https://auth.test/authorize".to_owned(),
        token: "https://auth.test/token".to_owned(),
        revocation: "https://auth.test/revoke".to_owned(),
        jwks: "https://auth.test/jwks".to_owned(),
        api: "https://api.test/v1".to_owned(),
    }
}

/// How the next renewal is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Renewal {
    /// A new access token and a rotated refresh token.
    Rotate,
    /// A `400` with this OAuth error.
    Refuse(String),
    /// A `503`.
    Unavailable,
}

/// What the fake issuer holds and how it answers.
#[derive(Debug)]
pub struct IssuerState {
    /// Who signs in.
    pub subject: String,
    /// Their email.
    pub email: String,
    /// Whether they allow their plan to be used.
    pub plan: bool,
    /// The client a registration is issued.
    pub issued_client: String,
    /// The time ID tokens are issued at, in Unix seconds.
    pub now_unix: i64,
    /// How long an access token lives.
    pub expires_in: u64,
    /// How the next renewal is answered.
    pub renewal: Renewal,
    /// Whether a renewal issues a new ID token too.
    pub id_token_on_renewal: bool,
    /// The models listed, as `(slug, display name, visibility)`.
    pub models: Vec<(String, String, String)>,
    /// How many tokens it has issued.
    pub issued: u32,
    /// The refresh token it will renew; any other is refused as reused.
    pub current_refresh: Option<String>,
    /// The refresh tokens revoked.
    pub revoked: Vec<String>,
    pending: BTreeMap<String, Pending>,
}

#[derive(Debug, Clone)]
struct Pending {
    challenge: String,
    nonce: String,
    client: String,
    redirect_uri: String,
}

impl Default for IssuerState {
    fn default() -> Self {
        Self {
            subject: "user-test".to_owned(),
            email: "person@example.com".to_owned(),
            plan: true,
            issued_client: "oaiapp_test".to_owned(),
            now_unix: 1_800_000_000,
            expires_in: 3600,
            renewal: Renewal::Rotate,
            id_token_on_renewal: false,
            models: vec![(
                "model-plan".to_owned(),
                "Model on a plan".to_owned(),
                "list".to_owned(),
            )],
            issued: 0,
            current_refresh: None,
            revoked: Vec::new(),
            pending: BTreeMap::new(),
        }
    }
}

/// One request the fake issuer was sent, its secrets included, for a test
/// to check.
#[derive(Debug, Clone)]
pub struct Sent {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// Where.
    pub url: String,
    /// Its form or nothing.
    pub body: String,
    /// Its `Authorization` header, if any.
    pub authorization: Option<String>,
}

/// The fake issuer, as a transport.
#[derive(Debug, Default)]
pub struct FakeIssuer {
    /// What it holds; a test changes it between steps.
    pub state: Mutex<IssuerState>,
    sent: Mutex<Vec<Sent>>,
}

impl FakeIssuer {
    /// Every request it was sent.
    #[must_use]
    pub fn sent(&self) -> Vec<Sent> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Play the browser: read the authorization URL, sign the person in as
    /// [`IssuerState`] says, and return the callback's path and query.
    ///
    /// # Panics
    ///
    /// For a URL that is not an authorization request.
    #[must_use]
    pub fn authorize(&self, url: &str) -> String {
        let query = query(
            url.split_once('?')
                .expect("an authorization URL has a query")
                .1,
        );
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(query["code_challenge_method"], "S256");
        let registering = query["client_id"] == super::REGISTER_CLIENT;
        let client = if registering {
            state.issued_client.clone()
        } else {
            query["client_id"].clone()
        };
        state.issued += 1;
        let code = format!("code-{}", state.issued);
        state.pending.insert(
            code.clone(),
            Pending {
                challenge: query["code_challenge"].clone(),
                nonce: query["nonce"].clone(),
                client: client.clone(),
                redirect_uri: query["redirect_uri"].clone(),
            },
        );
        let mut target = format!(
            "{}?code={code}&state={}",
            super::CALLBACK_PATH,
            super::percent_encode(&query["state"])
        );
        if registering {
            target.push_str(&format!("&client_id={client}"));
        }
        target
    }

    fn id_token(state: &IssuerState, client: &str, nonce: Option<&str>) -> String {
        let mut claims = serde_json::json!({
            "iss": issuer().issuer,
            "sub": state.subject,
            "aud": client,
            "email": state.email,
            "iat": state.now_unix,
            "exp": state.now_unix + 3600,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        sign(&claims)
    }

    fn tokens(
        state: &mut IssuerState,
        client: &str,
        nonce: Option<&str>,
        with_id: bool,
    ) -> serde_json::Value {
        state.issued += 1;
        let n = state.issued;
        let refresh = format!("refresh-{n}");
        state.current_refresh = Some(refresh.clone());
        let scope = if state.plan {
            "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
        } else {
            "openid profile email offline_access"
        };
        let mut body = serde_json::json!({
            "access_token": format!("access-{n}"),
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": state.expires_in,
            "scope": scope,
        });
        if with_id {
            body["id_token"] = Self::id_token(state, client, nonce).into();
        }
        body
    }

    fn answer(
        &self,
        method: &'static str,
        url: &str,
        headers: &[(HeaderName, HeaderValue)],
        body: &[u8],
    ) -> HttpResponse {
        let body = String::from_utf8_lossy(body).into_owned();
        let authorization = headers
            .iter()
            .find(|(n, _)| n == http::header::AUTHORIZATION)
            .and_then(|(_, v)| v.to_str().ok())
            .map(str::to_owned);
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Sent {
                method,
                url: url.to_owned(),
                body: body.clone(),
                authorization: authorization.clone(),
            });
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fake = issuer();
        let reply = |status: u16, value: serde_json::Value| HttpResponse {
            status,
            headers: Vec::new(),
            body: value.to_string().into_bytes(),
            peer: None,
        };
        let form = query(&body);
        match (method, url) {
            ("GET", u) if u == fake.jwks => reply(200, jwks()),
            ("GET", u) if u == format!("{}/models", fake.api) => {
                if authorization
                    .as_deref()
                    .is_none_or(|a| !a.starts_with("Bearer access-"))
                {
                    return reply(401, serde_json::json!({ "detail": "unauthorized" }));
                }
                let models: Vec<_> = state
                    .models
                    .iter()
                    .map(|(slug, name, visibility)| serde_json::json!({ "slug": slug, "display_name": name, "visibility": visibility }))
                    .collect();
                reply(200, serde_json::json!({ "models": models }))
            }
            ("POST", u) if u == fake.token => match form.get("grant_type").map(String::as_str) {
                Some("authorization_code") => {
                    use sha2::Digest as _;
                    let Some(pending) = state.pending.remove(&form["code"]) else {
                        return reply(400, serde_json::json!({ "error": "invalid_grant" }));
                    };
                    let challenge =
                        base64url(&sha2::Sha256::digest(form["code_verifier"].as_bytes()));
                    if challenge != pending.challenge
                        || form["client_id"] != pending.client
                        || form["redirect_uri"] != pending.redirect_uri
                        || form.get("resource").map(String::as_str) != Some(super::RESOURCE)
                    {
                        return reply(400, serde_json::json!({ "error": "invalid_grant" }));
                    }
                    let nonce = pending.nonce.clone();
                    reply(
                        200,
                        Self::tokens(&mut state, &pending.client, Some(&nonce), true),
                    )
                }
                Some("refresh_token") => match state.renewal.clone() {
                    Renewal::Unavailable => {
                        reply(503, serde_json::json!({ "detail": "unavailable" }))
                    }
                    Renewal::Refuse(code) => reply(400, serde_json::json!({ "error": code })),
                    Renewal::Rotate => {
                        if state.current_refresh.as_deref()
                            != form.get("refresh_token").map(String::as_str)
                        {
                            return reply(
                                400,
                                serde_json::json!({ "error": "refresh_token_reused" }),
                            );
                        }
                        let with_id = state.id_token_on_renewal;
                        let client = form["client_id"].clone();
                        reply(200, Self::tokens(&mut state, &client, None, with_id))
                    }
                },
                _ => reply(
                    400,
                    serde_json::json!({ "error": "unsupported_grant_type" }),
                ),
            },
            ("POST", u) if u == fake.revocation => {
                if let Some(token) = form.get("token") {
                    state.revoked.push(token.clone());
                    if state.current_refresh.as_deref() == Some(token) {
                        state.current_refresh = None;
                    }
                }
                reply(200, serde_json::json!({}))
            }
            _ => reply(404, serde_json::json!({ "detail": "not found" })),
        }
    }
}

fn query(text: &str) -> BTreeMap<String, String> {
    text.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((percent_decode(k)?, percent_decode(v)?))
        })
        .collect()
}

#[async_trait]
impl HttpTransport for FakeIssuer {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer("POST", url, &headers, &body))
    }

    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer("GET", url, &headers, &[]))
    }
}

/// `material` as a [`Secret`], for a test that holds one.
#[must_use]
pub fn secret(material: &str) -> Secret {
    Secret::new(material.to_owned())
}
