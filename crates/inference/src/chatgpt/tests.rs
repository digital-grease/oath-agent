//! The sign-in protocol against a fake issuer: every request it makes is
//! recorded, and its ID tokens are signed with a key made for these tests
//! alone, which signs nothing else.

use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use crate::http::HttpResponse;

/// A 2048-bit RSA key in PKCS #8, made for these tests.
const TEST_KEY_PKCS8: &[&str] = &[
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
const TEST_KEY_N: &str = "qmc4657hgjUzWz129b8lotSe18A2QEpfzYxCV-WfRoj4NxWXmHGXiwLhyh3sloSsKzt1HKv-S_N03xBuE6Bch9d_qQeiey0M-qD5ifoteHEUBpQLqKzqU0qjWeeHhuORY84YmfFNHnFAwtlmTcax6H2h7u2b-jZVSadduBY35dQ4OHBtUKin9-6fLr8sQFY8MJHGEAhEhGGH6m_2ygq0dXJ8QSPD1LlarzEGIdKcqGluckC-B_bcp-16Vii9QCDm4HHM7B7Se_5mac2xl2G5ZE567gxEk0pni1zmSvDniKaZ7F3XsQ1SpljuJi-sqzelM26wJcdyCFdGKC6Wk1x2GQ";
const TEST_KEY_E: &str = "AQAB";

fn test_key() -> ring::signature::RsaKeyPair {
    let der = base64::engine::general_purpose::STANDARD
        .decode(TEST_KEY_PKCS8.concat())
        .unwrap();
    ring::signature::RsaKeyPair::from_pkcs8(&der).unwrap()
}

/// An ID token for `claims`, signed with the test key under `kid`.
fn signed(claims: &serde_json::Value, alg: &str, kid: &str) -> Secret {
    let header = base64url(
        serde_json::json!({ "alg": alg, "kid": kid, "typ": "JWT" })
            .to_string()
            .as_bytes(),
    );
    let body = base64url(claims.to_string().as_bytes());
    let input = format!("{header}.{body}");
    let key = test_key();
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    Secret::new(format!("{input}.{}", base64url(&signature)))
}

#[derive(Debug, Clone)]
struct Seen {
    method: &'static str,
    url: String,
    body: String,
    headers: Vec<(String, String, bool)>,
}

/// An issuer whose answers are queued, and which records what it was asked.
#[derive(Debug, Default)]
struct FakeIssuer {
    answers: Mutex<VecDeque<(u16, String)>>,
    seen: Mutex<Vec<Seen>>,
}

impl FakeIssuer {
    fn answering(answers: &[(u16, serde_json::Value)]) -> Self {
        Self {
            answers: Mutex::new(answers.iter().map(|(s, v)| (*s, v.to_string())).collect()),
            seen: Mutex::default(),
        }
    }

    fn answer(
        &self,
        method: &'static str,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
    ) -> HttpResponse {
        self.seen.lock().unwrap().push(Seen {
            method,
            url: url.to_owned(),
            body: String::from_utf8(body).unwrap(),
            headers: headers
                .iter()
                .map(|(n, v)| {
                    (
                        n.to_string(),
                        v.to_str().unwrap_or("").to_owned(),
                        v.is_sensitive(),
                    )
                })
                .collect(),
        });
        let (status, body) = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("the issuer was asked once more than expected");
        HttpResponse {
            status,
            headers: Vec::new(),
            body: body.into_bytes(),
            peer: None,
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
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
        Ok(self.answer("POST", url, headers, body))
    }

    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer("GET", url, headers, Vec::new()))
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn query(url: &str) -> std::collections::BTreeMap<String, String> {
    url.split_once('?')
        .unwrap()
        .1
        .split('&')
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), percent_decode(v).unwrap())
        })
        .collect()
}

fn jwks() -> serde_json::Value {
    serde_json::json!({ "keys": [
        { "kty": "RSA", "kid": "other", "n": "AQAB", "e": "AQAB" },
        { "kty": "RSA", "kid": "test", "n": TEST_KEY_N, "e": TEST_KEY_E, "alg": "RS256" }
    ]})
}

const NOW: i64 = 1_800_000_000;

fn claims() -> serde_json::Value {
    serde_json::json!({
        "iss": "https://auth.openai.com",
        "sub": "user-abc",
        "aud": "oaiapp_issued",
        "exp": NOW + 3600,
        "iat": NOW,
        "nonce": "the-nonce",
        "email": "person@example.com"
    })
}

// OpenAI's sign-in step 2: a first sign-in registers as the app itself with the
// host's identity and every scope, under PKCE's S256, and returns to the exact
// loopback callback; nothing here is the verifier.
#[test]
fn a_first_sign_in_registers_the_app_with_the_hosts_identity_under_pkce() {
    let attempt = Attempt::new(ClientChoice::Register, PREFERRED_PORT).unwrap();
    let host = new_host_id().unwrap();
    let url = attempt.authorization_url(&Issuer::openai(), &host);
    assert!(
        url.expose_to_send()
            .starts_with("https://auth.openai.com/api/accounts/authorize?")
    );
    let q = query(url.expose_to_send());
    assert_eq!(q["client_id"], REGISTER_CLIENT);
    assert_eq!(q["agent_name_hint"], "oath-agent");
    assert_eq!(q["ext_agent_host_id"], host);
    assert_eq!(q["redirect_uri"], "http://127.0.0.1:1455/auth/callback");
    assert_eq!(q["scope"], SCOPES);
    assert_eq!(q["resource"], "https://api.openai.com/v1");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["state"], attempt.state);
    assert_eq!(q["nonce"], attempt.nonce);
    assert_eq!(q["code_challenge"].len(), 43);
    assert!(!q.contains_key("id_token_hint"));
    // The verifier is never sent, and two attempts share nothing.
    assert!(
        !url.expose_to_send()
            .contains(attempt.verifier.expose_to_send())
    );
    let again = Attempt::new(ClientChoice::Register, PREFERRED_PORT).unwrap();
    assert_ne!(again.state, attempt.state);
    assert_ne!(again.nonce, attempt.nonce);
    assert!(valid_host_id(&host) && !valid_host_id("urn:uuid:not-a-uuid"));
    assert_ne!(host, new_host_id().unwrap());
}

// A returning account signs in with its issued client and its hints, and never
// names the app for registration again.
#[test]
fn a_returning_sign_in_uses_the_issued_client_and_its_hints() {
    let attempt = Attempt::new(
        ClientChoice::Returning {
            client_id: "oaiapp_issued".into(),
            id_token_hint: Some(Secret::new("old.id.token".into())),
            login_hint: Some("person@example.com".into()),
        },
        54321,
    )
    .unwrap();
    let q = query(
        attempt
            .authorization_url(&Issuer::openai(), "urn:uuid:x")
            .expose_to_send(),
    );
    assert_eq!(q["client_id"], "oaiapp_issued");
    assert_eq!(q["id_token_hint"], "old.id.token");
    assert_eq!(q["login_hint"], "person@example.com");
    assert_eq!(q["redirect_uri"], "http://127.0.0.1:54321/auth/callback");
    assert!(!q.contains_key("agent_name_hint"));
}

// OpenAI's sign-in step 3: the state is checked first; a decline stops; a
// new registration must be issued a client, and a returning one keeps its
// own.
#[test]
fn a_callback_is_this_attempts_and_names_the_right_client() {
    let register = Attempt::new(ClientChoice::Register, PREFERRED_PORT).unwrap();
    let state = register.state.clone();
    let callback = |extra: &str| {
        Callback::read(&format!(
            "/auth/callback?state={state}&code=the%2Bcode{extra}"
        ))
        .unwrap()
    };
    let (client, code) = register
        .accept(&callback(
            "&client_id=oaiapp_new&scope=openid+chatgpt.tokens.use.direct",
        ))
        .unwrap();
    assert_eq!(client, "oaiapp_new");
    assert_eq!(code.expose_to_send(), "the+code");
    assert!(matches!(
        register.accept(&callback("")),
        Err(SignInError::NoClientIssued)
    ));
    assert!(matches!(
        register.accept(&callback("&client_id=dynamic_agent_client")),
        Err(SignInError::NoClientIssued)
    ));
    assert!(matches!(
        register.accept(&callback("&error=access_denied")),
        Err(SignInError::Denied(e)) if e == "access_denied"
    ));
    let foreign =
        Callback::read("/auth/callback?state=someone-else&code=x&client_id=oaiapp_new").unwrap();
    assert!(matches!(
        register.accept(&foreign),
        Err(SignInError::StateMismatch)
    ));

    let returning = Attempt::new(
        ClientChoice::Returning {
            client_id: "oaiapp_mine".into(),
            id_token_hint: None,
            login_hint: None,
        },
        PREFERRED_PORT,
    )
    .unwrap();
    let back = |extra: &str| {
        Callback::read(&format!(
            "/auth/callback?state={}&code=c{extra}",
            returning.state
        ))
        .unwrap()
    };
    assert_eq!(returning.accept(&back("")).unwrap().0, "oaiapp_mine");
    assert_eq!(
        returning.accept(&back("&client_id=oaiapp_mine")).unwrap().0,
        "oaiapp_mine"
    );
    assert!(matches!(
        returning.accept(&back("&client_id=oaiapp_other")),
        Err(SignInError::ClientMismatch)
    ));
    // Only the callback's own path is read, and a broken escape is no
    // callback at all.
    assert!(Callback::read("/callback?state=s&code=c").is_none());
    assert!(Callback::read("/auth/callback?code=%zz").is_none());
}

// OpenAI's sign-in step 3 and token reference: the code is exchanged as a
// form with the issued client, the verifier, the same callback and the
// resource; the answer's scopes say whether the plan may be used.
#[test]
fn a_code_is_exchanged_with_the_issued_client_and_its_verifier() {
    let issuer = FakeIssuer::answering(&[(
        200,
        serde_json::json!({
            "access_token": "access-1", "refresh_token": "refresh-1", "id_token": "id-1",
            "token_type": "Bearer", "expires_in": 3600,
            "scope": "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
            "earliest_refresh_at": NOW + 600
        }),
    )]);
    let attempt = Attempt::new(ClientChoice::Register, PREFERRED_PORT).unwrap();
    let tokens = block_on(attempt.exchange(
        &issuer,
        &Issuer::openai(),
        "oaiapp_new",
        &Secret::new("the code".into()),
    ))
    .unwrap();
    assert_eq!(tokens.access.expose_to_send(), "access-1");
    assert_eq!(
        tokens.refresh.as_ref().unwrap().expose_to_send(),
        "refresh-1"
    );
    assert_eq!(tokens.expires_in, 3600);
    assert_eq!(tokens.earliest_refresh_at, Some(NOW + 600));
    assert!(tokens.uses_plan());
    let seen = &issuer.seen()[0];
    assert_eq!(
        (seen.method, seen.url.as_str()),
        ("POST", "https://auth.openai.com/api/accounts/oauth/token")
    );
    let body: std::collections::BTreeMap<_, _> = seen
        .body
        .split('&')
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), percent_decode(v).unwrap())
        })
        .collect();
    assert_eq!(body["grant_type"], "authorization_code");
    assert_eq!(body["client_id"], "oaiapp_new");
    assert_eq!(body["code"], "the code");
    assert_eq!(body["code_verifier"], attempt.verifier.expose_to_send());
    assert_eq!(body["redirect_uri"], attempt.redirect_uri);
    assert_eq!(body["resource"], RESOURCE);
    // Nothing of a token prints.
    let shown = format!("{tokens:?}{attempt:?}");
    assert!(
        !shown.contains("access-1") && !shown.contains("refresh-1"),
        "{shown}"
    );
    assert!(
        !shown.contains(attempt.verifier.expose_to_send()),
        "{shown}"
    );

    let declined = FakeIssuer::answering(&[(
        200,
        serde_json::json!({ "access_token": "a", "token_type": "Bearer", "expires_in": 3600, "scope": "openid email" }),
    )]);
    let tokens = block_on(attempt.exchange(
        &declined,
        &Issuer::openai(),
        "oaiapp_new",
        &Secret::new("c".into()),
    ))
    .unwrap();
    assert!(
        !tokens.uses_plan(),
        "without the plan scope the plan is not used"
    );
    let refused = FakeIssuer::answering(&[(400, serde_json::json!({ "error": "invalid_grant" }))]);
    assert!(matches!(
        block_on(attempt.exchange(&refused, &Issuer::openai(), "oaiapp_new", &Secret::new("c".into()))),
        Err(SignInError::Issuer { status: 400, code: Some(c) }) if c == "invalid_grant"
    ));
}

// OpenAI's refresh errors: a token the issuer will no longer renew ends the
// session; an unknown client is said so; a failure to reach it keeps the
// session.
#[test]
fn a_renewal_ends_the_session_only_for_the_codes_that_end_it() {
    let renewed = FakeIssuer::answering(&[(
        200,
        serde_json::json!({ "access_token": "access-2", "refresh_token": "refresh-2", "token_type": "Bearer", "expires_in": 3600, "scope": "chatgpt.tokens.use.direct" }),
    )]);
    let tokens = block_on(refresh(
        &renewed,
        &Issuer::openai(),
        "oaiapp_mine",
        &Secret::new("refresh-1".into()),
    ))
    .unwrap();
    assert_eq!(tokens.refresh.unwrap().expose_to_send(), "refresh-2");
    let body = &renewed.seen()[0].body;
    assert!(
        body.contains("grant_type=refresh_token") && body.contains("client_id=oaiapp_mine"),
        "{body}"
    );
    assert!(
        !body.contains("scope="),
        "the grant is kept by sending no scope"
    );

    for code in UNUSABLE {
        let issuer = FakeIssuer::answering(&[(400, serde_json::json!({ "error": code }))]);
        assert!(matches!(
            block_on(refresh(&issuer, &Issuer::openai(), "c", &Secret::new("r".into()))),
            Err(RefreshError::Unusable(c)) if c == code
        ));
    }
    let unknown = FakeIssuer::answering(&[(401, serde_json::json!({ "error": "invalid_client" }))]);
    assert!(matches!(
        block_on(refresh(
            &unknown,
            &Issuer::openai(),
            "c",
            &Secret::new("r".into())
        )),
        Err(RefreshError::InvalidClient)
    ));
    let down = FakeIssuer::answering(&[(503, serde_json::json!({ "detail": "unavailable" }))]);
    assert!(matches!(
        block_on(refresh(
            &down,
            &Issuer::openai(),
            "c",
            &Secret::new("r".into())
        )),
        Err(RefreshError::Unavailable(_))
    ));
}

// Signing out revokes the refresh token, naming it as one.
#[test]
fn signing_out_revokes_the_refresh_token() {
    let issuer = FakeIssuer::answering(&[(200, serde_json::json!({}))]);
    block_on(revoke(
        &issuer,
        &Issuer::openai(),
        "oaiapp_mine",
        &Secret::new("refresh-1".into()),
    ))
    .unwrap();
    let seen = &issuer.seen()[0];
    assert_eq!(
        seen.url,
        "https://auth.openai.com/api/accounts/oauth/revoke"
    );
    assert!(
        seen.body.contains("token=refresh-1")
            && seen.body.contains("token_type_hint=refresh_token")
    );
}

// OpenAI's sign-in step 4: an ID token holds only when the issuer's published
// key signed it, the issuer and the audience are right, it has not expired, and
// at a sign-in its nonce is the attempt's.
#[test]
fn an_id_token_holds_only_when_every_check_passes() {
    let check = |token: &Secret, nonce: Option<&str>| {
        let issuer = FakeIssuer::answering(&[(200, jwks())]);
        block_on(validate_id_token(
            &issuer,
            &Issuer::openai(),
            token,
            "oaiapp_issued",
            nonce,
            NOW,
        ))
    };
    let good = signed(&claims(), "RS256", "test");
    let identity = check(&good, Some("the-nonce")).unwrap();
    assert_eq!(identity.subject, "user-abc");
    assert_eq!(identity.email.as_deref(), Some("person@example.com"));
    // A renewal's token is not checked against a sign-in's nonce.
    assert!(check(&good, None).is_ok());

    let with = |field: &str, value: serde_json::Value| {
        let mut c = claims();
        c[field] = value;
        signed(&c, "RS256", "test")
    };
    for (token, why) in [
        (with("iss", "https://evil.example".into()), "another issuer"),
        (with("aud", "oaiapp_other".into()), "another client"),
        (with("aud", serde_json::json!(["x", "y"])), "another client"),
        (with("exp", (NOW - 120).into()), "expired"),
        (with("nonce", "replayed".into()), "nonce"),
        (
            signed(&claims(), "RS256", "unknown-kid"),
            "no published key",
        ),
        (signed(&claims(), "HS256", "test"), "RS256"),
    ] {
        let err = check(&token, Some("the-nonce")).unwrap_err().to_string();
        assert!(err.contains(why), "{why}: {err}");
    }
    assert!(
        check(
            &with("aud", serde_json::json!(["x", "oaiapp_issued"])),
            None
        )
        .is_ok()
    );
    // A token altered after signing does not verify.
    let text = good.expose_to_send();
    let (rest, signature) = text.rsplit_once('.').unwrap();
    let (header, _) = rest.split_once('.').unwrap();
    let forged = format!(
        "{header}.{}.{signature}",
        base64url(
            with("sub", "someone-else".into())
                .expose_to_send()
                .split('.')
                .nth(1)
                .map(|b| from_base64url(b).unwrap())
                .unwrap()
                .as_slice()
        )
    );
    assert!(
        check(&Secret::new(forged), Some("the-nonce"))
            .unwrap_err()
            .to_string()
            .contains("signature")
    );
    assert!(check(&Secret::new("not.a".into()), None).is_err());
    // A token naming no key is checked against each the issuer publishes.
    let unnamed = {
        let header = base64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let body = base64url(claims().to_string().as_bytes());
        let input = format!("{header}.{body}");
        let key = test_key();
        let mut signature = vec![0u8; key.public().modulus_len()];
        key.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        Secret::new(format!("{input}.{}", base64url(&signature)))
    };
    assert!(check(&unnamed, Some("the-nonce")).is_ok());
}

// OpenAI's models and inference step 1: the account's models in the order
// given, those listed for display alone, asked for with the access token as
// a sensitive bearer.
#[test]
fn an_accounts_models_are_its_listed_ones_in_order() {
    let issuer = FakeIssuer::answering(&[(
        200,
        serde_json::json!({ "models": [
            { "slug": "model-b", "display_name": "Model B", "visibility": "list" },
            { "slug": "hidden", "display_name": "Hidden", "visibility": "hide" },
            { "slug": "model-a", "visibility": "list" }
        ]}),
    )]);
    let models = block_on(catalog(
        &issuer,
        &Issuer::openai(),
        &Secret::new("access-1".into()),
    ))
    .unwrap();
    assert_eq!(
        models,
        [
            PlanModel {
                slug: "model-b".into(),
                display_name: "Model B".into()
            },
            PlanModel {
                slug: "model-a".into(),
                display_name: "model-a".into()
            },
        ]
    );
    let seen = &issuer.seen()[0];
    assert_eq!(
        (seen.method, seen.url.as_str()),
        ("GET", "https://api.openai.com/v1/models")
    );
    assert_eq!(
        seen.headers[0],
        (
            "authorization".to_owned(),
            "Bearer access-1".to_owned(),
            true
        )
    );
}

#[test]
fn percent_encoding_round_trips_what_a_query_carries() {
    for text in [
        "plain",
        "a b+c&d=e/f?g",
        "user@example.com",
        "urn:uuid:1-2",
        "ünïcode",
    ] {
        assert_eq!(percent_decode(&percent_encode(text)).unwrap(), text);
    }
    assert_eq!(percent_encode("a b"), "a%20b");
    assert_eq!(percent_decode("a+b").unwrap(), "a b");
    assert!(percent_decode("%4").is_none());
}
