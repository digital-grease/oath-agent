//! The shared client, general over what OpenAI's profile fixes: another
//! authorization server's endpoints, a client that proves itself with a
//! secret, scopes without `openid`, no resource, another callback path.
//! Every request is recorded by a fake server; nothing leaves the host.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use crate::chatgpt::testing::{jwks, sign};

#[derive(Debug, Clone)]
struct Seen {
    url: String,
    body: String,
    headers: Vec<(String, String, bool)>,
}

/// A server whose answers are queued, and which records what it was asked.
#[derive(Debug, Default)]
struct FakeServer {
    answers: Mutex<VecDeque<(u16, String)>>,
    seen: Mutex<Vec<Seen>>,
}

impl FakeServer {
    fn answering(answers: &[(u16, serde_json::Value)]) -> Self {
        Self {
            answers: Mutex::new(answers.iter().map(|(s, v)| (*s, v.to_string())).collect()),
            seen: Mutex::default(),
        }
    }

    fn answer(
        &self,
        url: &str,
        headers: &[(HeaderName, HeaderValue)],
        body: Vec<u8>,
    ) -> HttpResponse {
        self.seen.lock().unwrap().push(Seen {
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
            .expect("the server was asked once more than expected");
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
impl HttpTransport for FakeServer {
    async fn post(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer(url, &headers, body))
    }

    async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        _timeout: Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer(url, &headers, Vec::new()))
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn pairs(text: &str) -> BTreeMap<String, String> {
    text.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), percent_decode(v).unwrap())
        })
        .collect()
}

fn keys(text: &str) -> Vec<String> {
    text.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap().0.to_owned())
        .collect()
}

/// An authorization server as an MCP server's might be: its own issuer, no
/// revocation, no published keys.
fn server() -> AuthorizationServer {
    AuthorizationServer {
        issuer: "https://login.example".to_owned(),
        authorization_endpoint: "https://login.example/oauth2/authorize".to_owned(),
        token_endpoint: "https://login.example/oauth2/token".to_owned(),
        revocation_endpoint: None,
        jwks_uri: None,
        reach: crate::http::Reach::Anywhere,
        iss_in_callback: false,
    }
}

fn request(scopes: &[&str], resource: Option<&str>) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: "client-123".to_owned(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        resource: resource.map(str::to_owned),
        parameters: Vec::new(),
    }
}

fn tokens_body() -> serde_json::Value {
    serde_json::json!({
        "access_token": "access-1", "refresh_token": "refresh-1",
        "token_type": "Bearer", "expires_in": 600, "scope": "files.read"
    })
}

// The attempt is general over its server, its client, its scopes, its resource
// and its callback path; a profile's own parameters follow the client and
// precede the standard ones; PKCE's challenge is S256 of a verifier never sent.
#[test]
fn an_attempt_is_general_over_its_server_client_scopes_resource_and_callback_path() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    assert_eq!(attempt.redirect_uri, "http://127.0.0.1:40123/callback");
    let mut asked = request(
        &["files.read", "files.write"],
        Some("https://mcp.example/api"),
    );
    asked.parameters = vec![("audience".to_owned(), "tools".to_owned())];
    let url = attempt.authorization_url(&server(), &asked);
    let url = url.expose_to_send();
    let (endpoint, query) = url.split_once('?').unwrap();
    assert_eq!(endpoint, "https://login.example/oauth2/authorize");
    assert_eq!(
        keys(query),
        [
            "client_id",
            "audience",
            "response_type",
            "redirect_uri",
            "scope",
            "resource",
            "state",
            "code_challenge_method",
            "code_challenge"
        ]
    );
    let q = pairs(query);
    assert_eq!(q["client_id"], "client-123");
    assert_eq!(q["scope"], "files.read files.write");
    assert_eq!(q["resource"], "https://mcp.example/api");
    assert_eq!(q["redirect_uri"], "http://127.0.0.1:40123/callback");
    assert_eq!(q["state"], attempt.state);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], attempt.challenge());
    assert!(!url.contains(attempt.verifier.expose_to_send()));

    // No scopes and no resource send neither.
    let bare = attempt.authorization_url(&server(), &request(&[], None));
    let q = pairs(bare.expose_to_send().split_once('?').unwrap().1);
    assert!(!q.contains_key("scope") && !q.contains_key("resource"));
}

// RFC 6749: an authorization endpoint a remote server's metadata names with a
// query of its own keeps it, the request's parameters added after it with `&`,
// never a second `?` that would fold the client into the endpoint's last value.
#[test]
fn an_authorization_endpoints_own_query_is_kept_and_the_request_added_after_it() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    for (endpoint, kept) in [
        (
            "https://login.example/tenant/authorize?p=b2c_1_signin",
            "p=b2c_1_signin&",
        ),
        (
            "https://login.example/tenant/authorize?p=b2c_1_signin&",
            "p=b2c_1_signin&",
        ),
        ("https://login.example/tenant/authorize?", ""),
    ] {
        let server = AuthorizationServer {
            authorization_endpoint: endpoint.to_owned(),
            ..server()
        };
        let url = attempt.authorization_url(&server, &request(&["files.read"], None));
        let url = url.expose_to_send();
        assert_eq!(url.matches('?').count(), 1, "{url}");
        let (at, query) = url.split_once('?').unwrap();
        assert_eq!(at, "https://login.example/tenant/authorize");
        assert!(query.starts_with(&format!("{kept}client_id=")), "{url}");
        let q = pairs(query);
        assert_eq!(q["client_id"], "client-123");
        if !kept.is_empty() {
            assert_eq!(q["p"], "b2c_1_signin");
        }
    }
    // One with no query of its own is asked as before.
    let url = attempt.authorization_url(&server(), &request(&[], None));
    assert!(
        url.expose_to_send()
            .starts_with("https://login.example/oauth2/authorize?client_id=")
    );
}

// `nonce` and the ID token's check only when `openid` is among the scopes.
#[test]
fn an_attempt_sends_a_nonce_only_when_it_asks_for_openid() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let without = request(&["files.read"], None);
    let q = pairs(
        attempt
            .authorization_url(&server(), &without)
            .expose_to_send()
            .split_once('?')
            .unwrap()
            .1,
    );
    assert!(!q.contains_key("nonce"));
    assert_eq!(attempt.nonce_for(&without), None);

    let with = request(&["openid", "files.read"], None);
    let q = pairs(
        attempt
            .authorization_url(&server(), &with)
            .expose_to_send()
            .split_once('?')
            .unwrap()
            .1,
    );
    assert_eq!(q["nonce"], attempt.nonce);
    assert_eq!(attempt.nonce_for(&with), Some(attempt.nonce.as_str()));
    assert!(with.asks_openid() && !without.asks_openid());
}

// A callback is read at its attempt's own path alone, its state checked before
// anything else of it, a parameter the shared client does not know handed to
// the profile.
#[test]
fn a_callback_is_read_at_its_own_path_and_its_state_checked_first() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let state = attempt.state.clone();
    assert!(Callback::read(&format!("/auth/callback?state={state}&code=c"), "/callback").is_none());
    assert!(Callback::read("/callback?code=%zz", "/callback").is_none());

    let mut other = Vec::new();
    let callback = Callback::read_with(
        &format!(
            "/callback?state={state}&code=the%2Bcode&iss=https%3A%2F%2Flogin.example&tenant=t"
        ),
        "/callback",
        |k, v| other.push((k.to_owned(), v)),
    )
    .unwrap();
    assert_eq!(other, [("tenant".to_owned(), "t".to_owned())]);
    assert_eq!(callback.iss.as_deref(), Some("https://login.example"));
    assert!(attempt.is_for(&callback));
    assert_eq!(
        attempt
            .accept(&callback, &server())
            .unwrap()
            .expose_to_send(),
        "the+code"
    );

    // Another attempt's callback is refused for its state, its error unread.
    let foreign = Callback::read(
        "/callback?state=someone-else&error=access_denied",
        "/callback",
    )
    .unwrap();
    assert!(matches!(
        attempt.accept(&foreign, &server()),
        Err(SignInError::StateMismatch)
    ));
    let declined = Callback::read(
        &format!("/callback?state={state}&error=access_denied"),
        "/callback",
    )
    .unwrap();
    assert!(matches!(
        attempt.accept(&declined, &server()),
        Err(SignInError::Denied(e)) if e == "access_denied"
    ));
    let empty = Callback::read(&format!("/callback?state={state}"), "/callback").unwrap();
    assert!(matches!(
        attempt.accept(&empty, &server()),
        Err(SignInError::Malformed(_))
    ));
}

// RFC 9207: a callback naming another authorization server than the one asked
// is refused before its code is used, a decline included, compared exactly; so
// is one naming none from a server that says it names itself in every callback,
// and one from a server that does not say so is accepted without.
#[test]
fn a_callbacks_issuer_is_checked_before_its_code_is_exchanged() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let state = attempt.state.clone();
    let read = |extra: &str| {
        Callback::read(
            &format!("/callback?state={state}&code=c{extra}"),
            "/callback",
        )
        .unwrap()
    };
    let advertised = AuthorizationServer {
        iss_in_callback: true,
        ..server()
    };
    for server in [server(), advertised.clone()] {
        assert!(matches!(
            attempt.accept(&read("&iss=https%3A%2F%2Fevil.example"), &server),
            Err(SignInError::IssuerMismatch(named)) if named == "https://evil.example"
        ));
        // RFC 8414 compares issuers exactly: a trailing slash is another.
        assert!(matches!(
            attempt.accept(&read("&iss=https%3A%2F%2Flogin.example%2F"), &server),
            Err(SignInError::IssuerMismatch(_))
        ));
        // Before a decline is believed, too: another server's word is not
        // this one's.
        assert!(matches!(
            attempt.accept(
                &read("&iss=https%3A%2F%2Fevil.example&error=access_denied"),
                &server
            ),
            Err(SignInError::IssuerMismatch(_))
        ));
        assert_eq!(
            attempt
                .accept(&read("&iss=https%3A%2F%2Flogin.example"), &server)
                .unwrap()
                .expose_to_send(),
            "c"
        );
    }
    assert!(matches!(
        attempt.accept(&read(""), &advertised),
        Err(SignInError::IssuerMissing)
    ));
    assert_eq!(
        attempt
            .accept(&read(""), &server())
            .unwrap()
            .expose_to_send(),
        "c"
    );
}

// The resource is sent in every token request when there is one (RFC 8707), and
// none is made up when there is not; an answer with no expiry is still a token
// response.
#[test]
fn a_token_request_carries_the_resource_only_when_one_is_given() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let with = FakeServer::answering(&[(200, tokens_body())]);
    let (tokens, _) = block_on(attempt.exchange::<Standard>(
        &with,
        &server(),
        &Client::public("client-123"),
        &Secret::new("the code".into()),
        Some("https://mcp.example/api"),
    ))
    .unwrap();
    let seen = &with.seen()[0];
    assert_eq!(seen.url, "https://login.example/oauth2/token");
    assert_eq!(
        keys(&seen.body),
        [
            "grant_type",
            "client_id",
            "code",
            "code_verifier",
            "redirect_uri",
            "resource"
        ]
    );
    let body = pairs(&seen.body);
    assert_eq!(body["resource"], "https://mcp.example/api");
    assert_eq!(body["code_verifier"], attempt.verifier.expose_to_send());
    assert_eq!(body["redirect_uri"], "http://127.0.0.1:40123/callback");
    assert_eq!(tokens.expires_in, Some(600));
    assert_eq!(tokens.scopes, ["files.read"]);

    let without = FakeServer::answering(&[(
        200,
        serde_json::json!({ "access_token": "a", "token_type": "bearer" }),
    )]);
    let (tokens, _) = block_on(attempt.exchange::<Standard>(
        &without,
        &server(),
        &Client::public("client-123"),
        &Secret::new("c".into()),
        None,
    ))
    .unwrap();
    assert!(!pairs(&without.seen()[0].body).contains_key("resource"));
    assert_eq!(tokens.expires_in, None);
    assert!(tokens.scopes.is_empty() && tokens.refresh.is_none());

    let renewed = FakeServer::answering(&[(200, tokens_body())]);
    block_on(refresh::<Standard>(
        &renewed,
        &server(),
        &Client::public("client-123"),
        &Secret::new("refresh-0".into()),
        None,
        &[],
    ))
    .unwrap();
    let body = pairs(&renewed.seen()[0].body);
    assert!(!body.contains_key("resource") && !body.contains_key("scope"));
    assert_eq!(body["refresh_token"], "refresh-0");
}

// A client a server issued a secret is authenticated as it was registered, in
// the form or a sensitive Basic header, and never both; a public client by its
// identifier alone.
#[test]
fn a_client_proves_itself_as_it_was_registered() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let exchange = |client: Client| {
        let fake = FakeServer::answering(&[(200, tokens_body())]);
        block_on(attempt.exchange::<Standard>(
            &fake,
            &server(),
            &client,
            &Secret::new("c".into()),
            None,
        ))
        .unwrap();
        fake.seen().remove(0)
    };

    let public = exchange(Client::public("client-123"));
    assert_eq!(pairs(&public.body)["client_id"], "client-123");
    assert!(!pairs(&public.body).contains_key("client_secret"));
    assert!(public.headers.iter().all(|(n, _, _)| n != "authorization"));

    let posted = exchange(Client {
        id: "client-123".into(),
        authentication: ClientAuthentication::SecretPost(Secret::new("s3cret".into())),
    });
    assert_eq!(pairs(&posted.body)["client_secret"], "s3cret");
    assert!(posted.headers.iter().all(|(n, _, _)| n != "authorization"));

    let basic = exchange(Client {
        id: "client 123".into(),
        authentication: ClientAuthentication::SecretBasic(Secret::new("s3:cret".into())),
    });
    let body = pairs(&basic.body);
    assert!(!body.contains_key("client_id") && !body.contains_key("client_secret"));
    let (_, value, sensitive) = basic
        .headers
        .iter()
        .find(|(n, _, _)| n == "authorization")
        .unwrap();
    assert!(sensitive, "the header is marked sensitive");
    assert_eq!(
        value.strip_prefix("Basic ").unwrap(),
        base64::engine::general_purpose::STANDARD.encode("client%20123:s3%3Acret")
    );

    // Revocation proves the client the same way.
    let fake = FakeServer::answering(&[(200, serde_json::json!({}))]);
    let revocable = AuthorizationServer {
        revocation_endpoint: Some("https://login.example/oauth2/revoke".into()),
        ..server()
    };
    block_on(revoke(
        &fake,
        &revocable,
        &Client {
            id: "client-123".into(),
            authentication: ClientAuthentication::SecretPost(Secret::new("s3cret".into())),
        },
        &Secret::new("refresh-1".into()),
        "refresh_token",
    ))
    .unwrap();
    let seen = &fake.seen()[0];
    assert_eq!(seen.url, "https://login.example/oauth2/revoke");
    assert_eq!(
        keys(&seen.body),
        ["token", "token_type_hint", "client_id", "client_secret"]
    );
}

// A renewal's failure is sorted as RFC 6749 defines `invalid_grant` and
// `invalid_client`; a profile's own codes end a session only where the profile
// names them, so OpenAI's never end another server's.
#[test]
fn a_renewal_ends_the_session_only_on_rfc_6749s_code_and_the_profiles_own() {
    let renew = |status: u16, error: serde_json::Value, ending: &[&str]| {
        let fake = FakeServer::answering(&[(status, error)]);
        block_on(refresh::<Standard>(
            &fake,
            &server(),
            &Client::public("client-123"),
            &Secret::new("refresh-1".into()),
            None,
            ending,
        ))
    };
    assert!(matches!(
        renew(400, serde_json::json!({ "error": "invalid_grant" }), &[]),
        Err(RefreshError::Unusable(c)) if c == "invalid_grant"
    ));
    assert!(matches!(
        renew(
            400,
            serde_json::json!({ "error": "refresh_token_reused" }),
            &[]
        ),
        Err(RefreshError::Unavailable(_))
    ));
    assert!(matches!(
        renew(
            400,
            serde_json::json!({ "error": "refresh_token_reused" }),
            &["refresh_token_reused"]
        ),
        Err(RefreshError::Unusable(c)) if c == "refresh_token_reused"
    ));
    assert!(matches!(
        renew(401, serde_json::json!({ "error": "invalid_client" }), &[]),
        Err(RefreshError::InvalidClient)
    ));
    assert!(matches!(
        renew(503, serde_json::json!({ "detail": "down" }), &[]),
        Err(RefreshError::Unavailable(_))
    ));
    // A rotated answer is read; one that is not bearer is not.
    let (renewed, _) = renew(200, tokens_body(), &[]).unwrap();
    assert_eq!(renewed.refresh.unwrap().expose_to_send(), "refresh-1");
    assert!(matches!(
        renew(
            200,
            serde_json::json!({ "access_token": "a", "token_type": "mac" }),
            &[]
        ),
        Err(RefreshError::Unavailable(_))
    ));
    assert!(matches!(
        Tokens::read_with::<Standard>(br#"{"access_token":""}"#),
        Err(SignInError::Malformed(_))
    ));
}

// A server that offers no revocation is never sent a token to revoke, and one
// that publishes no keys never has an ID token taken as checked.
#[test]
fn what_a_server_does_not_offer_is_refused_and_nothing_is_sent() {
    let fake = FakeServer::default();
    assert!(matches!(
        block_on(revoke(
            &fake,
            &server(),
            &Client::public("client-123"),
            &Secret::new("refresh-1".into()),
            "refresh_token",
        )),
        Err(SignInError::NotOffered("revocation"))
    ));
    let token = Secret::new(sign(&serde_json::json!({
        "iss": "https://login.example", "sub": "person", "aud": "client-123",
        "exp": 1_800_003_600, "nonce": "n"
    })));
    assert!(matches!(
        block_on(validate_id_token(&fake, &server(), &token, "client-123", Some("n"), 1_800_000_000)),
        Err(SignInError::IdToken(why)) if why.contains("no keys")
    ));
    assert!(fake.seen().is_empty(), "nothing was sent");

    // Where it publishes them, the same check holds for its own issuer.
    let keyed = AuthorizationServer {
        jwks_uri: Some("https://login.example/keys".into()),
        ..server()
    };
    let fake = FakeServer::answering(&[(200, jwks())]);
    let identity = block_on(validate_id_token(
        &fake,
        &keyed,
        &token,
        "client-123",
        Some("n"),
        1_800_000_000,
    ))
    .unwrap();
    assert_eq!(identity.subject, "person");
    assert_eq!(fake.seen()[0].url, "https://login.example/keys");
}

// No token, code, verifier or client secret prints from any of the shared
// client's values or errors.
#[test]
fn no_token_code_verifier_or_client_secret_prints() {
    let attempt = Attempt::loopback(40123, "/callback").unwrap();
    let callback = Callback::read(
        &format!("/callback?state={}&code=code-material", attempt.state),
        "/callback",
    )
    .unwrap();
    let client = Client {
        id: "client-123".into(),
        authentication: ClientAuthentication::SecretBasic(Secret::new("secret-material".into())),
    };
    let (tokens, _) = Tokens::read_with::<Standard>(
        serde_json::json!({
            "access_token": "access-material", "refresh_token": "refresh-material",
            "id_token": "id-material", "token_type": "Bearer"
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    // A server that echoes what it was sent is named by its code alone.
    let echo = FakeServer::answering(&[(
        400,
        serde_json::json!({
            "error": "invalid_request",
            "error_description": "code-material secret-material refresh-material"
        }),
    )]);
    let error = block_on(attempt.exchange::<Standard>(
        &echo,
        &server(),
        &client,
        &Secret::new("code-material".into()),
        None,
    ))
    .unwrap_err();
    assert!(
        echo.seen()[0]
            .headers
            .iter()
            .any(|(n, _, s)| n == "authorization" && *s)
    );
    let shown = format!("{attempt:?}{callback:?}{client:?}{tokens:?}{error:?}{error}");
    for material in [
        "code-material",
        "secret-material",
        "access-material",
        "refresh-material",
        "id-material",
        attempt.verifier.expose_to_send(),
    ] {
        assert!(!shown.contains(material), "{material} printed: {shown}");
    }
}
