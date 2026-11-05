//! Discovery and registration as the specification fixes them, each refusal a
//! server could provoke checked here over a fake transport keyed by URL; the
//! same refusals over loopback servers and the real transport are the runtime's
//! tests.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use http::{HeaderName, HeaderValue};

use super::*;

/// Answers by URL; a URL with no answer is a `404`. Records every URL
/// asked, in order.
#[derive(Debug, Default)]
struct Documents {
    answers: BTreeMap<String, (u16, Vec<u8>)>,
    asked: Mutex<Vec<String>>,
}

impl Documents {
    fn with(mut self, url: &str, status: u16, body: serde_json::Value) -> Self {
        self.answers
            .insert(url.to_owned(), (status, body.to_string().into_bytes()));
        self
    }

    fn raw(mut self, url: &str, status: u16, body: Vec<u8>) -> Self {
        self.answers.insert(url.to_owned(), (status, body));
        self
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn answer(&self, url: &str) -> HttpResponse {
        self.asked.lock().unwrap().push(url.to_owned());
        let (status, body) = self.answers.get(url).cloned().unwrap_or((404, Vec::new()));
        HttpResponse {
            status,
            headers: Vec::new(),
            body,
            peer: None,
        }
    }
}

#[async_trait]
impl HttpTransport for Documents {
    async fn post(
        &self,
        url: &str,
        _headers: Vec<(HeaderName, HeaderValue)>,
        _body: Vec<u8>,
        _timeout: std::time::Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer(url))
    }

    async fn get(
        &self,
        url: &str,
        _headers: Vec<(HeaderName, HeaderValue)>,
        _timeout: std::time::Duration,
        _reach: Reach,
    ) -> Result<HttpResponse, TransportError> {
        Ok(self.answer(url))
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

const RESOURCE: &str = "https://mcp.example.com/mcp";
const ISSUER: &str = "https://auth.example.com";

fn reach() -> Reach {
    Reach::Public {
        also: oath_core::address::ClassSet::NONE,
    }
}

fn protected(resource: &str, servers: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "resource": resource,
        "authorization_servers": servers,
        "scopes_supported": ["issues:read"],
    })
}

fn metadata(issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "registration_endpoint": format!("{issuer}/register"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "code_challenge_methods_supported": ["S256"],
    })
}

// RFC 8707 and the specification's "Canonical Server URI": scheme and host
// lowercased, a lone root path dropped, never a fragment or credentials.
#[test]
fn a_resource_is_named_by_its_canonical_url() {
    assert_eq!(
        canonical_resource("HTTPS://MCP.Example.com/Mcp").unwrap(),
        "https://mcp.example.com/Mcp"
    );
    assert_eq!(
        canonical_resource("https://mcp.example.com/").unwrap(),
        "https://mcp.example.com"
    );
    assert_eq!(
        canonical_resource("https://mcp.example.com:8443").unwrap(),
        "https://mcp.example.com:8443"
    );
    for refused in [
        "mcp.example.com",
        "https://mcp.example.com#fragment",
        "ftp://mcp.example.com",
        "https://user:pass@mcp.example.com/mcp",
        "https:///mcp",
    ] {
        assert!(canonical_resource(refused).is_err(), "{refused}");
    }
}

// RFC 9728, RFC 8414: the well-known URI inserted between the host and the
// path, a terminating slash removed; then without it.
#[test]
fn well_known_uris_are_inserted_before_the_path_then_tried_without() {
    assert_eq!(
        well_known("https://mcp.example.com/tenant/mcp/", PROTECTED_RESOURCE),
        vec![
            "https://mcp.example.com/.well-known/oauth-protected-resource/tenant/mcp".to_owned(),
            "https://mcp.example.com/.well-known/oauth-protected-resource".to_owned(),
        ]
    );
    assert_eq!(
        well_known("https://mcp.example.com", PROTECTED_RESOURCE),
        vec!["https://mcp.example.com/.well-known/oauth-protected-resource".to_owned()]
    );
    assert_eq!(
        server_metadata_urls("https://auth.example.com/tenant1"),
        vec![
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant1".to_owned(),
            "https://auth.example.com/.well-known/openid-configuration/tenant1".to_owned(),
            "https://auth.example.com/tenant1/.well-known/openid-configuration".to_owned(),
        ]
    );
    assert_eq!(
        server_metadata_urls(ISSUER),
        vec![
            format!("{ISSUER}/.well-known/oauth-authorization-server"),
            format!("{ISSUER}/.well-known/openid-configuration"),
        ]
    );
}

// The resource's metadata from the path-inserted URI, its first listed server's
// metadata from RFC 8414's.
#[test]
fn discovery_finds_the_first_listed_server_and_checks_it() {
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected(RESOURCE, &[ISSUER, "https://other.example.com"]),
        )
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            metadata(ISSUER),
        );
    let found = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap();
    assert_eq!(found.resource, RESOURCE);
    assert_eq!(found.server.issuer, ISSUER);
    assert_eq!(found.server.token_endpoint, format!("{ISSUER}/token"));
    assert_eq!(
        found.protected.unwrap().scopes_supported,
        vec!["issues:read".to_owned()]
    );
}

// The binding's issuer must be listed by the resource.
#[test]
fn a_named_issuer_must_be_one_the_resource_lists() {
    let documents = Documents::default().with(
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        200,
        protected(RESOURCE, &[ISSUER]),
    );
    let refused = block_on(discover(
        &documents,
        RESOURCE,
        None,
        Some("https://evil.example.com"),
        reach(),
    ))
    .unwrap_err();
    assert!(matches!(refused, DiscoveryError::Refused(_)), "{refused}");
    // Nothing of the unlisted server was fetched.
    assert!(documents.asked().iter().all(|u| !u.contains("evil")));
}

// RFC 9728: another resource's metadata is not used, and the next address is
// not tried for it.
#[test]
fn another_resources_metadata_is_refused() {
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected("https://elsewhere.example.com/mcp", &[ISSUER]),
        )
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource",
            200,
            protected(RESOURCE, &[ISSUER]),
        );
    let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::Refused(why) if why.contains("not used")),
        "{refused}"
    );
    assert_eq!(documents.asked().len(), 1, "{:?}", documents.asked());
}

// RFC 8414: another issuer's metadata is not used.
#[test]
fn another_issuers_metadata_is_refused() {
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected(RESOURCE, &[ISSUER]),
        )
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            metadata("https://impostor.example.com"),
        );
    let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::Refused(why) if why.contains("impostor")),
        "{refused}"
    );
}

// Provisional, fail closed: a server that does not list S256 is refused, as one
// that omits the field is.
#[test]
fn a_server_without_s256_is_refused() {
    for methods in [serde_json::json!(["plain"]), serde_json::Value::Null] {
        let mut document = metadata(ISSUER);
        document["code_challenge_methods_supported"] = methods;
        let documents = Documents::default()
            .with(
                "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
                200,
                protected(RESOURCE, &[ISSUER]),
            )
            .with(
                &format!("{ISSUER}/.well-known/oauth-authorization-server"),
                200,
                document,
            );
        let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
        assert!(
            matches!(&refused, DiscoveryError::Refused(why) if why.contains("S256")),
            "{refused}"
        );
    }
}

// No redirect is followed, and one refuses the discovery rather than being
// passed over.
#[test]
fn a_redirect_is_never_followed() {
    let documents = Documents::default().with(
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        302,
        serde_json::json!({}),
    );
    let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::Refused(why) if why.contains("redirect")),
        "{refused}"
    );
    assert_eq!(documents.asked().len(), 1);
}

// Provisional: each document at most 64 KiB.
#[test]
fn an_oversized_document_is_refused() {
    let mut big = protected(RESOURCE, &[ISSUER]);
    big["padding"] = serde_json::Value::String("x".repeat(MAX_DOCUMENT_BYTES));
    let documents = Documents::default().raw(
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        200,
        big.to_string().into_bytes(),
    );
    let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::Refused(why) if why.contains("larger than")),
        "{refused}"
    );
}

// An endpoint a server names at an address the request may not reach is refused
// before anything is sent to it.
#[test]
fn an_endpoint_at_a_private_address_is_refused() {
    let mut document = metadata(ISSUER);
    document["token_endpoint"] = serde_json::json!("https://10.0.0.7/token");
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected(RESOURCE, &[ISSUER]),
        )
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            document,
        );
    let refused = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::Refused(why) if why.contains("10.0.0.7")),
        "{refused}"
    );
}

// A 2025-03-26 server with no resource metadata is read at RFC 8414's URI on
// its own origin; nothing else is assumed.
#[test]
fn a_server_without_resource_metadata_is_read_at_its_origin_and_never_assumed() {
    let origin = "https://mcp.example.com";
    let documents = Documents::default().with(
        &format!("{origin}/.well-known/oauth-authorization-server"),
        200,
        metadata(origin),
    );
    let found = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap();
    assert_eq!(found.server.issuer, origin);
    assert!(found.protected.is_none());

    let nothing = Documents::default();
    let refused = block_on(discover(&nothing, RESOURCE, None, None, reach())).unwrap_err();
    assert!(
        matches!(&refused, DiscoveryError::NotFound(why) if why.contains("never assumed")),
        "{refused}"
    );
}

// RFC 7591: the client as registered, a secret issued anyway kept and sent as
// the server registered it.
#[test]
fn a_registration_is_read_as_the_server_registered_it() {
    let endpoint = format!("{ISSUER}/register");
    let public = Documents::default().with(&endpoint, 201, serde_json::json!({"client_id": "c-1"}));
    let registered = block_on(register(
        &public,
        &endpoint,
        "http://127.0.0.1:8765/callback",
        reach(),
    ))
    .unwrap();
    assert_eq!(registered.client_id, "c-1");
    assert_eq!(registered.method, RegisteredMethod::None);
    assert!(registered.secret.is_none());

    let confidential = Documents::default().with(
        &endpoint,
        201,
        serde_json::json!({"client_id": "c-2", "client_secret": "the-secret"}),
    );
    let registered = block_on(register(
        &confidential,
        &endpoint,
        "http://127.0.0.1:8765/callback",
        reach(),
    ))
    .unwrap();
    assert_eq!(registered.method, RegisteredMethod::SecretBasic);
    assert!(!format!("{registered:?}").contains("the-secret"));

    let refused = Documents::default().with(
        &endpoint,
        400,
        serde_json::json!({"error": "invalid_redirect_uri"}),
    );
    let error = block_on(register(
        &refused,
        &endpoint,
        "http://127.0.0.1:8765/callback",
        reach(),
    ))
    .unwrap_err();
    assert!(
        error.to_string().contains("invalid_redirect_uri"),
        "{error}"
    );
}

// RFC 8414: an issuer compared exactly, so one that differs by a trailing slash
// between the resource's list and the server's metadata is refused, whether the
// resource's first or the one a binding names.
#[test]
fn an_issuer_differing_by_a_trailing_slash_is_refused() {
    let slashed = format!("{ISSUER}/");
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected(RESOURCE, &[&slashed]),
        )
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            metadata(ISSUER),
        );
    for wanted in [None, Some(ISSUER)] {
        let refused = block_on(discover(&documents, RESOURCE, None, wanted, reach())).unwrap_err();
        assert!(
            matches!(&refused, DiscoveryError::Refused(why) if why.contains("not used")),
            "{refused}"
        );
    }
}

// RFC 9207: whether a server names itself in every callback is read from its
// metadata, and is false where it does not say.
#[test]
fn whether_a_server_names_itself_in_its_callbacks_is_read_from_its_metadata() {
    for (said, read) in [(Some(true), true), (Some(false), false), (None, false)] {
        let mut document = metadata(ISSUER);
        if let Some(said) = said {
            document["authorization_response_iss_parameter_supported"] = said.into();
        }
        let documents = Documents::default()
            .with(
                "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
                200,
                protected(RESOURCE, &[ISSUER]),
            )
            .with(
                &format!("{ISSUER}/.well-known/oauth-authorization-server"),
                200,
                document,
            );
        let found = block_on(discover(&documents, RESOURCE, None, None, reach())).unwrap();
        assert_eq!(found.server.iss_parameter_supported, read);
        assert_eq!(found.server.server(reach()).iss_in_callback, read);
    }
}

// A `401`'s `resource_metadata` on another origin is never fetched, the
// well-known location at the resource's own origin read instead; one on its own
// origin is read first, as before.
#[test]
fn a_resource_metadata_url_on_another_origin_is_never_fetched() {
    let documents = Documents::default()
        .with(
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
            200,
            protected(RESOURCE, &[ISSUER]),
        )
        .with(
            "https://attacker.example/metadata",
            200,
            protected(RESOURCE, &[ISSUER]),
        )
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            metadata(ISSUER),
        );
    for named in [
        "https://attacker.example/metadata",
        // Another port, scheme or host of the same name is another origin.
        "https://mcp.example.com:8443/.well-known/oauth-protected-resource/mcp",
        "http://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        "https://mcp.example.com.attacker.example/metadata",
    ] {
        let found = block_on(discover(&documents, RESOURCE, Some(named), None, reach())).unwrap();
        assert_eq!(found.server.issuer, ISSUER);
        assert!(
            !documents.asked().iter().any(|u| u == named),
            "{named}: {:?}",
            documents.asked()
        );
    }
    // Its own origin, the default port written or not, is read first.
    let own = "https://MCP.example.com:443/meta";
    let documents = Documents::default()
        .with(own, 200, protected(RESOURCE, &[ISSUER]))
        .with(
            &format!("{ISSUER}/.well-known/oauth-authorization-server"),
            200,
            metadata(ISSUER),
        );
    block_on(discover(&documents, RESOURCE, Some(own), None, reach())).unwrap();
    assert_eq!(documents.asked()[0], own);
}

// An origin is a URL's scheme, host and port, its scheme's own port when none
// is written; what a person is shown of a URL is its host, and its port when
// not the scheme's own.
#[test]
fn an_origin_is_scheme_host_and_port() {
    assert_eq!(
        origin("HTTPS://Auth.Example.com/x?y").as_deref(),
        Some("https://auth.example.com:443")
    );
    assert_eq!(
        origin("http://127.0.0.1:8080/x").as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        origin("https://[::1]/x").as_deref(),
        Some("https://[::1]:443")
    );
    assert_eq!(
        origin("https://user@host.example:444/").as_deref(),
        Some("https://host.example:444")
    );
    for none in ["ftp://host/x", "host/x", "https:///x"] {
        assert_eq!(origin(none), None, "{none}");
    }
    assert!(same_origin(
        "https://a.example/x",
        "https://a.example:443/y"
    ));
    assert!(!same_origin("https://a.example/x", "https://b.example/x"));
    assert!(!same_origin("ftp://a.example/x", "ftp://a.example/x"));
    assert_eq!(
        shown_host("https://Login.Example.com/authorize"),
        "login.example.com"
    );
    assert_eq!(
        shown_host("https://login.example.com:443/a"),
        "login.example.com"
    );
    assert_eq!(shown_host("http://127.0.0.1:4000/token"), "127.0.0.1:4000");
    assert_eq!(
        shown_host("https://login.example.com:8443"),
        "login.example.com:8443"
    );
}
