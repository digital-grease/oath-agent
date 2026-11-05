//! A fake protected resource and authorization server, for tests alone:
//! compiled only for this crate's tests and for another's that asks for the
//! `test-issuer` feature, never into a build that serves a person.
//!
//! It answers as the MCP specification's revision 2025-06-18 has a server
//! and its authorization server answer, each on a loopback port of its own: the
//! resource serves MCP at `/mcp` to a bearer token it issued for itself, and a
//! `401` naming its protected resource metadata to any other; the authorization
//! server publishes RFC 8414 metadata, registers clients (RFC 7591), checks PKCE
//! and the resource indicator at the token endpoint, rotates refresh tokens and
//! refuses one spent twice, and revokes (RFC 7009); where a test asks, it speaks
//! OpenID Connect, names itself in its callbacks (RFC 9207), keeps its token
//! endpoint on another origin, or names its metadata elsewhere. A test plays the
//! browser with [`FakeMcpAuth::authorize`], and changes how either answers with
//! [`FakeMcpAuth::set`]. Every request either is sent is recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use base64::Engine as _;

use super::percent_decode;

/// Which of the two a request was sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The protected resource, the MCP server.
    Resource,
    /// The authorization server.
    Issuer,
}

/// One request as it was sent.
#[derive(Debug, Clone)]
pub struct Seen {
    /// Where.
    pub role: Role,
    /// Its method.
    pub method: String,
    /// Its path and query.
    pub target: String,
    /// Its headers, by lowercase name.
    pub headers: Vec<(String, String)>,
    /// Its body.
    pub body: String,
}

impl Seen {
    /// The first value of header `name`.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A canned answer: status, headers and body.
#[derive(Debug, Clone)]
pub struct Canned {
    /// The status.
    pub status: u16,
    /// Headers beside `content-type: application/json`.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// How the fake answers: a test changes these with [`FakeMcpAuth::set`].
#[derive(Debug, Clone)]
pub struct Knobs {
    /// The protected resource metadata's answer in place of the real one.
    pub protected_resource: Option<Canned>,
    /// The authorization server metadata's answer in place of the real one.
    pub server_metadata: Option<Canned>,
    /// Whether it offers registration.
    pub registration: bool,
    /// Whether it offers revocation.
    pub revocation: bool,
    /// How long an access token lives, as the token endpoint says.
    pub expires_in: Option<u64>,
    /// Whether it issues a refresh token.
    pub refresh_tokens: bool,
    /// Whether it refuses every renewal with `invalid_grant`.
    pub refuse_renewal: bool,
    /// Whether the resource refuses every token, `401`.
    pub always_unauthorized: bool,
    /// A scope the resource asks for with `403 insufficient_scope`.
    pub insufficient_scope: Option<String>,
    /// A scope the resource asks for with `403 insufficient_scope` for a
    /// `tools/call` alone, as a server whose tools each need their own
    /// scope does.
    pub call_insufficient_scope: Option<String>,
    /// The scopes the resource's metadata lists.
    pub scopes_supported: Vec<String>,
    /// Whether the resource's metadata lists the authorization server at
    /// all; a 2025-03-26 server lists none and publishes none.
    pub publishes_protected_resource: bool,
    /// What its tokens begin with, so two fakes' tokens are told apart.
    pub token_prefix: String,
    /// Whether a registration issues a client secret, `client_secret_post`,
    /// which the token and revocation endpoints then require, as a server
    /// that issues one to a client asking for none may (RFC 7591).
    pub client_secret: bool,
    /// Whether the resource offers resources and prompts beside its tool:
    /// the resource `tracker://changelog` and the prompt `triage`, each
    /// answering with text naming it.
    pub resources_and_prompts: bool,
    /// A gate each `tools/call` waits at before it is answered, so a test
    /// acts while a call is in flight.
    pub call_gate: Option<Arc<CallGate>>,
    /// An image, base64 PNG, each `tools/call` answers beside its text, so
    /// a test sees what the host stores from a call's media (the follow-up
    /// acceptance: a private source's image classed as it is stored).
    pub call_image: Option<String>,
    /// Whether it speaks OpenID Connect: its metadata lists `openid` among
    /// its scopes and publishes its keys, and a code asked with `openid`
    /// is exchanged with an ID token naming [`Knobs::subject`], signed with
    /// the test key.
    pub openid: bool,
    /// Who the ID token says signed in.
    pub subject: String,
    /// Whether its metadata says it names itself in every callback, RFC
    /// 9207's `authorization_response_iss_parameter_supported`.
    pub iss_advertised: bool,
    /// The `iss` the browser is sent back with; none when absent.
    pub callback_iss: Option<String>,
    /// Whether its metadata names a token endpoint on the resource's origin
    /// rather than its own, the resource answering it as the authorization
    /// server would.
    pub token_elsewhere: bool,
    /// The `resource_metadata` a `401` names in place of its own.
    pub resource_metadata: Option<String>,
}

/// A gate a `tools/call` waits at: it says it has arrived, then waits to be
/// let through, once for each call.
#[derive(Debug, Default)]
pub struct CallGate {
    /// Told as each call arrives.
    pub arrived: tokio::sync::Notify,
    /// Waited on by each call before it is answered.
    pub release: tokio::sync::Notify,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            protected_resource: None,
            server_metadata: None,
            registration: true,
            revocation: true,
            expires_in: Some(3600),
            refresh_tokens: true,
            refuse_renewal: false,
            always_unauthorized: false,
            insufficient_scope: None,
            call_insufficient_scope: None,
            scopes_supported: vec!["issues:read".to_owned()],
            publishes_protected_resource: true,
            token_prefix: String::new(),
            client_secret: false,
            resources_and_prompts: false,
            call_gate: None,
            call_image: None,
            // As most authorization servers do: a person signing in again
            // is then the same account, and keeps their answers. A test of a
            // server that names nobody turns it off.
            openid: true,
            subject: "person-1".to_owned(),
            iss_advertised: false,
            callback_iss: None,
            token_elsewhere: false,
            resource_metadata: None,
        }
    }
}

#[derive(Debug, Clone)]
struct Pending {
    client: String,
    challenge: String,
    redirect: String,
    resource: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
}

#[derive(Debug, Default)]
struct Grants {
    clients: BTreeMap<String, String>,
    /// The secret each client that was issued one must present.
    secrets: BTreeMap<String, String>,
    codes: BTreeMap<String, Pending>,
    access: BTreeSet<String>,
    refresh: BTreeSet<String>,
    spent: BTreeSet<String>,
    issued: u64,
    /// How many authorization codes it minted.
    minted_codes: u64,
    /// The clients it registered and then forgot: the token endpoint
    /// refuses each as `invalid_client`.
    forgotten: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct Ports {
    resource: String,
    issuer: String,
}

/// The fake.
#[derive(Debug, Default)]
pub struct FakeMcpAuth {
    knobs: Mutex<Knobs>,
    grants: Mutex<Grants>,
    seen: Mutex<Vec<Seen>>,
    ports: Mutex<Ports>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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

fn json(status: u16, value: &serde_json::Value) -> Canned {
    Canned {
        status,
        headers: Vec::new(),
        body: value.to_string().into_bytes(),
    }
}

impl FakeMcpAuth {
    /// Change how it answers.
    pub fn set(&self, change: impl FnOnce(&mut Knobs)) {
        change(&mut lock(&self.knobs));
    }

    /// Forget every client it registered, as a server that deletes its
    /// dynamically registered clients does: the token endpoint refuses each
    /// as `invalid_client` from now on, and a registration made later is
    /// known.
    pub fn forget_clients(&self) {
        let mut grants = lock(&self.grants);
        let known: Vec<String> = grants.clients.keys().cloned().collect();
        grants.forgotten.extend(known);
    }

    /// The resource's URL, its MCP endpoint: `http://127.0.0.1:<port>/mcp`.
    #[must_use]
    pub fn resource(&self) -> String {
        format!("{}/mcp", lock(&self.ports).resource)
    }

    /// The authorization server's issuer: `http://127.0.0.1:<port>`.
    #[must_use]
    pub fn issuer(&self) -> String {
        lock(&self.ports).issuer.clone()
    }

    /// Every request sent to either, in order.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        lock(&self.seen).clone()
    }

    /// How many renewals the token endpoint answered.
    #[must_use]
    pub fn renewals(&self) -> usize {
        self.seen()
            .iter()
            .filter(|s| s.role == Role::Issuer && s.target == "/token")
            .filter(|s| s.body.contains("grant_type=refresh_token"))
            .count()
    }

    /// Every token it issued, access and refresh, valid or not.
    #[must_use]
    pub fn issued(&self) -> Vec<String> {
        let prefix = lock(&self.knobs).token_prefix.clone();
        (1..=lock(&self.grants).issued)
            .flat_map(|n| {
                [
                    format!("{prefix}access-{n}"),
                    format!("{prefix}refresh-{n}"),
                ]
            })
            .collect()
    }

    /// Every client secret it issued, valid or not.
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        lock(&self.grants).secrets.values().cloned().collect()
    }

    /// Every authorization code it issued, spent or not.
    #[must_use]
    pub fn codes(&self) -> Vec<String> {
        let grants = lock(&self.grants);
        (1..=grants.minted_codes)
            .map(|n| format!("code-{n}"))
            .collect()
    }

    /// Serve both on loopback ports of their own.
    ///
    /// # Panics
    ///
    /// If no loopback port can be bound.
    pub async fn serve(self: &Arc<Self>) {
        let resource = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let issuer = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        *lock(&self.ports) = Ports {
            resource: format!("http://{}", resource.local_addr().expect("an address")),
            issuer: format!("http://{}", issuer.local_addr().expect("an address")),
        };
        for (listener, role) in [(resource, Role::Resource), (issuer, Role::Issuer)] {
            let fake = Arc::clone(self);
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let fake = Arc::clone(&fake);
                    tokio::spawn(async move { fake.connection(socket, role).await });
                }
            });
        }
    }

    async fn connection(&self, mut socket: tokio::net::TcpStream, role: Role) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let (head, body) = loop {
            let n = socket.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&chunk[..n]);
            let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..end]).into_owned();
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(str::to_owned)
                })
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if raw.len() >= end + 4 + length {
                break (head, raw[end + 4..end + 4 + length].to_vec());
            }
        };
        let mut lines = head.lines();
        let mut first = lines.next().unwrap_or_default().split(' ');
        let method = first.next().unwrap_or("GET").to_owned();
        let target = first.next().unwrap_or("/").to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let seen = Seen {
            role,
            method,
            target,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        };
        lock(&self.seen).push(seen.clone());
        let gate = lock(&self.knobs).call_gate.clone();
        if let Some(gate) = gate
            && role == Role::Resource
            && seen.body.contains("\"tools/call\"")
        {
            gate.arrived.notify_one();
            gate.release.notified().await;
        }
        let reply = match role {
            Role::Resource => self.resource_answer(&seen),
            Role::Issuer => self.issuer_answer(&seen),
        };
        let mut response = format!(
            "HTTP/1.1 {} X\r\ncontent-type: application/json\r\n",
            reply.status
        );
        for (name, value) in &reply.headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str(&format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            reply.body.len()
        ));
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.write_all(&reply.body).await;
        let _ = socket.shutdown().await;
    }

    fn metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            lock(&self.ports).resource
        )
    }

    fn resource_answer(&self, seen: &Seen) -> Canned {
        let knobs = lock(&self.knobs).clone();
        if seen.method == "GET" {
            if seen.target == "/.well-known/oauth-protected-resource/mcp" {
                if let Some(canned) = knobs.protected_resource {
                    return canned;
                }
                if !knobs.publishes_protected_resource {
                    return json(404, &serde_json::json!({}));
                }
                return json(
                    200,
                    &serde_json::json!({
                        "resource": self.resource(),
                        "authorization_servers": [self.issuer()],
                        "scopes_supported": knobs.scopes_supported,
                    }),
                );
            }
            if seen.target == "/.well-known/oauth-authorization-server"
                && !knobs.publishes_protected_resource
            {
                // A 2025-03-26 server: its own origin is its issuer.
                let origin = lock(&self.ports).resource.clone();
                return json(200, &self.metadata(&origin, &knobs));
            }
            return json(404, &serde_json::json!({}));
        }
        if knobs.token_elsewhere && seen.method == "POST" && seen.target == "/token" {
            return self.issuer_answer(seen);
        }
        let token = seen
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);
        let valid = token
            .as_ref()
            .is_some_and(|t| lock(&self.grants).access.contains(t));
        if !valid || knobs.always_unauthorized {
            return Canned {
                status: 401,
                headers: vec![(
                    "www-authenticate".to_owned(),
                    format!(
                        r#"Bearer error="invalid_token", resource_metadata="{}""#,
                        knobs
                            .resource_metadata
                            .clone()
                            .unwrap_or_else(|| self.metadata_url())
                    ),
                )],
                body: Vec::new(),
            };
        }
        if let Some(scope) = knobs.call_insufficient_scope.as_ref().filter(|_| {
            serde_json::from_str::<serde_json::Value>(&seen.body)
                .is_ok_and(|message| message["method"] == "tools/call")
        }) {
            return Canned {
                status: 403,
                headers: vec![(
                    "www-authenticate".to_owned(),
                    format!(r#"Bearer error="insufficient_scope", scope="{scope}""#),
                )],
                body: Vec::new(),
            };
        }
        if let Some(scope) = knobs.insufficient_scope {
            return Canned {
                status: 403,
                headers: vec![(
                    "www-authenticate".to_owned(),
                    format!(r#"Bearer error="insufficient_scope", scope="{scope}""#),
                )],
                body: Vec::new(),
            };
        }
        let message: serde_json::Value = serde_json::from_str(&seen.body).unwrap_or_default();
        let answer = |result: serde_json::Value| serde_json::json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
        let reply = match message["method"].as_str().unwrap_or("") {
            "initialize" => answer(serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": if knobs.resources_and_prompts {
                    serde_json::json!({"tools": {}, "resources": {}, "prompts": {}})
                } else {
                    serde_json::json!({"tools": {}})
                },
                "serverInfo": {"name": "tracker", "version": "1"},
            })),
            "resources/list" if knobs.resources_and_prompts => {
                answer(serde_json::json!({"resources": [
                    {"uri": "tracker://changelog", "name": "changelog",
                     "description": "Every release's notes.", "mimeType": "text/plain"},
                ]}))
            }
            "resources/templates/list" if knobs.resources_and_prompts => {
                answer(serde_json::json!({"resourceTemplates": []}))
            }
            "resources/read" if knobs.resources_and_prompts => {
                answer(serde_json::json!({"contents": [
                    {"uri": message["params"]["uri"], "mimeType": "text/plain",
                     "text": "the changelog says 1.2 shipped"},
                ]}))
            }
            "prompts/list" if knobs.resources_and_prompts => {
                answer(serde_json::json!({"prompts": [
                    {"name": "triage", "description": "Triage an issue.", "arguments": []},
                ]}))
            }
            "prompts/get" if knobs.resources_and_prompts => {
                answer(serde_json::json!({"messages": [
                    {"role": "user", "content": {"type": "text", "text": "Triage issue 7."}},
                ]}))
            }
            "tools/list" => answer(serde_json::json!({"tools": [
                {"name": "get_issue", "description": "Read an issue by id.",
                 "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}}},
            ]})),
            "tools/call" => {
                let mut content =
                    vec![serde_json::json!({"type": "text", "text": "issue 7 is open"})];
                if let Some(image) = &knobs.call_image {
                    content.push(
                        serde_json::json!({"type": "image", "data": image, "mimeType": "image/png"}),
                    );
                }
                answer(serde_json::json!({ "content": content }))
            }
            _ => {
                return Canned {
                    status: 202,
                    headers: Vec::new(),
                    body: Vec::new(),
                };
            }
        };
        json(200, &reply)
    }

    fn metadata(&self, issuer: &str, knobs: &Knobs) -> serde_json::Value {
        let mut scopes = knobs.scopes_supported.clone();
        if knobs.openid {
            scopes.push(super::OPENID.to_owned());
        }
        let token = if knobs.token_elsewhere {
            format!("{}/token", lock(&self.ports).resource)
        } else {
            format!("{issuer}/token")
        };
        let mut value = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": token,
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": scopes,
        });
        if knobs.openid {
            value["jwks_uri"] = format!("{issuer}/jwks").into();
        }
        if knobs.iss_advertised {
            value["authorization_response_iss_parameter_supported"] = true.into();
        }
        if knobs.registration {
            value["registration_endpoint"] = format!("{issuer}/register").into();
        }
        if knobs.revocation {
            value["revocation_endpoint"] = format!("{issuer}/revoke").into();
        }
        value
    }

    fn tokens(&self, grants: &mut Grants, knobs: &Knobs, scope: Option<&str>) -> Canned {
        self.tokens_for(grants, knobs, scope, None)
    }

    /// Tokens, and an ID token for `pending`, a code asked with `openid` of
    /// a server that speaks OpenID Connect.
    fn tokens_for(
        &self,
        grants: &mut Grants,
        knobs: &Knobs,
        scope: Option<&str>,
        pending: Option<&Pending>,
    ) -> Canned {
        grants.issued += 1;
        let access = format!("{}access-{}", knobs.token_prefix, grants.issued);
        grants.access.insert(access.clone());
        let mut value = serde_json::json!({"access_token": access, "token_type": "Bearer"});
        if let Some(expires) = knobs.expires_in {
            value["expires_in"] = expires.into();
        }
        if knobs.refresh_tokens {
            let refresh = format!("{}refresh-{}", knobs.token_prefix, grants.issued);
            grants.refresh.insert(refresh.clone());
            value["refresh_token"] = refresh.into();
        }
        if let Some(scope) = scope {
            value["scope"] = scope.into();
        }
        if let Some(pending) = pending
            && knobs.openid
            && pending
                .scope
                .as_deref()
                .is_some_and(|s| s.split(' ').any(|s| s == super::OPENID))
        {
            let mut claims = serde_json::json!({
                "iss": self.issuer(),
                "sub": knobs.subject,
                "aud": pending.client,
                // Far in the future: a test's clock is near the epoch.
                "exp": 4_102_444_800_i64,
                "iat": 0,
            });
            if let Some(nonce) = &pending.nonce {
                claims["nonce"] = nonce.clone().into();
            }
            value["id_token"] = crate::chatgpt::testing::sign(&claims).into();
        }
        json(200, &value)
    }

    fn issuer_answer(&self, seen: &Seen) -> Canned {
        let knobs = lock(&self.knobs).clone();
        let issuer = self.issuer();
        let error = |code: &str| json(400, &serde_json::json!({"error": code}));
        match (seen.method.as_str(), seen.target.as_str()) {
            ("GET", "/.well-known/oauth-authorization-server") => {
                if let Some(canned) = knobs.server_metadata {
                    return canned;
                }
                json(200, &self.metadata(&issuer, &knobs))
            }
            ("GET", "/jwks") if knobs.openid => json(200, &crate::chatgpt::testing::jwks()),
            ("POST", "/register") if knobs.registration => {
                let asked: serde_json::Value = serde_json::from_str(&seen.body).unwrap_or_default();
                let Some(redirect) = asked["redirect_uris"][0].as_str() else {
                    return error("invalid_redirect_uri");
                };
                let mut grants = lock(&self.grants);
                let id = format!("client-{}", grants.clients.len() + 1);
                grants.clients.insert(id.clone(), redirect.to_owned());
                if knobs.client_secret {
                    let secret = format!("{}secret-{}", knobs.token_prefix, grants.clients.len());
                    grants.secrets.insert(id.clone(), secret.clone());
                    return json(
                        201,
                        &serde_json::json!({"client_id": id, "client_secret": secret,
                                            "token_endpoint_auth_method": "client_secret_post"}),
                    );
                }
                json(
                    201,
                    &serde_json::json!({"client_id": id, "token_endpoint_auth_method": "none"}),
                )
            }
            ("POST", "/token") => {
                let form = query(&seen.body);
                let mut grants = lock(&self.grants);
                if let Some(client) = form.get("client_id")
                    && let Some(secret) = grants.secrets.get(client)
                    && form.get("client_secret") != Some(secret)
                {
                    return error("invalid_client");
                }
                if form
                    .get("client_id")
                    .is_some_and(|client| grants.forgotten.contains(client))
                {
                    return json(401, &serde_json::json!({"error": "invalid_client"}));
                }
                match form.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        let Some(pending) = form.get("code").and_then(|c| grants.codes.remove(c))
                        else {
                            return error("invalid_grant");
                        };
                        use sha2::Digest as _;
                        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                            sha2::Sha256::digest(
                                form.get("code_verifier")
                                    .map_or("", String::as_str)
                                    .as_bytes(),
                            ),
                        );
                        if challenge != pending.challenge
                            || form.get("client_id") != Some(&pending.client)
                            || form.get("redirect_uri") != Some(&pending.redirect)
                            || form.get("resource") != pending.resource.as_ref()
                        {
                            return error("invalid_grant");
                        }
                        self.tokens_for(
                            &mut grants,
                            &knobs,
                            pending.scope.as_deref(),
                            Some(&pending),
                        )
                    }
                    Some("refresh_token") => {
                        let refresh = form.get("refresh_token").cloned().unwrap_or_default();
                        if knobs.refuse_renewal
                            || grants.spent.contains(&refresh)
                            || !grants.refresh.remove(&refresh)
                            || form.get("resource") != Some(&self.resource())
                        {
                            return error("invalid_grant");
                        }
                        grants.spent.insert(refresh);
                        self.tokens(&mut grants, &knobs, None)
                    }
                    _ => error("unsupported_grant_type"),
                }
            }
            ("POST", "/revoke") if knobs.revocation => {
                let form = query(&seen.body);
                let mut grants = lock(&self.grants);
                // A token and the one issued with it, as RFC 7009 lets a server
                // revoke the respective tokens of a grant; never a grant's made
                // since.
                if let Some(token) = form.get("token") {
                    grants.refresh.remove(token);
                    grants.access.remove(token);
                    grants
                        .access
                        .remove(&token.replacen("refresh-", "access-", 1));
                }
                json(200, &serde_json::json!({}))
            }
            _ => json(404, &serde_json::json!({})),
        }
    }

    /// Play the person's browser at `url`, an authorization URL: check it
    /// is this server's, carries a client it knows with its redirect, an
    /// `S256` challenge and a state, and return the path and query the
    /// browser is sent back to, with a code.
    ///
    /// # Panics
    ///
    /// If `url` is not one this server would answer.
    #[must_use]
    pub fn authorize(&self, url: &str) -> String {
        let issuer = self.issuer();
        let rest = url
            .strip_prefix(&format!("{issuer}/authorize?"))
            .expect("an authorization URL of this server");
        let asked = query(rest);
        assert_eq!(asked.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(
            asked.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let client = asked.get("client_id").expect("a client").clone();
        let redirect = asked.get("redirect_uri").expect("a redirect").clone();
        let mut grants = lock(&self.grants);
        if let Some(registered) = grants.clients.get(&client) {
            assert_eq!(registered, &redirect, "the redirect registered");
        }
        grants.minted_codes += 1;
        let code = format!("code-{}", grants.minted_codes);
        grants.codes.insert(
            code.clone(),
            Pending {
                client,
                challenge: asked.get("code_challenge").expect("a challenge").clone(),
                redirect: redirect.clone(),
                resource: asked.get("resource").cloned(),
                scope: asked.get("scope").cloned(),
                nonce: asked.get("nonce").cloned(),
            },
        );
        drop(grants);
        let path = redirect
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| rest[i..].to_owned()))
            .unwrap_or_else(|| "/".to_owned());
        let iss = lock(&self.knobs)
            .callback_iss
            .as_deref()
            .map(|iss| format!("&iss={}", super::percent_encode(iss)))
            .unwrap_or_default();
        format!(
            "{path}?code={code}&state={}{iss}",
            super::percent_encode(asked.get("state").expect("a state"))
        )
    }

    /// The loopback port `url`, an authorization URL, sends the browser
    /// back to.
    ///
    /// # Panics
    ///
    /// If it names none.
    #[must_use]
    pub fn callback_port(url: &str) -> u16 {
        let rest = url.split_once('?').map_or("", |(_, q)| q);
        let redirect = query(rest).remove("redirect_uri").expect("a redirect");
        redirect
            .strip_prefix("http://127.0.0.1:")
            .and_then(|r| r.split('/').next())
            .and_then(|p| p.parse().ok())
            .expect("a loopback port")
    }
}
