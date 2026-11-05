//! An MCP server a person's editor passes for one session.
//!
//! It is found as a project's integration is, and recorded the same way, as
//! an extension of the source `EDITOR` that names its session: it takes part
//! only once a person enables it at the digest it was found with, under the
//! sandbox and the asking-first every MCP server is under, and only for that
//! session. Its configuration is what [`crate::integration`] holds any
//! integration to, with nothing the editor cannot say: a local server sees no
//! workspace, every tool it offers is a write, and none is described.
//!
//! The values of a remote server's headers are credentials. They are never
//! part of what is recorded or digested: the digest covers the server's
//! name, transport, command or URL, and its headers' names, so a token the
//! editor rotates leaves the server as a person enabled it. The values are
//! given back separately, for the host to hold for the session and send.
//!
//! A local server's environment is refused rather than passed: a sandboxed
//! process is given the sandbox's own environment and nothing else, and a
//! value passed into it would be part of its recorded sandbox spec.

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::extension::{
    ExtensionClass, ExtensionIdentity, ExtensionSource, IntegrationConfig, IntegrationTransport,
    WorkspaceRequest,
};
use oath_core::ids::SessionId;
use oath_core::secret::Secret;

use crate::discovery::{Found, FoundKind};
use crate::integration;
use crate::refusal::Refusal;

/// The publisher an editor's server is recorded with: a label, never a
/// grant.
pub const PUBLISHER: &str = "editor";

/// The most servers one session is offered. **Provisional**: an editor
/// configures a handful, and each may be a local server the session starts.
pub const MAX_SERVERS: usize = 16;

/// The most headers one server carries. **Provisional**: a credential and a
/// few routing headers.
pub const MAX_HEADERS: usize = 16;

/// The longest header value held, in bytes. **Provisional**: a token, or a
/// signed one, is well under it.
pub const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;

/// How an editor's server is reached, as its editor gave it.
#[derive(Debug)]
pub enum Transport {
    /// A local server, by its absolute program and arguments.
    Stdio {
        /// The program.
        command: String,
        /// Its arguments.
        args: Vec<String>,
        /// Its environment, which is refused unless empty.
        env: Vec<(String, Secret)>,
    },
    /// A remote server, over streamable HTTP.
    Http {
        /// Its endpoint.
        url: String,
        /// Headers sent with every request, their values credentials.
        headers: Vec<(String, Secret)>,
    },
}

/// An MCP server an editor passes for a session.
#[derive(Debug)]
pub struct Server {
    /// Its name, as an integration's.
    pub name: String,
    /// How it is reached.
    pub transport: Transport,
}

/// An editor's server, found: its record to be, and the header values to
/// hold for the session.
#[derive(Debug)]
pub struct Offered {
    /// What is recorded.
    pub found: Found,
    /// Each header's name and value, sent with every request and kept
    /// nowhere else.
    pub headers: Vec<(String, Secret)>,
}

/// `server`, offered for `session_id`.
///
/// # Errors
///
/// Returns a [`Refusal`] naming what is wrong, quoting no header's value.
pub fn offered(session_id: SessionId, server: Server) -> Result<Offered, Refusal> {
    let refuse = |why: &str| Refusal::Integration(why.to_owned());
    if !integration::valid_name(&server.name) {
        return Err(refuse(
            "an editor's server is named with 1 to 64 lowercase letters, digits and single hyphens",
        ));
    }
    let (config, headers) = match server.transport {
        Transport::Stdio { command, args, env } => {
            if !env.is_empty() {
                return Err(refuse(
                    "an editor's local server is given no environment, since a sandboxed process \
                     is given only its sandbox's own",
                ));
            }
            (
                IntegrationConfig {
                    transport: IntegrationTransport::Stdio,
                    command: std::iter::once(command).chain(args).collect(),
                    directory: None,
                    url: None,
                    credential: None,
                    header: None,
                    description: None,
                    workspace: WorkspaceRequest::None,
                    read: Vec::new(),
                    include: vec!["*".to_owned()],
                    exclude: Vec::new(),
                    resources: true,
                    prompts: true,
                    // An editor's server is never marked private: nothing
                    // its person configured says so.
                    data: None,
                    // Nor does it declare network or secrets: no file a
                    // person enables at a digest names them, so it runs with
                    // none, as before.
                    declared: oath_core::extension::LaunchDeclaration::default(),
                    pin: Vec::new(),
                },
                Vec::new(),
            )
        }
        Transport::Http { url, headers } => {
            if headers.len() > MAX_HEADERS {
                return Err(refuse("an editor's server carries at most 16 headers"));
            }
            let mut seen = std::collections::BTreeSet::new();
            for (name, value) in &headers {
                if !integration::credential_header(name) {
                    return Err(refuse(
                        "a header an editor's server carries is a token, and none the transport \
                         sets itself",
                    ));
                }
                if !seen.insert(name.to_ascii_lowercase()) {
                    return Err(refuse("an editor's server names a header twice"));
                }
                let value = value.expose_to_send();
                if value.is_empty()
                    || value.len() > MAX_HEADER_VALUE_BYTES
                    || value.chars().any(|c| c.is_control() || !c.is_ascii())
                {
                    return Err(refuse(
                        "a header's value is printable ASCII of at most 8 KiB",
                    ));
                }
            }
            (
                IntegrationConfig {
                    transport: IntegrationTransport::Http,
                    command: Vec::new(),
                    directory: None,
                    url: Some(url),
                    credential: None,
                    header: None,
                    description: None,
                    workspace: WorkspaceRequest::None,
                    read: Vec::new(),
                    include: vec!["*".to_owned()],
                    exclude: Vec::new(),
                    resources: true,
                    prompts: true,
                    // An editor's server is never marked private: nothing
                    // its person configured says so.
                    data: None,
                    // Nor does it declare network or secrets: no file a
                    // person enables at a digest names them, so it runs with
                    // none, as before.
                    declared: oath_core::extension::LaunchDeclaration::default(),
                    pin: Vec::new(),
                },
                headers,
            )
        }
    };
    integration::check(&config)?;
    let identity = ExtensionIdentity {
        class: ExtensionClass::ExternalIntegration,
        publisher: PUBLISHER.to_owned(),
        name: server.name.clone(),
        version: crate::skill::UNVERSIONED.to_owned(),
        digest: digest(&server.name, &config, &headers),
    };
    Ok(Offered {
        found: Found {
            source: ExtensionSource::Editor,
            location: location(session_id, &server.name),
            workspace_id: None,
            session_id: Some(session_id),
            display: format!("{}, from the editor of session {session_id}", server.name),
            identity,
            kind: FoundKind::Integration {
                name: server.name,
                config: Box::new(config),
            },
            invisible: Vec::new(),
            program: Vec::new(),
        },
        headers,
    })
}

/// Where a session's server of `name` is recorded: one record a session and
/// name, whatever it is configured as.
#[must_use]
pub fn location(session_id: SessionId, name: &str) -> String {
    format!("session/{session_id}/{name}")
}

/// The digest of what a person enables: the name, the transport, the
/// command or URL and the headers' names, lowercased and sorted; never a
/// header's value.
fn digest(name: &str, config: &IntegrationConfig, headers: &[(String, Secret)]) -> ContentDigest {
    let mut names: Vec<String> = headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    names.sort();
    let canonical = serde_json::json!({
        "name": name,
        "transport": config.transport,
        "command": config.command,
        "url": config.url,
        "headers": names,
    });
    let bytes = serde_json::to_vec(&canonical).expect("a JSON value serializes");
    ContentDigest::new(
        DigestAlgorithm::Blake3,
        blake3::hash(&bytes).as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(headers: Vec<(&str, &str)>) -> Server {
        Server {
            name: "issues".into(),
            transport: Transport::Http {
                url: "https://mcp.example.com/mcp".into(),
                headers: headers
                    .into_iter()
                    .map(|(n, v)| (n.to_owned(), Secret::new(v.to_owned())))
                    .collect(),
            },
        }
    }

    fn digest_of(server: Server) -> ContentDigest {
        offered(SessionId::generate(), server)
            .unwrap()
            .found
            .identity
            .digest
    }

    #[test]
    fn a_remote_servers_header_values_are_held_and_never_digested() {
        // A credential in a remote server's headers is held for the session
        // only and never stored.
        let session_id = SessionId::generate();
        let found = offered(session_id, http(vec![("Authorization", "Bearer one")])).unwrap();
        assert_eq!(found.found.source, ExtensionSource::Editor);
        assert_eq!(found.found.session_id, Some(session_id));
        assert_eq!(found.headers.len(), 1);
        let recorded = format!("{:?}", found.found);
        assert!(!recorded.contains("Bearer one"), "{recorded}");

        // A rotated token leaves it as it was enabled; a new header does not.
        assert_eq!(
            digest_of(http(vec![("Authorization", "Bearer one")])),
            digest_of(http(vec![("authorization", "Bearer two")]))
        );
        assert_ne!(
            digest_of(http(vec![("Authorization", "Bearer one")])),
            digest_of(http(vec![("Authorization", "Bearer one"), ("X-Team", "a")]))
        );
    }

    #[test]
    fn what_no_integration_may_carry_an_editors_may_not_either() {
        for (server, why) in [
            (
                Server {
                    name: "Issues Server".into(),
                    ..http(Vec::new())
                },
                "named",
            ),
            (http(vec![("Host", "evil")]), "token"),
            (http(vec![("X-A", "1"), ("x-a", "2")]), "twice"),
            (http(vec![("X-A", "a\r\nX-B: b")]), "printable"),
            (
                Server {
                    name: "issues".into(),
                    transport: Transport::Http {
                        url: "http://mcp.example.com/mcp".into(),
                        headers: Vec::new(),
                    },
                },
                "loopback",
            ),
            (
                Server {
                    name: "local".into(),
                    transport: Transport::Stdio {
                        command: "/usr/bin/server".into(),
                        args: Vec::new(),
                        env: vec![("TOKEN".into(), Secret::new("t".into()))],
                    },
                },
                "environment",
            ),
            (
                Server {
                    name: "local".into(),
                    transport: Transport::Stdio {
                        command: "server".into(),
                        args: Vec::new(),
                        env: Vec::new(),
                    },
                },
                "absolute",
            ),
        ] {
            let refusal = offered(SessionId::generate(), server)
                .unwrap_err()
                .to_string();
            assert!(refusal.contains(why), "{why}: {refusal}");
            assert!(
                !refusal.contains("evil") && !refusal.contains("X-B"),
                "{refusal}"
            );
        }
    }

    #[test]
    fn a_local_server_sees_no_workspace_and_every_tool_it_offers_writes() {
        let found = offered(
            SessionId::generate(),
            Server {
                name: "local".into(),
                transport: Transport::Stdio {
                    command: "/usr/bin/server".into(),
                    args: vec!["--stdio".into()],
                    env: Vec::new(),
                },
            },
        )
        .unwrap();
        let FoundKind::Integration { config, .. } = &found.found.kind else {
            panic!("an integration")
        };
        assert_eq!(config.command, vec!["/usr/bin/server", "--stdio"]);
        assert_eq!(config.workspace, WorkspaceRequest::None);
        assert_eq!(
            config.classify("anything"),
            oath_core::extension::ToolClassification::Write
        );
    }
}
