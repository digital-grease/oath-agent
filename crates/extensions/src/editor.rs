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
//! A local server's variables are its person's to it, held the same way and recorded by name alone. What
//! one holds may be where the server sends what it is told, or what code it loads, so another value is
//! another server, asked about again: the digest covers a hash of the values under a key only this host
//! has, which tells nobody what they are.
//!
//! An editor names a server for people to read. An agent's tools need a plainer name, made here from its
//! own ([`called`]), and both are shown.
//!
//! What a local one is run from is part of what it is too ([`RunOf`]): the folders it is shown, what it
//! names, and what the files of its session's folder it runs hold. A link that comes to lead elsewhere, or a
//! script that whatever works in the folder wrote again, makes it another server.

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

/// The most bytes of a server's name as its editor has it. **Provisional**: a line, to a person.
pub const MAX_NAME_BYTES: usize = 200;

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
        /// Its variables, each its person's to it.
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
    /// Its name, as its editor has it.
    pub name: String,
    /// How it is reached.
    pub transport: Transport,
}

/// What a local server is run from, as this host found it: part of what its person says yes to.
#[derive(Debug, Default)]
pub struct RunOf {
    /// The folders it is shown, and the files and folders it names, on this host, in order.
    pub shown: Vec<String>,
    /// The files of its session's folder it runs, each as it is.
    pub files: Vec<oath_core::extension::ProgramFile>,
    /// Its arguments that hold a credential, as they are, each by its place: its command has none in it.
    pub arguments: Vec<(usize, Secret)>,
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
    /// Each variable's name and value, given to its process and kept nowhere else.
    pub variables: Vec<(String, Secret)>,
}

/// What a server its editor calls `name` is called here: its letters and digits in lower case, a hyphen
/// for whatever is between them, and none of `taken`, a number after it where one is.
#[must_use]
pub fn called(name: &str, taken: &std::collections::BTreeSet<String>) -> String {
    let plain: String = (name.to_lowercase().chars())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect();
    let mut plain = plain.split_whitespace().collect::<Vec<_>>().join("-");
    plain.truncate(56);
    let plain = match plain.trim_end_matches('-') {
        "" => "server",
        plain => plain,
    };
    std::iter::once(plain.to_owned())
        .chain((2_u32..).map(|n| format!("{plain}-{n}")))
        .find(|name| !taken.contains(name))
        .unwrap_or_else(|| plain.to_owned())
}

/// `server`, offered for `session_id` and called `called` here, its variables' values digested under
/// `key`, and what it is run from, `run`, with it.
///
/// # Errors
///
/// Returns a [`Refusal`] naming what is wrong, quoting no header's value.
pub fn offered(
    session_id: SessionId,
    called: &str,
    server: Server,
    key: &[u8; 32],
    run: &RunOf,
) -> Result<Offered, Refusal> {
    let refuse = |why: &str| Refusal::Integration(why.to_owned());
    if server.name.trim().is_empty() || server.name.len() > MAX_NAME_BYTES {
        return Err(refuse("an editor's server has a name of at most 200 bytes"));
    }
    if !integration::valid_name(called) {
        return Err(refuse(
            "an editor's server is called by 1 to 64 lowercase letters, digits and single hyphens",
        ));
    }
    let (config, headers, variables) = match server.transport {
        Transport::Stdio { command, args, env } => {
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
                env,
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
                Vec::new(),
            )
        }
    };
    integration::check(&config)?;
    let identity = ExtensionIdentity {
        class: ExtensionClass::ExternalIntegration,
        publisher: PUBLISHER.to_owned(),
        name: called.to_owned(),
        version: crate::skill::UNVERSIONED.to_owned(),
        digest: digest(&server.name, &config, &headers, &variables, key, run),
    };
    Ok(Offered {
        found: Found {
            source: ExtensionSource::Editor,
            location: location(session_id, called),
            workspace_id: None,
            session_id: Some(session_id),
            display: format!("{}, from the editor of session {session_id}", server.name),
            identity,
            kind: FoundKind::Integration {
                name: called.to_owned(),
                config: Box::new(config),
            },
            invisible: Vec::new(),
            program: Vec::new(),
        },
        headers,
        variables,
    })
}

/// Where a session's server of `name` is recorded: one record a session and
/// name, whatever it is configured as.
#[must_use]
pub fn location(session_id: SessionId, name: &str) -> String {
    format!("session/{session_id}/{name}")
}

/// The digest of what a person enables: the name, the transport, the
/// command or URL and the headers' names, lowercased and sorted, never a
/// header's value; the variables', in order, with a hash of what each holds under `key`; and what it is
/// run from, `run`.
fn digest(
    name: &str,
    config: &IntegrationConfig,
    headers: &[(String, Secret)],
    variables: &[(String, Secret)],
    key: &[u8; 32],
    run: &RunOf,
) -> ContentDigest {
    let mut names: Vec<String> = headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    names.sort();
    let held = |value: &Secret| {
        let hash = blake3::keyed_hash(key, value.expose_to_send().as_bytes());
        hash.to_hex().to_string()
    };
    let canonical = serde_json::json!({
        "name": name,
        "transport": config.transport,
        "command": config.command,
        "url": config.url,
        "headers": names,
        "variables": variables
            .iter()
            .map(|(name, value)| (name.clone(), held(value)))
            .collect::<Vec<_>>(),
        "arguments": run
            .arguments
            .iter()
            .map(|(at, value)| (*at, held(value)))
            .collect::<Vec<_>>(),
        "shown": run.shown,
        "files": run
            .files
            .iter()
            .map(|file| (file.path.clone(), file.digest.to_string()))
            .collect::<Vec<_>>(),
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
        offered(
            SessionId::generate(),
            "issues",
            server,
            &[7; 32],
            &RunOf::default(),
        )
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
        let found = offered(
            session_id,
            "issues",
            http(vec![("Authorization", "Bearer one")]),
            &[7; 32],
            &RunOf::default(),
        )
        .unwrap();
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
                    name: " ".into(),
                    ..http(Vec::new())
                },
                "name",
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
                        command: "server".into(),
                        args: Vec::new(),
                        env: Vec::new(),
                    },
                },
                "absolute",
            ),
        ] {
            let refusal = offered(
                SessionId::generate(),
                "issues",
                server,
                &[7; 32],
                &RunOf::default(),
            )
            .unwrap_err()
            .to_string();
            assert!(refusal.contains(why), "{why}: {refusal}");
            assert!(
                !refusal.contains("evil") && !refusal.contains("X-B"),
                "{refusal}"
            );
        }
    }

    // Another value of a variable is another server, told by a hash nobody without the host's key can
    // make, and none of the value is in what is recorded.
    #[test]
    fn a_local_servers_variables_are_its_own_and_another_value_asks_again() {
        let given = |value: &str, key: u8| {
            let server = Server {
                name: "GitHub (work)".into(),
                transport: Transport::Stdio {
                    command: "/usr/bin/server".into(),
                    args: Vec::new(),
                    env: vec![("TOKEN".into(), Secret::new(value.into()))],
                },
            };
            offered(
                SessionId::generate(),
                "github-work",
                server,
                &[key; 32],
                &RunOf::default(),
            )
            .unwrap()
        };
        let one = given("s3cret-one", 7);
        assert_eq!(one.variables.len(), 1);
        assert!(!format!("{:?}", one.found).contains("s3cret"));
        let digest = |of: &Offered| of.found.identity.digest.clone();
        assert_eq!(digest(&one), digest(&given("s3cret-one", 7)));
        assert_ne!(digest(&one), digest(&given("s3cret-two", 7)));
        assert_ne!(digest(&one), digest(&given("s3cret-one", 8)));
    }

    #[test]
    fn a_server_is_called_by_its_editors_name_made_plain_and_by_no_other_servers() {
        let taken = ["github".to_owned(), "github-2".to_owned()].into();
        assert_eq!(called("GitHub (work)", &taken), "github-work");
        assert_eq!(called("GitHub", &taken), "github-3");
        assert_eq!(called("@scope/Server_One", &taken), "scope-server-one");
        assert_eq!(called("\u{65e5}\u{672c}", &taken), "server");
        for name in ["GitHub", "a--b", "-", &"x".repeat(300)] {
            assert!(integration::valid_name(&called(name, &taken)), "{name}");
        }
    }

    #[test]
    fn a_local_server_sees_no_workspace_and_every_tool_it_offers_writes() {
        let found = offered(
            SessionId::generate(),
            "local",
            Server {
                name: "local".into(),
                transport: Transport::Stdio {
                    command: "/usr/bin/server".into(),
                    args: vec!["--stdio".into()],
                    env: Vec::new(),
                },
            },
            &[7; 32],
            &RunOf::default(),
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
