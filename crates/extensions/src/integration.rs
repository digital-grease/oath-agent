//! An MCP integration's configuration file.
//!
//! ```toml
//! schema_version = 1
//! transport = "stdio"                 # "stdio" | "http"
//! command = ["/usr/local/bin/github-mcp", "--readonly"]
//! directory = "/usr/local/lib/github-mcp"
//! url = "https://mcp.example.com/mcp"   # http
//! credential = "github"               # http: a credential binding's name
//! header = "Authorization"            # http: bearer by default
//! description = "GitHub issues"       # the server's own otherwise
//! workspace = "none"                  # stdio: "none" | "read" | "write"
//! read = ["search_issues"]            # every other tool is write
//! include = ["*"]
//! exclude = []
//! ```
//!
//! An unknown key warns, as a policy file's does: an integration's
//! configuration grants nothing, so a key ignored cannot widen anything.
//! Everything else wrong refuses the integration. A path is checked here for
//! form; whether a project's paths lie within its project is decided where the
//! file system is consulted ([`crate::discovery`]).

use std::net::IpAddr;
use std::path::Path;

use oath_core::extension::{IntegrationConfig, IntegrationTransport, WorkspaceRequest};

use crate::refusal::Refusal;

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// The longest description kept. **Provisional**: the catalog's own bound,
/// [`crate::catalog::MAX_DESCRIPTION_CHARS`], so nothing kept is longer than is
/// ever shown.
pub const MAX_DESCRIPTION_CHARS: usize = 200;

/// The largest configuration file read. **Provisional**: a configuration is
/// a dozen lines.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

const KNOWN: &[&str] = &[
    "schema_version",
    "transport",
    "command",
    "directory",
    "url",
    "credential",
    "header",
    "description",
    "workspace",
    "read",
    "include",
    "exclude",
];

/// Headers a credential may never be sent in: those the transport itself
/// sets, so a configuration cannot use a credential to rewrite a request.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "accept",
    "mcp-protocol-version",
    "mcp-session-id",
];

/// A configuration, read: what it says and the keys it held that this build
/// does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The configuration.
    pub config: IntegrationConfig,
    /// Unknown keys, named, never their values.
    pub unknown_keys: Vec<String>,
}

fn refuse(reason: impl Into<String>) -> Refusal {
    Refusal::Integration(reason.into())
}

/// Whether `name` may name an integration: as a skill's name, 1 to 64
/// lowercase letters, digits and single hyphens, so it is a path segment and
/// a local name's middle part without loss.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    oath_core::extension::valid_skill_name(name)
}

/// Read an integration's configuration.
///
/// # Errors
///
/// Returns a [`Refusal`] naming what is wrong.
pub fn read(text: &str) -> Result<Read, Refusal> {
    let table: toml::Table =
        toml::from_str(text).map_err(|_| refuse("the configuration does not parse as TOML"))?;
    let unknown_keys = table
        .keys()
        .filter(|k| !KNOWN.contains(&k.as_str()))
        .cloned()
        .collect();
    match table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
    {
        Some(SCHEMA_VERSION) => {}
        _ => return Err(refuse("`schema_version` is 1")),
    }
    let string = |key: &str| -> Result<Option<String>, Refusal> {
        match table.get(key) {
            None => Ok(None),
            Some(toml::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(refuse(format!("`{key}` is a string"))),
        }
    };
    let strings = |key: &str| -> Result<Option<Vec<String>>, Refusal> {
        match table.get(key) {
            None => Ok(None),
            Some(toml::Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| refuse(format!("`{key}` is a list of strings")))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            Some(_) => Err(refuse(format!("`{key}` is a list of strings"))),
        }
    };
    let transport = match string("transport")?.as_deref() {
        Some("stdio") => IntegrationTransport::Stdio,
        Some("http") => IntegrationTransport::Http,
        _ => return Err(refuse("`transport` is \"stdio\" or \"http\"")),
    };
    let workspace = match string("workspace")?.as_deref() {
        None | Some("none") => WorkspaceRequest::None,
        Some("read") => WorkspaceRequest::Read,
        Some("write") => WorkspaceRequest::Write,
        Some(_) => return Err(refuse("`workspace` is \"none\", \"read\" or \"write\"")),
    };
    let config = IntegrationConfig {
        transport,
        command: strings("command")?.unwrap_or_default(),
        directory: string("directory")?,
        url: string("url")?,
        credential: string("credential")?,
        header: string("header")?,
        description: string("description")?
            .map(|d| cut(d.trim(), MAX_DESCRIPTION_CHARS))
            .filter(|d| !d.is_empty()),
        workspace,
        read: strings("read")?.unwrap_or_default(),
        include: strings("include")?.unwrap_or_else(|| vec!["*".to_owned()]),
        exclude: strings("exclude")?.unwrap_or_default(),
    };
    check(&config)?;
    Ok(Read {
        config,
        unknown_keys,
    })
}

/// `text` cut to `limit` characters.
#[must_use]
pub fn cut(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Refuse a configuration no integration may have.
pub(crate) fn check(config: &IntegrationConfig) -> Result<(), Refusal> {
    match config.transport {
        IntegrationTransport::Stdio => {
            let Some(program) = config.command.first() else {
                return Err(refuse("a stdio integration names its `command`"));
            };
            if !Path::new(program).is_absolute() {
                return Err(refuse("`command`'s program is an absolute path"));
            }
            if config.command.iter().any(|a| a.contains('\0')) {
                return Err(refuse("`command` holds a NUL"));
            }
            if config
                .directory
                .as_deref()
                .is_some_and(|d| !Path::new(d).is_absolute())
            {
                return Err(refuse("`directory` is an absolute path"));
            }
            if config.url.is_some() || config.credential.is_some() || config.header.is_some() {
                return Err(refuse(
                    "`url`, `credential` and `header` are a remote integration's",
                ));
            }
        }
        IntegrationTransport::Http => {
            let Some(url) = &config.url else {
                return Err(refuse("an http integration names its `url`"));
            };
            check_url(url)?;
            if !config.command.is_empty() || config.directory.is_some() {
                return Err(refuse(
                    "`command` and `directory` are a local integration's",
                ));
            }
            if config.workspace != WorkspaceRequest::None {
                return Err(refuse("a remote integration sees no workspace"));
            }
            if config.header.is_some() && config.credential.is_none() {
                return Err(refuse("`header` says where a `credential` goes"));
            }
            if let Some(header) = &config.header
                && !credential_header(header)
            {
                return Err(refuse("`header` is a header a credential may be sent in"));
            }
        }
    }
    for (key, list) in [
        ("read", &config.read),
        ("include", &config.include),
        ("exclude", &config.exclude),
    ] {
        if list.iter().any(|name| name.is_empty()) {
            return Err(refuse(format!("`{key}` names an empty tool")));
        }
    }
    Ok(())
}

/// Whether `header` is one a credential may be sent in: a token, and none
/// the transport sets itself.
pub(crate) fn credential_header(header: &str) -> bool {
    let token = !header.is_empty()
        && header
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
    token && !RESERVED_HEADERS.contains(&header.to_ascii_lowercase().as_str())
}

/// `https`, or `http` to a loopback address only, with a host, and no
/// credentials in the URL itself.
pub(crate) fn check_url(url: &str) -> Result<(), Refusal> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| refuse("`url` is an absolute http(s) URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(refuse("`url` names a host"));
    }
    if authority.contains('@') {
        return Err(refuse("`url` carries no credentials; a binding does"));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(refuse("`url` holds white space"));
    }
    let host = host_of(authority);
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" if loopback(host) => Ok(()),
        "http" => Err(refuse("`url` is https, except to a loopback address")),
        _ => Err(refuse("`url` is an absolute http(s) URL")),
    }
}

fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STDIO: &str = "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/github-mcp\", \"--readonly\"]\nread = [\"get_issue\"]\n";

    // A local integration's configuration, with its defaults.
    #[test]
    fn a_local_integration_is_read_with_its_defaults() {
        let read = read(STDIO).unwrap();
        assert_eq!(read.config.transport, IntegrationTransport::Stdio);
        assert_eq!(read.config.include, ["*"]);
        assert_eq!(read.config.workspace, WorkspaceRequest::None);
        assert!(read.unknown_keys.is_empty());
    }

    // An unknown key warns and does not refuse.
    #[test]
    fn an_unknown_key_is_named_not_refused() {
        let read = read(&format!("{STDIO}colour = \"blue\"\n")).unwrap();
        assert_eq!(read.unknown_keys, ["colour"]);
    }

    // A remote integration is https except to loopback, carries no credentials
    // in its URL, and sends a credential only in a header the transport does
    // not own.
    #[test]
    fn a_remote_integrations_url_and_header_are_checked() {
        let http = |url: &str, extra: &str| {
            read(&format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"{url}\"\n{extra}"
            ))
        };
        assert!(http("https://mcp.example.com/mcp", "").is_ok());
        assert!(http("http://127.0.0.1:8080/mcp", "").is_ok());
        assert!(http("http://[::1]:8080/mcp", "").is_ok());
        assert!(http("http://localhost/mcp", "").is_ok());
        assert!(http("http://mcp.example.com/mcp", "").is_err());
        assert!(http("https://user:pw@mcp.example.com/mcp", "").is_err());
        assert!(http("ftp://mcp.example.com", "").is_err());
        assert!(
            http(
                "https://x/mcp",
                "credential = \"gh\"\nheader = \"X-Api-Key\"\n"
            )
            .is_ok()
        );
        assert!(http("https://x/mcp", "credential = \"gh\"\nheader = \"Host\"\n").is_err());
        assert!(http("https://x/mcp", "header = \"X-Api-Key\"\n").is_err());
        assert!(http("https://x/mcp", "workspace = \"read\"\n").is_err());
    }

    // A local server's argv is a list with an absolute program, never a shell
    // string, and a remote one's keys are refused on it.
    #[test]
    fn a_local_integrations_command_is_checked() {
        let stdio = |command: &str| {
            read(&format!(
                "schema_version = 1\ntransport = \"stdio\"\ncommand = {command}\n"
            ))
        };
        assert!(stdio("[\"/usr/bin/x\"]").is_ok());
        assert!(stdio("[\"x\"]").is_err());
        assert!(stdio("\"/usr/bin/x --flag\"").is_err());
        assert!(stdio("[]").is_err());
        assert!(read(&format!("{STDIO}url = \"https://x\"\n")).is_err());
        assert!(read(&format!("{STDIO}directory = \"relative\"\n")).is_err());
        assert!(read(&STDIO.replace("schema_version = 1", "schema_version = 2")).is_err());
    }

    #[test]
    fn a_description_is_cut() {
        let read = read(&format!("{STDIO}description = \"{}\"\n", "é".repeat(300))).unwrap();
        assert_eq!(read.config.description.unwrap().chars().count(), 200);
    }
}
