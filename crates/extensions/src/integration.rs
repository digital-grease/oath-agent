//! An integration's configuration file: an MCP server's, or a remote agent's.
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
//! resources = true                    # false hides its resources
//! prompts = true                      # false hides its prompts
//! data = "private"                    # what it returns taints the task
//! network = ["api.github.com:443"]    # stdio: where its process may connect
//! pin = ["src/**/*.py"]               # stdio: a project's server's own files
//!
//! [env]                               # stdio: variables, each naming a
//! GITHUB_TOKEN = "gh-token"           # binding for processes
//! ```
//!
//! A local server's `network` and `env` are its launch's declaration
//! ([`crate::declaration`]): shown when a person enables it, covered by its
//! digest, and asked for at each launch. A remote server declares neither, its
//! network being its own.
//!
//! A remote agent names its card, and nothing it would run:
//!
//! ```toml
//! schema_version = 1
//! protocol = "a2a"                    # "mcp" when absent
//! card = "https://agent.example.com/.well-known/agent-card.json"
//! credential = "reviewer"             # a credential binding's name
//! header = "X-Api-Key"                # bearer by default
//! description = "Reviews a change"    # the card's otherwise
//! data = "private"                    # what it returns taints the task
//! ```
//!
//! `data = "private"` marks a private source: what it returns taints the task
//! that reads it, and while a task is tainted each of its sends outward is
//! asked about. Unmarked when absent; any other value refuses the integration,
//! so a misspelling never leaves a source a person meant to mark private
//! unmarked. A project's marking taints and never exempts its destination from
//! the question ([`oath_core::extension::keeps_private`]).
//!
//! A remote agent's file is read from the system's and the person's
//! configuration only, never a project's ([`crate::discovery`]): naming
//! where the person's work may be sent is the person's to do.
//!
//! An unknown key warns, as a policy file's does: an integration's
//! configuration grants nothing, so a key ignored cannot widen anything.
//! Everything else wrong refuses the integration. A path is checked here for
//! form; whether a project's paths lie within its project is decided where the
//! file system is consulted ([`crate::discovery`]).

use std::net::IpAddr;
use std::path::Path;

use oath_core::extension::{DataClass, IntegrationConfig, IntegrationTransport, WorkspaceRequest};
use oath_core::remote_agent::RemoteAgentConfig;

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

/// The keys an integration's configuration file holds; another warns.
pub const KNOWN: &[&str] = &[
    "schema_version",
    "protocol",
    "card",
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
    "resources",
    "prompts",
    "data",
    "network",
    "env",
    "pin",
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
    "a2a-version",
    "a2a-extensions",
];

/// The keys an MCP server's configuration has and a remote agent's does not.
const MCP_ONLY: &[&str] = &[
    "transport",
    "command",
    "directory",
    "url",
    "workspace",
    "read",
    "include",
    "exclude",
    "resources",
    "prompts",
    "network",
    "env",
    "pin",
];

/// What a configuration configures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Configured {
    /// An MCP server.
    Mcp(IntegrationConfig),
    /// A remote agent.
    A2a(RemoteAgentConfig),
}

/// A configuration, read: what it says and the keys it held that this build
/// does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The configuration.
    pub config: Configured,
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
    match string("protocol")?.as_deref() {
        None | Some("mcp") => {
            if table.contains_key("card") {
                return Err(refuse("`card` is a remote agent's"));
            }
        }
        Some("a2a") => {
            if let Some(key) = MCP_ONLY.iter().find(|k| table.contains_key(**k)) {
                return Err(refuse(format!("`{key}` is an MCP server's")));
            }
            let card_url =
                string("card")?.ok_or_else(|| refuse("a remote agent names its `card`"))?;
            let config = RemoteAgentConfig {
                card_url,
                credential: string("credential")?,
                header: string("header")?,
                description: string("description")?
                    .map(|d| cut(d.trim(), MAX_DESCRIPTION_CHARS))
                    .filter(|d| !d.is_empty()),
                data: data(string("data")?.as_deref())?,
            };
            check_remote_agent(&config)?;
            return Ok(Read {
                config: Configured::A2a(config),
                unknown_keys,
            });
        }
        Some(_) => return Err(refuse("`protocol` is \"mcp\" or \"a2a\"")),
    }
    let transport = match string("transport")?.as_deref() {
        Some("stdio") => IntegrationTransport::Stdio,
        Some("http") => IntegrationTransport::Http,
        _ => return Err(refuse("`transport` is \"stdio\" or \"http\"")),
    };
    // A server's resources and prompts are shown unless a person hides them.
    let shown = |key: &str| -> Result<bool, Refusal> {
        match table.get(key) {
            None => Ok(true),
            Some(toml::Value::Boolean(shown)) => Ok(*shown),
            Some(_) => Err(refuse(format!("`{key}` is true or false"))),
        }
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
        resources: shown("resources")?,
        prompts: shown("prompts")?,
        data: data(string("data")?.as_deref())?,
        declared: crate::declaration::read(table.get("network"), table.get("env"))
            .map_err(|why| why.into_refusal(refuse))?,
        pin: strings("pin")?.unwrap_or_default(),
    };
    check(&config)?;
    Ok(Read {
        config: Configured::Mcp(config),
        unknown_keys,
    })
}

/// What `data` says: `"private"`, or nothing. Any other value refuses, failing
/// closed.
fn data(value: Option<&str>) -> Result<Option<DataClass>, Refusal> {
    match value {
        None => Ok(None),
        Some("private") => Ok(Some(DataClass::Private)),
        Some(_) => Err(refuse("`data` is \"private\", or absent")),
    }
}

/// Refuse a configuration no remote agent may have: its card is HTTPS, or
/// HTTP to a loopback address, and a credential goes only in a header the
/// transport does not own.
pub(crate) fn check_remote_agent(config: &RemoteAgentConfig) -> Result<(), Refusal> {
    check_url(&config.card_url).map_err(|refusal| match refusal {
        Refusal::Integration(why) => Refusal::Integration(why.replace("`url`", "`card`")),
        other => other,
    })?;
    if config.header.is_some() && config.credential.is_none() {
        return Err(refuse("`header` says where a `credential` goes"));
    }
    if let Some(header) = &config.header
        && !credential_header(header)
    {
        return Err(refuse("`header` is a header a credential may be sent in"));
    }
    Ok(())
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
            // A remote server's network is its own, and no process of this
            // host's holds its secrets.
            if !config.declared.is_empty() {
                return Err(refuse(
                    "`network` and `env` are a local integration's: a remote server's network \
                     is its own",
                ));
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
    check_pins(config)?;
    Ok(())
}

/// The most globs a `pin` lists. **Provisional**: a server's
/// sources are named by a few globs; a bound keeps a configuration from
/// making each launch match a long list against every file of its
/// directory.
pub const MAX_PINS: usize = 32;

/// A `pin`: a local server's alone, since a remote one runs
/// nothing here; at most [`MAX_PINS`] globs, each in `protected_paths`'
/// syntax and bounds, relative to the `directory`.
fn check_pins(config: &IntegrationConfig) -> Result<(), Refusal> {
    if config.pin.is_empty() {
        return Ok(());
    }
    if config.transport != IntegrationTransport::Stdio {
        return Err(refuse(
            "`pin` names a local server's files; a remote server runs nothing here",
        ));
    }
    if config.pin.len() > MAX_PINS {
        return Err(refuse(format!("`pin` lists more than {MAX_PINS} globs")));
    }
    for glob in &config.pin {
        oath_execution::protected::check_glob(glob).map_err(|why| {
            refuse(format!(
                "`pin` holds a glob it cannot read: {}",
                why.replace("a protected path", "a pinned path")
            ))
        })?;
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
        let Configured::Mcp(config) = read.config else {
            panic!("an MCP server")
        };
        assert_eq!(config.transport, IntegrationTransport::Stdio);
        assert_eq!(config.include, ["*"]);
        assert_eq!(config.workspace, WorkspaceRequest::None);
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

    // A server's resources and prompts are shown unless a person hides them,
    // and a remote agent has neither.
    #[test]
    fn resources_and_prompts_are_shown_unless_hidden() {
        let mcp = |text: &str| match read(text).unwrap().config {
            Configured::Mcp(config) => config,
            Configured::A2a(_) => panic!("an MCP server"),
        };
        let shown = mcp(STDIO);
        assert!(shown.resources && shown.prompts);
        let hidden = mcp(&format!("{STDIO}resources = false\nprompts = false\n"));
        assert!(!hidden.resources && !hidden.prompts);
        assert!(read(&format!("{STDIO}resources = \"no\"\n")).is_err());
        assert!(read(&format!("{A2A}prompts = false\n")).is_err());
        assert!(
            read(&format!("{STDIO}resources = true\n"))
                .unwrap()
                .unknown_keys
                .is_empty()
        );
    }

    #[test]
    fn a_description_is_cut() {
        let read = read(&format!("{STDIO}description = \"{}\"\n", "é".repeat(300))).unwrap();
        let Configured::Mcp(config) = read.config else {
            panic!("an MCP server")
        };
        assert_eq!(config.description.unwrap().chars().count(), 200);
    }

    const A2A: &str = "schema_version = 1\nprotocol = \"a2a\"\n\
                       card = \"https://agent.example/.well-known/agent-card.json\"\n";

    // A remote agent names its card and how it is reached, and nothing an MCP
    // server would run or be offered by.
    #[test]
    fn a_remote_agent_names_its_card_and_nothing_an_mcp_server_has() {
        let Configured::A2a(config) = read(A2A).unwrap().config else {
            panic!("a remote agent")
        };
        assert_eq!(
            config.card_url,
            "https://agent.example/.well-known/agent-card.json"
        );
        assert_eq!(config.credential, None);
        let with = |extra: &str| read(&format!("{A2A}{extra}"));
        assert!(with("credential = \"r\"\nheader = \"X-Api-Key\"\n").is_ok());
        assert!(with("header = \"X-Api-Key\"\n").is_err());
        assert!(with("credential = \"r\"\nheader = \"A2A-Version\"\n").is_err());
        for key in [
            "transport = \"http\"",
            "command = [\"/bin/x\"]",
            "url = \"https://x\"",
            "read = [\"x\"]",
            "workspace = \"read\"",
        ] {
            assert!(with(&format!("{key}\n")).is_err(), "{key}");
        }
        assert!(read("schema_version = 1\nprotocol = \"a2a\"\n").is_err());
        assert!(read(&A2A.replace("https://agent.example", "http://agent.example")).is_err());
        assert!(read(&A2A.replace("https://agent.example", "http://127.0.0.1:8080")).is_ok());
        assert!(read(&A2A.replace("a2a", "acp")).is_err());
        assert!(read(&format!("{STDIO}card = \"https://x\"\n")).is_err());
        assert!(read(&format!("{STDIO}protocol = \"mcp\"\n")).is_ok());
    }

    // A local server's `pin` is read, a key this build knows, absent from a
    // stored configuration that pins nothing; a remote server's, more than
    // `MAX_PINS`, and a glob `protected_paths` would refuse, each refuse the
    // integration.
    #[test]
    fn a_local_servers_pin_is_read_and_a_wrong_one_refuses() {
        let mcp = |extra: &str| read(&format!("{STDIO}{extra}"));
        let Configured::Mcp(pinned) = mcp("pin = [\"src/**/*.py\", \"run.sh\"]\n").unwrap().config
        else {
            panic!("an MCP server")
        };
        assert_eq!(pinned.pin, ["src/**/*.py", "run.sh"]);
        assert!(mcp("pin = [\"x\"]\n").unwrap().unknown_keys.is_empty());
        let Configured::Mcp(plain) = mcp("").unwrap().config else {
            panic!("an MCP server")
        };
        assert!(plain.pin.is_empty());
        assert!(!serde_json::to_string(&plain).unwrap().contains("pin"));
        for wrong in ["\"/abs\"", "\"a/../b\"", "\"\"", "\"a//b\""] {
            assert!(mcp(&format!("pin = [{wrong}]\n")).is_err(), "{wrong}");
        }
        let many: Vec<String> = (0..=MAX_PINS).map(|n| format!("\"{n}.py\"")).collect();
        assert!(mcp(&format!("pin = [{}]\n", many.join(", "))).is_err());
        let remote =
            "schema_version = 1\ntransport = \"http\"\nurl = \"https://mcp.example.com\"\n";
        assert!(read(&format!("{remote}pin = [\"x\"]\n")).is_err());
        assert!(read(&format!("{A2A}pin = [\"x\"]\n")).is_err());
    }

    // An MCP server's and a remote agent's `data = "private"` marks it a
    // private source; absent, it is unmarked; and any other value refuses the
    // integration, so a misspelling never leaves a source its person meant to
    // mark private unmarked. `data` is a key this build knows.
    #[test]
    fn data_private_marks_a_server_or_a_remote_agent_and_any_other_value_refuses() {
        let mcp = |extra: &str| read(&format!("{STDIO}{extra}"));
        let Configured::Mcp(marked) = mcp("data = \"private\"\n").unwrap().config else {
            panic!("an MCP server")
        };
        assert_eq!(marked.data, Some(DataClass::Private));
        let Configured::Mcp(unmarked) = mcp("").unwrap().config else {
            panic!("an MCP server")
        };
        assert_eq!(unmarked.data, None);
        assert!(mcp("data = \"private\"\n").unwrap().unknown_keys.is_empty());
        let a2a = |extra: &str| read(&format!("{A2A}{extra}"));
        let Configured::A2a(agent) = a2a("data = \"private\"\n").unwrap().config else {
            panic!("a remote agent")
        };
        assert_eq!(agent.data, Some(DataClass::Private));
        for wrong in ["\"Private\"", "\"public\"", "\"\"", "true", "[\"private\"]"] {
            assert!(mcp(&format!("data = {wrong}\n")).is_err(), "{wrong}");
            assert!(a2a(&format!("data = {wrong}\n")).is_err(), "{wrong}");
        }
    }
    // A local server's configuration declares its process's network and secret
    // references, each variable naming a binding for processes by name; a
    // remote server and a remote agent declare neither, their network being
    // their own; and a declaration that would define a binding, rather than
    // name one, refuses the integration.
    #[test]
    fn a_local_server_declares_network_and_env_and_a_remote_one_neither() {
        let Configured::Mcp(config) = read(&format!(
            "{STDIO}network = [\"api.github.com:443\"]\n[env]\nGITHUB_TOKEN = \"gh-token\"\n"
        ))
        .unwrap()
        .config
        else {
            panic!("an MCP server")
        };
        assert_eq!(config.declared.network[0].to_string(), "api.github.com:443");
        assert_eq!(config.declared.env["GITHUB_TOKEN"], "gh-token");
        assert!(read(STDIO).unwrap().unknown_keys.is_empty());
        let http = "schema_version = 1\ntransport = \"http\"\nurl = \"https://x/mcp\"\n";
        assert!(read(&format!("{http}network = [\"x:443\"]\n")).is_err());
        assert!(read(&format!("{http}[env]\nT = \"b\"\n")).is_err());
        assert!(read(&format!("{A2A}network = [\"x:443\"]\n")).is_err());
        assert!(read(&format!("{A2A}[env]\nT = \"b\"\n")).is_err());
        for defining in [
            "[env]\nGITHUB_TOKEN = { keyring = { service = \"oath\", account = \"gh\" } }\n",
            "[env.GITHUB_TOKEN]\nenvironment = \"GH\"\n",
            "[env]\nGITHUB_TOKEN = { value = \"ghp_inline\" }\n",
        ] {
            let refused = read(&format!("{STDIO}{defining}")).unwrap_err();
            assert!(refused.to_string().contains("never here"), "{refused}");
        }
    }
}
