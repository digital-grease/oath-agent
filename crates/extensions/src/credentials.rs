//! Credential bindings declared in configuration.
//!
//! ```toml
//! schema_version = 1
//!
//! [credentials.github]
//! integration = "github"                              # the integration it is for
//! type = "API_KEY"                                     # the default
//! keyring = { service = "oath", account = "github" }  # read first
//! environment = "GITHUB_TOKEN"                         # read second
//!
//! [credentials.anthropic]
//! deployment = "sonnet"                                # or the deployment it is for
//! environment = "ANTHROPIC_API_KEY"
//!
//! [credentials.otel]
//! plugin = "otel"                                      # or a telemetry exporter's
//! environment = "OTEL_COLLECTOR_TOKEN"                 # destination (plugins.toml)
//!
//! [credentials.tracker-oauth]
//! integration = "tracker"                              # a remote MCP server
//! type = "OAUTH"                                       # its person signs in:
//! issuer = "https://auth.example.com"                  # `oath extension login`;
//! client_id = "registered-by-me"                       # each of these four is
//! redirect_port = 8765                                 # optional: the server's
//! scopes = ["issues:read"]                             # metadata says the rest
//!
//! [credentials.chatgpt-gpt]
//! deployment = "gpt-plan"                              # a deployment served on
//! type = "SUBSCRIPTION"                                # a ChatGPT plan, read from
//! account = "chatgpt"                                  # the account `oath model login` keeps
//!
//! [credentials.gh-token]
//! process = true                                       # or for processes, recorded
//! destinations = ["api.github.com:443"]                # `process:gh-token`: a stand-in
//! inject = "bearer"                                    # swapped at these alone, as
//! keyring = { service = "oath", account = "gh" }       # `Authorization: Bearer ...`
//!
//! [credentials.registry]
//! process = true
//! destinations = ["registry.example.com:443"]
//! inject = "basic"                                     # `Authorization: Basic ...`,
//! username = "ci-bot"                                  # the credential the password
//! environment = "REGISTRY_PASSWORD"
//!
//! [credentials.api-key]
//! process = true
//! destinations = ["api.example.com:443"]
//! inject = "header"                                    # `X-Api-Key: ...`
//! header = "X-Api-Key"
//! environment = "EXAMPLE_API_KEY"
//!
//! [credentials.signing-key]
//! process = true                                       # or its value, revealed to a
//! reveal = true                                        # process the person approves
//! environment = "SIGNING_KEY"
//! ```
//!
//! A binding for processes is named by a process's secret reference, recorded `process:<its
//! own name>`, a form no integration's, deployment's or plugin's name takes, so it reaches
//! nothing of theirs and theirs reach no process. It declares `destinations`, where its
//! stand-in may be swapped, or `reveal = true`, exactly one, and is an `API_KEY`. One with
//! `destinations` says how the egress gateway puts the credential into a request in place of
//! the stand-in: `inject = "bearer"`, `"basic"` with the `username` the credential is the
//! password of, or `"header"` with the `header` it goes in. **Provisional**: it is declared
//! `process = true` rather than naming anything, since the name a process's reference uses is
//! the binding's own; and it may not declare both, since a binding that may be revealed would
//! make its stand-in pointless.
//!
//! A `SUBSCRIPTION` is for a deployment alone and is read from its `account`
//! alone; an `API_KEY` has no account.
//!
//! An `OAUTH` binding is for an MCP integration alone, and is read from the
//! one session the host keeps for that integration, which its person makes
//! with `oath extension login`: never a `keyring` entry, an `environment` variable or an
//! `account`. It may name the authorization server to sign in at (`issuer`), a client the
//! person registered there (`client_id`, with its `redirect_port`), and the `scopes` to ask
//! for; only an `OAUTH` binding names them. Whether its integration is a remote one is the
//! gateway's to check, since a binding is read apart from the integration it names.
//!
//! A binding is for one integration, one deployment, one exporter's
//! destination or processes, never two, and never both, and is recorded so that neither can be
//! handed the other's: a deployment's names [`deployment_binding_target`] as what it is for.
//!
//! A binding names where its material is read from and never holds it: a key that could carry
//! a secret, `token`, `value`, `secret`, `password` or anything else unknown, refuses the
//! binding rather than warning, so a secret pasted into the file is never read, stored or
//! recorded. Bindings come from the system's and the user's configuration only, never a
//! project's.
//!
//! A binding that names a `keyring` entry is read from it, then from its
//! protected key file, `keys/<binding>.key` in the host's state directory,
//! then from its `environment` variable, so its `storage_ref` is
//! `[KEYRING, PROTECTED_FILE]` or `[KEYRING, PROTECTED_FILE, ENVIRONMENT]`
//! with nothing more written in the file.

use std::collections::BTreeMap;

use oath_core::egress::NetworkDestination;
use oath_core::inference::{
    CredentialInjection, CredentialSource, CredentialType, MAX_BINDING_DESTINATIONS,
    deployment_binding_target,
};

use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath};

use crate::refusal::Refusal;

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// The largest file read. **Provisional**: a binding is four lines.
pub const MAX_CREDENTIALS_BYTES: u64 = 64 * 1024;

/// What a binding is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingTarget {
    /// An MCP integration, by its configured name.
    Integration(String),
    /// A deployment, by its configured name in `models.toml`.
    Deployment(String),
    /// A telemetry exporter's destination, by its plugin's name in
    /// `plugins.toml`.
    Plugin(String),
    /// Processes, by a secret reference naming the binding, whose own name
    /// this carries.
    Process(String),
}

impl BindingTarget {
    /// What the stored binding records as its `provider_or_integration`.
    #[must_use]
    pub fn recorded(&self) -> String {
        match self {
            Self::Integration(name) => name.clone(),
            Self::Deployment(name) => deployment_binding_target(name),
            Self::Plugin(name) => oath_core::plugin::plugin_binding_target(name),
            Self::Process(name) => oath_core::process::process_binding_target(name),
        }
    }
}

/// A binding as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Its name, which an integration's or a deployment's `credential`
    /// names.
    pub name: String,
    /// What it is for.
    pub target: BindingTarget,
    /// The kind of credential.
    pub credential_type: CredentialType,
    /// Where its material is read from, in order.
    pub storage_ref: Vec<CredentialSource>,
    /// For processes, where its stand-in may be swapped; empty otherwise.
    pub destinations: Vec<NetworkDestination>,
    /// For processes, whether it was declared for revealing.
    pub reveal: bool,
    /// For processes with destinations, the form its credential takes in a
    /// request; `None` otherwise.
    pub injection: Option<CredentialInjection>,
}

/// A file's bindings, and those it refused, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declarations {
    /// The bindings read.
    pub bindings: Vec<Declared>,
    /// The bindings refused, each with why.
    pub refused: Vec<(String, Refusal)>,
}

fn refuse(reason: impl Into<String>) -> Refusal {
    Refusal::Credential(reason.into())
}

/// Read a `credentials.toml`.
///
/// # Errors
///
/// Returns a [`Refusal`] for a file that does not parse or names the wrong
/// schema version; a single wrong binding is refused on its own, in
/// [`Declarations::refused`].
pub fn read(text: &str) -> Result<Declarations, Refusal> {
    let refused = |fault: ConfigFault| Refusal::Credential(fault.to_string());
    let (mut out, faults) = parse(text).map_err(refused)?;
    out.refused.extend(
        faults
            .into_iter()
            .map(|(name, fault)| (name, fault.map_or_else(|r| r, refused))),
    );
    Ok(out)
}

/// Read the `credentials.toml` at `path`, of `layer`, whose text is
/// `text`, as [`read`] does, each refusal placed in the file: its path,
/// line and column, the key's path and, for an unknown key, the nearest
/// known one, quoting no value.
///
/// # Errors
///
/// As [`read`].
pub fn read_file(
    path: &std::path::Path,
    layer: ConfigLayer,
    text: &str,
) -> Result<Declarations, Refusal> {
    let refused = |fault: ConfigFault| {
        Refusal::Credential(ConfigError::in_file(path, Some(layer), text, fault).to_string())
    };
    let (mut out, faults) = parse(text).map_err(refused)?;
    out.refused.extend(
        faults
            .into_iter()
            .map(|(name, fault)| (name, fault.map_or_else(|r| r, refused))),
    );
    Ok(out)
}

/// A binding's refusal: a fault in its file, or the one refusal that names
/// what was written, a wildcard on a public suffix ([`Refusal::PublicSuffix`]).
pub type BindingRefusal = Result<ConfigFault, Refusal>;

/// The keys a `credentials.toml`'s top holds.
pub const FILE_KEYS: &[&str] = &["schema_version", "credentials"];

/// The keys a binding holds, and the type each takes: never the material.
pub const BINDING_KEYS: &[(&str, &str)] = &[
    ("integration", "text"),
    ("deployment", "text"),
    ("plugin", "text"),
    ("process", "true or false"),
    ("destinations", "a list"),
    ("reveal", "true or false"),
    ("inject", "text"),
    ("username", "text"),
    ("header", "text"),
    ("type", "text"),
    ("keyring", "a table, `{ service, account }`"),
    ("environment", "text"),
    ("account", "text"),
    ("issuer", "text"),
    ("client_id", "text"),
    ("redirect_port", "a whole number"),
    ("scopes", "a list"),
];

/// A file's bindings, each refused one with its fault, for a reader that
/// places them in the file itself (inspection).
///
/// # Errors
///
/// The fault that refuses the whole file.
pub fn parse(text: &str) -> Result<(Declarations, Vec<(String, BindingRefusal)>), ConfigFault> {
    let table: toml::Table = toml::from_str(text).map_err(|e| ConfigFault::from_toml(text, &e))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return Err(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            "credentials.toml's `schema_version` is 1",
        ));
    }
    if let Some(fault) = oath_core::config_error::unknown_keys(&table, &KeyPath::top(), FILE_KEYS)
        .into_iter()
        .next()
    {
        return Err(fault);
    }
    let entries = match table.get("credentials") {
        None => return Ok((Declarations::default(), Vec::new())),
        Some(toml::Value::Table(entries)) => entries,
        Some(_) => {
            return Err(ConfigFault::wrong_type(
                KeyPath::of(&["credentials"]),
                "`credentials` is a table of bindings",
            ));
        }
    };
    let mut out = Declarations::default();
    let mut refused = Vec::new();
    for (name, entry) in entries {
        let at = KeyPath::of(&["credentials", name]);
        match checked(&at, entry).map_err(Ok).and_then(|()| {
            binding(name, entry).map_err(|refusal| match refusal {
                Refusal::PublicSuffix { .. } => Err(refusal),
                refusal => Ok(ConfigFault::invalid(at.clone(), refusal.to_string())),
            })
        }) {
            Ok(declared) => out.bindings.push(declared),
            Err(fault) => refused.push((name.clone(), fault)),
        }
    }
    Ok((out, refused))
}

/// Whether a binding at `at` holds only the keys a binding reads, each of
/// the type it takes: an unknown one named with the nearest known key, a
/// value of another type placed at its key. What is wrong with a value of the
/// right type is [`binding`]'s to say.
fn checked(at: &KeyPath, entry: &toml::Value) -> Result<(), ConfigFault> {
    let Some(entry) = entry.as_table() else {
        return Err(ConfigFault::wrong_type(at.clone(), "a binding is a table"));
    };
    let known: Vec<&str> = BINDING_KEYS.iter().map(|(k, _)| *k).collect();
    if let Some(mut fault) = oath_core::config_error::unknown_keys(entry, at, &known)
        .into_iter()
        .next()
    {
        fault.message = format!("{}, and a binding never holds the material", fault.message);
        return Err(fault);
    }
    for (key, value) in entry {
        let Some((_, takes)) = BINDING_KEYS.iter().find(|(k, _)| k == key) else {
            continue;
        };
        let right = match *takes {
            "text" => value.is_str(),
            "true or false" => value.is_bool(),
            "a list" => value.is_array(),
            "a whole number" => value.is_integer(),
            _ => value.is_table(),
        };
        if !right {
            return Err(ConfigFault::wrong_type(
                at.clone().key(key),
                format!("`{key}` is {takes}"),
            ));
        }
    }
    Ok(())
}

fn binding(name: &str, entry: &toml::Value) -> Result<Declared, Refusal> {
    if !oath_core::extension::valid_skill_name(name) {
        return Err(refuse(
            "a binding's name is lowercase letters, digits and single hyphens",
        ));
    }
    let toml::Value::Table(entry) = entry else {
        return Err(refuse("a binding is a table"));
    };
    if entry.keys().any(|k| {
        !matches!(
            k.as_str(),
            "integration"
                | "deployment"
                | "plugin"
                | "process"
                | "destinations"
                | "reveal"
                | "inject"
                | "username"
                | "header"
                | "type"
                | "keyring"
                | "environment"
                | "account"
                | "issuer"
                | "client_id"
                | "redirect_port"
                | "scopes"
        )
    }) {
        return Err(refuse(
            "a binding names `integration`, `deployment`, `plugin` or `process`, \
             `destinations`, `reveal`, `inject`, `username`, `header`, `type`, `keyring`, \
             `environment`, `account`, `issuer`, `client_id`, `redirect_port` and `scopes` \
             only, never the material",
        ));
    }
    let target = match (
        entry.get("integration"),
        entry.get("deployment"),
        entry.get("plugin"),
        entry.get("process"),
    ) {
        (None, None, None, Some(process)) => {
            if process.as_bool() != Some(true) {
                return Err(refuse("a binding for processes says `process = true`"));
            }
            BindingTarget::Process(name.to_owned())
        }
        (None, None, Some(plugin), None) => BindingTarget::Plugin(
            plugin
                .as_str()
                .filter(|p| oath_core::extension::valid_skill_name(p))
                .ok_or_else(|| refuse("a binding names the `plugin` it is for"))?
                .to_owned(),
        ),
        (Some(integration), None, None, None) => BindingTarget::Integration(
            integration
                .as_str()
                .filter(|i| crate::integration::valid_name(i))
                .ok_or_else(|| refuse("a binding names the `integration` it is for"))?
                .to_owned(),
        ),
        (None, Some(deployment), None, None) => BindingTarget::Deployment(
            deployment
                .as_str()
                .filter(|d| oath_core::inference::valid_catalog_name(d))
                .ok_or_else(|| refuse("a binding names the `deployment` it is for"))?
                .to_owned(),
        ),
        _ => {
            return Err(refuse(
                "a binding names the one `integration`, `deployment`, `plugin` or `process` it \
                 is for",
            ));
        }
    };
    let (destinations, reveal, injection) = process_half(&target, entry)?;
    let credential_type = match entry.get("type").map(|v| v.as_str()) {
        None | Some(Some("API_KEY")) => CredentialType::ApiKey,
        Some(Some("SUBSCRIPTION")) => CredentialType::Subscription,
        Some(Some("OAUTH")) => CredentialType::OAuth,
        _ => {
            return Err(refuse(
                "`type` is \"API_KEY\", \"SUBSCRIPTION\" or \"OAUTH\"",
            ));
        }
    };
    if credential_type == CredentialType::OAuth {
        return oauth_binding(name, target, entry);
    }
    if ["issuer", "client_id", "redirect_port", "scopes"]
        .iter()
        .any(|key| entry.contains_key(*key))
    {
        return Err(refuse(
            "only an `OAUTH` binding names `issuer`, `client_id`, `redirect_port` or `scopes`",
        ));
    }
    if credential_type == CredentialType::Subscription {
        // A plan is a signed-in account's, used by the deployment it serves
        // and read from the account alone.
        if !matches!(target, BindingTarget::Deployment(_)) {
            return Err(refuse("a `SUBSCRIPTION` is for a `deployment`"));
        }
        if entry.contains_key("keyring") || entry.contains_key("environment") {
            return Err(refuse(
                "a `SUBSCRIPTION` is read from its `account`, never a `keyring` entry or an \
                 `environment` variable",
            ));
        }
        let account = entry
            .get("account")
            .and_then(toml::Value::as_str)
            .filter(|a| oath_core::extension::valid_skill_name(a))
            .ok_or_else(|| {
                refuse(
                    "a `SUBSCRIPTION` names its `account`: lowercase letters, digits and single \
                     hyphens",
                )
            })?;
        return Ok(Declared {
            name: name.to_owned(),
            target,
            credential_type,
            storage_ref: vec![CredentialSource::Account {
                account: account.to_owned(),
            }],
            destinations,
            reveal,
            injection,
        });
    }
    if entry.contains_key("account") {
        return Err(refuse("only a `SUBSCRIPTION` names an `account`"));
    }
    let mut storage_ref = Vec::new();
    if let Some(keyring) = entry.get("keyring") {
        let keyring = keyring
            .as_table()
            .ok_or_else(|| refuse("`keyring` is `{ service, account }`"))?;
        let field = |key: &str| {
            keyring
                .get(key)
                .and_then(toml::Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        if keyring.len() != 2 {
            return Err(refuse("`keyring` is `{ service, account }`"));
        }
        let (Some(service), Some(account)) = (field("service"), field("account")) else {
            return Err(refuse("`keyring` is `{ service, account }`"));
        };
        storage_ref.push(CredentialSource::Keyring { service, account });
        // A keyring entry's next source is the binding's protected key
        // file, read before any variable, with no change to the file: where no
        // keyring can be reached, `oath model key set` keeps the key there.
        storage_ref.push(CredentialSource::ProtectedFile);
    }
    if let Some(variable) = entry.get("environment") {
        let variable = variable
            .as_str()
            .filter(|v| {
                !v.is_empty()
                    && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !v.starts_with(|c: char| c.is_ascii_digit())
            })
            .ok_or_else(|| refuse("`environment` is a variable's name"))?;
        storage_ref.push(CredentialSource::Environment {
            variable: variable.to_owned(),
        });
    }
    if storage_ref.is_empty() {
        return Err(refuse(
            "a binding names a `keyring` entry or an `environment` variable",
        ));
    }
    Ok(Declared {
        name: name.to_owned(),
        target,
        credential_type,
        storage_ref,
        destinations,
        reveal,
        injection,
    })
}

/// An `OAUTH` binding: an integration's, read from the session the host
/// keeps for it alone, naming what its sign-in asks.
fn oauth_binding(
    name: &str,
    target: BindingTarget,
    entry: &toml::Table,
) -> Result<Declared, Refusal> {
    let BindingTarget::Integration(integration) = &target else {
        return Err(refuse("an `OAUTH` binding is for an MCP `integration`"));
    };
    if ["keyring", "environment", "account"]
        .iter()
        .any(|key| entry.contains_key(*key))
    {
        return Err(refuse(
            "an `OAUTH` binding is read from the session its person signs in with `oath \
             extension login`, never a `keyring` entry, an `environment` variable or an \
             `account`",
        ));
    }
    let text = |key: &str| -> Result<Option<String>, Refusal> {
        match entry.get(key) {
            None => Ok(None),
            Some(toml::Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(refuse(format!("`{key}` is a string"))),
        }
    };
    let redirect_port = match entry.get("redirect_port") {
        None => None,
        Some(toml::Value::Integer(port)) => Some(
            u16::try_from(*port).map_err(|_| refuse("`redirect_port` is a port, 1024 to 65535"))?,
        ),
        Some(_) => return Err(refuse("`redirect_port` is a port, 1024 to 65535")),
    };
    let client_id = text("client_id")?;
    let scopes = match entry.get("scopes") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| refuse("`scopes` is a list of scope names"))?,
        Some(_) => return Err(refuse("`scopes` is a list of scope names")),
    };
    let source = CredentialSource::OAuthSession {
        integration: integration.clone(),
        issuer: text("issuer")?,
        client_id,
        redirect_port,
        scopes,
    };
    source.validate().map_err(|e| refuse(e.to_string()))?;
    Ok(Declared {
        name: name.to_owned(),
        target,
        credential_type: CredentialType::OAuth,
        storage_ref: vec![source],
        destinations: Vec::new(),
        reveal: false,
        injection: None,
    })
}

/// What a binding's process half declares: its destinations, whether it is
/// revealed, and its credential's form.
type ProcessHalf = (Vec<NetworkDestination>, bool, Option<CredentialInjection>);

/// A binding's `destinations` and `reveal`: declared by a binding for
/// processes, exactly one of them, and by no other; and, with `destinations`,
/// its credential's form, `inject` with its `username` or `header`.
fn process_half(target: &BindingTarget, entry: &toml::Table) -> Result<ProcessHalf, Refusal> {
    let declares = ["destinations", "reveal", "inject", "username", "header"]
        .iter()
        .any(|key| entry.contains_key(*key));
    if !matches!(target, BindingTarget::Process(_)) {
        if declares {
            return Err(refuse(
                "only a binding for processes declares `destinations`, `reveal`, `inject`, \
                 `username` or `header`",
            ));
        }
        return Ok((Vec::new(), false, None));
    }
    let reveal = match entry.get("reveal") {
        None => false,
        Some(toml::Value::Boolean(true)) => true,
        Some(_) => {
            return Err(refuse(
                "`reveal` is `true`, or left out for a binding with `destinations`",
            ));
        }
    };
    let destinations = match entry.get("destinations") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => {
            if items.is_empty() || items.len() > MAX_BINDING_DESTINATIONS {
                return Err(refuse(
                    "`destinations` names one to eight `host:port`, `*.domain:port` or \
                     `address:port`",
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let malformed = || {
                    refuse(
                        "each of `destinations` is `host:port`, `*.domain:port`, \
                         `address:port` or `address/prefix:port`",
                    )
                };
                // A wildcard on a public suffix is refused naming it, as
                // wherever a destination is parsed.
                let destination = item
                    .as_str()
                    .ok_or_else(malformed)?
                    .parse::<NetworkDestination>()
                    .map_err(|error| match error {
                        oath_core::DomainError::WildcardOnPublicSuffix { suffix } => {
                            Refusal::PublicSuffix { suffix }
                        }
                        _ => malformed(),
                    })?;
                if !out.contains(&destination) {
                    out.push(destination);
                }
            }
            out
        }
        Some(_) => return Err(refuse("`destinations` is a list")),
    };
    if destinations.is_empty() == !reveal {
        return Err(refuse(
            "a binding for processes declares `destinations` or `reveal = true`, exactly one",
        ));
    }
    let injection = if destinations.is_empty() {
        if ["inject", "username", "header"]
            .iter()
            .any(|key| entry.contains_key(*key))
        {
            return Err(refuse(
                "only a binding with `destinations` declares `inject`, `username` or `header`",
            ));
        }
        None
    } else {
        Some(injection(entry)?)
    };
    Ok((destinations, reveal, injection))
}

/// The form a stand-in's credential takes in a request: `inject = "bearer"`,
/// `"basic"` with its `username`, or `"header"` with its `header`, and no field
/// another form names.
fn injection(entry: &toml::Table) -> Result<CredentialInjection, Refusal> {
    let text = |key: &str| entry.get(key).and_then(toml::Value::as_str);
    let injection = match text("inject") {
        Some("bearer") if !entry.contains_key("username") && !entry.contains_key("header") => {
            CredentialInjection::Bearer
        }
        Some("basic") if !entry.contains_key("header") => CredentialInjection::Basic {
            username: text("username")
                .ok_or_else(|| refuse("`inject = \"basic\"` names its `username`"))?
                .to_owned(),
        },
        Some("header") if !entry.contains_key("username") => CredentialInjection::Header {
            name: text("header")
                .ok_or_else(|| refuse("`inject = \"header\"` names its `header`"))?
                .to_owned(),
        },
        _ => {
            return Err(refuse(
                "a binding with `destinations` says how its credential goes into a request: \
                 `inject = \"bearer\"`, `\"basic\"` with a `username`, or `\"header\"` with a \
                 `header`",
            ));
        }
    };
    injection
        .validate()
        .map_err(|error| refuse(error.to_string()))?;
    Ok(injection)
}

/// Bindings from the system's and the user's files together. A name both
/// declare is refused in both, since an override must be explicit.
#[must_use]
pub fn merge(system: Declarations, user: Declarations) -> Declarations {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for declared in system.bindings.iter().chain(&user.bindings) {
        *counts.entry(declared.name.clone()).or_default() += 1;
    }
    let mut out = Declarations {
        bindings: Vec::new(),
        refused: system.refused.into_iter().chain(user.refused).collect(),
    };
    for declared in system.bindings.into_iter().chain(user.bindings) {
        if counts[&declared.name] > 1 {
            out.refused
                .push((declared.name, Refusal::NameTaken("credential binding")));
        } else {
            out.bindings.push(declared);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "schema_version = 1\n[credentials.github]\nintegration = \"github\"\nkeyring = { service = \"oath\", account = \"github\" }\nenvironment = \"GITHUB_TOKEN\"\n";

    // A binding names its sources in order, a keyring entry and then an
    // environment variable.
    #[test]
    fn a_binding_names_its_sources_in_order() {
        let declared = read(FILE).unwrap();
        assert_eq!(declared.bindings.len(), 1);
        let binding = &declared.bindings[0];
        assert_eq!(binding.credential_type, CredentialType::ApiKey);
        assert_eq!(
            binding.storage_ref,
            [
                CredentialSource::Keyring {
                    service: "oath".into(),
                    account: "github".into()
                },
                CredentialSource::ProtectedFile,
                CredentialSource::Environment {
                    variable: "GITHUB_TOKEN".into()
                }
            ]
        );
    }

    // A keyring entry's next source is the binding's protected file, with
    // nothing written for it; a binding with no keyring entry has none, and
    // neither has a subscription.
    #[test]
    fn a_keyring_entrys_next_source_is_its_protected_file() {
        let keyring = "schema_version = 1\n[credentials.anthropic]\ndeployment = \"claude\"\n\
                       keyring = { service = \"oath\", account = \"anthropic\" }\n";
        let declared = read(keyring).unwrap();
        assert_eq!(
            declared.bindings[0].storage_ref,
            [
                CredentialSource::Keyring {
                    service: "oath".into(),
                    account: "anthropic".into()
                },
                CredentialSource::ProtectedFile,
            ]
        );
        let variable = "schema_version = 1\n[credentials.anthropic]\ndeployment = \"claude\"\n\
                        environment = \"ANTHROPIC_API_KEY\"\n";
        assert_eq!(
            read(variable).unwrap().bindings[0].storage_ref,
            [CredentialSource::Environment {
                variable: "ANTHROPIC_API_KEY".into()
            }]
        );
    }

    // Material written into the file refuses the binding and is never echoed;
    // the refusal names no value.
    #[test]
    fn a_binding_that_holds_material_is_refused_without_quoting_it() {
        let secret = format!("{}{}", "ghp_", "x".repeat(20));
        let text = format!("{FILE}token = \"{secret}\"\n");
        let declared = read(&text).unwrap();
        assert!(declared.bindings.is_empty());
        let (name, refusal) = &declared.refused[0];
        assert_eq!(name, "github");
        assert!(!refusal.to_string().contains(&secret));
        let top = format!("schema_version = 1\nsecret = \"{secret}\"\n");
        assert!(!read(&top).unwrap_err().to_string().contains(&secret));
    }

    // A binding names somewhere to read from; and, an `OAUTH` binding names no
    // key's source.
    #[test]
    fn a_binding_without_a_source_or_of_another_type_is_refused() {
        let none = "schema_version = 1\n[credentials.github]\nintegration = \"github\"\n";
        assert_eq!(read(none).unwrap().refused.len(), 1);
        let oauth = format!("{FILE}type = \"OAUTH\"\n");
        assert_eq!(read(&oauth).unwrap().refused.len(), 1);
        let other = format!("{FILE}type = \"PASSWORD\"\n");
        assert_eq!(read(&other).unwrap().refused.len(), 1);
    }

    // An `OAUTH` binding is an integration's, read from its own session alone,
    // naming what its sign-in asks; nothing else names those keys, and it names
    // no key's source.
    #[test]
    fn an_oauth_binding_is_an_integrations_and_reads_its_own_session() {
        let text = "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
                    type = \"OAUTH\"\nissuer = \"https://auth.example.com\"\nclient_id = \"mine\"\n\
                    redirect_port = 8765\nscopes = [\"issues:read\", \"issues:write\"]\n";
        let declared = read(text).unwrap();
        assert!(declared.refused.is_empty(), "{:?}", declared.refused);
        let binding = &declared.bindings[0];
        assert_eq!(binding.credential_type, CredentialType::OAuth);
        assert_eq!(binding.target, BindingTarget::Integration("tracker".into()));
        assert_eq!(
            binding.storage_ref,
            [CredentialSource::OAuthSession {
                integration: "tracker".into(),
                issuer: Some("https://auth.example.com".into()),
                client_id: Some("mine".into()),
                redirect_port: Some(8765),
                scopes: vec!["issues:read".into(), "issues:write".into()],
            }]
        );
        let bare =
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\n";
        assert_eq!(read(bare).unwrap().bindings.len(), 1);
        for refused in [
            // A deployment's, or processes'.
            "schema_version = 1\n[credentials.t]\ndeployment = \"gpt\"\ntype = \"OAUTH\"\n",
            "schema_version = 1\n[credentials.t]\nprocess = true\nreveal = true\ntype = \"OAUTH\"\n",
            // A key's source beside it.
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\nenvironment = \"T\"\n",
            // A sign-in's keys on a key's binding.
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\nenvironment = \"T\"\nscopes = [\"a\"]\n",
            // What could name no sign-in.
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\nissuer = \"ftp://x\"\n",
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\nredirect_port = 80\n",
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\nredirect_port = 70000\n",
            "schema_version = 1\n[credentials.t]\nintegration = \"tracker\"\ntype = \"OAUTH\"\nscopes = \"a\"\n",
        ] {
            assert_eq!(read(refused).unwrap().refused.len(), 1, "{refused}");
        }
    }

    // An exporter's destination's binding names its plugin, is recorded in a
    // form no integration's or deployment's takes, and names one thing it is
    // for.
    #[test]
    fn a_binding_for_an_exporters_destination_is_recorded_apart() {
        let text = "schema_version = 1\n[credentials.otel]\nplugin = \"otel\"\nenvironment = \"OTEL_TOKEN\"\n";
        let binding = &read(text).unwrap().bindings[0];
        assert_eq!(binding.target, BindingTarget::Plugin("otel".into()));
        assert_eq!(binding.target.recorded(), "plugin:otel");
        let both = "schema_version = 1\n[credentials.otel]\nplugin = \"otel\"\nintegration = \"otel\"\nenvironment = \"OTEL_TOKEN\"\n";
        assert_eq!(read(both).unwrap().refused.len(), 1);
    }

    // A provider's binding names its deployment, and is recorded in a form no
    // integration's name takes.
    #[test]
    fn a_binding_for_a_deployment_is_recorded_apart_from_an_integrations() {
        let text = "schema_version = 1\n[credentials.anthropic]\ndeployment = \"sonnet-4.5\"\nenvironment = \"ANTHROPIC_API_KEY\"\n";
        let declared = read(text).unwrap();
        let binding = &declared.bindings[0];
        assert_eq!(
            binding.target,
            BindingTarget::Deployment("sonnet-4.5".into())
        );
        assert_eq!(binding.target.recorded(), "deployment:sonnet-4.5");
        assert_eq!(
            BindingTarget::Integration("github".into()).recorded(),
            "github"
        );
    }

    // A binding is for one thing.
    #[test]
    fn a_binding_for_both_or_neither_is_refused() {
        let both = "schema_version = 1\n[credentials.x]\nintegration = \"github\"\ndeployment = \"sonnet\"\nenvironment = \"X\"\n";
        assert_eq!(read(both).unwrap().refused.len(), 1);
        let neither = "schema_version = 1\n[credentials.x]\nenvironment = \"X\"\n";
        assert_eq!(read(neither).unwrap().refused.len(), 1);
        let malformed =
            "schema_version = 1\n[credentials.x]\ndeployment = \"Sonnet 4\"\nenvironment = \"X\"\n";
        assert_eq!(read(malformed).unwrap().refused.len(), 1);
    }

    // A plan is a deployment's, read from its account and from nothing else; an
    // account is a plan's alone.
    #[test]
    fn a_subscription_is_a_deployments_and_read_from_its_account_alone() {
        let plan = "schema_version = 1\n[credentials.plan]\ndeployment = \"gpt-plan\"\ntype = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\n";
        let declared = read(plan).unwrap();
        assert!(declared.refused.is_empty(), "{:?}", declared.refused);
        let binding = &declared.bindings[0];
        assert_eq!(binding.credential_type, CredentialType::Subscription);
        assert_eq!(
            binding.storage_ref,
            [CredentialSource::Account {
                account: "chatgpt".into()
            }]
        );
        for refused in [
            // For an integration, never a deployment.
            "schema_version = 1\n[credentials.plan]\nintegration = \"github\"\ntype = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\n",
            // Read from a key as well.
            "schema_version = 1\n[credentials.plan]\ndeployment = \"gpt-plan\"\ntype = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\nenvironment = \"OPENAI_API_KEY\"\n",
            // Naming no account, or one that is not a name.
            "schema_version = 1\n[credentials.plan]\ndeployment = \"gpt-plan\"\ntype = \"SUBSCRIPTION\"\n",
            "schema_version = 1\n[credentials.plan]\ndeployment = \"gpt-plan\"\ntype = \"SUBSCRIPTION\"\naccount = \"../keys\"\n",
            // An API key naming an account.
            "schema_version = 1\n[credentials.key]\ndeployment = \"gpt\"\naccount = \"chatgpt\"\nenvironment = \"OPENAI_API_KEY\"\n",
        ] {
            let declared = read(refused).unwrap();
            assert!(declared.bindings.is_empty(), "{refused}");
            assert_eq!(declared.refused.len(), 1, "{refused}");
        }
    }

    // A binding for processes is recorded `process:<its name>`, a form no other
    // binding's takes, and declares its destinations or that it may be
    // revealed.
    #[test]
    fn a_binding_for_processes_is_recorded_apart_with_its_destinations() {
        let text = "schema_version = 1\n[credentials.gh-token]\nprocess = true\ndestinations = [\"API.github.com:443\", \"*.github.com:443\"]\ninject = \"bearer\"\nenvironment = \"GH_TOKEN\"\n";
        let declared = read(text).unwrap();
        assert!(declared.refused.is_empty(), "{:?}", declared.refused);
        let binding = &declared.bindings[0];
        assert_eq!(binding.target, BindingTarget::Process("gh-token".into()));
        assert_eq!(binding.target.recorded(), "process:gh-token");
        assert_eq!(binding.credential_type, CredentialType::ApiKey);
        assert!(!binding.reveal);
        let shown: Vec<String> = binding
            .destinations
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(shown, ["api.github.com:443", "*.github.com:443"]);
        assert_eq!(binding.injection, Some(CredentialInjection::Bearer));

        let reveal = "schema_version = 1\n[credentials.signing]\nprocess = true\nreveal = true\nenvironment = \"SIGNING_KEY\"\n";
        let binding = &read(reveal).unwrap().bindings[0];
        assert!(binding.reveal);
        assert!(binding.destinations.is_empty());
        assert_eq!(binding.injection, None);
    }

    // A binding with destinations says how its credential goes into a request,
    // each form with its one field.
    #[test]
    fn a_stand_ins_binding_names_its_credentials_form() {
        let with = |form: &str| {
            format!(
                "schema_version = 1\n[credentials.p]\nprocess = true\ndestinations = [\"api.example.com:443\"]\n{form}\nenvironment = \"X\"\n"
            )
        };
        for (form, expected) in [
            ("inject = \"bearer\"", CredentialInjection::Bearer),
            (
                "inject = \"basic\"\nusername = \"ci-bot\"",
                CredentialInjection::Basic {
                    username: "ci-bot".into(),
                },
            ),
            (
                "inject = \"header\"\nheader = \"X-Api-Key\"",
                CredentialInjection::Header {
                    name: "X-Api-Key".into(),
                },
            ),
        ] {
            let declared = read(&with(form)).unwrap();
            assert!(
                declared.refused.is_empty(),
                "{form}: {:?}",
                declared.refused
            );
            assert_eq!(declared.bindings[0].injection, Some(expected), "{form}");
        }
        for refused in [
            "",
            "inject = \"cookie\"",
            "inject = true",
            "inject = \"basic\"",
            "inject = \"header\"",
            "inject = \"bearer\"\nusername = \"u\"",
            "inject = \"bearer\"\nheader = \"X-Key\"",
            "inject = \"basic\"\nusername = \"u\"\nheader = \"X-Key\"",
            "inject = \"header\"\nheader = \"X-Key\"\nusername = \"u\"",
            "inject = \"basic\"\nusername = \"a:b\"",
            "inject = \"header\"\nheader = \"Host\"",
            "inject = \"header\"\nheader = \"Proxy-Authorization\"",
            "inject = \"header\"\nheader = \"Not A Token\"",
        ] {
            let declared = read(&with(refused)).unwrap();
            assert!(declared.bindings.is_empty(), "{refused}");
            assert_eq!(declared.refused.len(), 1, "{refused}");
        }
        // A revealed binding, or any binding not for processes, names no form.
        for refused in [
            "schema_version = 1\n[credentials.p]\nprocess = true\nreveal = true\ninject = \"bearer\"\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\nintegration = \"github\"\ninject = \"bearer\"\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\ndeployment = \"sonnet\"\nheader = \"X-Key\"\nenvironment = \"X\"\n",
        ] {
            let declared = read(refused).unwrap();
            assert!(declared.bindings.is_empty(), "{refused}");
        }
    }

    // (provisional): exactly one of `destinations` and `reveal`, at most eight
    // destinations, each well formed; never on a binding for anything else;
    // never a subscription; and a process binding names nothing but itself.
    #[test]
    fn a_binding_for_processes_that_does_not_hold_together_is_refused() {
        for refused in [
            // Neither.
            "schema_version = 1\n[credentials.p]\nprocess = true\nenvironment = \"X\"\n",
            // Both.
            "schema_version = 1\n[credentials.p]\nprocess = true\nreveal = true\ndestinations = [\"crates.io:443\"]\nenvironment = \"X\"\n",
            // A reveal that says false, or a process that is not `true`.
            "schema_version = 1\n[credentials.p]\nprocess = true\nreveal = false\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\nprocess = \"gh\"\nreveal = true\nenvironment = \"X\"\n",
            // An empty list, a malformed destination, nine of them.
            "schema_version = 1\n[credentials.p]\nprocess = true\ndestinations = []\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\nprocess = true\ndestinations = [\"localhost:443\"]\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\nprocess = true\ndestinations = [\"a1.example.com:443\", \"a2.example.com:443\", \"a3.example.com:443\", \"a4.example.com:443\", \"a5.example.com:443\", \"a6.example.com:443\", \"a7.example.com:443\", \"a8.example.com:443\", \"a9.example.com:443\"]\nenvironment = \"X\"\n",
            // For an integration as well, or declaring a reveal for one.
            "schema_version = 1\n[credentials.p]\nprocess = true\nintegration = \"github\"\nreveal = true\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\nintegration = \"github\"\nreveal = true\nenvironment = \"X\"\n",
            "schema_version = 1\n[credentials.p]\ndeployment = \"sonnet\"\ndestinations = [\"crates.io:443\"]\nenvironment = \"X\"\n",
            // A plan, which is a deployment's alone.
            "schema_version = 1\n[credentials.p]\nprocess = true\nreveal = true\ntype = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\n",
        ] {
            let declared = read(refused).unwrap();
            assert!(declared.bindings.is_empty(), "{refused}");
            assert_eq!(declared.refused.len(), 1, "{refused}");
        }
    }

    // A binding for processes' `destinations` are parsed as every destination
    // is, so a wildcard on a public suffix is refused, the binding with it,
    // naming the suffix and why; `githubusercontent.com` is one, from the
    // list's private section. A host beneath one is declared.
    #[test]
    fn a_bindings_wildcard_on_a_public_suffix_is_refused_naming_it() {
        for (wildcard, suffix) in [
            ("*.co.uk:443", "co.uk"),
            ("*.github.io:443", "github.io"),
            ("*.s3.amazonaws.com:443", "s3.amazonaws.com"),
            ("*.githubusercontent.com:443", "githubusercontent.com"),
        ] {
            let text = format!(
                "schema_version = 1\n[credentials.p]\nprocess = true\n\
                 destinations = [\"api.github.com:443\", \"{wildcard}\"]\ninject = \"bearer\"\nenvironment = \"X\"\n"
            );
            let declared = read(&text).unwrap();
            assert!(declared.bindings.is_empty(), "{wildcard}");
            let [(_, refusal)] = &declared.refused[..] else {
                panic!("one refusal: {:?}", declared.refused);
            };
            assert_eq!(
                *refusal,
                Refusal::PublicSuffix {
                    suffix: suffix.to_owned()
                }
            );
            assert!(
                refusal.to_string().starts_with(&format!(
                    "*.{suffix} would reach any site anyone can register beneath {suffix}"
                )),
                "{refusal}"
            );
        }
        let declared = read(
            "schema_version = 1\n[credentials.p]\nprocess = true\n\
             destinations = [\"example.github.io:443\", \"*.example.co.uk:443\"]\ninject = \"bearer\"\nenvironment = \"X\"\n",
        )
        .unwrap();
        assert!(declared.refused.is_empty(), "{:?}", declared.refused);
        assert_eq!(declared.bindings[0].destinations.len(), 2);
    }

    // A name both the system and the user declare is refused in both.
    #[test]
    fn a_name_declared_twice_is_refused_in_both() {
        let merged = merge(read(FILE).unwrap(), read(FILE).unwrap());
        assert!(merged.bindings.is_empty());
        assert_eq!(merged.refused.len(), 2);
    }
}
