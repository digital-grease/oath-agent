//! A person's daily settings in `config.toml`: `[memory]`, `[grants]` and
//! `[shell]`.
//!
//! ```toml
//! schema_version = 1
//!
//! [memory]
//! embedding = { endpoint = "http://127.0.0.1:8081/v1/embeddings", model = "nomic-embed-text", dimensions = 768, credential = "embedder" }
//! # or: embedding = { local = true }
//! curator = "local-qwen"              # a deployment in models.toml naming a memory workload
//! idle_consolidation_minutes = 30
//!
//! [grants]
//! default = ["filesystem.read", "filesystem.write", "process.exec"]
//!
//! [shell]
//! history = 1000
//! mouse = true
//! color = true
//! title = true
//! print_on_exit = true
//! open = ["nvim", "+{line}", "{path}"]
//! open_wait = true
//! ```
//!
//! Each key is a flag's default: the command line's flag overrides it, and
//! the inspection shows both ([`crate::effective`]). Each is read by the
//! reader that reads `[undo]` ([`crate::instructions::parse_config_values`])
//! from the system's and the person's file, never a project's, the person's
//! over the system's key by key. A key this build does not read is set aside with a notice; a value of the wrong type, or one the key does
//! not take, sets its file aside whole, as `[undo]`'s does.
//!
//! **`[grants]` fails closed.** `grants.default` is the set `--allow`
//! gives: absent, the whole tool set as before; `default = []`, no tool at
//! all, since an empty list a person wrote is a narrowing and never a grant
//! of everything. A file set aside whole would drop a narrowing it held and widen what a session is granted, so a file set aside that
//! names `grants` refuses the host's start instead ([`crate::instructions::Loaded::refusal`]): **Judgment**, the reading that fails
//! closed, such a file aside as `[undo]`'s is and did not foresee the widening.

use oath_core::config_error::{ConfigFault, KeyPath, unknown_keys};
use serde::Serialize;

/// The idle-consolidation interval a host keeps when nothing sets one, in
/// minutes.
pub const DEFAULT_IDLE_CONSOLIDATION_MINUTES: u64 = 30;

/// The longest idle-consolidation interval a file may set, in minutes.
///
/// **Provisional**: a week, past which a session's consolidation would
/// wait longer than any person's session runs; the bound keeps the minutes'
/// seconds within a whole number.
pub const MAX_IDLE_CONSOLIDATION_MINUTES: u64 = 7 * 24 * 60;

/// The prompts the full-screen client's history keeps when nothing sets a
/// number (**Provisional** there).
pub const DEFAULT_SHELL_HISTORY: u32 = 1000;

/// The most prompts `[shell] history` may keep.
///
/// **Provisional**: a hundred times the default, a bound so a mistyped
/// number cannot make the history file grow without end.
pub const MAX_SHELL_HISTORY: u32 = 100_000;

/// The most arguments `[shell] open` may list.
///
/// **Provisional**: an editor's command line with its flags is a handful;
/// thirty-two refuses only what is not one.
pub const MAX_OPEN_ARGUMENTS: usize = 32;

/// The keys `[memory]` reads.
pub const MEMORY_KEYS: &[&str] = &["embedding", "curator", "idle_consolidation_minutes"];

/// The keys an endpoint's `memory.embedding` reads.
pub const EMBEDDING_KEYS: &[&str] = &["endpoint", "model", "dimensions", "credential", "local"];

/// The keys `[grants]` reads.
pub const GRANTS_KEYS: &[&str] = &["default"];

/// The keys `[shell]` reads.
pub const SHELL_KEYS: &[&str] = &[
    "history",
    "mouse",
    "color",
    "title",
    "print_on_exit",
    "open",
    "open_wait",
];

/// Where memory's vectors come from, as `memory.embedding` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum EmbeddingKey {
    /// An OpenAI-compatible embeddings endpoint.
    Endpoint {
        /// Its full URL.
        endpoint: String,
        /// Its model, by the name it knows it by.
        model: String,
        /// Its vectors' length, as the person declares it.
        dimensions: u32,
        /// The keyring entry `oath`/`<credential>` holding its key, if it
        /// needs one.
        #[serde(skip_serializing_if = "Option::is_none")]
        credential: Option<String>,
    },
    /// The local model `oath memory install-embedder` installs.
    Local {
        /// Always true.
        local: bool,
    },
}

/// `[memory]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryKeys {
    /// `embedding`.
    pub embedding: Option<EmbeddingKey>,
    /// `curator`: a deployment `models.toml` declares with a memory
    /// workload.
    pub curator: Option<String>,
    /// `idle_consolidation_minutes`, 0 for never.
    pub idle_consolidation_minutes: Option<u64>,
}

/// `[grants]`'s keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantKeys {
    /// `default`: the capabilities a host-side command grants when no
    /// `--allow` names any.
    pub default: Option<Vec<String>>,
}

/// `[shell]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellKeys {
    /// `history`.
    pub history: Option<u32>,
    /// `mouse`.
    pub mouse: Option<bool>,
    /// `color`.
    pub color: Option<bool>,
    /// `title`.
    pub title: Option<bool>,
    /// `print_on_exit`.
    pub print_on_exit: Option<bool>,
    /// `open`.
    pub open: Option<Vec<String>>,
    /// `open_wait`.
    pub open_wait: Option<bool>,
}

/// The daily settings in effect: the compiled defaults, the system's keys
/// over them and the person's over those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailySettings {
    /// Memory's sources.
    pub memory: MemorySettings,
    /// The capabilities granted when no `--allow` names any; `None` for
    /// the whole tool set, as before (`crate::tool_capabilities`).
    pub grants: Option<Vec<String>>,
    /// The full-screen client's settings, handed to it by the command line
    /// (the client reads no configuration file).
    pub shell: ShellSettings,
}

impl Default for DailySettings {
    fn default() -> Self {
        Self {
            memory: MemorySettings {
                embedding: None,
                curator: None,
                idle_consolidation_minutes: DEFAULT_IDLE_CONSOLIDATION_MINUTES,
            },
            grants: None,
            shell: ShellSettings::default(),
        }
    }
}

/// `[memory]` in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySettings {
    /// The embedding source, if any.
    pub embedding: Option<EmbeddingKey>,
    /// The curator's deployment, if one is named.
    pub curator: Option<String>,
    /// The idle-consolidation interval, 0 for never.
    pub idle_consolidation_minutes: u64,
}

/// `[shell]` in effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShellSettings {
    /// How many prompts the history keeps; 0 keeps none.
    pub history: u32,
    /// Whether the client takes the mouse.
    pub mouse: bool,
    /// Whether it draws in colour.
    pub color: bool,
    /// Whether it sets the terminal's title.
    pub title: bool,
    /// Whether it prints its transcript when it exits.
    pub print_on_exit: bool,
    /// The command a changed file is opened with, `{path}` and `{line}`
    /// its placeholders; `None` for `$VISUAL` or `$EDITOR`.
    pub open: Option<Vec<String>>,
    /// Whether the client waits for the editor it opened.
    pub open_wait: bool,
}

impl Default for ShellSettings {
    fn default() -> Self {
        Self {
            history: DEFAULT_SHELL_HISTORY,
            mouse: true,
            color: true,
            title: true,
            print_on_exit: true,
            open: None,
            open_wait: true,
        }
    }
}

impl DailySettings {
    /// These settings with `memory`, `grants` and `shell`'s keys over them,
    /// key by key.
    #[must_use]
    pub fn with(mut self, memory: &MemoryKeys, grants: &GrantKeys, shell: &ShellKeys) -> Self {
        if let Some(embedding) = &memory.embedding {
            self.memory.embedding = Some(embedding.clone());
        }
        if let Some(curator) = &memory.curator {
            self.memory.curator = Some(curator.clone());
        }
        if let Some(minutes) = memory.idle_consolidation_minutes {
            self.memory.idle_consolidation_minutes = minutes;
        }
        if let Some(default) = &grants.default {
            self.grants = Some(default.clone());
        }
        let s = &mut self.shell;
        if let Some(history) = shell.history {
            s.history = history;
        }
        if let Some(mouse) = shell.mouse {
            s.mouse = mouse;
        }
        if let Some(color) = shell.color {
            s.color = color;
        }
        if let Some(title) = shell.title {
            s.title = title;
        }
        if let Some(print) = shell.print_on_exit {
            s.print_on_exit = print;
        }
        if let Some(open) = &shell.open {
            s.open = Some(open.clone());
        }
        if let Some(wait) = shell.open_wait {
            s.open_wait = wait;
        }
        self
    }
}

fn table<'t>(value: &'t toml::Value, at: &KeyPath) -> Result<&'t toml::Table, ConfigFault> {
    value
        .as_table()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a table"))
}

fn flag(value: &toml::Value, at: KeyPath) -> Result<bool, ConfigFault> {
    value
        .as_bool()
        .ok_or_else(|| ConfigFault::wrong_type(at, "is true or false"))
}

fn text(value: &toml::Value, at: KeyPath, max: usize) -> Result<String, ConfigFault> {
    let Some(text) = value.as_str() else {
        return Err(ConfigFault::wrong_type(at, "is text"));
    };
    if text.is_empty() || text.chars().count() > max || text.chars().any(char::is_control) {
        return Err(ConfigFault::invalid(
            at,
            format!("is text of 1 to {max} characters on one line"),
        ));
    }
    Ok(text.to_owned())
}

fn whole(value: &toml::Value, at: KeyPath, max: u64) -> Result<u64, ConfigFault> {
    let Some(n) = value.as_integer() else {
        return Err(ConfigFault::wrong_type(at, "is a whole number"));
    };
    u64::try_from(n)
        .ok()
        .filter(|n| *n <= max)
        .ok_or_else(|| ConfigFault::invalid(at, format!("is a whole number from 0 to {max}")))
}

/// `[memory]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value of the wrong type, or one
/// its key does not take.
pub fn parse_memory(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<MemoryKeys, ConfigFault> {
    let at = KeyPath::of(&["memory"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, MEMORY_KEYS));
    let mut keys = MemoryKeys::default();
    if let Some(embedding) = section.get("embedding") {
        keys.embedding = Some(parse_embedding(embedding, notices)?);
    }
    if let Some(curator) = section.get("curator") {
        let at = at.clone().key("curator");
        let name = text(curator, at.clone(), 64)?;
        if !oath_core::inference::valid_catalog_name(&name) {
            return Err(ConfigFault::invalid(
                at,
                "names a deployment of models.toml by its configured name",
            ));
        }
        keys.curator = Some(name);
    }
    if let Some(minutes) = section.get("idle_consolidation_minutes") {
        keys.idle_consolidation_minutes = Some(whole(
            minutes,
            at.key("idle_consolidation_minutes"),
            MAX_IDLE_CONSOLIDATION_MINUTES,
        )?);
    }
    Ok(keys)
}

fn parse_embedding(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<EmbeddingKey, ConfigFault> {
    let at = KeyPath::of(&["memory", "embedding"]);
    let source = table(value, &at)?;
    notices.extend(unknown_keys(source, &at, EMBEDDING_KEYS));
    if let Some(local) = source.get("local") {
        if !flag(local, at.clone().key("local"))? {
            return Err(ConfigFault::invalid(
                at.key("local"),
                "is true, or the key is left out",
            ));
        }
        if let Some(key) = ["endpoint", "model", "dimensions", "credential"]
            .into_iter()
            .find(|k| source.contains_key(*k))
        {
            return Err(ConfigFault::new(
                oath_core::config_error::ConfigErrorKind::Conflict,
                at.key(key),
                "the local model takes no endpoint's keys: an embedding source is one or the \
                 other",
            ));
        }
        return Ok(EmbeddingKey::Local { local: true });
    }
    let required = |key: &str| {
        source.get(key).ok_or_else(|| {
            ConfigFault::invalid(
                at.clone(),
                format!("an endpoint's `{key}` is required, or `local = true`"),
            )
        })
    };
    let endpoint = text(required("endpoint")?, at.clone().key("endpoint"), 2048)?;
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(ConfigFault::invalid(
            at.key("endpoint"),
            "is an HTTPS URL, or plain HTTP to a loopback address",
        ));
    }
    let model = text(required("model")?, at.clone().key("model"), 256)?;
    let dimensions = whole(
        required("dimensions")?,
        at.clone().key("dimensions"),
        u64::from(u16::MAX),
    )?;
    let dimensions = u32::try_from(dimensions)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            ConfigFault::invalid(
                at.clone().key("dimensions"),
                format!("is a whole number from 1 to {}", u16::MAX),
            )
        })?;
    let credential = match source.get("credential") {
        None => None,
        Some(name) => {
            let at = at.key("credential");
            let name = text(name, at.clone(), 64)?;
            if !oath_core::extension::valid_skill_name(&name) {
                return Err(ConfigFault::invalid(
                    at,
                    "names a keyring entry: lowercase letters, digits and single hyphens",
                ));
            }
            Some(name)
        }
    };
    Ok(EmbeddingKey::Endpoint {
        endpoint,
        model,
        dimensions,
        credential,
    })
}

/// `[grants]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside, and so refuses the host
/// ([`crate::instructions::Loaded::refusal`]): `default` not a list of
/// capabilities, or naming one only the host grants.
pub fn parse_grants(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<GrantKeys, ConfigFault> {
    let at = KeyPath::of(&["grants"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, GRANTS_KEYS));
    let Some(default) = section.get("default") else {
        return Ok(GrantKeys::default());
    };
    let at = at.key("default");
    let items = default
        .as_array()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a list of capabilities"))?;
    let mut names = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = at.clone().index(index);
        let Some(name) = item.as_str() else {
            return Err(ConfigFault::wrong_type(at, "is a capability's name"));
        };
        if name.parse::<oath_core::capability::Capability>().is_err() {
            return Err(ConfigFault::invalid(
                at,
                "is not a capability: `namespace.action`, its namespace one of the locked ones",
            ));
        }
        if crate::config::HOST_ONLY_CAPABILITIES.contains(&name) {
            return Err(ConfigFault::invalid(
                at,
                "is granted only by the host, to its own agents",
            ));
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    Ok(GrantKeys {
        default: Some(names),
    })
}

/// `[shell]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside.
pub fn parse_shell(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<ShellKeys, ConfigFault> {
    let at = KeyPath::of(&["shell"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, SHELL_KEYS));
    let mut keys = ShellKeys::default();
    for (key, value) in section {
        let here = at.clone().key(key);
        match key.as_str() {
            "history" => {
                let n = whole(value, here, u64::from(MAX_SHELL_HISTORY))?;
                keys.history = Some(u32::try_from(n).expect("bounded by MAX_SHELL_HISTORY"));
            }
            "mouse" => keys.mouse = Some(flag(value, here)?),
            "color" => keys.color = Some(flag(value, here)?),
            "title" => keys.title = Some(flag(value, here)?),
            "print_on_exit" => keys.print_on_exit = Some(flag(value, here)?),
            "open_wait" => keys.open_wait = Some(flag(value, here)?),
            "open" => {
                let items = value.as_array().ok_or_else(|| {
                    ConfigFault::wrong_type(here.clone(), "is a list: a program and its arguments")
                })?;
                if items.is_empty() || items.len() > MAX_OPEN_ARGUMENTS {
                    return Err(ConfigFault::invalid(
                        here,
                        format!("lists a program and up to {MAX_OPEN_ARGUMENTS} arguments"),
                    ));
                }
                let mut open = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    open.push(text(item, here.clone().index(index), 4096)?);
                }
                keys.open = Some(open);
            }
            _ => {}
        }
    }
    Ok(keys)
}

/// Each key `memory`, `grants` and `shell` give, by its dotted path, as the
/// inspection shows it: what one file says, before any layer is laid over
/// another.
#[must_use]
pub fn entries(
    memory: &MemoryKeys,
    grants: &GrantKeys,
    shell: &ShellKeys,
) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    let mut put = |key: &'static str, value: Option<serde_json::Value>| {
        if let Some(value) = value {
            out.push((key, value));
        }
    };
    put(
        "memory.embedding",
        memory
            .embedding
            .as_ref()
            .map(|e| serde_json::to_value(e).expect("an embedding source serializes")),
    );
    put("memory.curator", memory.curator.clone().map(Into::into));
    put(
        "memory.idle_consolidation_minutes",
        memory.idle_consolidation_minutes.map(Into::into),
    );
    put("grants.default", grants.default.clone().map(Into::into));
    put("shell.history", shell.history.map(Into::into));
    put("shell.mouse", shell.mouse.map(Into::into));
    put("shell.color", shell.color.map(Into::into));
    put("shell.title", shell.title.map(Into::into));
    put("shell.print_on_exit", shell.print_on_exit.map(Into::into));
    put("shell.open", shell.open.clone().map(Into::into));
    put("shell.open_wait", shell.open_wait.map(Into::into));
    out
}

/// The compiled default of each daily setting, by its dotted path; a key
/// whose default is "none" is absent.
#[must_use]
pub fn defaults() -> Vec<(&'static str, serde_json::Value)> {
    let shell = ShellSettings::default();
    vec![
        (
            "memory.idle_consolidation_minutes",
            DEFAULT_IDLE_CONSOLIDATION_MINUTES.into(),
        ),
        (
            "grants.default",
            crate::config::tool_capabilities()
                .into_iter()
                .map(serde_json::Value::from)
                .collect::<Vec<_>>()
                .into(),
        ),
        ("shell.history", shell.history.into()),
        ("shell.mouse", shell.mouse.into()),
        ("shell.color", shell.color.into()),
        ("shell.title", shell.title.into()),
        ("shell.print_on_exit", shell.print_on_exit.into()),
        ("shell.open_wait", shell.open_wait.into()),
    ]
}
