//! Project instructions on the host's side: which files are read, reading
//! them where a root turn's work reaches, whether each is followed, and a
//! person's acceptance (A).
//!
//! # Which files
//!
//! `AGENTS.md`, and the compatible names the system's or the person's
//! `config.toml` lists under `[instructions] compatible`, never a
//! project's: a repository cannot name the files that direct an agent in
//! it. In a directory holding both, both are read, `AGENTS.md` first, each
//! its own fragment, never merged.
//!
//! # When they are read
//!
//! At the start of each root turn, for the folder's root and the
//! directories its task's work had reached, and once more for a directory
//! its work reaches during the turn, from the call after; each file is held
//! for the rest of the turn, so a change shows from the next turn. Read
//! from the person's folder through no-follow directory handles, never from
//! a view, so a child's own write never instructs anyone until a published
//! change set carries it, and then as changed by an agent.
//!
//! # Whether each is followed
//!
//! An untrusted folder's are not compiled and nothing is recorded; the
//! turn's notice names them. A trusted folder's are recorded as
//! `InstructionFile`s: a file whose content is the record's is as the
//! record says; one whose content changed is accepted on reading, the
//! host's acceptance, when no agent of this host could have written it
//! since its last acceptance, and otherwise recorded as changed and not
//! followed until a person accepts its digest
//! (`workspace.instruction.changed`). "Could have written" is a root agent's
//! `patch`, a published change set holding the path, a process that ran with
//! the folder writable, or a session deleted since, whose records are gone with
//! it, each in the folder or in any folder that holds it or that it holds
//! ([`oath_store::repository::instruction::writers_since`]). A changed file is
//! read again, judged and its record committed in one transaction of the
//! ledger's writer, so nothing an agent starts comes between the read and the
//! record that follows it.
//!
//! Nothing here grants anything: a file decides only whose words a fragment
//! carries, and no fragment reaches the broker.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oath_cognition::context::FragmentSource;
use oath_cognition::context::instructions::{
    self as rules, AGENTS_FILE, HeldContent, HeldFile, MAX_INSTRUCTION_FILE_BYTES,
};
use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::config_error::{
    ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath, unknown_keys,
};
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, StreamRef, WorkspaceInstructionAccepted,
    WorkspaceInstructionChanged,
};
use oath_core::ids::{PrincipalId, WorkspaceId};
use oath_core::time::Clock;
use oath_core::workspace::{InstructionFile, InstructionWriter, Workspace};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::instruction as instruction_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The configuration file `[instructions]` is read.
pub const CONFIG_FILE: &str = "config.toml";

/// The version a `config.toml` names.
pub const CONFIG_FILE_VERSION: u32 = 1;

/// The most compatible names a configuration lists.
///
/// **Provisional**: each name is looked for in every directory a task's
/// work reaches, so the list bounds how many files a turn looks for; eight
/// covers every assistant's convention a person might want honoured.
pub const MAX_COMPATIBLE_NAMES: usize = 8;

/// The most of a `config.toml` read.
///
/// **Provisional**: a configuration file is a few hundred bytes; 64 KiB is
/// the harness file's bound, and keeps a stray large file from being read.
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

/// The most of a `config.toml` set aside that is read to tell whether it
/// names a table that only narrows (`NARROWING_TABLES`): one larger than
/// this cannot be told, and refuses every start.
///
/// **Provisional**: sixteen times the bound a file is read to, so a file
/// set aside for its size is still scanned whole, and a stray file of any
/// size is never read without end.
pub const MAX_NARROWING_SCAN_BYTES: u64 = 16 * MAX_CONFIG_FILE_BYTES;

/// The instruction file names a host reads: `AGENTS.md`, then the
/// compatible names configured, in their order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstructionNames {
    compatible: Vec<String>,
}

impl InstructionNames {
    /// `AGENTS.md` alone.
    #[must_use]
    pub const fn agents_only() -> Self {
        Self {
            compatible: Vec::new(),
        }
    }

    /// `AGENTS.md` and `compatible`, each a plain file name, at most
    /// [`MAX_COMPATIBLE_NAMES`]; `AGENTS.md` itself and a name given twice
    /// are kept once.
    ///
    /// # Errors
    ///
    /// Says which name is not a plain file name, or that there are too
    /// many.
    pub fn with_compatible(compatible: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut out = Vec::new();
        for name in compatible {
            let plain = !name.is_empty()
                && name.len() <= 255
                && name != "."
                && name != ".."
                && name != ".git"
                && name != ".oath"
                && !name.contains(['/', '\\', '\0']);
            if !plain {
                // Never the name itself: a configuration error quotes no
                // value.
                return Err("is not a plain file name".to_owned());
            }
            if name != AGENTS_FILE && !out.contains(&name) {
                out.push(name);
            }
        }
        if out.len() > MAX_COMPATIBLE_NAMES {
            return Err(format!(
                "{} compatible names, more than the {MAX_COMPATIBLE_NAMES} read",
                out.len()
            ));
        }
        Ok(Self { compatible: out })
    }

    /// Every name read, `AGENTS.md` first.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(AGENTS_FILE).chain(self.compatible.iter().map(String::as_str))
    }

    /// The compatible names configured, in order.
    #[must_use]
    pub fn compatible(&self) -> &[String] {
        &self.compatible
    }

    /// Whether `name` is one read.
    #[must_use]
    pub fn reads(&self, name: &str) -> bool {
        self.names().any(|n| n == name)
    }
}

/// Where the system's and the person's `config.toml` are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigFiles {
    /// The system's, `/etc/oath/config.toml`.
    pub system: Option<PathBuf>,
    /// The person's, `$XDG_CONFIG_HOME/oath/config.toml`.
    pub user: Option<PathBuf>,
}

impl ConfigFiles {
    /// Read neither: `AGENTS.md` alone.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's files.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        Self {
            system: Some(PathBuf::from("/etc/oath").join(CONFIG_FILE)),
            user: config.map(|dir| dir.join("oath").join(CONFIG_FILE)),
        }
    }

    /// Each file, with its layer, the system's first.
    #[must_use]
    pub fn each(&self) -> Vec<(ConfigLayer, &Path)> {
        [
            (ConfigLayer::System, self.system.as_deref()),
            (ConfigLayer::Person, self.user.as_deref()),
        ]
        .into_iter()
        .filter_map(|(layer, path)| path.map(|p| (layer, p)))
        .collect()
    }
}

/// What became of one `config.toml` the host looked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// It was read, and gives these values.
    Found {
        /// Its digest, of its bytes.
        digest: ContentDigest,
        /// What it gives.
        values: Box<ConfigValues>,
    },
    /// It is not there.
    Absent,
    /// It was set aside whole, for this reason.
    SetAside {
        /// Why.
        error: ConfigError,
        /// Its digest, where its bytes could be read.
        digest: Option<ContentDigest>,
    },
}

/// One `config.toml` the host looked for, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFileRead {
    /// Where.
    pub path: PathBuf,
    /// Whose.
    pub layer: ConfigLayer,
    /// What became of it.
    pub state: FileState,
}

/// The names in effect, `[undo]` and the daily settings as the files give
/// them, each file looked for, and what was set aside on the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    /// The names.
    pub names: InstructionNames,
    /// Undo's settings: the defaults, the system's keys over them and the
    /// person's over those, each key on its own.
    pub undo: crate::restore_points::UndoSettings,
    /// The daily settings, the same way.
    pub settings: crate::settings::DailySettings,
    /// Each file looked for, in layer order.
    pub files: Vec<ConfigFileRead>,
    /// Each file set aside or key not read, and why, for the caller to
    /// report (unknown keys warn).
    pub notices: Vec<ConfigError>,
    /// Why no host may start on these files: a file set aside whole that
    /// names `[grants]`, `[turn]` or `[verify]`, whose narrowing, bounds or
    /// required checks setting it aside would drop ([`crate::settings`],
    /// [`crate::required_checks`]), however it is quoted or encoded; or a
    /// file that is there and cannot be read, or is too large to tell, since
    /// whether it names one cannot be known. `None` when a host may start.
    pub refusal: Option<ConfigError>,
}

/// The names `files` give: the person's list when their file gives one,
/// else the system's, else `AGENTS.md` alone (an ordinary value the more
/// specific layer gives); and `[undo]`, `[memory]`, `[grants]`, `[shell]`,
/// `[sandbox]`, `[python]`, `[notify]` and `[turn]`, each of their keys the
/// person's where their file gives it, else the system's, else its default; and
/// `[verify]`, the system's entries and the person's both applying. A project's
/// `config.toml` is never read for any of them: a repository neither names the
/// files that instruct an agent, narrows what a person's undo keeps, names a
/// source memory is sent to or the grants a session starts with, bounds the
/// host's kernels, bounds what a turn spends, nor names the checks its own pass
/// must run. A file set aside whole gives nothing, and one naming `[grants]`,
/// `[turn]` or `[verify]` refuses every start, since setting it aside would
/// drop what it narrows.
#[must_use]
pub fn load(files: &ConfigFiles) -> Loaded {
    let mut out = Loaded::default();
    for (layer, path) in files.each() {
        let (state, notices) = read_config_file(path, layer);
        out.notices.extend(notices);
        match &state {
            FileState::Found { values, .. } => {
                if let Some(names) = &values.names {
                    out.names = names.clone();
                }
                out.undo = out.undo.with(&values.undo);
                out.settings = out
                    .settings
                    .with(&values.memory, &values.grants, &values.shell)
                    .with_sandbox(&values.sandbox)
                    .with_python(&values.python)
                    .with_notify(&values.notify)
                    .with_search(&values.search)
                    .with_browser(&values.browser)
                    .with_turn(&values.turn)
                    .with_verify(&values.verify);
            }
            FileState::SetAside { error, .. } => {
                out.notices.push(error.clone());
                if out.refusal.is_none() {
                    out.refusal = match names_narrowing(path) {
                        Narrowing::Names(table, held) => Some(ConfigError {
                            message: format!(
                                "{}; it names [{table}], so no host starts until it is fixed, \
                                 since setting it aside would drop the {held} it holds",
                                error.message
                            ),
                            ..error.clone()
                        }),
                        // Fail closed: a file that may narrow what a host
                        // does, and cannot be read, is never set aside.
                        Narrowing::Untold => Some(ConfigError {
                            message: format!(
                                "{}; the host cannot tell whether it names [grants], [turn] \
                                 or [verify], so no host starts until it can be read",
                                error.message
                            ),
                            ..error.clone()
                        }),
                        Narrowing::None => None,
                    };
                }
            }
            FileState::Absent => {}
        }
        out.files.push(ConfigFileRead {
            path: path.to_owned(),
            layer,
            state,
        });
    }
    out
}

/// The tables a file set aside cannot be ignored for, since what each holds
/// only narrows, and what it narrows: `[grants]`'s narrowing of what a
/// session is granted, `[turn]`'s bounds on what a turn spends, which no
/// limit replaces where it is set aside, and `[verify]`'s checks a pass
/// must have run before a standing answer publishes it, which nothing
/// requires where it is set aside.
const NARROWING_TABLES: [(&str, &str); 3] = [
    ("grants", "narrowing"),
    ("turn", "bounds"),
    ("verify", "required checks"),
];

/// What a `config.toml` set aside says of the tables that only narrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Narrowing {
    /// It names this table, which holds this.
    Names(&'static str, &'static str),
    /// It cannot be read, or is past [`MAX_NARROWING_SCAN_BYTES`], so what
    /// it names cannot be told.
    Untold,
    /// It names none.
    None,
}

/// Which narrowing table the file at `path`, set aside, names, and what it
/// holds: the first, in [`NARROWING_TABLES`]'s order, of those it names.
/// Read whatever its bytes are: past [`MAX_CONFIG_FILE_BYTES`] up to
/// [`MAX_NARROWING_SCAN_BYTES`], and as UTF-8 with what is not replaced,
/// so a file set aside for its size or its encoding is still read for
/// them. Where its text is TOML, a table's key names it; else a line that
/// begins with one, past any brackets, spaces and a quote, so a table's or
/// an array of tables' header names it however it is quoted
/// (`[[verify.required]]`, `["verify".required]`, `['turn']`). A file that
/// cannot be read at all, or is longer than the scan reads, cannot be told
/// ([`Narrowing::Untold`]).
fn names_narrowing(path: &Path) -> Narrowing {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path).and_then(|file| {
        file.take(MAX_NARROWING_SCAN_BYTES + 1)
            .read_to_end(&mut bytes)
    });
    if read.is_err() || bytes.len() as u64 > MAX_NARROWING_SCAN_BYTES {
        return Narrowing::Untold;
    }
    let text = String::from_utf8_lossy(&bytes);
    let table = toml::from_str::<toml::Table>(&text).ok();
    NARROWING_TABLES
        .into_iter()
        .find(|(name, _)| match &table {
            Some(table) => table.contains_key(*name),
            None => text.lines().any(|line| {
                line.trim_start_matches(['[', ' ', '\t'])
                    .trim_start_matches(['"', '\''])
                    .starts_with(name)
            }),
        })
        .map_or(Narrowing::None, |(table, held)| {
            Narrowing::Names(table, held)
        })
}

/// What one `config.toml` gives: its `[instructions] compatible`, its
/// `[undo]`, and its daily settings, each absent where it gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigValues {
    /// `[instructions] compatible`, with `AGENTS.md`.
    pub names: Option<InstructionNames>,
    /// `[undo]`'s keys.
    pub undo: crate::restore_points::UndoKeys,
    /// `[memory]`'s keys.
    pub memory: crate::settings::MemoryKeys,
    /// `[grants]`'s keys.
    pub grants: crate::settings::GrantKeys,
    /// `[shell]`'s keys.
    pub shell: crate::settings::ShellKeys,
    /// `[sandbox]`'s keys.
    pub sandbox: crate::settings::SandboxKeys,
    /// `[python]`'s keys.
    pub python: crate::settings::PythonKeys,
    /// `[notify]`'s keys.
    pub notify: crate::settings::NotifyKeys,
    /// `[search]`'s keys.
    pub search: crate::settings::SearchKeys,
    /// `[browser]`'s keys.
    pub browser: crate::settings::BrowserKeys,
    /// `[turn]`'s keys.
    pub turn: crate::settings::TurnKeys,
    /// `[verify]`'s entries.
    pub verify: crate::required_checks::VerifyKeys,
}

impl ConfigValues {
    /// Each key this file gives, by its dotted path, as the inspection
    /// shows it.
    #[must_use]
    pub fn entries(&self) -> Vec<(&'static str, serde_json::Value)> {
        let mut out = Vec::new();
        if let Some(names) = &self.names {
            out.push((
                "instructions.compatible",
                names.compatible().to_vec().into(),
            ));
        }
        let undo = &self.undo;
        let mut put = |key, value: Option<serde_json::Value>| {
            if let Some(value) = value {
                out.push((key, value));
            }
        };
        put("undo.enabled", undo.enabled.map(Into::into));
        put("undo.keep_turns", undo.keep_turns.map(Into::into));
        put("undo.keep_days", undo.keep_days.map(Into::into));
        put("undo.keep_bytes", undo.keep_bytes.map(Into::into));
        put(
            "undo.keep_present_bytes",
            undo.keep_present_bytes.map(Into::into),
        );
        put("undo.include", undo.include.clone().map(Into::into));
        put("undo.exclude", undo.exclude.clone().map(Into::into));
        out.extend(crate::settings::entries(
            &self.memory,
            &self.grants,
            &self.shell,
        ));
        out.extend(crate::settings::sandbox_entries(&self.sandbox));
        out.extend(crate::settings::python_entries(&self.python));
        out.extend(crate::settings::notify_entries(&self.notify));
        out.extend(crate::settings::search_entries(&self.search));
        out.extend(crate::settings::browser_entries(&self.browser));
        out.extend(crate::settings::turn_entries(&self.turn));
        out.extend(crate::required_checks::verify_entries(&self.verify));
        out
    }
}

/// The compiled default of each `[instructions]` and `[undo]` key, by its
/// dotted path.
#[must_use]
pub fn default_entries() -> Vec<(&'static str, serde_json::Value)> {
    let undo = crate::restore_points::UndoSettings::host();
    let mut out: Vec<(&'static str, serde_json::Value)> = vec![
        (
            "instructions.compatible",
            serde_json::Value::Array(Vec::new()),
        ),
        ("undo.enabled", undo.enabled.into()),
        ("undo.keep_turns", undo.keep_turns.into()),
        ("undo.keep_days", undo.keep_days.into()),
        ("undo.keep_bytes", undo.keep_bytes.into()),
        ("undo.keep_present_bytes", undo.keep_present_bytes.into()),
        ("undo.include", undo.include.clone().into()),
        ("undo.exclude", undo.exclude.clone().into()),
    ];
    out.extend(crate::settings::defaults());
    out
}

/// The top-level keys a `config.toml` holds that this build reads.
pub const CONFIG_KEYS: &[&str] = &[
    "schema_version",
    "instructions",
    "undo",
    "memory",
    "grants",
    "shell",
    "sandbox",
    "python",
    "notify",
    "search",
    "browser",
    "turn",
    // The checks a pass must have run before a standing answer publishes
    // it.
    "verify",
    // The full-screen client's table, which the command line reads with
    // the client's own reader.
    "theme",
];

/// The keys `[undo]` reads.
pub const UNDO_KEYS: &[&str] = &[
    "enabled",
    "keep_turns",
    "keep_days",
    "keep_bytes",
    "keep_present_bytes",
    "include",
    "exclude",
];

/// The text of the file at `path`, bounded by [`MAX_CONFIG_FILE_BYTES`].
fn read_bounded(path: &Path) -> Result<String, (ConfigErrorKind, String)> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| (ConfigErrorKind::Syntax, format!("cannot be read: {e}")))?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err((
            ConfigErrorKind::TooLarge,
            format!("larger than {MAX_CONFIG_FILE_BYTES} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| (ConfigErrorKind::Syntax, "not UTF-8".to_owned()))
}

/// Read the `config.toml` at `path`, of `layer`: what became of it, and a
/// notice for each key this build does not read.
#[must_use]
pub fn read_config_file(path: &Path, layer: ConfigLayer) -> (FileState, Vec<ConfigError>) {
    // Absent only where the file is known not to be there: one whose
    // presence cannot be told, as under a folder that cannot be searched,
    // is set aside as unreadable, which refuses a start
    // ([`Loaded::refusal`]).
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return (FileState::Absent, Vec::new()),
        // A folder on its way that is a file holds nothing.
        Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {
            return (FileState::Absent, Vec::new());
        }
        Err(error) => {
            return (
                FileState::SetAside {
                    error: ConfigError::of_file(
                        path,
                        Some(layer),
                        ConfigErrorKind::Syntax,
                        format!("cannot be read: {error}"),
                    ),
                    digest: None,
                },
                Vec::new(),
            );
        }
    }
    let text = match read_bounded(path) {
        Ok(text) => text,
        Err((kind, why)) => {
            let digest = std::fs::read(path)
                .ok()
                .map(|bytes| oath_store::artifact::content_digest(&bytes));
            return (
                FileState::SetAside {
                    error: ConfigError::of_file(path, Some(layer), kind, why),
                    digest,
                },
                Vec::new(),
            );
        }
    };
    let digest = oath_store::artifact::content_digest(text.as_bytes());
    let placed = |fault| ConfigError::in_file(path, Some(layer), &text, fault);
    match parse_config_values(&text) {
        Ok((values, notices)) => (
            FileState::Found {
                digest,
                values: Box::new(values),
            },
            notices.into_iter().map(placed).collect(),
        ),
        Err(fault) => (
            FileState::SetAside {
                error: placed(fault),
                digest: Some(digest),
            },
            Vec::new(),
        ),
    }
}

/// Read a `config.toml`'s text as [`parse_config_values`] does, for its
/// `[instructions] compatible` alone.
///
/// # Errors
///
/// As [`parse_config_values`].
pub fn parse_config(
    text: &str,
) -> Result<(Option<InstructionNames>, Vec<ConfigFault>), ConfigFault> {
    parse_config_values(text).map(|(values, notices)| (values.names, notices))
}

/// Read a `config.toml`'s text: `[instructions]`, `[undo]`, `[memory]`,
/// `[grants]`, `[shell]`, `[sandbox]`, `[python]`, `[notify]`, `[turn]` and
/// `[verify]`, a notice for each key this build does not read, each naming
/// its nearest known key, but in `[verify]`, where an unknown key sets the file
/// aside ([`crate::required_checks`]).
///
/// # Errors
///
/// The fault that sets the file aside whole: not TOML, a `schema_version`
/// that is not [`CONFIG_FILE_VERSION`], a compatible name that is not a
/// plain file name, or a value of the wrong type or one its key does not
/// take in any table (a value of the wrong type sets the file aside whole).
pub fn parse_config_values(text: &str) -> Result<(ConfigValues, Vec<ConfigFault>), ConfigFault> {
    let table: toml::Table = toml::from_str(text).map_err(|e| ConfigFault::from_toml(text, &e))?;
    let version = KeyPath::of(&["schema_version"]);
    match table.get("schema_version") {
        Some(toml::Value::Integer(v)) if *v == i64::from(CONFIG_FILE_VERSION) => {}
        Some(toml::Value::Integer(_)) => {
            return Err(ConfigFault::new(
                ConfigErrorKind::Version,
                version,
                format!("is not {CONFIG_FILE_VERSION}, the version this build reads"),
            ));
        }
        Some(_) => return Err(ConfigFault::wrong_type(version, "is a whole number")),
        None => {
            return Err(ConfigFault::new(
                ConfigErrorKind::Version,
                KeyPath::top(),
                "names no schema_version",
            ));
        }
    }
    let mut notices = unknown_keys(&table, &KeyPath::top(), CONFIG_KEYS);
    let mut values = ConfigValues::default();
    if let Some(undo) = table.get("undo") {
        values.undo = parse_undo(undo, &mut notices)?;
    }
    if let Some(memory) = table.get("memory") {
        values.memory = crate::settings::parse_memory(memory, &mut notices)?;
    }
    if let Some(grants) = table.get("grants") {
        values.grants = crate::settings::parse_grants(grants, &mut notices)?;
    }
    if let Some(shell) = table.get("shell") {
        values.shell = crate::settings::parse_shell(shell, &mut notices)?;
    }
    if let Some(sandbox) = table.get("sandbox") {
        values.sandbox = crate::settings::parse_sandbox(sandbox, &mut notices)?;
    }
    if let Some(python) = table.get("python") {
        values.python = crate::settings::parse_python(python, &mut notices)?;
    }
    if let Some(notify) = table.get("notify") {
        values.notify = crate::settings::parse_notify(notify, &mut notices)?;
    }
    if let Some(search) = table.get("search") {
        values.search = crate::settings::parse_search(search, &mut notices)?;
    }
    if let Some(browser) = table.get("browser") {
        values.browser = crate::settings::parse_browser(browser, &mut notices)?;
    }
    if let Some(turn) = table.get("turn") {
        values.turn = crate::settings::parse_turn(turn, &mut notices)?;
    }
    if let Some(verify) = table.get("verify") {
        values.verify = crate::required_checks::parse_verify(verify)?;
    }
    if let Some(instructions) = table.get("instructions") {
        values.names = parse_instructions(instructions, &mut notices)?;
    }
    Ok((values, notices))
}

/// `[instructions]`: its `compatible`, each a plain file name.
fn parse_instructions(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<Option<InstructionNames>, ConfigFault> {
    let at = KeyPath::of(&["instructions"]);
    let instructions = value
        .as_table()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a table"))?;
    notices.extend(unknown_keys(instructions, &at, &["compatible"]));
    let Some(compatible) = instructions.get("compatible") else {
        return Ok(None);
    };
    let at = at.key("compatible");
    let items = compatible
        .as_array()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a list of file names"))?;
    let mut names = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let here = at.clone().index(index);
        let name = item
            .as_str()
            .ok_or_else(|| ConfigFault::wrong_type(here.clone(), "is a file's name"))?;
        // Each judged alone, so the refusal says which.
        InstructionNames::with_compatible([name.to_owned()])
            .map_err(|why| ConfigFault::invalid(here, why))?;
        names.push(name.to_owned());
    }
    InstructionNames::with_compatible(names)
        .map(Some)
        .map_err(|why| ConfigFault::invalid(at, why))
}

/// `[undo]`'s keys: `enabled`, `keep_turns`, `keep_days`, `keep_bytes`,
/// `keep_present_bytes`, `include` and `exclude`, any other set aside with a
/// notice.
fn parse_undo(
    undo: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<crate::restore_points::UndoKeys, ConfigFault> {
    let at = KeyPath::of(&["undo"]);
    let undo = undo
        .as_table()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a table"))?;
    notices.extend(unknown_keys(undo, &at, UNDO_KEYS));
    let mut keys = crate::restore_points::UndoKeys::default();
    for (key, value) in undo {
        let here = at.clone().key(key);
        match key.as_str() {
            "enabled" => {
                keys.enabled = Some(
                    value
                        .as_bool()
                        .ok_or_else(|| ConfigFault::wrong_type(here, "is true or false"))?,
                );
            }
            "keep_turns" | "keep_days" => {
                let Some(n) = value.as_integer() else {
                    return Err(ConfigFault::wrong_type(here, "is a whole number from 1"));
                };
                let count = u32::try_from(n)
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| ConfigFault::invalid(here, "is a whole number from 1"))?;
                if key == "keep_turns" {
                    keys.keep_turns = Some(count);
                } else {
                    keys.keep_days = Some(count);
                }
            }
            "keep_bytes" | "keep_present_bytes" => {
                let bytes = crate::restore_points::parse_size(value).map_err(|why| {
                    if value.is_integer() || value.is_str() {
                        ConfigFault::invalid(here.clone(), why)
                    } else {
                        ConfigFault::wrong_type(here.clone(), why)
                    }
                })?;
                if key == "keep_bytes" {
                    keys.keep_bytes = Some(bytes);
                } else {
                    keys.keep_present_bytes = Some(bytes);
                }
            }
            "include" | "exclude" => {
                let items = value
                    .as_array()
                    .ok_or_else(|| ConfigFault::wrong_type(here.clone(), "is a list"))?;
                let mut globs = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let at = here.clone().index(index);
                    let glob = item
                        .as_str()
                        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a glob"))?;
                    // Each glob checked as a scan will match it, so a file
                    // whose globs are not globs is set aside whole rather
                    // than read in part.
                    oath_execution::isolation::restore::UndoPaths::new(&[glob.to_owned()], &[])
                        .map_err(|why| ConfigFault::invalid(at, why))?;
                    globs.push(glob.to_owned());
                }
                if key == "include" {
                    keys.include = Some(globs);
                } else {
                    keys.exclude = Some(globs);
                }
            }
            _ => {}
        }
    }
    Ok(keys)
}

/// What the host reads instruction files and records their standing with.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    /// The store.
    pub db: &'a Database,
    /// The ledger's writer, for the records a read changes.
    pub writer: &'a EventWriter,
    /// Where a call's arguments past the inline bound are kept. Not read
    /// to judge a patch, which is judged by the targets its dispatch mark
    /// names, never by its arguments, and kept for the reader's callers.
    pub artifacts: &'a dyn ArtifactStore,
    /// The host's clock.
    pub clock: &'a dyn Clock,
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").finish_non_exhaustive()
    }
}

/// The folder a turn's instruction files are read from: its root
/// workspace and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Folder {
    workspace_id: WorkspaceId,
    host_path: PathBuf,
}

/// What one root turn holds of its folder's instruction files: read at its
/// start for the root and the directories its task's work had reached, then for
/// each directory its work reaches, each file held for the rest of the turn.
#[derive(Debug, Clone)]
pub struct Held {
    folder: Option<Folder>,
    trusted: bool,
    names: InstructionNames,
    /// The paths the task's work reached, normalized.
    reached: BTreeSet<String>,
    /// The directories already looked in.
    looked: BTreeSet<String>,
    /// A trusted folder's files, as found.
    files: Vec<HeldFile>,
    /// An untrusted folder's files, by path, as found.
    untrusted: Vec<String>,
}

impl Held {
    /// Nothing held: a session with no folder on the host.
    #[must_use]
    pub fn nothing() -> Self {
        Self {
            folder: None,
            trusted: false,
            names: InstructionNames::agents_only(),
            reached: BTreeSet::new(),
            looked: BTreeSet::new(),
            files: Vec::new(),
            untrusted: Vec::new(),
        }
    }

    /// Begin a root turn in `root`, its task's work having reached
    /// `reached`: whether a person trusts the folder now, read once for the
    /// turn so a change of trust applies from the next, and each file of the
    /// directories that apply.
    ///
    /// # Errors
    ///
    /// Returns the store's error if trust or a record cannot be read, or a
    /// record a read changes cannot be committed.
    pub fn begin(
        reader: &Reader<'_>,
        root: &Workspace,
        names: &InstructionNames,
        reached: impl IntoIterator<Item = String>,
    ) -> RuntimeResult<Self> {
        let mut held = Self::nothing();
        held.names = names.clone();
        let Some(host_path) = root
            .host_path
            .as_ref()
            .filter(|_| root.parent_workspace_id.is_none())
        else {
            return Ok(held);
        };
        held.trusted = trusted(reader.db, reader.clock, host_path)?;
        held.folder = Some(Folder {
            workspace_id: root.id,
            host_path: PathBuf::from(host_path),
        });
        held.reached.extend(reached);
        held.look(reader)?;
        Ok(held)
    }

    /// Note the paths a call reached; the directories they add are looked
    /// in at [`Self::look`], before the next call's compilation.
    pub fn note(&mut self, tool: &str, arguments: &serde_json::Value) {
        self.reached.extend(rules::reached_by(tool, arguments));
    }

    /// Look in each directory that applies and has not been looked in yet
    /// this turn: the root's at once, a nested one from the call after its
    /// directory was reached.
    ///
    /// # Errors
    ///
    /// As [`Self::begin`].
    pub fn look(&mut self, reader: &Reader<'_>) -> RuntimeResult<()> {
        let Some(folder) = self.folder.clone() else {
            return Ok(());
        };
        for directory in rules::applicable(self.reached.iter().map(String::as_str)) {
            if !self.looked.insert(directory.clone()) {
                continue;
            }
            let names: Vec<String> = self.names.names().map(str::to_owned).collect();
            for name in names {
                let path = rules::file_in(&directory, &name);
                self.read(reader, &folder, path)?;
            }
        }
        // Shallower first, then by directory, `AGENTS.md` first in each.
        let order = |path: &str| {
            let directory = rules::directory_of(path).to_owned();
            let name = path.rsplit('/').next().unwrap_or(path).to_owned();
            let rank = self
                .names
                .names()
                .position(|n| n == name)
                .unwrap_or(usize::MAX);
            (rules::depth(&directory), directory, rank)
        };
        self.files.sort_by_cached_key(|f| order(&f.path));
        self.untrusted.sort_by_cached_key(|p| order(p));
        Ok(())
    }

    /// Read the file at `path`, and hold what it is.
    fn read(&mut self, reader: &Reader<'_>, folder: &Folder, path: String) -> RuntimeResult<()> {
        if !self.trusted {
            // An untrusted folder's file is only named, so none of it is
            // read: named in the notice, nothing recorded.
            if read_file(folder, &path, 0).is_some() {
                self.untrusted.push(path);
            }
            return Ok(());
        }
        // Read and judged first without the writer: a file whose content
        // is its record's commits nothing, as one read every turn is.
        let now = reader.clock.now();
        let mut changed_text = None;
        let first = match read_file(folder, &path, MAX_INSTRUCTION_FILE_BYTES) {
            None => return Ok(()),
            Some((size, Read::NotShown(why))) => Some((size, HeldContent::NotShown { why })),
            Some((size, Read::Text { text, digest })) => {
                match instruction_repo::get(&reader.db.reader()?, folder.workspace_id, &path)?
                    .filter(|record| record.digest == digest)
                {
                    Some(record) => Some((size, held_content(text, &digest, as_recorded(&record)))),
                    None => {
                        changed_text = Some((text, digest));
                        None
                    }
                }
            }
        };
        let held = match first {
            Some(held) => held,
            // Changed: read again, judged and recorded under the ledger's
            // writer, so an agent's write that begins after this read is
            // recorded after the record it makes, and is in the next
            // window.
            None => {
                // The content as read, kept first, outside the writer an
                // artifact's put takes: what `oath instructions show` prints,
                // and once accepted what a later change is compared. Named by
                // the record only when the read under the writer finds the same
                // content.
                let kept = match changed_text {
                    Some((text, digest)) => Some((digest, keep(reader.artifacts, &text)?)),
                    None => None,
                };
                let (held, _) = reader.writer.commit_deciding(
                    |connection| -> RuntimeResult<(Option<(u64, HeldContent)>, Vec<_>)> {
                        Ok(match read_file(folder, &path, MAX_INSTRUCTION_FILE_BYTES) {
                            None => (None, Vec::new()),
                            Some((size, Read::NotShown(why))) => {
                                (Some((size, HeldContent::NotShown { why })), Vec::new())
                            }
                            Some((size, Read::Text { text, digest })) => {
                                let workspace_id = folder.workspace_id;
                                let record =
                                    instruction_repo::get(connection, workspace_id, &path)?;
                                let writers = || {
                                    let since = instruction_repo::last_accepted(
                                        connection,
                                        workspace_id,
                                        &path,
                                    )?;
                                    instruction_repo::writers_since(
                                        connection,
                                        workspace_id,
                                        &path,
                                        since,
                                    )
                                };
                                let kept = kept
                                    .as_ref()
                                    .filter(|(kept, _)| *kept == digest)
                                    .map(|(_, id)| *id);
                                // The content last accepted, which is
                                // followed again whatever wrote it since: a
                                // restore that put the accepted file back
                                // among them.
                                let accepted_at = match record
                                    .as_ref()
                                    .and_then(|record| record.accepted_artifact_id)
                                {
                                    Some(id) => instruction_repo::accepted_digest(connection, id)?,
                                    None => None,
                                };
                                let (standing, commit) = decide(
                                    record,
                                    writers,
                                    workspace_id,
                                    &path,
                                    (&digest, accepted_at.as_deref()),
                                    kept,
                                    now,
                                )?;
                                (
                                    Some((size, held_content(text, &digest, standing))),
                                    commit.into_iter().collect(),
                                )
                            }
                        })
                    },
                )?;
                match held {
                    Some(held) => held,
                    None => return Ok(()),
                }
            }
        };
        let (size, content) = held;
        self.files.push(HeldFile {
            path,
            size,
            content,
        });
        Ok(())
    }

    /// The fragments the files held become in a call: a trusted folder's,
    /// each its own; an untrusted folder's none.
    #[must_use]
    pub fn fragments(&self) -> Vec<FragmentSource> {
        if self.trusted {
            rules::fragments(&self.files)
        } else {
            Vec::new()
        }
    }

    /// The turn's notice for an untrusted folder that has instruction
    /// files.
    #[must_use]
    pub fn notice(&self) -> Option<FragmentSource> {
        rules::untrusted_notice(&self.untrusted)
    }

    /// Whether the folder was trusted when the turn began.
    #[must_use]
    pub const fn trusted(&self) -> bool {
        self.trusted
    }

    /// The files held, a trusted folder's.
    #[must_use]
    pub fn files(&self) -> &[HeldFile] {
        &self.files
    }

    /// The paths of an untrusted folder's files found.
    #[must_use]
    pub fn untrusted(&self) -> &[String] {
        &self.untrusted
    }
}

/// Keep `text`, an instruction file's content as read, as an artifact:
/// referenced by its record's `read_artifact_id` and, once accepted, its
/// `accepted_artifact_id`, which reference walk reads, so the collection keeps
/// it while either names it.
///
/// # Errors
///
/// Returns the artifact store's error: a full disk stops the read honestly
/// rather than recording content no one could be shown.
fn keep(artifacts: &dyn ArtifactStore, text: &str) -> RuntimeResult<oath_core::ids::ArtifactId> {
    Ok(artifacts
        .put(
            text.as_bytes(),
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "text/plain; charset=utf-8",
            ),
        )?
        .id)
}

/// Whether a person's trust in the folder at `host_path` is in force now,
/// matched by its path as policy files' trust is.
pub(crate) fn trusted(db: &Database, clock: &dyn Clock, host_path: &str) -> RuntimeResult<bool> {
    let subject = oath_core::workspace::WorkspaceTrustSubject::repository_path(host_path)?;
    Ok(
        oath_store::repository::trust::find_in_force(&db.reader()?, &subject)?
            .is_some_and(|record| record.is_in_force(clock.now())),
    )
}

/// Whether a trusted folder's file read now is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Followed,
    Changed(Option<InstructionWriter>),
}

/// An event and the records it commits with.
type Commit = (NewEvent, Vec<StateMutation>);

/// What a read of a folder's file found.
enum Read {
    /// Text shown whole, and its digest.
    Text { text: String, digest: ContentDigest },
    /// A file not shown, and why.
    NotShown(&'static str),
}

/// Read the folder's file at `path` through no-follow handles, at most
/// `limit` bytes of it: its size and what was read, or `None` when there
/// is nothing at the path, a link or something not a regular file, which
/// is never read, or it cannot be read.
fn read_file(folder: &Folder, path: &str, limit: u64) -> Option<(u64, Read)> {
    let found = match oath_execution::isolation::read_project_file(&folder.host_path, path, limit) {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, %path, "an instruction file could not be read");
            return None;
        }
    };
    let oath_execution::isolation::Bounded::File { size, content } = found else {
        return None;
    };
    Some((
        size,
        match content.map(String::from_utf8) {
            None => Read::NotShown("more than the 32768 bytes one file is shown whole"),
            Some(Err(_)) => Read::NotShown("not UTF-8 text"),
            Some(Ok(text)) => {
                let digest = oath_store::artifact::content_digest(text.as_bytes());
                Read::Text { text, digest }
            }
        },
    ))
}

/// What a file read with `digest` is held as, standing as it does.
fn held_content(text: String, digest: &ContentDigest, standing: Standing) -> HeldContent {
    match standing {
        Standing::Followed => HeldContent::Followed {
            text,
            digest: digest.to_string(),
        },
        Standing::Changed(writer) => HeldContent::ChangedByAgent {
            text,
            digest: digest.to_string(),
            writer,
        },
    }
}

/// How a file whose content is its record's stands: as the record says.
fn as_recorded(record: &InstructionFile) -> Standing {
    if record.accepted {
        Standing::Followed
    } else {
        Standing::Changed(None)
    }
}

/// Decide whether the file at `path`, read now with `digest`, is followed,
/// and what to commit for it, from its `record` and, for changed content, `writers`,
/// what could have written it since its last acceptance: content the record holds is as
/// the record says, and nothing is committed; content that is the record's last
/// accepted, `accepted_at`, is followed and accepted again by the host whatever wrote
/// it; other changed content is accepted by the host when nothing could have written
/// it, and otherwise recorded as changed, not followed until a person accepts it; a
/// file already not accepted stays so until a person accepts it. Both are read, and
/// what it decides committed, through [`EventWriter::commit_deciding`], so the
/// acceptance's position in the ledger is the read's.
#[allow(clippy::too_many_arguments)]
fn decide(
    record: Option<InstructionFile>,
    writers: impl FnOnce() -> oath_store::StoreResult<Option<InstructionWriter>>,
    workspace_id: WorkspaceId,
    path: &str,
    (digest, accepted_at): (&ContentDigest, Option<&str>),
    kept: Option<oath_core::ids::ArtifactId>,
    now: Timestamp,
) -> RuntimeResult<(Standing, Option<Commit>)> {
    if let Some(record) = &record
        && &record.digest == digest
    {
        return Ok((as_recorded(record), None));
    }
    // Content that is the record's last accepted is followed, whatever
    // wrote it since: those are the bytes the person or the host accepted,
    // and a restore that put the file back to them leaves it as accepted.
    // Accepted again by the host on reading it, its kept content the accepted
    // one.
    if let Some(record) = &record
        && accepted_at == Some(digest.to_string().as_str())
    {
        return Ok((
            Standing::Followed,
            Some(accepted(
                workspace_id,
                path,
                digest,
                None,
                record.accepted_artifact_id,
                now,
            )),
        ));
    }
    let writer = writers()?;
    let held_back = writer.is_some() || record.as_ref().is_some_and(|r| !r.accepted);
    if !held_back {
        // Accepted by the host on reading it: what it accepted is the
        // content kept.
        return Ok((
            Standing::Followed,
            Some(accepted(workspace_id, path, digest, None, kept, now)),
        ));
    }
    let file = InstructionFile {
        workspace_id,
        path: path.to_owned(),
        digest: digest.clone(),
        accepted: false,
        accepted_by: None,
        accepted_at: None,
        read_at: now,
        // The content held back, as read; and what was last accepted, kept
        // to compare it.
        read_artifact_id: kept,
        accepted_artifact_id: record.and_then(|r| r.accepted_artifact_id),
    };
    Ok((
        Standing::Changed(writer),
        Some((
            NewEvent::builder(
                StreamRef::workspace(workspace_id),
                now,
                DomainEvent::WorkspaceInstructionChanged(WorkspaceInstructionChanged {
                    workspace_id,
                    path: path.to_owned(),
                    digest: digest.clone(),
                    could_have_written: writer,
                }),
            )
            .workspace(workspace_id)
            .build(),
            vec![StateMutation::RecordInstructionFile(file)],
        )),
    ))
}

/// The commit of `digest` of the folder's file at `path` as accepted, by
/// `by` or by the host on reading it, its content kept as `content` when it
/// was: the content as read and as accepted, one artifact.
fn accepted(
    workspace_id: WorkspaceId,
    path: &str,
    digest: &ContentDigest,
    by: Option<PrincipalId>,
    content: Option<oath_core::ids::ArtifactId>,
    now: Timestamp,
) -> Commit {
    let file = InstructionFile {
        workspace_id,
        path: path.to_owned(),
        digest: digest.clone(),
        accepted: true,
        accepted_by: by,
        accepted_at: Some(now),
        read_at: now,
        read_artifact_id: content,
        accepted_artifact_id: content,
    };
    let mut event = NewEvent::builder(
        StreamRef::workspace(workspace_id),
        now,
        DomainEvent::WorkspaceInstructionAccepted(WorkspaceInstructionAccepted {
            workspace_id,
            path: path.to_owned(),
            digest: digest.clone(),
            accepted_by: by,
        }),
    )
    .workspace(workspace_id);
    if let Some(by) = by {
        event = event.principal(by);
    }
    (
        event.build(),
        vec![StateMutation::RecordInstructionFile(file)],
    )
}

/// One instruction file a person accepted, or found accepted already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest accepted.
    pub digest: ContentDigest,
    /// Whether this acceptance recorded it; false when it was accepted at
    /// that digest already.
    pub recorded: bool,
    /// The characters the content accepted holds that no person can see or
    /// that reorder what they see, each once, read from the bytes the
    /// acceptance compared, so the person is told what they accepted holds.
    pub invisible: Vec<char>,
}

/// The root folder whose workspace is `workspace_id`, and where it is.
fn folder_of(db: &Database, workspace_id: WorkspaceId) -> RuntimeResult<Folder> {
    let root = oath_store::repository::workspace::get(&db.reader()?, workspace_id)?
        .ok_or_else(|| RuntimeError::NotFound(format!("folder {workspace_id}")))?;
    let Some(host_path) = root
        .host_path
        .clone()
        .filter(|_| root.parent_workspace_id.is_none())
    else {
        return Err(RuntimeError::Refused(
            "instruction files are a folder's, and this workspace is not one".to_owned(),
        ));
    };
    Ok(Folder {
        workspace_id,
        host_path: PathBuf::from(host_path),
    })
}

/// `path` as a folder holds an instruction file at.
fn instruction_path(path: &str) -> RuntimeResult<String> {
    rules::normalize(path)
        .filter(|p| !p.is_empty() && !rules::within_protected(p))
        .ok_or_else(|| RuntimeError::Refused(format!("`{path}` is not a path in the folder")))
}

/// A person's acceptance of the instruction file at `path` in the folder
/// whose root workspace is `workspace_id`, at `digest`, the digest of the
/// content `oath instructions show` printed: the person's act on authority,
/// recorded as `workspace.instruction.accepted` naming them. One file at a
/// time, its path and digest both given. A choice: no acceptance of every
/// file at once, since the hold is persistence defence and its review the one
/// release. The content accepted is kept as what a later change is shown
/// against, the content shown, copied from the record's `read_artifact_id`.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a folder that is not a trusted
/// root, a path the host never read as an instruction file of it, a file
/// not shown whole, a digest that is not the content the host recorded,
/// which is what was shown, or that is not the file's content now, and
/// [`RuntimeError::NotFound`] for a folder not recorded.
pub fn accept(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    workspace_id: WorkspaceId,
    path: &str,
    digest: &ContentDigest,
) -> RuntimeResult<Accepted> {
    let folder = folder_of(db, workspace_id)?;
    if !trusted(db, clock, &folder.host_path.to_string_lossy())? {
        return Err(RuntimeError::Refused(
            "this folder is not trusted, so its instruction files are not followed; trust it \
             first"
                .to_owned(),
        ));
    }
    let path = instruction_path(path)?;
    let wanted = digest.clone();
    // Read, compared and recorded under the ledger's writer, so an agent's
    // write that begins after the person's read is recorded after their
    // acceptance, and is in the next window.
    let (accepted_now, _) = writer.commit_deciding(|connection| -> RuntimeResult<_> {
        let record = instruction_repo::get(connection, workspace_id, &path)?.ok_or_else(|| {
            RuntimeError::Refused(format!(
                "the host has not read {path} as an instruction file of this folder"
            ))
        })?;
        // What was shown is the content the host recorded: a digest of
        // anything else is not what the person read.
        if record.digest != wanted {
            return Err(RuntimeError::Refused(format!(
                "{path} was read as {} and shown so, not as {wanted}: run `oath instructions \
                 show {path}` and accept what it shows",
                record.digest
            )));
        }
        let (now, invisible) = match oath_execution::isolation::read_project_file(
            &folder.host_path,
            &path,
            MAX_INSTRUCTION_FILE_BYTES,
        ) {
            Ok(oath_execution::isolation::Bounded::File {
                content: Some(bytes),
                ..
            }) => (
                oath_store::artifact::content_digest(&bytes),
                oath_core::text::invisible_in(&String::from_utf8_lossy(&bytes)),
            ),
            Ok(oath_execution::isolation::Bounded::File { content: None, .. }) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} is larger than an instruction file is shown whole, so there is \
                     nothing of it to accept"
                )));
            }
            Ok(_) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} is not a regular file in the folder now"
                )));
            }
            Err(error) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} cannot be read: {error}"
                )));
            }
        };
        if now != wanted {
            return Err(RuntimeError::Refused(format!(
                "{path} is not {wanted} now but {now}: it changed since it was shown; show it \
                 again and accept what it says now"
            )));
        }
        if record.accepted {
            return Ok((
                Accepted {
                    path: path.clone(),
                    digest: now,
                    recorded: false,
                    invisible,
                },
                Vec::new(),
            ));
        }
        let commit = accepted(
            workspace_id,
            &path,
            &now,
            Some(by),
            record.read_artifact_id,
            clock.now(),
        );
        Ok((
            Accepted {
                path: path.clone(),
                digest: now,
                recorded: true,
                invisible,
            },
            vec![commit],
        ))
    })?;
    Ok(accepted_now)
}

/// An instruction file as a person is shown it before accepting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of the content as last read: what an acceptance names.
    pub digest: ContentDigest,
    /// Whether that content is accepted, and so followed.
    pub accepted: bool,
    /// The content as last read; `None` when it was not kept, as for a record
    /// written before the host kept what it read, and the file no longer holds
    /// it.
    pub content: Option<String>,
    /// The characters it holds that no person can see or that reorder what
    /// they see, each once.
    pub invisible: Vec<char>,
    /// The content last accepted, when it was kept and is not this.
    pub accepted_content: Option<String>,
}

/// The content an artifact keeps of a file whose content is `digest`:
/// `None` for one that is not kept, cannot be read, or holds other content,
/// which is never shown as this.
fn kept_text(
    artifacts: &dyn ArtifactStore,
    id: Option<oath_core::ids::ArtifactId>,
    digest: Option<&ContentDigest>,
) -> Option<String> {
    let bytes = artifacts.get(id?).ok()?;
    if let Some(digest) = digest
        && oath_store::artifact::content_digest(&bytes) != *digest
    {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// The content of `file` as the host last read it in `folder`: from the
/// artifact it kept, or, for a record that kept none, the file now when its
/// content is still that digest, read through the folder's handles. `None`
/// otherwise.
fn content_read(
    artifacts: &dyn ArtifactStore,
    folder: &Path,
    file: &InstructionFile,
) -> Option<String> {
    kept_text(artifacts, file.read_artifact_id, Some(&file.digest)).or_else(|| {
        match oath_execution::isolation::read_project_file(
            folder,
            &file.path,
            MAX_INSTRUCTION_FILE_BYTES,
        ) {
            Ok(oath_execution::isolation::Bounded::File {
                content: Some(bytes),
                ..
            }) if oath_store::artifact::content_digest(&bytes) == file.digest => {
                String::from_utf8(bytes).ok()
            }
            _ => None,
        }
    })
}

/// The instruction file at `path` of the folder whose root workspace is
/// `workspace_id`, as a person is shown it before accepting it: its content as
/// the host read it, the characters it holds that no person can see, and, for
/// one not accepted, the content last accepted, to show the difference.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a workspace that is not a folder
/// or a path the host never read as an instruction file of it, and
/// [`RuntimeError::NotFound`] for a folder not recorded.
pub fn show(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    workspace_id: WorkspaceId,
    path: &str,
) -> RuntimeResult<Shown> {
    let folder = folder_of(db, workspace_id)?;
    let path = instruction_path(path)?;
    let record = instruction_repo::get(&db.reader()?, workspace_id, &path)?.ok_or_else(|| {
        RuntimeError::Refused(format!(
            "the host has not read {path} as an instruction file of this folder"
        ))
    })?;
    let content = content_read(artifacts, &folder.host_path, &record);
    let accepted_content = if record.accepted {
        None
    } else {
        kept_text(artifacts, record.accepted_artifact_id, None)
    };
    Ok(Shown {
        invisible: content
            .as_deref()
            .map(oath_core::text::invisible_in)
            .unwrap_or_default(),
        path,
        digest: record.digest,
        accepted: record.accepted,
        content,
        accepted_content,
    })
}

/// The characters a held-back instruction file holds that no person can see
/// or that reorder what they see, each once, read from the content the host
/// kept when it held the file back, as `oath instructions show` prints it: what
/// a listing of a held-back file names, so a person reviewing it before
/// accepting is told. For a record that kept no content, as one written
/// before the host kept what it read, the file in `folder` read through its
/// handles when its content is still the digest held back.
/// None otherwise.
#[must_use]
pub fn invisible_in_held(
    artifacts: &dyn ArtifactStore,
    folder: &Path,
    file: &InstructionFile,
) -> Vec<char> {
    content_read(artifacts, folder, file)
        .as_deref()
        .map(oath_core::text::invisible_in)
        .unwrap_or_default()
}

/// The instruction files of the folder `root` not accepted, by path, while
/// a person's trust in it is in force: what the snapshot lists. None for a
/// folder not trusted, whose files are not followed at all, and for a workspace
/// that is not a folder.
///
/// # Errors
///
/// Returns the store's error if trust or the records cannot be read.
pub fn unaccepted(
    db: &Database,
    clock: &dyn Clock,
    root: &Workspace,
) -> RuntimeResult<Vec<InstructionFile>> {
    let Some(host_path) = root
        .host_path
        .as_ref()
        .filter(|_| root.parent_workspace_id.is_none())
    else {
        return Ok(Vec::new());
    };
    if !trusted(db, clock, host_path)? {
        return Ok(Vec::new());
    }
    Ok(instruction_repo::unaccepted(&db.reader()?, root.id)?)
}

/// The instruction files at the root of the folder `root`, by name,
/// `AGENTS.md` first, while no person's trust in it is in force: what a
/// session's snapshot names, so its person is told that the folder has
/// instructions, that they are not followed, and how to trust it: before, only
/// the model was told, by the turn's notice). None for a trusted folder, whose
/// files are followed and whose changed ones [`unaccepted`] lists, and for a
/// workspace that is not a folder. Only the root's: a nested directory's apply
/// once a turn's work reaches it, which the turn's notice names. None is read,
/// as no untrusted folder's file is: each is only found, as a turn finds it.
///
/// # Errors
///
/// Returns the store's error if trust cannot be read.
pub fn untrusted_at_root(
    db: &Database,
    clock: &dyn Clock,
    root: &Workspace,
    names: &InstructionNames,
) -> RuntimeResult<Vec<String>> {
    let Some(host_path) = root
        .host_path
        .as_ref()
        .filter(|_| root.parent_workspace_id.is_none())
    else {
        return Ok(Vec::new());
    };
    if trusted(db, clock, host_path)? {
        return Ok(Vec::new());
    }
    let folder = Folder {
        workspace_id: root.id,
        host_path: PathBuf::from(host_path),
    };
    Ok(names
        .names()
        .map(|name| rules::file_in("", name))
        .filter(|path| read_file(&folder, path, 0).is_some())
        .collect())
}

/// The paths `agent`'s calls for `task` reached, read from the ledger: each
/// call it requested, from the model or from code, as its arguments name
/// them. What a turn begins with, so a nested directory applies for the rest of
/// the task whichever turn reached it.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub fn reached_in_task(
    events: &dyn oath_store::EventStore,
    artifacts: &dyn ArtifactStore,
    session_id: oath_core::ids::SessionId,
    task_id: oath_core::ids::TaskId,
    agent_id: oath_core::ids::AgentId,
) -> RuntimeResult<Vec<String>> {
    let mut out = Vec::new();
    let mut query = oath_store::EventQuery::for_session(session_id);
    query.task_id = Some(task_id);
    for event in events.read(&query)? {
        if event.agent_id != Some(agent_id) {
            continue;
        }
        let DomainEvent::ToolCallRequested(requested) = &event.payload else {
            continue;
        };
        let text = match &requested.arguments {
            ContentRef::Inline { text, .. } => Some(text.clone()),
            ContentRef::Artifact { artifact_id, .. } => artifacts
                .get(*artifact_id)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok()),
        };
        if let Some(arguments) = text.and_then(|t| serde_json::from_str(&t).ok()) {
            out.extend(rules::reached_by(&requested.tool_name, &arguments));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
