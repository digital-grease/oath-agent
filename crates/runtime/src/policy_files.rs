//! Policy rules read from policy files.
//!
//! # Where rules come from
//!
//! Three directories, one per authority layer. The layer and the scope come
//! from where a file is, never from what it says, so a project file cannot
//! speak as a user or reach beyond its own root:
//!
//! ```text
//! /etc/oath/policies/*.toml          SYSTEM     scope GLOBAL     trusted
//! $XDG_CONFIG_HOME/oath/policies/    USER       scope GLOBAL     trusted
//! <workspace root>/.oath/policies/   WORKSPACE  scope that root  trusted only if the root is
//! ```
//!
//! A project's rules are trusted only when the root's own directory is
//! trusted. Trust is matched by path alone, because identity and revision are
//! read from a repository's own `.git`, which it controls. An untrusted rule contributes its
//! denials and nothing else, in the merge.
//!
//! # Rules are stored, and withdrawn rather than forgotten
//!
//! Decisions cite rules by identity, so a file's rules are stored when it is
//! loaded. A rule already stored with the same layer, scope, provenance, content and trust is
//! the same rule and is not recorded again; a stored rule its file no longer holds, or holds
//! with a different trust, is withdrawn by `policy.rule.revoked`. Only rules of the layers
//! and scopes this load read are candidates for withdrawal: another root's project rules are
//! not this load's to judge. Which layer and scope a rule speaks with is what decides, not
//! where its file's path begins, because a path reached through a link names its file
//! differently from the directory configured.
//!
//! # A broken file refuses to start
//!
//! An unknown key warns, except inside a rule's constraints, where an ignored key would widen
//! what an allow mints. Anything else wrong, a file that does not parse, an unknown
//! `schema_version`, an effect, capability or setting that does not exist, or constraints on
//! a rule that cannot mint, is an error, and the host refuses to start: a policy file that
//! half-loaded could drop a `DENY` without anyone noticing. An error names the file and the
//! line, and never quotes a value from it, which for a project file is a repository's text; a
//! key or a path it names is escaped and shortened.
//!
//! Files are read when a host builds its runtime, when it opens another
//! folder a session works in ([`crate::roots`]), and again when a person
//! trusts or untrusts a root it has opened ([`crate::host_commands`]). Any
//! other change to a file a running host has already read waits for the host's
//! next start.

use std::path::{Path, PathBuf};

use oath_core::capability::{
    Capability, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, PolicySetting, ResourceMatch,
};
use oath_core::config_error::{
    ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer, KeyPath, unknown_keys,
};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, PolicyRuleRevoked, StreamRef};
use oath_core::ids::PolicyRuleId;
use oath_core::remote_agent::IntegrationProtocol;
use oath_core::time::Clock;
use oath_core::workspace::{Workspace, WorkspaceTrustSubject};
use oath_store::repository::{policy, trust};
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The largest policy file read.
///
/// **Provisional.** A policy is a few rules; a mebibyte is thousands of them.
/// The bound stops a project from making a host read without end.
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

/// Where a project's policy files are in its folder: `<workspace
/// root>/.oath/policies/`.
const PROJECT_POLICIES: &str = ".oath/policies";

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// Which directories a host reads policy files from.
///
/// [`PolicyDirectories::none`] by default, so a runtime built for a test or an
/// embedding reads nothing from the machine it happens to run on. A host that
/// serves a person, the daemon and the CLI, asks for
/// [`PolicyDirectories::host`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyDirectories {
    /// The system/admin directory.
    pub system: Option<PathBuf>,
    /// The user's directory.
    pub user: Option<PathBuf>,
    /// Whether to read the project directory, `.oath/policies` under the root.
    pub project: bool,
}

impl PolicyDirectories {
    /// Read nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's directories: `/etc/oath/policies`,
    /// `$XDG_CONFIG_HOME/oath/policies` (default `~/.config/oath/policies`),
    /// and the project's.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            });
        Self {
            system: Some(PathBuf::from("/etc/oath/policies")),
            user: config.map(|dir| dir.join("oath").join("policies")),
            project: true,
        }
    }

    /// The project directory under `root`.
    #[must_use]
    pub fn project_dir(root: &Path) -> PathBuf {
        root.join(PROJECT_POLICIES)
    }
}

/// What a load did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyLoadReport {
    /// Rules recorded because they were new, or newly trusted or untrusted.
    pub recorded: Vec<PolicyRuleId>,
    /// Rules found already stored and kept.
    pub kept: usize,
    /// Rules withdrawn because their file no longer holds them.
    pub withdrawn: Vec<PolicyRuleId>,
    /// Unknown keys, each naming its file and line. A host shows them to the
    /// person running it, not only to its log.
    pub warnings: Vec<String>,
    /// The globs every file read names as `protected_paths`, at every layer,
    /// a project's whether or not its root is trusted, since a protected
    /// path only restricts.
    pub protected_paths: Vec<String>,
    /// The globs every file read names as `secret_paths`, at every layer,
    /// a project's whether or not its root is trusted, since a secret path
    /// only restricts.
    pub secret_paths: Vec<String>,
    /// The globs a system's or the person's files name as
    /// `secret_paths_exempt`, each taking a built-in secret path away; a
    /// project's file naming any is refused, since it would widen.
    pub secret_paths_exempt: Vec<String>,
}

/// One directory to read, and how its rules speak.
struct Source {
    dir: PathBuf,
    layer: PolicyLayer,
    scope: PolicyScope,
    trusted: bool,
    /// Whether every entry must be a regular file. A project's directory is a
    /// repository's, and a link there could point anywhere on the host.
    regular_only: bool,
    /// For a project's files, the folder they are read from through handles,
    /// and their directory's path in it.
    project: Option<(PathBuf, &'static str)>,
}

impl Source {
    /// Whether `rule` speaks with this source's authority, in its scope: the
    /// rules this source's files are the whole truth about.
    fn covers(&self, rule: &PolicyRule) -> bool {
        rule.source == self.layer && rule.scope == self.scope
    }
}

/// The system's and the person's own policy files as a host holds them: read once, as it
/// starts, and again when its person says to (`crate::roots::WorkspaceRoots::take_own`), so
/// that a rule edited beside a running host takes effect when they say and not when an agent is
/// next set to work in another folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnPolicies {
    files: Vec<OwnFile>,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnFile {
    layer: PolicyLayer,
    path: PathBuf,
    text: String,
    provenance: String,
}

impl OwnPolicies {
    /// Those in `directories`, as they are now.
    ///
    /// # Errors
    ///
    /// As [`load`], for one that cannot be read.
    pub fn read(directories: &PolicyDirectories) -> RuntimeResult<Self> {
        let mut files = Vec::new();
        for source in own_sources(directories) {
            for path in policy_files(&source)? {
                let (text, provenance) = read_policy_file(&path, &source)?;
                files.push(OwnFile {
                    layer: source.layer,
                    path,
                    text,
                    provenance,
                });
            }
        }
        Ok(Self { files })
    }

    /// These, with the person's own at `path` as it is now, and every other as it is held.
    ///
    /// # Errors
    ///
    /// As [`load`], for it alone.
    pub fn with_one(&self, directories: &PolicyDirectories, path: &Path) -> RuntimeResult<Self> {
        let mut files = self.files.clone();
        files.retain(|file| file.path != path);
        let source = own_sources(directories)
            .into_iter()
            .find(|source| path.parent() == Some(source.dir.as_path()));
        if let Some(source) = source.filter(|_| path.exists()) {
            let (text, provenance) = read_policy_file(path, &source)?;
            files.push(OwnFile {
                layer: source.layer,
                path: path.to_owned(),
                text,
                provenance,
            });
        }
        // In the order they are read: the machine's before the person's, each by name.
        files.sort_by(|a, b| {
            (a.layer != PolicyLayer::System, &a.path)
                .cmp(&(b.layer != PolicyLayer::System, &b.path))
        });
        Ok(Self { files })
    }
}

/// Read the policy files `directories` names for `root`, and bring the stored
/// file rules into line with them.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a policy file that is wrong in
/// any way but an unknown key, naming the file and line, and the store's error
/// if a rule cannot be recorded or withdrawn.
pub fn load(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    root: &Workspace,
    directories: &PolicyDirectories,
    extensions: Option<&crate::extensions::ExtensionHost>,
) -> RuntimeResult<PolicyLoadReport> {
    load_with(db, writer, clock, root, directories, None, extensions)
}

/// As [`load`], the system's and the person's as `own` has them, where a host holds them, and
/// the project's as they are.
#[allow(clippy::too_many_arguments)] // The store's three, the root's and the files'.
pub(crate) fn load_with(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    root: &Workspace,
    directories: &PolicyDirectories,
    own: Option<&OwnPolicies>,
    extensions: Option<&crate::extensions::ExtensionHost>,
) -> RuntimeResult<PolicyLoadReport> {
    let sources = sources(db, clock, root, directories)?;

    let mut report = PolicyLoadReport::default();
    let mut loaded = Vec::new();
    // An integration a rule names is resolved to the one stored now, so the
    // host's extensions are recorded before its policy files are read. A name
    // may be held by more than one record, one of them found now: the one the
    // host found is the one meant, and without a host the most recently
    // recorded.
    let reader = db.reader()?;
    // A remote agent is named for `integration.a2a.delegate`, an agent program
    // for `integration.program.delegate`, an MCP server for the MCP
    // capabilities.
    let integration = |name: &str,
                       protocol: IntegrationProtocol|
     -> RuntimeResult<Option<oath_core::ids::ExtensionId>> {
        use oath_store::repository::extension as extension_repo;
        if let Some(host) = extensions {
            return Ok(match protocol {
                IntegrationProtocol::Mcp => host.found_integration(name),
                IntegrationProtocol::A2a => host.found_remote_agent(name),
                IntegrationProtocol::Program => host.found_program_agent(name),
            });
        }
        Ok(match protocol {
            IntegrationProtocol::Mcp => {
                extension_repo::find_integration(&reader, name)?.map(|i| i.extension_id)
            }
            IntegrationProtocol::A2a => {
                extension_repo::find_remote_agent(&reader, name)?.map(|a| a.extension_id)
            }
            IntegrationProtocol::Program => {
                extension_repo::find_program_agent(&reader, name)?.map(|a| a.extension_id)
            }
        })
    };
    let mut warnings = Vec::new();
    for source in &sources {
        let held = own.filter(|_| source.project.is_none());
        let files: Vec<(PathBuf, Option<(String, String)>)> = match held {
            Some(own) => (own.files.iter())
                .filter(|file| file.layer == source.layer)
                .map(|file| {
                    let read = (file.text.clone(), file.provenance.clone());
                    (file.path.clone(), Some(read))
                })
                .collect(),
            None => (policy_files(source)?.into_iter())
                .map(|path| (path, None))
                .collect(),
        };
        for (file, read) in files {
            let next_id = || writer.ids().next();
            let minting = Minting {
                next_id: &next_id,
                now: clock.now(),
            };
            let read = match read {
                Some(read) => read,
                None => read_policy_file(&file, source)?,
            };
            loaded.extend(parse_file(
                &file,
                read,
                source,
                &minting,
                &integration,
                &mut warnings,
                &mut report.protected_paths,
                (&mut report.secret_paths, &mut report.secret_paths_exempt),
            )?);
        }
    }

    report.warnings = warnings.iter().map(ToString::to_string).collect();
    let stored = policy::list_file_rules_in_force(&db.reader()?)?;
    let mut used = vec![false; stored.len()];
    for rule in loaded {
        let digest = policy::file_rule_digest(&rule);
        let found = stored.iter().enumerate().position(|(i, s)| {
            !used[i]
                && s.provenance == rule.provenance
                && s.trusted == rule.trusted
                && policy::file_rule_digest(s) == digest
        });
        if let Some(index) = found {
            used[index] = true;
            report.kept += 1;
            continue;
        }
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )?;
        report.recorded.push(rule.id);
    }

    for (rule, used) in stored.iter().zip(used) {
        if used || !sources.iter().any(|source| source.covers(rule)) {
            continue;
        }
        withdraw(
            writer,
            clock,
            rule,
            "its file no longer holds it, or its trust changed",
        )?;
        report.withdrawn.push(rule.id);
    }
    for warning in &report.warnings {
        tracing::warn!("{warning}");
    }
    Ok(report)
}

/// The system's and the person's of `directories`.
fn own_sources(directories: &PolicyDirectories) -> Vec<Source> {
    [
        (&directories.system, PolicyLayer::System),
        (&directories.user, PolicyLayer::User),
    ]
    .into_iter()
    .filter_map(|(dir, layer)| {
        Some(Source {
            dir: dir.clone()?,
            layer,
            scope: PolicyScope::Global,
            trusted: true,
            regular_only: false,
            project: None,
        })
    })
    .collect()
}

/// The directories `directories` names for `root`, in layer order, each with
/// its authority: the system's, the person's, and the project's, trusted
/// only while the person trusts the root's directory.
fn sources(
    db: &Database,
    clock: &dyn Clock,
    root: &Workspace,
    directories: &PolicyDirectories,
) -> RuntimeResult<Vec<Source>> {
    let mut sources = own_sources(directories);
    if directories.project
        && let Some(host_path) = &root.host_path
    {
        // Path trust only: the canonical directory, which the repository cannot
        // claim for itself.
        let subject = WorkspaceTrustSubject::repository_path(host_path.clone())?;
        let trusted = trust::find_in_force(&db.reader()?, &subject)?
            .is_some_and(|record| record.is_in_force(clock.now()));
        sources.push(Source {
            dir: PolicyDirectories::project_dir(Path::new(host_path)),
            layer: PolicyLayer::Workspace,
            scope: PolicyScope::Workspace {
                workspace_id: root.id,
            },
            trusted,
            regular_only: true,
            project: Some((PathBuf::from(host_path), PROJECT_POLICIES)),
        });
    }
    Ok(sources)
}

/// Withdraw `rule`, recording why.
fn withdraw(
    writer: &EventWriter,
    clock: &dyn Clock,
    rule: &PolicyRule,
    reason: &str,
) -> RuntimeResult<()> {
    writer.commit(
        NewEvent::builder(
            StreamRef::system(),
            clock.now(),
            DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                rule_id: rule.id,
                reason: reason.to_owned(),
            }),
        )
        .build(),
        vec![StateMutation::RevokePolicyRule { rule_id: rule.id }],
    )?;
    Ok(())
}

/// Withdraw every trusted rule read from `root`'s project files.
///
/// Called before trust in the root is withdrawn, so that a reload failing
/// afterwards leaves nothing trusted standing. In that order a crash between
/// the two leaves trust in force with its rules withdrawn, and the next load
/// records them again; the other order could leave rules trusted with no trust
/// behind them. Returns the rules withdrawn.
///
/// # Errors
///
/// Returns the store's error if the rules cannot be read or withdrawn.
pub fn withdraw_trusted_project_rules(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    root: &Workspace,
) -> RuntimeResult<Vec<PolicyRuleId>> {
    let scope = PolicyScope::Workspace {
        workspace_id: root.id,
    };
    let mut withdrawn = Vec::new();
    for rule in policy::list_file_rules_in_force(&db.reader()?)? {
        if rule.source == PolicyLayer::Workspace && rule.scope == scope && rule.trusted {
            withdraw(writer, clock, &rule, "trust in its workspace was withdrawn")?;
            withdrawn.push(rule.id);
        }
    }
    Ok(withdrawn)
}

/// The `.toml` files of a source, in name order. A directory that does not
/// exist holds none.
fn policy_files(source: &Source) -> RuntimeResult<Vec<PathBuf>> {
    let fail = |reason: &str| {
        RuntimeError::Configuration(format!(
            "policy directory {}: {reason}",
            shown_path(&source.dir.display().to_string())
        ))
    };
    if let Some((root, relative)) = &source.project {
        return project_policy_files(source, root, relative);
    }
    // A project's `.oath` is the repository's too: a link there would have
    // the files under it read from anywhere on the host.
    if source.regular_only
        && let Some(config_dir) = source.dir.parent()
    {
        match std::fs::symlink_metadata(config_dir) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(fail(
                    "a project's .oath must be a directory, not a link or a file",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(fail(&error.to_string())),
        }
    }
    let metadata = match std::fs::symlink_metadata(&source.dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(fail(&error.to_string())),
    };
    if source.regular_only && !metadata.is_dir() {
        return Err(fail(
            "a project's policy directory must be a directory, not a link",
        ));
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&source.dir).map_err(|e| fail(&e.to_string()))? {
        let entry = entry.map_err(|e| fail(&e.to_string()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let kind = entry.file_type().map_err(|e| fail(&e.to_string()))?;
        if source.regular_only && !kind.is_file() {
            return Err(fail(
                "a project's policy files must be regular files, not links",
            ));
        }
        files.push(path);
    }
    files.sort();
    Ok(files)
}

/// A project's `.toml` policy files, in name order, listed through
/// no-follow directory handles from the project's folder, as its
/// instruction files are read: `.oath` and its `policies` each opened without
/// following a link, so a link or a file standing at either refuses the load.
/// None when either does not exist. Each file is judged as it is read
/// ([`read_policy_file`]): one that is a link, or anything but a regular file,
/// refuses the load too.
fn project_policy_files(
    source: &Source,
    root: &Path,
    relative: &str,
) -> RuntimeResult<Vec<PathBuf>> {
    use oath_execution::isolation::{ProjectDirectory, list_project_dir};
    let fail = |reason: &str| {
        RuntimeError::Configuration(format!(
            "policy directory {}: {reason}",
            shown_path(&source.dir.display().to_string())
        ))
    };
    let config = relative.split('/').next().unwrap_or(relative);
    match list_project_dir(root, config).map_err(|e| fail(&e.to_string()))? {
        ProjectDirectory::Absent => return Ok(Vec::new()),
        ProjectDirectory::NotADirectory => {
            return Err(fail(
                "a project's .oath must be a directory, not a link or a file",
            ));
        }
        ProjectDirectory::Entries(_) => {}
    }
    let names = match list_project_dir(root, relative).map_err(|e| fail(&e.to_string()))? {
        ProjectDirectory::Absent => return Ok(Vec::new()),
        ProjectDirectory::NotADirectory => {
            return Err(fail(
                "a project's policy directory must be a directory, not a link",
            ));
        }
        ProjectDirectory::Entries(names) => names,
    };
    let mut files: Vec<PathBuf> = names
        .into_iter()
        .map(|name| source.dir.join(name))
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    files.sort();
    Ok(files)
}

/// Why one policy file was refused: the file itself, in the one shape every
/// configuration reader refuses, or the store, while an integration a rule
/// names was looked up.
enum Failure {
    File(Box<ConfigError>),
    Runtime(RuntimeError),
}

impl From<RuntimeError> for Failure {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl From<Failure> for RuntimeError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::File(error) => Self::Configuration(error.to_string()),
            Failure::Runtime(error) => error,
        }
    }
}

/// The configuration layer a source's files belong.
const fn config_layer(layer: PolicyLayer) -> ConfigLayer {
    match layer {
        PolicyLayer::System => ConfigLayer::System,
        PolicyLayer::Workspace => ConfigLayer::Project,
        _ => ConfigLayer::Person,
    }
}

/// The text of the policy file at `path` and the provenance its rules
/// record: a project's read through no-follow handles from its folder,
/// bounded, and never through a link; any other by its name, as a person's own
/// directories are read.
fn read_policy_file(path: &Path, source: &Source) -> Result<(String, String), Failure> {
    let layer = Some(config_layer(source.layer));
    let fail = |kind: ConfigErrorKind, reason: &str| {
        Failure::File(Box::new(ConfigError::of_file(path, layer, kind, reason)))
    };
    let unreadable = |reason: &str| fail(ConfigErrorKind::Syntax, reason);
    if let Some((root, relative)) = &source.project {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| unreadable("the path is not UTF-8"))?;
        let text = match oath_execution::isolation::read_project_file(
            root,
            &format!("{relative}/{name}"),
            MAX_POLICY_FILE_BYTES,
        )
        .map_err(|e| unreadable(&e.to_string()))?
        {
            oath_execution::isolation::Bounded::File {
                content: Some(bytes),
                ..
            } => String::from_utf8(bytes).map_err(|_| unreadable("the file is not UTF-8"))?,
            oath_execution::isolation::Bounded::File { content: None, .. } => {
                return Err(fail(
                    ConfigErrorKind::TooLarge,
                    "larger than a policy file may be",
                ));
            }
            oath_execution::isolation::Bounded::Other => {
                return Err(unreadable(
                    "a project's policy files must be regular files, not links",
                ));
            }
            oath_execution::isolation::Bounded::Absent => {
                return Err(unreadable("it is no longer there"));
            }
        };
        // The folder's own canonical path and names walked without a link,
        // so the path is already the file's canonical one.
        let provenance = path
            .to_str()
            .ok_or_else(|| unreadable("the path is not UTF-8"))?
            .to_owned();
        return Ok((text, provenance));
    }
    let size = std::fs::metadata(path)
        .map_err(|e| unreadable(&e.to_string()))?
        .len();
    if size > MAX_POLICY_FILE_BYTES {
        return Err(fail(
            ConfigErrorKind::TooLarge,
            "larger than a policy file may be",
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| unreadable(&e.to_string()))?;
    let provenance = std::fs::canonicalize(path)
        .map_err(|e| unreadable(&e.to_string()))?
        .to_str()
        .ok_or_else(|| unreadable("the path is not UTF-8"))?
        .to_owned();
    Ok((text, provenance))
}

/// A policy file's text, parsed and its version checked, with what refuses
/// it placed in the file.
struct Parsed<'t> {
    path: &'t Path,
    layer: ConfigLayer,
    text: &'t str,
}

impl Parsed<'_> {
    fn refuse(&self, fault: ConfigFault) -> Failure {
        Failure::File(Box::new(self.error(fault)))
    }

    fn error(&self, fault: ConfigFault) -> ConfigError {
        ConfigError::in_file(self.path, Some(self.layer), self.text, fault)
    }

    /// The text as a table, its `schema_version` this build's.
    fn table(&self) -> Result<toml::Table, Failure> {
        // The parser's own message, never its rendering: the rendering
        // quotes the line, and a project's file is a repository's text.
        let table: toml::Table = toml::from_str(self.text)
            .map_err(|e| self.refuse(ConfigFault::from_toml(self.text, &e)))?;
        let version = KeyPath::of(&["schema_version"]);
        match table.get("schema_version") {
            Some(toml::Value::Integer(SCHEMA_VERSION)) => Ok(table),
            Some(_) => Err(self.refuse(ConfigFault::new(
                ConfigErrorKind::Version,
                version,
                "an unknown schema_version",
            ))),
            None => Err(self.refuse(ConfigFault::new(
                ConfigErrorKind::Version,
                KeyPath::top(),
                "no schema_version",
            ))),
        }
    }
}

/// The paths one file's `table` classifies, each added to its list: those
/// it protects, the secret paths it adds and those it exempts.
fn classified_globs(
    table: &toml::Table,
    source: &Source,
    file: &Parsed<'_>,
    protected: &mut Vec<String>,
    (secret, exempt): (&mut Vec<String>, &mut Vec<String>),
) -> Result<(), Failure> {
    // The paths it classifies as protected: each a glob relative to the root,
    // as `inspect.search`'s are. A malformed one refuses the file, since one
    // dropped would leave a path writable that the file meant to protect. And
    // the secret paths it adds, honoured from any layer, a project's before
    // trust, since one only restricts; and those it exempts from the built-in
    // list, a system's or the person's alone, since an exemption widens. Each
    // in `protected_paths`' syntax and bounds; a malformed one refuses the
    // file, as a protected path's does.
    for (key, into) in [
        ("protected_paths", protected),
        ("secret_paths", secret),
        ("secret_paths_exempt", exempt),
    ] {
        let Some(globs) = table.get(key) else {
            continue;
        };
        let at = KeyPath::of(&[key]);
        if key == "secret_paths_exempt" && source.layer == PolicyLayer::Workspace {
            return Err(file.refuse(ConfigFault::invalid(
                at,
                "`secret_paths_exempt` is a system's or the person's to set: a project's file \
                 may add secret paths, never take one away",
            )));
        }
        let globs = globs.as_array().ok_or_else(|| {
            file.refuse(ConfigFault::wrong_type(
                at.clone(),
                format!("`{key}` must be an array of strings"),
            ))
        })?;
        if globs.len() > oath_execution::protected::MAX_CLASSIFIED_GLOBS {
            return Err(file.refuse(ConfigFault::invalid(
                at,
                format!(
                    "`{key}` names more than {} paths",
                    oath_execution::protected::MAX_CLASSIFIED_GLOBS
                ),
            )));
        }
        for (index, glob) in globs.iter().enumerate() {
            let here = at.clone().index(index);
            let glob = glob.as_str().ok_or_else(|| {
                file.refuse(ConfigFault::wrong_type(here.clone(), "must be a string"))
            })?;
            oath_execution::protected::check_glob(glob)
                .map_err(|why| file.refuse(ConfigFault::invalid(here, why)))?;
            into.push(glob.to_owned());
        }
    }
    Ok(())
}

/// What `directories`' files classify for `root`, read as [`load`] reads
/// them and recorded nowhere: the paths they protect, and the secret paths
/// they add and exempt, over the built-in list. For a host's recovery, which
/// scans a restore's folder before the runtime opens any root, so a path a
/// person's policy makes secret is never stored there. Only what classifies is
/// read: a file whose rules [`load`] would refuse still adds its secret paths,
/// since a secret path only restricts.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a file that cannot be read or
/// parsed, or whose classified paths are wrong, and the store's error.
pub(crate) fn classified_paths(
    db: &Database,
    clock: &dyn Clock,
    root: &Workspace,
    directories: &PolicyDirectories,
) -> RuntimeResult<oath_execution::protected::ClassifiedPaths> {
    let classified = oath_execution::protected::ClassifiedPaths::none();
    if directories == &PolicyDirectories::none() {
        return Ok(classified);
    }
    let (mut protected, mut secret, mut exempt) = (Vec::new(), Vec::new(), Vec::new());
    for source in &sources(db, clock, root, directories)? {
        for path in policy_files(source)? {
            let (text, _) = read_policy_file(&path, source)?;
            let file = Parsed {
                path: &path,
                layer: config_layer(source.layer),
                text: &text,
            };
            let table = file.table()?;
            classified_globs(
                &table,
                source,
                &file,
                &mut protected,
                (&mut secret, &mut exempt),
            )?;
        }
    }
    classified.replace(protected);
    classified.replace_secrets(secret, exempt);
    Ok(classified)
}

/// The secret paths the system's and the person's policy files name, and
/// those they exempt from the built-in list, as one set of rules over the
/// built-in ones: what an evaluation walks the person's toolchain folders
/// by, since a lab's roots read no policy file, and a session's toolchain
/// folders are walked by these and more. A project's files are never read here.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a file that cannot be read or
/// parsed, or whose classified paths are wrong: nothing is set aside, since a
/// secret path dropped would be shown.
pub fn persons_secret_rules(
    directories: &PolicyDirectories,
) -> RuntimeResult<oath_execution::secret_paths::SecretRules> {
    let (mut protected, mut secret, mut exempt) = (Vec::new(), Vec::new(), Vec::new());
    for (dir, layer) in [
        (&directories.system, PolicyLayer::System),
        (&directories.user, PolicyLayer::User),
    ] {
        let Some(dir) = dir else {
            continue;
        };
        let source = Source {
            dir: dir.clone(),
            layer,
            scope: PolicyScope::Global,
            trusted: true,
            regular_only: false,
            project: None,
        };
        for path in policy_files(&source)? {
            let (text, _) = read_policy_file(&path, &source)?;
            let file = Parsed {
                path: &path,
                layer: config_layer(source.layer),
                text: &text,
            };
            let table = file.table()?;
            classified_globs(
                &table,
                &source,
                &file,
                &mut protected,
                (&mut secret, &mut exempt),
            )?;
        }
    }
    Ok(oath_execution::secret_paths::SecretRules::of(
        secret, exempt,
    ))
}

/// The keys a policy file's top holds.
pub const FILE_KEYS: &[&str] = &[
    "schema_version",
    "rule",
    "protected_paths",
    "secret_paths",
    "secret_paths_exempt",
];

/// The keys a policy file's `[[rule]]` holds.
pub const RULE_KEYS: &[&str] = &[
    "effect",
    "capability",
    "setting",
    "priority",
    "constraints",
    "integration",
    "tool",
    "search",
];

/// The keys a rule's `constraints` holds, every one known, since one
/// ignored would widen what the allow mints.
pub const CONSTRAINT_KEYS: &[&str] = &[
    "max_bytes",
    "max_operations",
    "read_only",
    "rate_limit_per_minute",
];

/// How a rule read from a file is recorded: the identity it takes, and
/// when.
struct Minting<'a> {
    next_id: &'a dyn Fn() -> PolicyRuleId,
    now: oath_core::Timestamp,
}

/// The rules in one file, which says `text`, its rules recorded as from
/// `provenance`; and the paths it classifies as protected, added to `protected`.
#[allow(clippy::too_many_arguments)]
fn parse_file(
    path: &Path,
    (text, provenance): (String, String),
    source: &Source,
    minting: &Minting<'_>,
    integration: &dyn Fn(
        &str,
        IntegrationProtocol,
    ) -> RuntimeResult<Option<oath_core::ids::ExtensionId>>,
    warnings: &mut Vec<ConfigError>,
    protected: &mut Vec<String>,
    (secret, exempt): (&mut Vec<String>, &mut Vec<String>),
) -> Result<Vec<PolicyRule>, Failure> {
    let file = Parsed {
        path,
        layer: config_layer(source.layer),
        text: &text,
    };
    let table = file.table()?;
    for fault in unknown_keys(&table, &KeyPath::top(), FILE_KEYS) {
        warnings.push(file.error(ignored(fault)));
    }
    classified_globs(&table, source, &file, protected, (secret, exempt))?;
    let Some(rules) = table.get("rule") else {
        return Ok(Vec::new());
    };
    let rules = rules.as_array().ok_or_else(|| {
        file.refuse(ConfigFault::wrong_type(
            KeyPath::of(&["rule"]),
            "`rule` must be an array of tables, [[rule]]",
        ))
    })?;

    let mut out = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let at = KeyPath::of(&["rule"]).index(index);
        let fail = |key: Option<&str>, reason: &str| {
            let here = key.map_or_else(|| at.clone(), |key| at.clone().key(key));
            file.refuse(ConfigFault::invalid(here, reason))
        };
        let wrong = |key: &str, reason: &str| {
            file.refuse(ConfigFault::wrong_type(at.clone().key(key), reason))
        };
        let rule = rule
            .as_table()
            .ok_or_else(|| file.refuse(ConfigFault::wrong_type(at.clone(), "not a table")))?;
        for fault in unknown_keys(rule, &at, RULE_KEYS) {
            warnings.push(file.error(ignored(fault)));
        }
        let effect = match rule.get("effect").map(|v| v.as_str()) {
            Some(Some("allow")) => PolicyEffect::Allow,
            Some(Some("deny")) => PolicyEffect::Deny,
            Some(Some("require_approval")) => PolicyEffect::RequireApproval,
            Some(Some(_)) => {
                return Err(fail(
                    Some("effect"),
                    "effect is allow, deny or require_approval",
                ));
            }
            Some(None) => {
                return Err(wrong("effect", "effect is allow, deny or require_approval"));
            }
            None => return Err(fail(None, "no effect")),
        };
        let matcher = match (rule.get("capability"), rule.get("setting")) {
            (Some(capability), None) => {
                let name = capability
                    .as_str()
                    .ok_or_else(|| wrong("capability", "capability must be a string"))?;
                let capability: Capability = name
                    .parse()
                    .map_err(|_| fail(Some("capability"), "the capability does not exist"))?;
                let resource = match integration_scope(rule, &capability, integration, &file, &at)?
                {
                    Scoped::Any => ResourceMatch::Any,
                    Scoped::To(resource_scope) => ResourceMatch::Scope { resource_scope },
                    Scoped::Unknown => {
                        warnings.push(file.error(ConfigFault::invalid(
                            at.clone().key("integration"),
                            "no integration of that name is recorded; the rule is not loaded",
                        )));
                        continue;
                    }
                };
                PolicyMatcher::Capability {
                    capability,
                    resource,
                }
            }
            (None, Some(_))
                if ["integration", "tool", "search"]
                    .iter()
                    .any(|key| rule.contains_key(*key)) =>
            {
                return Err(fail(Some("setting"), "a setting has no integration"));
            }
            (None, Some(setting)) => {
                let name = setting
                    .as_str()
                    .ok_or_else(|| wrong("setting", "setting must be a string"))?;
                PolicyMatcher::Setting {
                    setting: PolicySetting::from_name(name).ok_or_else(|| {
                        fail(Some("setting"), "the policy setting does not exist")
                    })?,
                }
            }
            (Some(_), Some(_)) => {
                return Err(file.refuse(ConfigFault::new(
                    ConfigErrorKind::Conflict,
                    at.clone().key("setting"),
                    "a rule names a capability or a setting, not both",
                )));
            }
            (None, None) => return Err(fail(None, "a rule names a capability or a setting")),
        };
        let priority = match rule.get("priority") {
            None => 0,
            Some(value) if !value.is_integer() => {
                return Err(wrong("priority", "priority must be a small integer"));
            }
            Some(value) => value
                .as_integer()
                .and_then(|p| i32::try_from(p).ok())
                .ok_or_else(|| fail(Some("priority"), "priority must be a small integer"))?,
        };
        let constraints = match rule.get("constraints") {
            None => GrantConstraints::default(),
            Some(_) if effect != PolicyEffect::Allow => {
                return Err(fail(
                    Some("constraints"),
                    "only an allow mints, so only an allow has constraints",
                ));
            }
            Some(value) => {
                let table = value
                    .as_table()
                    .ok_or_else(|| wrong("constraints", "constraints must be a table"))?;
                constraints(table, &file, &at.clone().key("constraints"))?
            }
        };
        out.push(PolicyRule {
            id: (minting.next_id)(),
            scope: source.scope,
            effect,
            matcher,
            constraints,
            source: source.layer,
            priority,
            trusted: source.trusted,
            approved_by: None,
            provenance: Some(provenance.clone()),
            created_at: minting.now,
            revoked_at: None,
        });
    }
    Ok(out)
}

/// An unknown key's fault, saying it is ignored.
fn ignored(mut fault: ConfigFault) -> ConfigFault {
    fault.message.push_str(", ignored");
    fault
}

/// A rule's constraints. Every key must be known: a constraint only narrows,
/// so one ignored would widen what the allow mints.
fn constraints(
    table: &toml::Table,
    file: &Parsed<'_>,
    at: &KeyPath,
) -> Result<GrantConstraints, Failure> {
    if let Some(mut fault) = unknown_keys(table, at, CONSTRAINT_KEYS).into_iter().next() {
        fault.message = format!(
            "{}; a constraint not understood would widen the allow",
            fault.message.replace("unknown key", "unknown constraint")
        );
        return Err(file.refuse(fault));
    }
    let count = |key: &str| -> Result<Option<u64>, Failure> {
        table
            .get(key)
            .map(|value| {
                let here = at.clone().key(key);
                let why = format!("{key} must be a non-negative integer");
                match value.as_integer() {
                    None => Err(file.refuse(ConfigFault::wrong_type(here, why))),
                    Some(v) => {
                        u64::try_from(v).map_err(|_| file.refuse(ConfigFault::invalid(here, why)))
                    }
                }
            })
            .transpose()
    };
    Ok(GrantConstraints {
        max_bytes: count("max_bytes")?,
        max_operations: count("max_operations")?,
        read_only: match table.get("read_only") {
            None => false,
            Some(value) => value.as_bool().ok_or_else(|| {
                file.refuse(ConfigFault::wrong_type(
                    at.clone().key("read_only"),
                    "read_only must be true or false",
                ))
            })?,
        },
        rate_limit_per_minute: count("rate_limit_per_minute")?
            .map(|v| {
                u32::try_from(v).map_err(|_| {
                    file.refuse(ConfigFault::invalid(
                        at.clone().key("rate_limit_per_minute"),
                        "rate_limit_per_minute is too large",
                    ))
                })
            })
            .transpose()?,
    })
}

/// The longest path an error or warning names.
///
/// **Provisional.** Long enough to recognise a file name, short enough that
/// a repository cannot fill a terminal with one.
const MAX_SHOWN_CHARS: usize = 80;

/// `path` as an error or a warning may show it: escaped, so that a control
/// character, a line break or a character no person can see from a
/// repository's file cannot reach a terminal, forge a log line or hide
/// ([`oath_core::text::reveal`]), and shortened from its middle, its file's
/// name kept whole (`/home/…/policies/bad.toml`), since the name is the part a
/// person acts on.
fn shown_path(path: &str) -> String {
    oath_core::text::shorten_path(&oath_core::text::reveal(path), MAX_SHOWN_CHARS)
}

/// What a rule's `integration` and `tool` keys scope it to.
enum Scoped {
    /// Neither key: every resource the capability applies to.
    Any,
    /// The integration, or one of its tools.
    To(oath_core::capability::ResourceScope),
    /// An integration no record has: the rule is not loaded, and the host is
    /// told why.
    Unknown,
}

/// A rule's integration scope: `integration` names an integration by its
/// configured name, and `tool`, which needs it, one of its tools by the
/// server's name. Only an MCP capability is scoped to an integration; the
/// catalog and skill capabilities are scoped to a workspace, as every root
/// grant is.
fn integration_scope(
    rule: &toml::Table,
    capability: &Capability,
    resolve: &dyn Fn(
        &str,
        IntegrationProtocol,
    ) -> RuntimeResult<Option<oath_core::ids::ExtensionId>>,
    file: &Parsed<'_>,
    at: &KeyPath,
) -> Result<Scoped, Failure> {
    let fail =
        |key: &str, reason: &str| file.refuse(ConfigFault::invalid(at.clone().key(key), reason));
    if let Some(by) = rule.get("search") {
        let by = by
            .as_str()
            .filter(|by| {
                crate::settings::SearchService::named(by).is_some()
                    || by
                        .strip_prefix("deployment:")
                        .is_some_and(oath_core::inference::valid_catalog_name)
            })
            .ok_or_else(|| {
                fail(
                    "search",
                    "`search` is who answers: tavily, exa, searxng or deployment:<its name>",
                )
            })?;
        if capability.to_string() != crate::searching::CAPABILITY {
            return Err(fail("search", "only web.search names who answers a search"));
        }
        return Ok(Scoped::To(oath_core::capability::ResourceScope::Search {
            by: by.to_owned(),
        }));
    }
    let name = match rule.get("integration") {
        None if rule.contains_key("tool") => {
            return Err(fail("tool", "a `tool` needs its `integration`"));
        }
        None => return Ok(Scoped::Any),
        Some(value) => value.as_str().ok_or_else(|| {
            file.refuse(ConfigFault::wrong_type(
                at.clone().key("integration"),
                "`integration` must be a string",
            ))
        })?,
    };
    let protocol = match capability.to_string().as_str() {
        "integration.mcp.read" | "integration.mcp.write" => IntegrationProtocol::Mcp,
        // A remote agent, delegated to as a whole: it has no tools.
        "integration.a2a.delegate" if rule.contains_key("tool") => {
            return Err(fail(
                "tool",
                "a remote agent has no tools for a rule to name",
            ));
        }
        "integration.a2a.delegate" => IntegrationProtocol::A2a,
        // An agent program, given its task as a whole: it has none either.
        "integration.program.delegate" | "integration.program.search"
            if rule.contains_key("tool") =>
        {
            return Err(fail(
                "tool",
                "an agent program has no tools for a rule to name",
            ));
        }
        "integration.program.delegate" | "integration.program.search" => {
            IntegrationProtocol::Program
        }
        _ => {
            return Err(fail(
                "integration",
                "only integration.mcp.read, integration.mcp.write, integration.a2a.delegate, \
                 integration.program.delegate and integration.program.search name an integration",
            ));
        }
    };
    let tool = match rule.get("tool") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|t| !t.is_empty())
                .ok_or_else(|| fail("tool", "`tool` must be a tool's name"))?
                .to_owned(),
        ),
    };
    Ok(match resolve(name, protocol)? {
        Some(integration_id) => Scoped::To(oath_core::capability::ResourceScope::Integration {
            integration_id,
            item: tool.map(oath_core::capability::IntegrationItem::Tool),
        }),
        None => Scoped::Unknown,
    })
}

/// What the policy files `directories` names say of themselves, read as
/// [`load`] reads them for the folder at `folder` and recorded nowhere:
/// each file's refusal, or the warnings it gives. For `oath config
/// validate`, which starts no host and opens no store, so a rule's integration
/// is taken to be recorded, and a project's files are read as untrusted, which
/// judges the same text.
#[must_use]
pub fn check(directories: &PolicyDirectories, folder: Option<&Path>) -> Vec<Checked> {
    let mut sources = Vec::new();
    for (dir, layer) in [
        (&directories.system, PolicyLayer::System),
        (&directories.user, PolicyLayer::User),
    ] {
        if let Some(dir) = dir {
            sources.push(Source {
                dir: dir.clone(),
                layer,
                scope: PolicyScope::Global,
                trusted: true,
                regular_only: false,
                project: None,
            });
        }
    }
    if directories.project
        && let Some(folder) = folder
    {
        sources.push(Source {
            dir: PolicyDirectories::project_dir(folder),
            layer: PolicyLayer::Workspace,
            scope: PolicyScope::Global,
            trusted: false,
            regular_only: true,
            project: Some((folder.to_owned(), PROJECT_POLICIES)),
        });
    }
    let mut out = Vec::new();
    let minting = Minting {
        next_id: &PolicyRuleId::generate,
        now: oath_core::Timestamp::UNIX_EPOCH,
    };
    let recorded =
        |_: &str, _: IntegrationProtocol| Ok(Some(oath_core::ids::ExtensionId::generate()));
    for source in &sources {
        let files = match policy_files(source) {
            Ok(files) => files,
            Err(error) => {
                out.push(Checked {
                    path: source.dir.clone(),
                    layer: config_layer(source.layer),
                    refusal: Some(ConfigError::of_file(
                        &source.dir,
                        Some(config_layer(source.layer)),
                        ConfigErrorKind::Syntax,
                        error.to_string(),
                    )),
                    warnings: Vec::new(),
                });
                continue;
            }
        };
        for path in files {
            let mut warnings = Vec::new();
            let (mut protected, mut secret, mut exempt) = (Vec::new(), Vec::new(), Vec::new());
            let parsed = read_policy_file(&path, source).and_then(|read| {
                parse_file(
                    &path,
                    read,
                    source,
                    &minting,
                    &recorded,
                    &mut warnings,
                    &mut protected,
                    (&mut secret, &mut exempt),
                )
            });
            let refusal = match parsed {
                Ok(_) => None,
                Err(Failure::File(error)) => Some(*error),
                Err(Failure::Runtime(error)) => Some(ConfigError::of_file(
                    &path,
                    Some(config_layer(source.layer)),
                    ConfigErrorKind::Syntax,
                    error.to_string(),
                )),
            };
            out.push(Checked {
                path,
                layer: config_layer(source.layer),
                refusal,
                warnings,
            });
        }
    }
    out
}

/// Whether `text` reads as a policy file of the person's at `path`, or why not. A key it does not know
/// refuses it here, where nobody has written it yet.
///
/// # Errors
///
/// Why it does not, in words.
pub fn read_text(path: &Path, text: &str) -> Result<(), String> {
    rules_of(path, text).map(|_| ())
}

/// The rules of `text`, read as [`read_text`] reads it.
///
/// # Errors
///
/// As [`read_text`].
pub fn rules_of(path: &Path, text: &str) -> Result<Vec<PolicyRule>, String> {
    let source = Source {
        dir: path.parent().unwrap_or(path).to_owned(),
        layer: PolicyLayer::User,
        scope: PolicyScope::Global,
        trusted: true,
        regular_only: false,
        project: None,
    };
    let minting = Minting {
        next_id: &PolicyRuleId::generate,
        now: oath_core::Timestamp::UNIX_EPOCH,
    };
    let recorded =
        |_: &str, _: IntegrationProtocol| Ok(Some(oath_core::ids::ExtensionId::generate()));
    let mut warnings = Vec::new();
    let read = parse_file(
        path,
        (text.to_owned(), path.display().to_string()),
        &source,
        &minting,
        &recorded,
        &mut warnings,
        &mut Vec::new(),
        (&mut Vec::new(), &mut Vec::new()),
    );
    match (read, warnings.into_iter().next()) {
        (Ok(rules), None) => Ok(rules),
        (Ok(_), Some(why)) => Err(why.to_string()),
        (Err(Failure::File(error)), _) => Err(error.to_string()),
        (Err(Failure::Runtime(error)), _) => Err(error.to_string()),
    }
}

/// One policy file [`check`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The file, or a directory that could not be listed.
    pub path: PathBuf,
    /// Whose.
    pub layer: ConfigLayer,
    /// Its refusal, which refuses a host's start.
    pub refusal: Option<ConfigError>,
    /// What it warned of.
    pub warnings: Vec<ConfigError>,
}
