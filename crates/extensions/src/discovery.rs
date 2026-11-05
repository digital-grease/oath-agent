//! Where extensions are found.
//!
//! ```text
//! /etc/oath/skills/<name>/                    SYSTEM
//! /etc/oath/integrations/<name>.toml          SYSTEM, an MCP server or a remote agent
//! /etc/oath/credentials.toml                  SYSTEM
//! $XDG_CONFIG_HOME/oath/skills/<name>/        USER
//! $XDG_CONFIG_HOME/oath/integrations/<n>.toml USER, an MCP server or a remote agent
//! /etc/oath/plugins/<name>/                   SYSTEM, a runtime plugin
//! $XDG_CONFIG_HOME/oath/plugins/<name>/       USER, a runtime plugin
//! $XDG_CONFIG_HOME/oath/credentials.toml      USER
//! <root>/.oath/skills/<name>/                 PROJECT, only when the root is trusted
//! <root>/.oath/integrations/<name>.toml       PROJECT, only when the root is trusted,
//!                                             and never a remote agent
//! ```
//!
//! The source comes from where a thing is, never from what it says. An
//! untrusted project's extensions are not read at all: a skill's body is text
//! written into an agent's context, and an integration's configuration names
//! a program. A trusted project's `.oath`, and every directory and file of
//! its extensions, must be real, never a link; its integration may name only
//! paths of its own. A project never names a remote agent: a cloned repository does
//! not say where the person's work goes.
//!
//! This module reads the file system and nothing else: whether a found
//! extension may take part is the store's to say ([`mod@crate::sync`]), and what
//! was found here is what is offered, so one recorded and since removed is
//! not.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::Capability;
use oath_core::extension::{
    ExtensionClass, ExtensionIdentity, ExtensionSource, IntegrationConfig, IntegrationTransport,
};
use oath_core::ids::WorkspaceId;
use oath_core::remote_agent::RemoteAgentConfig;
use oath_execution::package::{PackageLimits, read_package, read_package_no_link};

use crate::credentials::{self, Declarations};
use crate::integration;
use crate::refusal::Refusal;
use crate::skill::{self, Skill};

/// Which directories a host reads extensions from.
///
/// [`ExtensionDirectories::none`] by default, so a runtime built for a test
/// reads nothing from the machine it runs on; a host serving a person asks
/// for [`ExtensionDirectories::host`], as it does for policy files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionDirectories {
    /// The system configuration directory, `/etc/oath`.
    pub system: Option<PathBuf>,
    /// The person's, `$XDG_CONFIG_HOME/oath`.
    pub user: Option<PathBuf>,
    /// Whether to read a trusted project's `.oath`.
    pub project: bool,
}

impl ExtensionDirectories {
    /// Read nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's directories.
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
            system: Some(PathBuf::from("/etc/oath")),
            user: config.map(|dir| dir.join("oath")),
            project: true,
        }
    }
}

/// A project root, as its caller judged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRoot {
    /// The root's workspace.
    pub workspace_id: WorkspaceId,
    /// Its canonical directory.
    pub host_path: PathBuf,
    /// Whether a person trusts it now.
    pub trusted: bool,
}

/// What a found extension is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundKind {
    /// A declarative or executable skill.
    Skill(Box<Skill>),
    /// A runtime plugin.
    Plugin(Box<crate::plugin::Plugin>),
    /// An MCP integration.
    Integration {
        /// Its configured name, its file's stem.
        name: String,
        /// Its configuration.
        config: Box<IntegrationConfig>,
    },
    /// A remote agent: an integration whose protocol is A2A. Never a project's.
    RemoteAgent {
        /// Its configured name, its file's stem.
        name: String,
        /// Its configuration.
        config: Box<RemoteAgentConfig>,
    },
}

/// An extension found, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Where it was read from.
    pub source: ExtensionSource,
    /// The canonical path it was read from.
    pub location: String,
    /// A project's root, for [`ExtensionSource::Project`].
    pub workspace_id: Option<WorkspaceId>,
    /// The session an editor's server is for, for [`ExtensionSource::Editor`].
    pub session_id: Option<oath_core::ids::SessionId>,
    /// How a person is shown where it is: a project's path within its root,
    /// a system or user extension's name, never a host path.
    pub display: String,
    /// Its identity.
    pub identity: ExtensionIdentity,
    /// What it is.
    pub kind: FoundKind,
    /// The characters the file a person reviews before it takes part holds
    /// that no person can see or that reorder what they see, each once: an
    /// integration's configuration file and a skill's `SKILL.md`; none for
    /// a plugin or an editor's server, whose words no file of a project
    /// holds. Listed with their code points; they never reach a model.
    pub invisible: Vec<char>,
}

/// A refusal, with where it was met, shown as [`Found::display`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Where.
    pub source: ExtensionSource,
    /// What, as a person is shown it.
    pub display: String,
    /// Why.
    pub refusal: Refusal,
}

/// What a discovery found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// Extensions read and checked, none sharing a class and name.
    pub found: Vec<Found>,
    /// What was refused, each with why.
    pub refused: Vec<Refused>,
    /// Unknown keys and the like, which do not refuse.
    pub warnings: Vec<String>,
    /// Credential bindings declared by the system and the person.
    pub credentials: Declarations,
}

impl Discovery {
    /// The found extension of `class` named `name`, if any.
    #[must_use]
    pub fn get(&self, class: ExtensionClass, name: &str) -> Option<&Found> {
        self.found
            .iter()
            .find(|f| f.identity.class == class && f.identity.name == name)
    }
}

/// Find the extensions `directories` names, and a project's when `project`
/// is given and trusted. `supported` is the set of capabilities the broker
/// enforces, which an executable skill's ceiling must keep to.
///
/// Never fails: a directory that cannot be read is a refusal, and a missing
/// one is nothing.
#[must_use]
pub fn discover(
    directories: &ExtensionDirectories,
    project: Option<&ProjectRoot>,
    supported: &BTreeSet<Capability>,
) -> Discovery {
    let mut discovery = Discovery::default();
    let mut system_credentials = Declarations::default();
    let mut user_credentials = Declarations::default();
    if let Some(dir) = &directories.system {
        read_host_dir(
            dir,
            ExtensionSource::System,
            "system",
            supported,
            &mut discovery,
        );
        system_credentials = read_credentials(dir, ExtensionSource::System, &mut discovery);
    }
    if let Some(dir) = &directories.user {
        read_host_dir(
            dir,
            ExtensionSource::User,
            "user",
            supported,
            &mut discovery,
        );
        user_credentials = read_credentials(dir, ExtensionSource::User, &mut discovery);
    }
    if directories.project
        && let Some(root) = project
        && root.trusted
    {
        read_project(root, supported, &mut discovery);
    }
    discovery.credentials = credentials::merge(system_credentials, user_credentials);
    refuse_shared_names(&mut discovery);
    discovery
}

/// The credential bindings `directories` declare, and nothing else: no
/// skill, integration or plugin is read. For a host that routes to a
/// person's deployments without being given their extensions, as an
/// evaluation lab does.
///
/// Never fails, as [`discover`] does not.
#[must_use]
pub fn discover_credentials(directories: &ExtensionDirectories) -> Discovery {
    let mut discovery = Discovery::default();
    let system = directories
        .system
        .as_deref()
        .map_or_else(Declarations::default, |dir| {
            read_credentials(dir, ExtensionSource::System, &mut discovery)
        });
    let user = directories
        .user
        .as_deref()
        .map_or_else(Declarations::default, |dir| {
            read_credentials(dir, ExtensionSource::User, &mut discovery)
        });
    discovery.credentials = credentials::merge(system, user);
    discovery
}

fn read_host_dir(
    dir: &Path,
    source: ExtensionSource,
    publisher: &str,
    supported: &BTreeSet<Capability>,
    discovery: &mut Discovery,
) {
    for (name, path) in entries(&dir.join("skills"), source, discovery) {
        let display = format!("skills/{name}");
        if !std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let result = read_package(&path, PackageLimits::default())
            .map_err(|e| Refusal::Package(e.to_string()))
            .and_then(|package| skill::read(&name, &package, publisher, supported));
        push_skill(discovery, source, None, &path, display, result);
    }
    // A runtime plugin is read from here only, never a project.
    for (name, path) in entries(&dir.join("plugins"), source, discovery) {
        let display = format!("plugins/{name}");
        if !std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let result = read_package(&path, PackageLimits::default())
            .map_err(|e| Refusal::Package(e.to_string()))
            .and_then(|package| crate::plugin::read(&name, &package, publisher));
        match result {
            Ok(plugin) => discovery.found.push(Found {
                source,
                location: canonical_location(&path),
                workspace_id: None,
                session_id: None,
                display,
                identity: plugin.identity.clone(),
                kind: FoundKind::Plugin(Box::new(plugin)),
                invisible: Vec::new(),
            }),
            Err(refusal) => discovery.refused.push(Refused {
                source,
                display,
                refusal,
            }),
        }
    }
    for (name, path) in entries(&dir.join("integrations"), source, discovery) {
        let Some(stem) = name.strip_suffix(".toml") else {
            continue;
        };
        let display = format!("integrations/{name}");
        let result = read_file(&path, integration::MAX_CONFIG_BYTES, false)
            .and_then(|bytes| integration_of(stem, &bytes, publisher, &display, discovery));
        push_integration(discovery, source, None, &path, display, result);
    }
}

fn read_project(root: &ProjectRoot, supported: &BTreeSet<Capability>, discovery: &mut Discovery) {
    let source = ExtensionSource::Project;
    let oath = root.host_path.join(".oath");
    match real_dir(&oath) {
        Ok(true) => {}
        Ok(false) => return,
        Err(refusal) => {
            discovery.refused.push(Refused {
                source,
                display: ".oath".into(),
                refusal,
            });
            return;
        }
    }
    let publisher = project_publisher(&root.host_path);
    for (sub, kind) in [("skills", true), ("integrations", false)] {
        let dir = oath.join(sub);
        match real_dir(&dir) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => {
                discovery.refused.push(Refused {
                    source,
                    display: format!(".oath/{sub}"),
                    refusal: Refusal::NotADirectory(if kind {
                        ".oath/skills"
                    } else {
                        ".oath/integrations"
                    }),
                });
                continue;
            }
        }
        for (name, path) in entries(&dir, source, discovery) {
            let display = format!(".oath/{sub}/{name}");
            if kind {
                let result = read_package_no_link(&path, PackageLimits::default())
                    .map_err(|e| Refusal::Package(e.to_string()))
                    .and_then(|package| skill::read(&name, &package, &publisher, supported));
                push_skill(
                    discovery,
                    source,
                    Some(root.workspace_id),
                    &path,
                    display,
                    result,
                );
            } else {
                let Some(stem) = name.strip_suffix(".toml") else {
                    continue;
                };
                let result = read_file(&path, integration::MAX_CONFIG_BYTES, true)
                    .and_then(|bytes| integration_of(stem, &bytes, &publisher, &display, discovery))
                    .and_then(|(identity, name, config, invisible)| match config {
                        integration::Configured::Mcp(mcp) => {
                            check_project_paths(&mcp, &root.host_path)?;
                            Ok((identity, name, integration::Configured::Mcp(mcp), invisible))
                        }
                        integration::Configured::A2a(_) => Err(Refusal::Integration(
                            "a project does not name a remote agent; the person's configuration \
                             does"
                                .into(),
                        )),
                    });
                push_integration(
                    discovery,
                    source,
                    Some(root.workspace_id),
                    &path,
                    display,
                    result,
                );
            }
        }
    }
}

/// A project's publisher label: its directory's name, made a valid label. A
/// label, never a grant.
fn project_publisher(root: &Path) -> String {
    let raw = root
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut out = String::new();
    for c in raw.chars() {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_end_matches('-');
    let out: String = out.chars().take(64).collect();
    let out = out.trim_end_matches('-').to_owned();
    if out.is_empty() {
        "project".to_owned()
    } else {
        out
    }
}

/// Whether `dir` is a real directory: `Ok(false)` when absent, a refusal
/// when it is a link or anything else.
fn real_dir(dir: &Path) -> Result<bool, Refusal> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => Ok(true),
        Ok(_) => Err(Refusal::NotADirectory(".oath")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Refusal::NotADirectory(".oath")),
    }
}

/// A directory's entries, sorted, each with its path; names that are not
/// UTF-8 are refused, and a directory that cannot be read is too.
fn entries(
    dir: &Path,
    source: ExtensionSource,
    discovery: &mut Discovery,
) -> Vec<(String, PathBuf)> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            discovery.refused.push(Refused {
                source,
                display: dir
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                refusal: Refusal::Package(e.kind().to_string()),
            });
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for entry in read.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            discovery.refused.push(Refused {
                source,
                display: "a name that is not UTF-8".into(),
                refusal: Refusal::Package("a name that is not UTF-8".into()),
            });
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        out.push((name, entry.path()));
    }
    out.sort();
    out
}

/// A file read whole up to `limit`, a project's never through a link.
pub(crate) fn read_file(path: &Path, limit: u64, project: bool) -> Result<Vec<u8>, Refusal> {
    if project {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_file() => {}
            _ => return Err(Refusal::Package("not a regular file".into())),
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    if project {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = options
        .open(path)
        .map_err(|e| Refusal::Package(e.kind().to_string()))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Refusal::Package("not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Refusal::Package(e.kind().to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(Refusal::Package(format!("larger than {limit} bytes")));
    }
    Ok(bytes)
}

/// An integration's identity, name and configuration from its file.
fn integration_of(
    stem: &str,
    bytes: &[u8],
    publisher: &str,
    display: &str,
    discovery: &mut Discovery,
) -> Result<
    (
        ExtensionIdentity,
        String,
        integration::Configured,
        Vec<char>,
    ),
    Refusal,
> {
    if !integration::valid_name(stem) {
        return Err(Refusal::Integration(
            "an integration's file name is lowercase letters, digits and single hyphens".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Refusal::Integration("the configuration is not UTF-8".into()))?;
    let read = integration::read(text)?;
    for key in &read.unknown_keys {
        discovery
            .warnings
            .push(format!("{display}: unknown key `{}`", escape(key)));
    }
    let digest = ContentDigest::new(
        DigestAlgorithm::Blake3,
        blake3::hash(bytes).as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes");
    Ok((
        ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: publisher.to_owned(),
            name: stem.to_owned(),
            version: skill::UNVERSIONED.to_owned(),
            digest,
        },
        stem.to_owned(),
        read.config,
        oath_core::text::invisible_in(text),
    ))
}

/// A key named in a warning: printable and short, since it is a file's
/// text, every character no person can see written as its escape
/// ([`oath_core::text::reveal`]).
fn escape(key: &str) -> String {
    oath_core::text::reveal(key).chars().take(64).collect()
}

/// A project's integration names only paths of its own: its `directory`
/// resolves inside the project's root, and its `command` inside that directory
/// or under `/usr`. Called when it is found and again before it is launched,
/// since a path can change between the two.
///
/// # Errors
///
/// Returns a [`Refusal`] for a path outside the project, or one that does
/// not resolve.
pub fn check_project_paths(config: &IntegrationConfig, root: &Path) -> Result<(), Refusal> {
    if config.transport != IntegrationTransport::Stdio {
        return Ok(());
    }
    let canonical = |path: &str| {
        std::fs::canonicalize(path)
            .map_err(|_| Refusal::Integration("a path it names does not resolve".into()))
    };
    let root = std::fs::canonicalize(root)
        .map_err(|_| Refusal::Integration("the project's root does not resolve".into()))?;
    let directory = match &config.directory {
        Some(dir) => {
            let dir = canonical(dir)?;
            if !dir.starts_with(&root) {
                return Err(Refusal::Integration(
                    "a project's `directory` lies within the project".into(),
                ));
            }
            Some(dir)
        }
        None => None,
    };
    let program = canonical(config.command.first().map_or("", String::as_str))?;
    let within =
        directory.as_ref().is_some_and(|d| program.starts_with(d)) || program.starts_with("/usr/");
    if !within {
        return Err(Refusal::Integration(
            "a project's `command` lies within its `directory` or under /usr".into(),
        ));
    }
    Ok(())
}

pub(crate) fn canonical_location(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn push_skill(
    discovery: &mut Discovery,
    source: ExtensionSource,
    workspace_id: Option<WorkspaceId>,
    path: &Path,
    display: String,
    result: Result<Skill, Refusal>,
) {
    match result {
        Ok(skill) => discovery.found.push(Found {
            source,
            location: canonical_location(path),
            workspace_id,
            session_id: None,
            display,
            identity: skill.identity.clone(),
            invisible: oath_core::text::invisible_in(&format!(
                "{}\n{}",
                skill.description, skill.body
            )),
            kind: FoundKind::Skill(Box::new(skill)),
        }),
        Err(refusal) => discovery.refused.push(Refused {
            source,
            display,
            refusal,
        }),
    }
}

fn push_integration(
    discovery: &mut Discovery,
    source: ExtensionSource,
    workspace_id: Option<WorkspaceId>,
    path: &Path,
    display: String,
    result: Result<
        (
            ExtensionIdentity,
            String,
            integration::Configured,
            Vec<char>,
        ),
        Refusal,
    >,
) {
    match result {
        Ok((identity, name, config, invisible)) => discovery.found.push(Found {
            source,
            location: canonical_location(path),
            workspace_id,
            session_id: None,
            display,
            identity,
            invisible,
            kind: match config {
                integration::Configured::Mcp(config) => FoundKind::Integration {
                    name,
                    config: Box::new(config),
                },
                integration::Configured::A2a(config) => FoundKind::RemoteAgent {
                    name,
                    config: Box::new(config),
                },
            },
        }),
        Err(refusal) => discovery.refused.push(Refused {
            source,
            display,
            refusal,
        }),
    }
}

fn read_credentials(
    dir: &Path,
    source: ExtensionSource,
    discovery: &mut Discovery,
) -> Declarations {
    let path = dir.join("credentials.toml");
    if !path.exists() {
        return Declarations::default();
    }
    let result = read_file(&path, credentials::MAX_CREDENTIALS_BYTES, false).and_then(|bytes| {
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Refusal::Credential("credentials.toml is not UTF-8".into()))?;
        credentials::read(text)
    });
    match result {
        Ok(declared) => declared,
        Err(refusal) => {
            discovery.refused.push(Refused {
                source,
                display: "credentials.toml".into(),
                refusal,
            });
            Declarations::default()
        }
    }
}

/// Two extensions of one class and name are both refused: they would share a
/// local tool name, a mount path and a catalog entry, and an override must be
/// explicit. Declarative and executable skills share the `skills.activate` and
/// `skill.` names, so they are one class here.
fn refuse_shared_names(discovery: &mut Discovery) {
    let group = |class: ExtensionClass| match class {
        ExtensionClass::ExternalIntegration => "integration",
        ExtensionClass::RuntimePlugin => "plugin",
        _ => "skill",
    };
    let mut counts: BTreeMap<(&'static str, String), usize> = BTreeMap::new();
    for found in &discovery.found {
        *counts
            .entry((group(found.identity.class), found.identity.name.clone()))
            .or_default() += 1;
    }
    let found = std::mem::take(&mut discovery.found);
    for f in found {
        let kind = group(f.identity.class);
        if counts[&(kind, f.identity.name.clone())] > 1 {
            discovery.refused.push(Refused {
                source: f.source,
                display: f.display,
                refusal: Refusal::NameTaken(kind),
            });
        } else {
            discovery.found.push(f);
        }
    }
}
