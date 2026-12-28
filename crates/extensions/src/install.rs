//! A person's install of an executable skill.
//!
//! `oath extension install <path>` reads the skill at `path` as discovery
//! would, copies the package it read into the host's data directory, makes
//! its environment with `uv`, and records what it installed:
//! `extension.installed` with the cause `INSTALLED`, and the record's
//! `installed_identity`, which is what runs from then on. A skill found
//! later at a new version keeps running the version installed until a
//! person installs the new one.
//!
//! The copy is made from the bytes that were digested, so what runs is
//! what was installed, whatever happens at the source afterwards. A path in
//! one of the directories the host reads keeps that directory's source; any
//! other path is installed as the person's own, `USER`. A skill within a
//! project's `.oath/skills` installs only when the project is trusted, since
//! its source is then `PROJECT`, whose code also needs a person's enable
//! before it takes part; installing never enables.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oath_core::artifact::ContentDigest;
use oath_core::capability::Capability;
use oath_core::event::{DomainEvent, ExtensionInstalled, InstallCause, NewEvent, StreamRef};
use oath_core::extension::{Extension, ExtensionClass, ExtensionSource, ExtensionStatus};
use oath_core::ids::PrincipalId;
use oath_core::time::Clock;
use oath_execution::package::{Package, PackageLimits, read_package, read_package_no_link};
use oath_execution::python::provision::{ManagedPython, ProvisionError};
use oath_execution::python::skill_env::{Environment, SkillEnvironments};
use oath_store::repository::extension as extension_repo;
use oath_store::{Database, EventWriter, StateMutation, StoreError};

use crate::discovery::{ExtensionDirectories, FoundKind, ProjectRoot, canonical_location};
use crate::refusal::Refusal;
use crate::skill;

/// Why a skill was not installed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstallError {
    /// The path is not a directory that can be read.
    #[error("{0} is not a skill directory that can be read")]
    NotADirectory(PathBuf),
    /// The skill is refused, saying why.
    #[error("the skill is refused: {0}")]
    Refused(Refusal),
    /// It is a skill, but declarative: nothing to install.
    #[error("{0} is a declarative skill, which runs nothing and needs no install")]
    Declarative(String),
    /// Another extension already has its name.
    #[error("another skill named {0} is already found; names are not shared across sources")]
    NameTaken(String),
    /// It lies in a project that is not trusted.
    #[error(
        "the skill lies in a project's .oath/skills, and that project is not trusted; trust it \
         first with `oath workspace trust`"
    )]
    UntrustedProject,
    /// What was read changed while it was being installed.
    #[error("the skill changed while it was being installed; install it again")]
    Changed,
    /// The runtime or the environment could not be made.
    #[error(transparent)]
    Provision(#[from] ProvisionError),
    /// The package could not be copied.
    #[error("the package could not be copied to {path}: {source}")]
    Io {
        /// Where.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What an install did.
#[derive(Debug, Clone)]
pub struct Installed {
    /// The record, with what was installed as its `installed_identity`.
    pub extension: Extension,
    /// Its package, as copied.
    pub package_dir: PathBuf,
    /// Its environment: an executable skill's, or a Python plugin's.
    pub environment: Option<Environment>,
    /// Whether this install changed what runs: `false` when the same
    /// version was installed already.
    pub newly: bool,
    /// A runtime plugin's manifest, as read, for a person to review before
    /// enabling it.
    pub plugin: Option<crate::plugin::Plugin>,
    /// An executable skill's declared network and secret references, as
    /// its manifest reads, for a person to read as it is installed; nothing for
    /// a plugin, which has no network.
    pub declared: oath_core::extension::LaunchDeclaration,
}

/// Where the package an installed skill runs from is kept: named by its
/// digest's hex.
#[must_use]
pub fn package_dir(data_dir: &Path, digest: &ContentDigest) -> PathBuf {
    let text = digest.to_string();
    let hex = text.rsplit(':').next().unwrap_or_default();
    data_dir.join("extensions").join("packages").join(hex)
}

/// What install needs of its host.
#[derive(Debug, Clone, Copy)]
pub struct InstallHost<'a> {
    /// The store.
    pub db: &'a Database,
    /// The ledger's writer.
    pub writer: &'a EventWriter,
    /// The clock.
    pub clock: &'a dyn Clock,
    /// The host's data directory, where packages, environments and the
    /// managed runtime are kept.
    pub data_dir: &'a Path,
    /// The directories the host reads extensions from.
    pub directories: &'a ExtensionDirectories,
    /// The project root `path` may lie in.
    pub project: Option<&'a ProjectRoot>,
    /// The capabilities the broker enforces.
    pub supported: &'a BTreeSet<Capability>,
}

/// Install the executable skill at `path`, as `by`.
///
/// Blocking: provisioning the runtime and making the environment may
/// download, once.
///
/// # Errors
///
/// Returns an [`InstallError`] naming what stopped it; nothing half-made is
/// left in place, and nothing is recorded unless it all succeeded.
pub fn install(
    host: InstallHost<'_>,
    path: &Path,
    by: PrincipalId,
) -> Result<Installed, InstallError> {
    let canonical = std::fs::canonicalize(path)
        .ok()
        .filter(|p| p.is_dir())
        .ok_or_else(|| InstallError::NotADirectory(path.to_path_buf()))?;
    let location = canonical_location(&canonical);

    // What the host would find, recorded as the host records it, so the
    // skill's record and its neighbours' are what a host builds.
    let discovery = crate::discover(host.directories, host.project, host.supported);
    crate::sync(host.db, host.writer, host.clock, &discovery, by)?;
    let found = discovery.found.iter().find(|f| f.location == location);
    let (skill, source, workspace_id) = match found {
        Some(found) => match &found.kind {
            FoundKind::Skill(skill) => ((**skill).clone(), found.source, found.workspace_id),
            FoundKind::Plugin(plugin) => {
                return install_plugin(host, plugin, found.source, location, &canonical, by);
            }
            FoundKind::Integration { .. }
            | FoundKind::RemoteAgent { .. }
            | FoundKind::ProgramAgent { .. } => {
                return Err(InstallError::NotADirectory(path.to_path_buf()));
            }
        },
        None => {
            if in_project_skills(&canonical) {
                return Err(InstallError::UntrustedProject);
            }
            // A plugin from anywhere else is the person's own, as a skill is; a
            // project's is never read.
            if canonical.join("plugin.toml").is_file() {
                let name = canonical
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let package = read_package(&canonical, PackageLimits::default())
                    .map_err(|e| InstallError::Refused(Refusal::Package(e.to_string())))?;
                let plugin =
                    crate::plugin::read(&name, &package, "user").map_err(InstallError::Refused)?;
                if discovery.found.iter().any(|f| {
                    f.identity.name == plugin.identity.name
                        && matches!(f.kind, FoundKind::Plugin(_))
                        && f.location != location
                }) {
                    return Err(InstallError::NameTaken(plugin.identity.name));
                }
                return install_plugin(
                    host,
                    &plugin,
                    ExtensionSource::User,
                    location,
                    &canonical,
                    by,
                );
            }
            let name = canonical
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let package = read_package(&canonical, PackageLimits::default())
                .map_err(|e| InstallError::Refused(Refusal::Package(e.to_string())))?;
            let skill = skill::read(&name, &package, "user", host.supported)
                .map_err(InstallError::Refused)?;
            if discovery.found.iter().any(|f| {
                f.identity.name == skill.identity.name
                    && matches!(f.kind, FoundKind::Skill(_))
                    && f.location != location
            }) {
                return Err(InstallError::NameTaken(skill.identity.name));
            }
            (skill, ExtensionSource::User, None)
        }
    };
    let Some(manifest) = &skill.manifest else {
        return Err(InstallError::Declarative(skill.identity.name));
    };

    // The bytes copied are the bytes digested, read as discovery reads
    // them: a project's through handles that follow no link.
    let reread = if source == ExtensionSource::Project {
        read_package_no_link
    } else {
        read_package
    };
    let package = reread(&canonical, PackageLimits::default())
        .map_err(|e| InstallError::Refused(Refusal::Package(e.to_string())))?;
    if skill::package_digest(&package) != skill.identity.digest {
        return Err(InstallError::Changed);
    }
    let runtime = ManagedPython::new(host.data_dir).install()?;
    let package_dir = package_dir(host.data_dir, &skill.identity.digest);
    copy_package(&package, &package_dir, &skill.identity.digest)?;
    let requirements = package
        .get("requirements.txt")
        .map(|f| f.bytes.clone())
        .unwrap_or_default();
    let environment = SkillEnvironments::new(host.data_dir).install(
        &runtime,
        &manifest.environment_digest,
        &requirements,
    )?;

    record(host, &skill.identity, source, workspace_id, location, by).map(|(extension, newly)| {
        Installed {
            extension,
            package_dir,
            environment: Some(environment),
            newly,
            plugin: None,
            declared: manifest.declared.clone(),
        }
    })
}

/// Install a runtime plugin: its package copied from the bytes digested,
/// and a Python plugin's environment made as an executable skill's is.
/// Installing never enables: a plugin runs only once a person enables it at the
/// digest installed.
fn install_plugin(
    host: InstallHost<'_>,
    plugin: &crate::plugin::Plugin,
    source: ExtensionSource,
    location: String,
    canonical: &Path,
    by: PrincipalId,
) -> Result<Installed, InstallError> {
    let package = read_package(canonical, PackageLimits::default())
        .map_err(|e| InstallError::Refused(Refusal::Package(e.to_string())))?;
    if skill::package_digest(&package) != plugin.identity.digest {
        return Err(InstallError::Changed);
    }
    let package_dir = package_dir(host.data_dir, &plugin.identity.digest);
    copy_package(&package, &package_dir, &plugin.identity.digest)?;
    let environment = match &plugin.environment_digest {
        Some(digest) => {
            let runtime = ManagedPython::new(host.data_dir).install()?;
            let requirements = package
                .get("requirements.txt")
                .map(|f| f.bytes.clone())
                .unwrap_or_default();
            Some(SkillEnvironments::new(host.data_dir).install(&runtime, digest, &requirements)?)
        }
        None => None,
    };
    record(host, &plugin.identity, source, None, location, by).map(|(extension, newly)| Installed {
        extension,
        package_dir,
        environment,
        newly,
        plugin: Some(plugin.clone()),
        // A runtime plugin declares no network: its manifest refuses the keys.
        declared: oath_core::extension::LaunchDeclaration::default(),
    })
}

/// Whether `dir` lies directly in a project's `.oath/skills`.
fn in_project_skills(dir: &Path) -> bool {
    let parent = dir.parent();
    parent
        .and_then(Path::file_name)
        .is_some_and(|n| n == "skills")
        && parent
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|n| n == ".oath")
}

/// Write `package` into `dir`, read-only, unless it is there: staged and
/// renamed into place last. It holds the package's files and nothing else,
/// so reading it again gives the digest it was installed at.
fn copy_package(package: &Package, dir: &Path, digest: &ContentDigest) -> Result<(), InstallError> {
    use std::os::unix::fs::PermissionsExt as _;
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| InstallError::Io { path, source }
    };
    // One copy at a time in a process, as an environment is made; another
    // process copying at once stages its own and renames second.
    static COPYING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = COPYING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // One that is there is kept only if it reads back at the digest it is
    // named by; anything else there is not what was installed, and is
    // replaced. No marker is written into it, since what is in it is what
    // was digested.
    if dir.is_dir() {
        if intact(dir, digest) {
            return Ok(());
        }
        make_writable(dir);
        match std::fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(InstallError::Io {
                    path: dir.to_path_buf(),
                    source,
                });
            }
        }
    }
    let parent = dir.parent().expect("a package directory has a parent");
    std::fs::create_dir_all(parent).map_err(io(parent))?;
    // One staging directory per attempt, so two installs of one package at
    // once, in one process or two, never write into each other's.
    static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let staging = parent.join(format!(
        ".staging-{}-{}-{}",
        dir.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default(),
        std::process::id(),
        ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    if staging.exists() {
        std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
    }
    let written = (|| {
        for (relative, file) in &package.files {
            let path = staging.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(io(parent))?;
            }
            std::fs::write(&path, &file.bytes).map_err(io(&path))?;
            // Read-only, with the owner's execute bit kept for a script.
            let mode = if file.mode & 0o100 == 0 { 0o444 } else { 0o555 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(io(&path))?;
        }
        Ok(())
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error);
    }
    match std::fs::rename(&staging, dir) {
        Ok(()) => Ok(()),
        Err(_) if intact(dir, digest) => {
            let _ = std::fs::remove_dir_all(&staging);
            Ok(())
        }
        Err(source) => {
            let _ = std::fs::remove_dir_all(&staging);
            Err(InstallError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    }
}

/// Whether the package at `dir` reads back at `digest`.
fn intact(dir: &Path, digest: &ContentDigest) -> bool {
    read_package(dir, PackageLimits::default()).is_ok_and(|p| skill::package_digest(&p) == *digest)
}

/// Make everything under `dir` writable by its owner, so it can be removed.
fn make_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            let mode = metadata.permissions().mode() | 0o200;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
            if metadata.is_dir()
                && let Ok(entries) = std::fs::read_dir(&path)
            {
                stack.extend(entries.flatten().map(|e| e.path()));
            }
        }
    }
}

/// Record the install: the record's `installed_identity` is the skill's
/// identity, with `extension.installed` caused `INSTALLED` and attributed to
/// the person. Installing the version already installed records nothing.
fn record(
    host: InstallHost<'_>,
    installed: &oath_core::extension::ExtensionIdentity,
    source: ExtensionSource,
    workspace_id: Option<oath_core::ids::WorkspaceId>,
    location: String,
    by: PrincipalId,
) -> Result<(Extension, bool), InstallError> {
    let now = host.clock.now();
    let stored = extension_repo::find(&host.db.reader()?, source, &location)?;
    let mut extension = stored.unwrap_or_else(|| Extension {
        id: host.writer.ids().next(),
        identity: installed.clone(),
        source,
        location,
        workspace_id,
        status: ExtensionStatus::Available,
        session_id: None,
        enabled_digest: None,
        installed_identity: None,
        created_at: now,
        updated_at: now,
    });
    debug_assert!(matches!(
        extension.identity.class,
        ExtensionClass::ExecutableSkill | ExtensionClass::RuntimePlugin
    ));
    if extension.installed_identity.as_ref() == Some(installed) {
        return Ok((extension, false));
    }
    extension.identity = installed.clone();
    extension.installed_identity = Some(installed.clone());
    extension.updated_at = now;
    let mut mutations = crate::sync::local_user_if_new(host.db, host.clock, by)?;
    mutations.push(StateMutation::RecordExtension(Box::new(extension.clone())));
    host.writer.commit(
        NewEvent::builder(
            StreamRef::extension(extension.id),
            now,
            DomainEvent::ExtensionInstalled(ExtensionInstalled {
                extension_id: extension.id,
                identity: installed.clone(),
                source: extension.source,
                cause: InstallCause::Installed,
            }),
        )
        .principal(by)
        .build(),
        mutations,
    )?;
    Ok((extension, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_package_is_kept_under_its_digest() {
        let digest: ContentDigest =
            "blake3:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .parse()
                .unwrap();
        assert_eq!(
            package_dir(Path::new("/data"), &digest),
            Path::new(
                "/data/extensions/packages/00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            )
        );
    }

    #[test]
    fn a_projects_skill_is_recognised_by_where_it_lies() {
        assert!(in_project_skills(Path::new("/repo/.oath/skills/audit")));
        assert!(!in_project_skills(Path::new("/home/me/skills/audit")));
        assert!(!in_project_skills(Path::new("/repo/oath/skills/audit")));
    }
}
