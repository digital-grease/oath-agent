//! The directories a host's sessions work.
//!
//! A session works in the folder it was opened on: the host's own, or one a
//! person's editor named when it opened the session. Each is a root,
//! recorded once per canonical directory and reused by every session on it,
//! so a rule or a trust record about the directory binds each of them.
//!
//! A host opens a root before any session works in it, and again in each
//! process that serves one, so a session opened on a folder before a restart
//! works there after it: its project's extensions are found and recorded,
//! and its project's policy files read, as the host's own root's are when
//! the host is built. A broken policy file refuses the root, as it refuses a
//! host to start, since a file that half-loaded could drop a `DENY`. A trust
//! change reloads a root this host has opened; one it has not is read when it
//! is opened.
//!
//! A folder that is or holds the person's home, or is, holds or lies within
//! one of the host's own directories, its data, state and runtime
//! directories and the system's and the person's configuration, is refused: an
//! agent working there could read the keys and keyrings the home keeps, write
//! the store its own authority is recorded in, or a policy file that speaks
//! with a person's authority. The host's own root is no longer exempt. A host
//! started in such a folder still runs its commands and starts no session
//! there, and its refusal says where to start one.
//!
//! Each opened root also holds the paths its policy files classify as
//! protected, read with its rules and read again with them, which its file
//! tools and its sandboxes protect.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use oath_core::ids::WorkspaceId;
use oath_core::time::Clock;
use oath_core::workspace::Workspace;
use oath_execution::WorkspaceRoot;
use oath_execution::held::Held;
use oath_execution::isolation::Attribution;
use oath_execution::protected::ClassifiedPaths;
use oath_execution::reserved::ReservedDirectories;
use oath_store::{Database, EventWriter};

use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::ExtensionHost;
use crate::policy_files::PolicyDirectories;

/// Where each opened root is on the host, by its identity, and what its
/// policy files classify as protected: what a kernel, a local server or an
/// executable skill is launched over. Shared by every launcher of one host.
///
/// A host's own reads a root it has not opened by its policy files too
/// (`RootDirectories::reading`), so a scan of a folder no turn of this
/// process has opened, a restore point a dead host left open closed at a
/// start or a restore's plan, never reads it by the built-in list alone.
#[derive(Debug, Clone, Default)]
pub struct RootDirectories {
    paths: Arc<RwLock<HashMap<WorkspaceId, (PathBuf, ClassifiedPaths)>>>,
    /// How a root not opened is read, for a host's own; none for a set of
    /// one root, whose root is opened.
    unopened: Option<Arc<Unopened>>,
}

/// What reads a root this host has not opened: its policy files, read and
/// recorded nowhere (`policy_files::classified_paths`).
struct Unopened {
    db: Arc<Database>,
    clock: Arc<dyn Clock>,
    policy: PolicyDirectories,
    reserved: Held<ReservedDirectories>,
}

impl std::fmt::Debug for Unopened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unopened")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl Unopened {
    /// What `workspace_id`'s root's policy files classify, a view's root the
    /// root it was made from, and that root's as `opened` holds it where
    /// this host has opened it: nothing but its files the person's
    /// configuration is a link to where the host reads no policy files, as
    /// opening the root would read none.
    fn read(
        &self,
        workspace_id: WorkspaceId,
        opened: &dyn Fn(WorkspaceId) -> Option<ClassifiedPaths>,
    ) -> Result<ClassifiedPaths, String> {
        let found = self.root_of(workspace_id);
        if self.policy == PolicyDirectories::none() && found.is_err() {
            return Ok(ClassifiedPaths::none());
        }
        let root = found?;
        if let Some(classified) = opened(root.id) {
            classified.look_again();
            return Ok(classified);
        }
        let classified = crate::policy_files::classified_paths(
            &self.db,
            self.clock.as_ref(),
            &root,
            &self.policy,
        )
        .map_err(|error| Self::unreadable(workspace_id, &error))?;
        Ok(match root.host_path.as_deref() {
            Some(dir) => classified.keeping_configuration(Path::new(dir), self.reserved.clone()),
            None => classified,
        })
    }

    fn unreadable(workspace_id: WorkspaceId, error: &RuntimeError) -> String {
        tracing::warn!(%error, workspace = %workspace_id,
            "a folder's policy files cannot be read for what they classify");
        "a policy file of the folder cannot be read or is wrong; the host's log names it".to_owned()
    }

    /// The root `workspace_id` is, or is a view of.
    fn root_of(&self, workspace_id: WorkspaceId) -> Result<Workspace, String> {
        let unreadable =
            |error: oath_store::StoreError| Self::unreadable(workspace_id, &error.into());
        let reader = self.db.reader().map_err(unreadable)?;
        let mut root = oath_store::repository::workspace::get(&reader, workspace_id)
            .map_err(unreadable)?
            .ok_or_else(|| "the folder is not recorded".to_owned())?;
        while let Some(parent) = root.parent_workspace_id {
            root = oath_store::repository::workspace::get(&reader, parent)
                .map_err(unreadable)?
                .ok_or_else(|| "the folder's root is not recorded".to_owned())?;
        }
        Ok(root)
    }
}

impl RootDirectories {
    /// A host's own: each root it has not opened read by `policy`'s files,
    /// as opening it would read them.
    pub(crate) fn reading(
        db: Arc<Database>,
        clock: Arc<dyn Clock>,
        policy: PolicyDirectories,
        reserved: Held<ReservedDirectories>,
    ) -> Self {
        Self {
            paths: Arc::default(),
            unopened: Some(Arc::new(Unopened {
                db,
                clock,
                policy,
                reserved,
            })),
        }
    }

    /// One root, for a host that works in one directory.
    #[must_use]
    pub fn single(workspace_id: WorkspaceId, path: PathBuf) -> Self {
        let directories = Self::default();
        directories.insert(workspace_id, path, ClassifiedPaths::none());
        directories
    }

    fn insert(&self, workspace_id: WorkspaceId, path: PathBuf, classified: ClassifiedPaths) {
        self.paths
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(workspace_id, (path, classified));
    }

    /// Where `workspace_id`'s root is, if this host has opened it.
    #[must_use]
    pub fn path(&self, workspace_id: WorkspaceId) -> Option<PathBuf> {
        self.paths
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace_id)
            .map(|(path, _)| path.clone())
    }

    /// What `workspace_id`'s root's policy files classify as protected
    /// and secret: an opened root's as it holds them, one not opened read from
    /// its files (`Self::reading`), and everything where they cannot be read
    /// ([`ClassifiedPaths::everything`]), so no caller writes, reads or stores
    /// by less than the files say.
    #[must_use]
    pub fn classified(&self, workspace_id: WorkspaceId) -> ClassifiedPaths {
        self.classified_or_why(workspace_id)
            .unwrap_or_else(|_| ClassifiedPaths::everything())
    }

    /// As [`Self::classified`], or why a root not opened cannot be read.
    ///
    /// # Errors
    ///
    /// Why the root's policy files cannot be read.
    pub fn classified_or_why(&self, workspace_id: WorkspaceId) -> Result<ClassifiedPaths, String> {
        let opened = |id: WorkspaceId| {
            self.paths
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&id)
                .map(|(_, classified)| classified.clone())
        };
        if let Some(classified) = opened(workspace_id) {
            classified.look_again();
            return Ok(classified);
        }
        match &self.unopened {
            Some(unopened) => unopened.read(workspace_id, &opened),
            None => Ok(ClassifiedPaths::none()),
        }
    }
}

impl oath_execution::protected::Classifications for RootDirectories {
    fn classified(&self, root: WorkspaceId) -> ClassifiedPaths {
        Self::classified(self, root)
    }

    fn classified_or_why(&self, root: WorkspaceId) -> Result<ClassifiedPaths, String> {
        Self::classified_or_why(self, root)
    }
}

/// The home and the host's own directories, as `config` names them: its data
/// and state directories, the policy and extension directories it reads, the
/// system's and the person's configuration directories and the runtime
/// directory a daemon's socket is in, wherever this host was told they are, and
/// the paths its host reserved besides; the files a credential with no key
/// comes from ([`crate::cloud_identity::reserving_sources`]); and what is run for
/// the person outside every sandbox, their notifier, their browser and what a
/// client of theirs runs. The home is the reserved set's own.
#[must_use]
pub fn reserved_for(config: &crate::config::RuntimeConfig) -> ReservedDirectories {
    let mut host: Vec<(PathBuf, String)> = Vec::new();
    let mut add = |path: Option<PathBuf>, what: &str| {
        if let Some(path) = path {
            host.push((path, what.to_owned()));
        }
    };
    add(config.python_data_dir.clone(), "the host's data directory");
    // The person's build cache, which is no workspace: no session works in
    // it or in a folder holding it.
    add(
        config.toolchain.as_ref().and_then(|t| t.cache.clone()),
        "the person's build cache",
    );
    add(
        config.state_dir.clone(),
        "the directory the host keeps its workspace views in",
    );
    add(
        config.policy_directories.system.clone(),
        "the system's policy directory",
    );
    add(
        config.policy_directories.user.clone(),
        "the person's policy directory",
    );
    add(
        config.extension_directories.system.clone(),
        "the system's extension directory",
    );
    add(
        config.extension_directories.user.clone(),
        "the person's extension directory",
    );
    // The configuration directories themselves, where the host reads them
    // whether or not this runtime was told to: a policy file, a profile or
    // a credential binding there speaks with a person's authority.
    add(
        Some(PathBuf::from("/etc/oath")),
        "the system's configuration directory",
    );
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        });
    add(
        config_home.clone().map(|dir| dir.join("oath")),
        "the person's configuration directory",
    );
    add(
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("oath")),
        "the host's runtime directory",
    );
    host.extend(config.reserved_paths.iter().cloned());
    let declared = match &config.model {
        crate::config::ModelSource::Declared(declared) => &declared.directories,
        _ => &config.extension_directories,
    };
    // Where the configuration is read from: what a link in it leads to is kept with it.
    let parent =
        |file: &Option<PathBuf>| file.as_deref().and_then(Path::parent).map(Path::to_owned);
    let folders = [
        Some(PathBuf::from("/etc/oath")),
        config_home.map(|dir| dir.join("oath")),
        config.extension_directories.system.clone(),
        config.extension_directories.user.clone(),
        config.policy_directories.system.clone(),
        config.policy_directories.user.clone(),
        config.profile_directories.system.clone(),
        config.profile_directories.user.clone(),
        config.config_files.as_ref().and_then(|f| parent(&f.system)),
        config.config_files.as_ref().and_then(|f| parent(&f.user)),
    ];
    let mut reserved = crate::cloud_identity::reserving_sources(
        ReservedDirectories::new(host).configured_in(folders.into_iter().flatten()),
        declared,
    );
    let mut run = |command: &[String], what: &str| {
        let held = std::mem::take(&mut reserved);
        reserved = crate::cloud_identity::reserving_command(held, command, what);
    };
    if let Some(command) = &config.held.now().notify.command {
        run(command, "what the host runs for `[notify] command`");
    }
    if let Some(executable) = &config.held.now().browser.executable {
        run(
            &[executable.to_string_lossy().into_owned()],
            "what the host runs for `[browser] executable`",
        );
    }
    for (command, what) in &config.reserved_commands {
        run(command, what);
    }
    reserved
}

/// The home and the host's own directories as a command that builds no
/// host knows them, `oath doctor`'s, judging the person's toolchain as a
/// host's start would: the data directory `data`, the state directory `state`
/// and the build cache `cache` it names, the system's and the person's
/// configuration directories, the runtime directory, and the files a credential
/// with no key comes from.
#[must_use]
pub fn reserved_on_host(
    data: Option<PathBuf>,
    state: Option<PathBuf>,
    cache: Option<PathBuf>,
) -> ReservedDirectories {
    let mut host: Vec<(PathBuf, &str)> = Vec::new();
    for (path, what) in [
        (data, "the host's data directory"),
        (state, "the host's state directory"),
        (cache, "the person's build cache"),
        (
            Some(PathBuf::from("/etc/oath")),
            "the system's configuration directory",
        ),
        (
            crate::instructions::ConfigFiles::host()
                .user
                .and_then(|file| file.parent().map(Path::to_path_buf)),
            "the person's configuration directory",
        ),
        (
            std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(|dir| PathBuf::from(dir).join("oath")),
            "the host's runtime directory",
        ),
    ] {
        if let Some(path) = path {
            host.push((path, what));
        }
    }
    crate::cloud_identity::reserving_sources(
        ReservedDirectories::new(host),
        &oath_extensions::ExtensionDirectories::host(),
    )
}

/// A root this host has opened.
#[derive(Debug)]
pub struct OpenedRoot {
    /// Its record.
    pub workspace: Workspace,
    /// Its directory, resolved.
    pub root: WorkspaceRoot,
    /// The host's extensions as a session in it meets them: the system's and
    /// the person's, and its project's.
    pub extensions: Option<ExtensionHost>,
    /// The paths its policy files classify as protected, at every layer,
    /// replaced when they are read again.
    pub classified: ClassifiedPaths,
}

/// What opening a root read, for the person running the host.
#[derive(Debug, Default)]
pub struct Notices {
    /// What reading its policy files warned about.
    pub policy: Vec<String>,
    /// What finding its extensions refused or warned about.
    pub extensions: Vec<String>,
}

/// The roots one host has opened.
#[derive(Debug)]
pub struct WorkspaceRoots {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    policy: PolicyDirectories,
    /// The host's extensions, unscoped; each root's are scoped from them.
    extensions: Option<ExtensionHost>,
    /// The home and the host's own directories, which no root may be or
    /// hold, and no root may lie within but the home.
    reserved: Held<ReservedDirectories>,
    /// The host's own root.
    default: PathBuf,
    opened: Mutex<HashMap<WorkspaceId, Arc<OpenedRoot>>>,
    directories: RootDirectories,
    /// Where profiles are read from, and what a lab's variant tries over
    /// them.
    profile_directories: crate::profiles::ProfileDirectories,
    profile_overrides: Vec<oath_core::agent::ProfileDefinition>,
    /// Each opened root's profiles in effect, read again when its trust
    /// changes.
    profiles: Mutex<HashMap<WorkspaceId, Arc<crate::profiles::Profiles>>>,
    /// The person's own rules and profiles, and the system's, as this host holds them:
    /// read with the first root it opens, and never because another is.
    own: Mutex<Option<Arc<Own>>>,
}

/// What a host held of its person's own before it took up what their files say now.
#[derive(Debug, Default)]
pub(crate) struct HeldBefore {
    own: Option<Arc<Own>>,
    extensions: Option<Arc<oath_extensions::Discovery>>,
}

/// What a host holds of its person's own files that say what an agent may do and be.
#[derive(Debug)]
struct Own {
    policies: crate::policy_files::OwnPolicies,
    profiles: crate::profiles::Profiles,
}

impl WorkspaceRoots {
    /// Roots opened over `db`, reading `policy`'s files and finding
    /// `extensions`' for each; `default` is the host's own, and `reserved`
    /// the home and the host's own directories.
    pub(crate) fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        policy: PolicyDirectories,
        extensions: Option<ExtensionHost>,
        default: PathBuf,
        reserved: ReservedDirectories,
    ) -> Self {
        // A root this host has not opened is read by the same files.
        let reserved = Held::new(reserved);
        let directories = RootDirectories::reading(
            Arc::clone(&db),
            Arc::clone(&clock),
            policy.clone(),
            reserved.clone(),
        );
        Self {
            db,
            writer,
            clock,
            policy,
            extensions,
            reserved,
            default: std::fs::canonicalize(&default).unwrap_or(default),
            opened: Mutex::new(HashMap::new()),
            directories,
            profile_directories: crate::profiles::ProfileDirectories::none(),
            profile_overrides: Vec::new(),
            profiles: Mutex::new(HashMap::new()),
            own: Mutex::new(None),
        }
    }

    /// The person's own files as this host holds them, read now where it has not yet.
    fn own(&self) -> RuntimeResult<Arc<Own>> {
        let mut own = self
            .own
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(own) = own.as_ref() {
            return Ok(Arc::clone(own));
        }
        let read = Arc::new(self.read_own()?);
        *own = Some(Arc::clone(&read));
        Ok(read)
    }

    fn read_own(&self) -> RuntimeResult<Own> {
        Ok(Own {
            policies: crate::policy_files::OwnPolicies::read(&self.policy)?,
            profiles: crate::profiles::Profiles::own(&self.profile_directories),
        })
    }

    /// Read the person's own rules, profiles and extensions again, and hold them in every root
    /// this host has opened: at the person's word alone. What reading them warned about, and what
    /// was held before, for [`Self::hold`] to put back.
    ///
    /// # Errors
    ///
    /// For a file that is not read, all of them then held as they were; and as
    /// [`WorkspaceRoots::reload`].
    pub(crate) fn take_own(&self) -> RuntimeResult<(Notices, HeldBefore)> {
        let next = HeldBefore {
            own: Some(Arc::new(self.read_own()?)),
            extensions: None,
        };
        self.hold(next)
    }

    /// Hold the credential bindings `directories` declare, and everything else as it is held: what
    /// that warned about and what was held before, or `None` where they are those that are held.
    ///
    /// # Errors
    ///
    /// As [`WorkspaceRoots::reload`].
    pub(crate) fn take_credentials(
        &self,
        directories: &oath_extensions::ExtensionDirectories,
    ) -> RuntimeResult<Option<(Notices, HeldBefore)>> {
        let Some(held) = self.extensions.as_ref().and_then(ExtensionHost::held_own) else {
            return Ok(None);
        };
        let credentials = oath_extensions::discover_credentials(directories).credentials;
        if held.credentials == credentials {
            return Ok(None);
        }
        let next = HeldBefore {
            own: Some(self.own()?),
            extensions: Some(Arc::new(oath_extensions::Discovery {
                credentials,
                ..oath_extensions::Discovery::clone(&held)
            })),
        };
        self.hold(next).map(Some)
    }

    /// Read again the one file of the person's own at `path`, a policy, a profile or an integration
    /// by the folder it is in, and hold it in every root this host has opened, every other as it is
    /// held.
    ///
    /// # Errors
    ///
    /// For one that is not read, everything then held as it was; and as [`WorkspaceRoots::reload`].
    pub(crate) fn take_one(&self, path: &std::path::Path) -> RuntimeResult<Notices> {
        let held = self.own()?;
        let folder = path.parent().and_then(|folder| folder.file_name());
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        let mut next = Own {
            policies: held.policies.clone(),
            profiles: held.profiles.clone(),
        };
        let mut extensions = (self.extensions.as_ref()).and_then(ExtensionHost::held_own);
        match folder.and_then(|folder| folder.to_str()) {
            Some("policies") => next.policies = next.policies.with_one(&self.policy, path)?,
            Some("profiles") => {
                let now = crate::profiles::Profiles::own(&self.profile_directories);
                next.profiles = next.profiles.with_one(&now, stem.unwrap_or_default());
            }
            _ => {
                extensions = self.extensions.as_ref().map(|extensions| {
                    extensions.own_with(&format!("integrations/{}.toml", stem.unwrap_or_default()))
                });
            }
        }
        let next = HeldBefore {
            own: Some(Arc::new(next)),
            extensions,
        };
        self.hold(next).map(|(notices, _)| notices)
    }

    /// Hold `these` in every root this host has opened, or, where one of them cannot be read with these,
    /// go on by what was held in all of them.
    ///
    /// # Errors
    ///
    /// Why one could not be.
    pub(crate) fn hold(&self, these: HeldBefore) -> RuntimeResult<(Notices, HeldBefore)> {
        let before = self.put(these);
        match self.read_opened() {
            Ok(notices) => Ok((notices, before)),
            Err(error) => {
                self.put(before);
                if let Err(also) = self.read_opened() {
                    tracing::warn!(error = %also, "what was held before was not wholly put back");
                }
                Err(error)
            }
        }
    }

    /// Hold `these` from the next read of a root on: what was held.
    fn put(&self, these: HeldBefore) -> HeldBefore {
        HeldBefore {
            extensions: (self.extensions.as_ref())
                .and_then(|extensions| extensions.hold_own(these.extensions)),
            own: std::mem::replace(
                &mut *self
                    .own
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                these.own,
            ),
        }
    }

    /// Read every root this host has opened by what it holds.
    fn read_opened(&self) -> RuntimeResult<Notices> {
        let opened: Vec<Arc<OpenedRoot>> = self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        let mut all = Notices::default();
        for root in opened {
            let notices = self.read(&root.workspace, root.extensions.as_ref(), &root.classified)?;
            all.policy.extend(notices.policy);
            all.extensions.extend(notices.extensions);
        }
        Ok(all)
    }

    /// The same roots, each with the profiles `directories` declare in
    /// effect, a trusted root's project's among them, and `overrides` over
    /// them for a lab's variant.
    #[must_use]
    pub(crate) fn with_profiles(
        mut self,
        directories: crate::profiles::ProfileDirectories,
        overrides: Vec<oath_core::agent::ProfileDefinition>,
    ) -> Self {
        self.profile_directories = directories;
        self.profile_overrides = overrides;
        self
    }

    /// The profiles in effect for `workspace_id`'s root, opened if this host
    /// has not yet.
    ///
    /// # Errors
    ///
    /// As [`WorkspaceRoots::get`].
    pub(crate) fn profiles(
        &self,
        workspace_id: WorkspaceId,
    ) -> RuntimeResult<Arc<crate::profiles::Profiles>> {
        if let Some(profiles) = self.cached_profiles(workspace_id) {
            return Ok(profiles);
        }
        self.get(workspace_id)?;
        self.cached_profiles(workspace_id).ok_or_else(|| {
            RuntimeError::Configuration(format!(
                "workspace root {workspace_id}'s profiles were not read"
            ))
        })
    }

    fn cached_profiles(&self, workspace_id: WorkspaceId) -> Option<Arc<crate::profiles::Profiles>> {
        self.profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace_id)
            .cloned()
    }

    /// Read `workspace`'s profiles: the host's layers, and its project's
    /// only while the person trusts its directory, as its policy files are.
    fn read_profiles(&self, workspace: &Workspace) -> RuntimeResult<()> {
        let project = match &workspace.host_path {
            Some(path) if self.profile_directories.project => {
                let subject =
                    oath_core::workspace::WorkspaceTrustSubject::repository_path(path.clone())?;
                oath_store::repository::trust::find_in_force(&self.db.reader()?, &subject)?
                    .is_some_and(|record| record.is_in_force(self.clock.now()))
                    .then(|| PathBuf::from(path))
            }
            _ => None,
        };
        let profiles = crate::profiles::Profiles::clone(&self.own()?.profiles)
            .with_project(&self.profile_directories, project.as_deref())
            .with_overrides(&self.profile_overrides)
            .map_err(|why| RuntimeError::Configuration(format!("a variant's profile: {why}")))?;
        for notice in profiles.notices() {
            tracing::warn!(%notice, "a profile file was not read");
        }
        self.profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(workspace.id, Arc::new(profiles));
        Ok(())
    }

    /// Where each opened root is, for the host's launchers.
    #[must_use]
    pub fn directories(&self) -> RootDirectories {
        self.directories.clone()
    }

    /// The host's own root's directory.
    #[must_use]
    pub fn default_dir(&self) -> &Path {
        &self.default
    }

    /// The home and the host's own directories, which no root may be or
    /// hold.
    #[must_use]
    pub fn reserved(&self) -> ReservedDirectories {
        self.reserved.now()
    }

    /// Keep every root opened from now on out of `reserved`.
    pub(crate) fn reserve(&self, reserved: ReservedDirectories) {
        self.reserved.take(reserved);
    }

    /// Why no session may work in `dir`, for its place, if none may: what a
    /// host started there says, and what opening it refuses with. It names
    /// the folder, what it is or holds or lies within, and where a session
    /// may be started instead.
    #[must_use]
    pub fn refusal(&self, dir: &Path) -> Option<String> {
        let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        self.reserved
            .now()
            .check_root(&canonical)
            .err()
            .map(|refused| {
                format!(
                    "a session cannot work in this folder: {refused}. No session works in the home \
                 folder or a folder that holds it, nor in, above or within a directory the host \
                 keeps. Start one in a project's folder instead: run oath there, name the folder \
                 with --workspace, or open it in an editor"
                )
            })
    }

    /// Open the root at `dir`, recording it if no session has, finding its
    /// project's extensions and reading its policy files the first time
    /// this host opens it. `by` names who opens it, when anyone can be
    /// named yet.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a directory that holds the
    /// host's data or configuration or lies within one, or that is not a
    /// directory, and a policy file's error for a broken file.
    pub fn open(
        &self,
        dir: &Path,
        by: Option<&Attribution>,
    ) -> RuntimeResult<(Arc<OpenedRoot>, Notices)> {
        let canonical = std::fs::canonicalize(dir)
            .map_err(|_| RuntimeError::Refused(format!("{} is not a directory", dir.display())))?;
        // Every folder, the host's own included.
        if let Some(refusal) = self.refusal(&canonical) {
            return Err(RuntimeError::Refused(refusal));
        }
        // One at a time, so two sessions opening one folder read its files
        // once.
        let mut opened = self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let workspace = oath_execution::isolation::open_root(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &canonical,
            by,
        )?;
        if let Some(root) = opened.get(&workspace.id) {
            return Ok((Arc::clone(root), Notices::default()));
        }
        let (root, notices) = self.load(workspace)?;
        let root = Arc::new(root);
        self.directories.insert(
            root.workspace.id,
            root.root.path().to_path_buf(),
            root.classified.clone(),
        );
        opened.insert(root.workspace.id, Arc::clone(&root));
        Ok((root, notices))
    }

    /// The root `workspace_id` names, opened if this host has not yet.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for a workspace that is not a
    /// recorded root, and as [`WorkspaceRoots::open`] otherwise.
    pub fn get(&self, workspace_id: WorkspaceId) -> RuntimeResult<Arc<OpenedRoot>> {
        if let Some(root) = self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace_id)
        {
            return Ok(Arc::clone(root));
        }
        let workspace = oath_store::repository::workspace::get(&self.db.reader()?, workspace_id)?
            .filter(Workspace::is_root)
            .ok_or_else(|| RuntimeError::NotFound(format!("workspace root {workspace_id}")))?;
        let dir = workspace.host_path.as_deref().ok_or_else(|| {
            RuntimeError::Configuration(format!("workspace root {workspace_id} has no directory"))
        })?;
        let (root, notices) = self.open(Path::new(dir), None)?;
        for notice in notices.policy.iter().chain(&notices.extensions) {
            tracing::warn!(%notice, "a workspace's configuration was not wholly read");
        }
        if root.workspace.id != workspace_id {
            // The directory is now another root's: it was moved, or replaced.
            return Err(RuntimeError::Configuration(format!(
                "workspace root {workspace_id}'s directory is now another root's"
            )));
        }
        Ok(root)
    }

    /// Read again what a person's trust in `dir` decides, if this host has
    /// opened it: its project's extensions, then its policy files, since a
    /// rule may name an integration only the new trust lets take part. Returns
    /// whether `dir` was one.
    ///
    /// # Errors
    ///
    /// As [`WorkspaceRoots::open`].
    pub fn reload(&self, dir: &Path) -> RuntimeResult<bool> {
        let Ok(canonical) = std::fs::canonicalize(dir) else {
            return Ok(false);
        };
        let opened = self
            .opened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(root) = opened
            .values()
            .find(|root| root.root.path() == canonical)
            .cloned()
        else {
            return Ok(false);
        };
        drop(opened);
        let notices = self.read(&root.workspace, root.extensions.as_ref(), &root.classified)?;
        for notice in notices.policy.iter().chain(&notices.extensions) {
            tracing::warn!(%notice, "a workspace's configuration was not wholly read");
        }
        Ok(true)
    }

    fn load(&self, workspace: Workspace) -> RuntimeResult<(OpenedRoot, Notices)> {
        let dir = workspace.host_path.as_deref().ok_or_else(|| {
            RuntimeError::Configuration(format!("workspace root {} has no directory", workspace.id))
        })?;
        let root = WorkspaceRoot::open(dir)?;
        let extensions = self
            .extensions
            .as_ref()
            .map(|host| host.for_root(workspace.id));
        let classified =
            ClassifiedPaths::none().keeping_configuration(root.path(), self.reserved.clone());
        let notices = self.read(&workspace, extensions.as_ref(), &classified)?;
        Ok((
            OpenedRoot {
                workspace,
                root,
                extensions,
                classified,
            },
            notices,
        ))
    }

    /// Find `workspace`'s extensions, then read its policy files, and with
    /// them the paths they classify as protected, into `classified`.
    fn read(
        &self,
        workspace: &Workspace,
        extensions: Option<&ExtensionHost>,
        classified: &ClassifiedPaths,
    ) -> RuntimeResult<Notices> {
        self.read_profiles(workspace)?;
        let mut notices = Notices::default();
        if let Some(extensions) = extensions {
            let project =
                crate::extensions::project_root(&self.db, self.clock.as_ref(), workspace)?;
            notices.extensions = extensions.reload(project.as_ref())?;
        }
        if self.policy != PolicyDirectories::none() {
            let report = crate::policy_files::load_with(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                workspace,
                &self.policy,
                Some(&self.own()?.policies),
                extensions,
            )?;
            notices.policy = report.warnings;
            classified.replace(report.protected_paths);
            classified.replace_secrets(report.secret_paths, report.secret_paths_exempt);
        }
        Ok(notices)
    }
}
