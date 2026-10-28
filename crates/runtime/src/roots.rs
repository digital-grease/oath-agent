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
//! A folder that holds the host's data or its configuration, the system's or
//! the person's, or lies within one, is refused: an agent working there
//! could write the store its own authority is recorded in, or a policy file
//! that speaks with a person's authority. The host's own root is the
//! operator's choice when they start it, and is not refused for its place.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use oath_core::ids::WorkspaceId;
use oath_core::time::Clock;
use oath_core::workspace::Workspace;
use oath_execution::WorkspaceRoot;
use oath_execution::isolation::Attribution;
use oath_store::{Database, EventWriter};

use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::ExtensionHost;
use crate::policy_files::PolicyDirectories;

/// Where each opened root is on the host, by its identity: what a kernel,
/// a local server or an executable skill is launched over. Shared by every
/// launcher of one host.
#[derive(Debug, Clone, Default)]
pub struct RootDirectories {
    paths: Arc<RwLock<HashMap<WorkspaceId, PathBuf>>>,
}

impl RootDirectories {
    /// One root, for a host that works in one directory.
    #[must_use]
    pub fn single(workspace_id: WorkspaceId, path: PathBuf) -> Self {
        let directories = Self::default();
        directories.insert(workspace_id, path);
        directories
    }

    fn insert(&self, workspace_id: WorkspaceId, path: PathBuf) {
        self.paths
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(workspace_id, path);
    }

    /// Where `workspace_id`'s root is, if this host has opened it.
    #[must_use]
    pub fn path(&self, workspace_id: WorkspaceId) -> Option<PathBuf> {
        self.paths
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&workspace_id)
            .cloned()
    }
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
    /// The host's data and configuration, which no root but the host's own
    /// may hold or lie within.
    reserved: Vec<PathBuf>,
    /// The host's own root, which is never refused for its place.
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
}

impl WorkspaceRoots {
    /// Roots opened over `db`, reading `policy`'s files and finding
    /// `extensions`' for each; `default` is the host's own, and `reserved`
    /// the directories that hold the host's data and configuration.
    pub(crate) fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        policy: PolicyDirectories,
        extensions: Option<ExtensionHost>,
        default: PathBuf,
        reserved: Vec<PathBuf>,
    ) -> Self {
        Self {
            db,
            writer,
            clock,
            policy,
            extensions,
            reserved: reserved
                .into_iter()
                .map(|dir| std::fs::canonicalize(&dir).unwrap_or(dir))
                .collect(),
            default: std::fs::canonicalize(&default).unwrap_or(default),
            opened: Mutex::new(HashMap::new()),
            directories: RootDirectories::default(),
            profile_directories: crate::profiles::ProfileDirectories::none(),
            profile_overrides: Vec::new(),
            profiles: Mutex::new(HashMap::new()),
        }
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
        let profiles =
            crate::profiles::Profiles::load(&self.profile_directories, project.as_deref())
                .with_overrides(&self.profile_overrides)
                .map_err(|why| {
                    RuntimeError::Configuration(format!("a variant's profile: {why}"))
                })?;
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
        if canonical != self.default
            && self
                .reserved
                .iter()
                .any(|dir| canonical.starts_with(dir) || dir.starts_with(&canonical))
        {
            return Err(RuntimeError::Refused(
                "a session cannot work in a folder that holds the host's data or configuration, \
                 or within one"
                    .to_owned(),
            ));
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
        self.directories
            .insert(root.workspace.id, root.root.path().to_path_buf());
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
        let notices = self.read(&root.workspace, root.extensions.as_ref())?;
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
        let notices = self.read(&workspace, extensions.as_ref())?;
        Ok((
            OpenedRoot {
                workspace,
                root,
                extensions,
            },
            notices,
        ))
    }

    /// Find `workspace`'s extensions, then read its policy files.
    fn read(
        &self,
        workspace: &Workspace,
        extensions: Option<&ExtensionHost>,
    ) -> RuntimeResult<Notices> {
        self.read_profiles(workspace)?;
        let mut notices = Notices::default();
        if let Some(extensions) = extensions {
            let project =
                crate::extensions::project_root(&self.db, self.clock.as_ref(), workspace)?;
            notices.extensions = extensions.reload(project.as_ref())?;
        }
        if self.policy != PolicyDirectories::none() {
            notices.policy = crate::policy_files::load(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                workspace,
                &self.policy,
                extensions,
            )?
            .warnings;
        }
        Ok(notices)
    }
}
