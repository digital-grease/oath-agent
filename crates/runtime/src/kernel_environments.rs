//! Packages a person adds for a folder's kernels: the host's half of
//! `oath python add`, `remove` and `packages`.
//!
//! **A person's act, at their terminal.** Nothing here is a tool, an SDK
//! method or a client protocol method: the CLI calls it in its own process,
//! as the local user by being that process, and an agent can reach none of it
//! (invariant 13). A daemon that serves the folder is not told: it reads the
//! folder's record at each execution, so the next execution of every session
//! working there sees the change ([`crate::kernels`]). A repository's file
//! installs nothing: the CLI reads a requirements file only when the person
//! names it with `-r`.
//!
//! **Made, then recorded.** The environment is made first, by the
//! execution crate ([`KernelEnvironments::make`]), outside every sandbox and
//! at the person's command alone; then its lock is stored as an artifact
//! and the folder's [`KernelEnvironment`] recorded with
//! `kernel.environment.recorded`, on the folder's stream, attributed to the
//! person. A command killed before the record leaves at most a staging
//! directory, which the next host's start removes, and a lock nothing
//! names; the folder's kernels go on with what they had.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::artifact::ArtifactKind;
use oath_core::event::{DomainEvent, KernelEnvironmentRecorded, NewEvent, StreamRef};
use oath_core::ids::{PrincipalId, WorkspaceId};
use oath_core::kernel_environment::{
    KernelEnvironment, MAX_REQUIREMENTS, Requirement, with_added, without,
};
use oath_core::sensitivity::RetentionClass;
use oath_core::time::Clock;
use oath_execution::isolation::Attribution;
use oath_execution::python::kernel_env::{KernelEnvironments, OnHost};
use oath_execution::python::provision::ManagedPython;
use oath_execution::reserved::ReservedDirectories;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{kernel_environment as environment_repo, workspace as workspace_repo};
use oath_store::{Database, EventWriter, StateMutation, StoreError};

use crate::error::{RuntimeError, RuntimeResult};

pub use oath_execution::python::kernel_env::PackageSource;

/// What a folder's recorded environment is on this host, as a person is
/// told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentState {
    /// Made for this runtime: every kernel in the folder sees it.
    Made,
    /// Compiled against another runtime: kernels run without it until a
    /// person makes it again.
    OtherRuntime,
    /// Its directory is gone: kernels run without it.
    Missing,
    /// Its directory holds another list than it was recorded with: kernels
    /// run without it.
    Altered,
    /// Its lock could not be read from the artifact store.
    LockUnreadable,
}

impl EnvironmentState {
    /// What a person is told.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Made => "made for this runtime; every kernel working in the folder sees it",
            Self::OtherRuntime => {
                "made for another runtime; kernels run without it until `oath python add` makes \
                 it again"
            }
            Self::Missing => {
                "its directory is missing; kernels run without it until `oath python add` makes \
                 it again"
            }
            Self::Altered => {
                "its directory holds another list than was recorded; kernels run without it until \
                 `oath python add` makes it again"
            }
            Self::LockUnreadable => "its lock cannot be read; kernels run without it",
        }
    }
}

impl From<&OnHost> for EnvironmentState {
    fn from(found: &OnHost) -> Self {
        match found {
            OnHost::Made(_) => Self::Made,
            OnHost::OtherRuntime => Self::OtherRuntime,
            OnHost::Missing => Self::Missing,
            OnHost::Altered => Self::Altered,
        }
    }
}

/// A folder's packages, as `oath python packages` shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderPackagesView {
    /// The folder, canonical.
    pub folder: PathBuf,
    /// Its current record, if a person ever made one.
    pub record: Option<KernelEnvironment>,
    /// The hash-locked list, when there are requirements and it could be
    /// read.
    pub lock: Option<String>,
    /// What the environment is on this host, when there are requirements.
    pub state: Option<EnvironmentState>,
}

/// What an add or a remove did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The folder, canonical.
    pub folder: PathBuf,
    /// The folder's record as it now is.
    pub record: KernelEnvironment,
    /// The hash-locked list, when there are requirements.
    pub lock: Option<String>,
    /// Whether a new record was made; `false` when the folder already had
    /// exactly this, made for this runtime.
    pub changed: bool,
    /// Whether the environment was built now, rather than found made.
    pub built: bool,
}

/// A person's acts on folders' packages, over one store and data directory.
#[derive(Debug)]
pub struct FolderPackages {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    data_dir: PathBuf,
    reserved: ReservedDirectories,
}

impl FolderPackages {
    /// Over `db`, writing through `writer`, the environments under
    /// `data_dir`, refusing a folder `reserved` refuses a session.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        data_dir: &Path,
        reserved: ReservedDirectories,
    ) -> Self {
        Self {
            db,
            writer,
            artifacts,
            clock,
            data_dir: data_dir.to_path_buf(),
            reserved,
        }
    }

    /// The local user, recorded in the same commit when a store has never
    /// seen them, as a person's other acts at their terminal record them
    /// (`crate::host_commands`); anyone else must be recorded already.
    fn local_user_if_new(&self, by: PrincipalId) -> RuntimeResult<Vec<StateMutation>> {
        if oath_store::repository::principal::get(&self.db.reader()?, by)?.is_some() {
            return Ok(Vec::new());
        }
        if by != oath_core::principal::LOCAL_USER {
            return Err(RuntimeError::PrincipalNotFound(by));
        }
        Ok(vec![StateMutation::InsertPrincipal(Box::new(
            oath_core::principal::Principal {
                id: by,
                kind: oath_core::principal::PrincipalKind::User,
                display_name: Some(crate::session::LOCAL_PRINCIPAL.to_owned()),
                tenant_scope: None,
                status: oath_core::principal::PrincipalStatus::Active,
                created_at: self.clock.now(),
            },
        ))])
    }

    /// `folder`, canonical, if a session may work there: packages are a
    /// folder's whose kernels may run, and no session works in the home or
    /// the host's directories.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for one that is not a directory or
    /// in which no session may work, saying why.
    pub fn folder(&self, folder: &Path) -> RuntimeResult<PathBuf> {
        let canonical = std::fs::canonicalize(folder)
            .ok()
            .filter(|dir| dir.is_dir())
            .ok_or_else(|| {
                RuntimeError::Refused(format!("{} is not a directory", folder.display()))
            })?;
        if let Err(refused) = self.reserved.check_root(&canonical) {
            return Err(RuntimeError::Refused(format!(
                "no kernel works in this folder, so it has no packages: {refused}"
            )));
        }
        Ok(canonical)
    }

    /// Add `added` to `folder`'s packages as `by`: an added requirement
    /// naming a package the folder has replaces it. With nothing added, the
    /// folder's packages are made again for this runtime, as after an
    /// upgrade. Blocking: `uv` may download.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a folder no session may work
    /// in, nothing to add or make, or more than
    /// [`MAX_REQUIREMENTS`]; [`RuntimeError::Python`] for what `uv` could
    /// not resolve or install, naming why; and the store's error when the
    /// folder's packages changed meanwhile.
    pub fn add(
        &self,
        by: PrincipalId,
        folder: &Path,
        added: &[Requirement],
        source: &PackageSource,
    ) -> RuntimeResult<Recorded> {
        let folder = self.folder(folder)?;
        let root = oath_execution::isolation::open_root(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &folder,
            Some(&Attribution {
                principal_id: by,
                session_id: None,
                task_id: None,
                agent_id: None,
            }),
        )?;
        let current = environment_repo::current(&self.db.reader()?, root.id)?;
        let had: Vec<Requirement> = match &current {
            Some(record) => record.parsed()?,
            None => Vec::new(),
        };
        if added.is_empty() && had.is_empty() {
            return Err(RuntimeError::Refused(
                "name a requirement to add: the folder has no packages to make again".into(),
            ));
        }
        let wanted = with_added(&had, added);
        if wanted.len() > MAX_REQUIREMENTS {
            return Err(RuntimeError::Refused(format!(
                "a folder holds at most {MAX_REQUIREMENTS} requirements; this would make {}",
                wanted.len()
            )));
        }
        self.record(by, folder, root.id, current, &wanted, source)
    }

    /// Remove the packages `names` names from `folder`'s, as `by`, matched
    /// as PEP 503 normalizes a name. Removing the last records that the
    /// folder's kernels have none. Blocking: `uv` may download.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a folder no session may work
    /// in, one with no packages, or a name the folder has no requirement
    /// for, naming each, nothing being removed; otherwise as
    /// [`FolderPackages::add`].
    pub fn remove(
        &self,
        by: PrincipalId,
        folder: &Path,
        names: &[String],
        source: &PackageSource,
    ) -> RuntimeResult<Recorded> {
        let folder = self.folder(folder)?;
        let reader = self.db.reader()?;
        let root = folder
            .to_str()
            .map(|path| workspace_repo::find_root(&reader, path))
            .transpose()?
            .flatten();
        let current = match &root {
            Some(root) => environment_repo::current(&reader, root.id)?,
            None => None,
        };
        drop(reader);
        let (Some(root), Some(record)) = (root, current.filter(|r| !r.requirements.is_empty()))
        else {
            return Err(RuntimeError::Refused(format!(
                "{} has no packages to remove",
                folder.display()
            )));
        };
        let had = record.parsed()?;
        let wanted = without(&had, names).map_err(|unknown| {
            RuntimeError::Refused(format!(
                "the folder has no requirement for {}: nothing was removed",
                unknown.join(", ")
            ))
        })?;
        self.record(by, folder, root.id, Some(record), &wanted, source)
    }

    /// `folder`'s packages, and what they are on this host.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a folder no session may work
    /// in, and the store's error when it cannot be read.
    pub fn packages(&self, folder: &Path) -> RuntimeResult<FolderPackagesView> {
        let folder = self.folder(folder)?;
        let reader = self.db.reader()?;
        let record = match folder
            .to_str()
            .map(|path| workspace_repo::find_root(&reader, path))
            .transpose()?
            .flatten()
        {
            Some(root) => environment_repo::current(&reader, root.id)?,
            None => None,
        };
        drop(reader);
        let (lock, state) = match &record {
            Some(KernelEnvironment {
                lock_artifact_id: Some(lock),
                digest: Some(digest),
                ..
            }) => match self.artifacts.get(*lock) {
                Ok(bytes) => {
                    let state = EnvironmentState::from(
                        &KernelEnvironments::new(&self.data_dir).on_host(digest, &bytes),
                    );
                    (
                        Some(String::from_utf8_lossy(&bytes).into_owned()),
                        Some(state),
                    )
                }
                Err(_) => (None, Some(EnvironmentState::LockUnreadable)),
            },
            _ => (None, None),
        };
        Ok(FolderPackagesView {
            folder,
            record,
            lock,
            state,
        })
    }

    fn record(
        &self,
        by: PrincipalId,
        folder: PathBuf,
        workspace_id: WorkspaceId,
        current: Option<KernelEnvironment>,
        wanted: &[Requirement],
        source: &PackageSource,
    ) -> RuntimeResult<Recorded> {
        let texts: Vec<String> = wanted.iter().map(|r| r.as_str().to_owned()).collect();
        let (lock, digest, lock_artifact_id, built) = if wanted.is_empty() {
            (None, None, None, false)
        } else {
            let runtime = ManagedPython::new(&self.data_dir).install()?;
            let made = KernelEnvironments::new(&self.data_dir).make(&runtime, wanted, source)?;
            // The same requirements, made for this runtime as they were:
            // nothing changed, and nothing is recorded.
            if let Some(record) = &current
                && record.requirements == texts
                && record.digest.as_ref() == Some(&made.environment.digest)
            {
                return Ok(Recorded {
                    folder,
                    record: record.clone(),
                    lock: Some(made.lock),
                    changed: false,
                    built: made.newly,
                });
            }
            let artifact = self.artifacts.put(
                made.lock.as_bytes(),
                PutRequest::new(ArtifactKind::Blob, "text/plain")
                    .retention(RetentionClass::Durable),
            )?;
            (
                Some(made.lock),
                Some(made.environment.digest),
                Some(artifact.id),
                made.newly,
            )
        };
        if lock.is_some() {
            // The environment in place and its lock stored, the folder's
            // record not committed (row): the folder keeps what it had, and the
            // person's next `add` finds it made.
            oath_core::failpoint!("kernel_environment.placed");
        }
        let record = KernelEnvironment {
            id: self.writer.ids().next(),
            workspace_id,
            requirements: texts,
            lock_artifact_id,
            digest,
            runtime_version: oath_execution::python::sources::PYTHON_VERSION.to_owned(),
            replaces: current.as_ref().map(|r| r.id),
            recorded_by: by,
            recorded_at: self.clock.now(),
            replaced_at: None,
        };
        let mut mutations = self.local_user_if_new(by)?;
        mutations.push(StateMutation::RecordKernelEnvironment(Box::new(
            record.clone(),
        )));
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::workspace(workspace_id),
                    self.clock.now(),
                    DomainEvent::KernelEnvironmentRecorded(KernelEnvironmentRecorded::from(
                        &record,
                    )),
                )
                .principal(by)
                .build(),
                mutations,
            )
            .map_err(|error| match error {
                StoreError::InvalidTransition { .. } => RuntimeError::Refused(
                    "the folder's packages changed while these were being made; run the command \
                     again"
                        .into(),
                ),
                other => other.into(),
            })?;
        Ok(Recorded {
            folder,
            record,
            lock,
            changed: true,
            built,
        })
    }
}
