//! A restore point's scan's fixture: a folder, a host over it with a restore
//! store, and recording a scan as the runtime does, shared by
//! `restore_scan` and `handle_races`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::World;
use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef, UserMessageReceived};
use oath_core::ids::WorkspaceId;
use oath_core::restore::{EntryState, WorkspaceScan, WorkspaceScanStatus};
use oath_core::time::Clock;
use oath_execution::isolation::restore::{RestoreScan, ScanBounds, ScanRequest, UndoPaths};
use oath_execution::isolation::{Attribution, WorkspaceService};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::restore as rows;
use oath_store::restore::{RestoreStore, ScanState, state};

/// What a file outside the folder holds: never to be read or stored.
pub(crate) const SECRET: &str = "outside the folder\n";

/// A folder, a host over it, and its restore store.
pub(crate) struct Lab {
    pub(crate) world: World,
    /// The folder, canonical.
    pub(crate) folder: PathBuf,
    /// A directory beside it, outside the folder.
    pub(crate) outside: PathBuf,
    pub(crate) store: Arc<RestoreStore>,
    /// The artifact store a restore's plan is kept in.
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) service: WorkspaceService,
    pub(crate) root: WorkspaceId,
}

impl Lab {
    /// A lab whose folder `make` fills before its root is opened.
    pub(crate) fn new(make: impl FnOnce(&Path)) -> Self {
        Self::with_git(true, make)
    }

    pub(crate) fn with_git(git: bool, make: impl FnOnce(&Path)) -> Self {
        Self::built(git, make, |service| service)
    }

    /// A lab whose host is `adjust`ed before its root is opened.
    pub(crate) fn built(
        git: bool,
        make: impl FnOnce(&Path),
        adjust: impl FnOnce(WorkspaceService) -> WorkspaceService,
    ) -> Self {
        let world = World::new();
        let folder = world.dir.path().join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        make(&folder);
        let folder = folder.canonicalize().unwrap();
        let outside = world.dir.path().join("outside");
        std::fs::create_dir_all(outside.join("tree")).unwrap();
        std::fs::write(outside.join("secret.txt"), SECRET).unwrap();
        std::fs::write(outside.join("tree/secret.txt"), SECRET).unwrap();
        let outside = outside.canonicalize().unwrap();
        let store = Arc::new(
            RestoreStore::open(
                world.dir.path().join("data/restore"),
                Arc::clone(&world.db),
                world.clock.clone() as Arc<dyn Clock>,
            )
            .unwrap(),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("data/artifacts"),
                Arc::clone(&world.db),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let service = WorkspaceService::new(
            Arc::clone(&world.db),
            Arc::clone(&world.writer),
            Arc::clone(&artifacts),
            world.clock.clone() as Arc<dyn Clock>,
            &world.dir.path().join("state"),
        )
        .unwrap()
        .with_restore_store(Arc::clone(&store));
        let service = adjust(if git { service } else { service.without_git() });
        let root = service.open_root(&folder, Some(&by(&world))).unwrap().id;
        Self {
            world,
            folder,
            outside,
            store,
            artifacts,
            service,
            root,
        }
    }

    /// The lab another process of this test made in `world`'s directory,
    /// its root `root`, opened again: for a restore's kill test's helper.
    pub(crate) fn reopen(world: World, git: bool, root: WorkspaceId) -> Self {
        let folder = world.dir.path().join("folder");
        Self::reopen_at(world, git, root, folder)
    }

    /// As [`Self::reopen`], its root the folder `folder`, another root of
    /// the same store: a folder within the first lab's, for one.
    pub(crate) fn reopen_at(world: World, git: bool, root: WorkspaceId, folder: PathBuf) -> Self {
        let folder = folder.canonicalize().unwrap();
        let outside = world.dir.path().join("outside").canonicalize().unwrap();
        let store = Arc::new(
            RestoreStore::open(
                world.dir.path().join("data/restore"),
                Arc::clone(&world.db),
                world.clock.clone() as Arc<dyn Clock>,
            )
            .unwrap(),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("data/artifacts"),
                Arc::clone(&world.db),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let service = WorkspaceService::new(
            Arc::clone(&world.db),
            Arc::clone(&world.writer),
            Arc::clone(&artifacts),
            world.clock.clone() as Arc<dyn Clock>,
            &world.dir.path().join("state"),
        )
        .unwrap()
        .with_restore_store(Arc::clone(&store));
        let service = if git { service } else { service.without_git() };
        Self {
            world,
            folder,
            outside,
            store,
            artifacts,
            service,
            root,
        }
    }

    /// A scan of the folder within `bounds`.
    pub(crate) fn scan_within(&self, bounds: ScanBounds, undo: UndoPaths) -> RestoreScan {
        self.service
            .scan_folder(&ScanRequest {
                workspace_id: self.root,
                bounds,
                resumed: false,
                undo,
            })
            .unwrap()
    }

    pub(crate) fn scan(&self) -> RestoreScan {
        self.scan_within(bounds(), UndoPaths::none())
    }

    /// Record `scan` as the runtime does: its state stored, whole or a
    /// difference, its row and what it holds committed in one last commit that
    /// checks again every content it reused, and the host's cache told; then
    /// its locks let go.
    pub(crate) fn record(&self, scan: RestoreScan) -> WorkspaceScan {
        self.record_telling(scan, true)
    }

    /// As [`Self::record`], the host's cache never told: as a host killed
    /// after the commit and before the cache was written leaves it.
    pub(crate) fn record_unremembered(&self, scan: RestoreScan) -> WorkspaceScan {
        self.record_telling(scan, false)
    }

    fn record_telling(&self, mut scan: RestoreScan, tell: bool) -> WorkspaceScan {
        let latest = scan.latest.as_ref();
        let (whole, bytes) = state::next_blob(latest, &scan.state);
        let (digest, _) = self.store.put(&bytes).unwrap();
        let before = latest.map_or_else(ScanState::new, |latest| (*latest.state).clone());
        let seq = rows::latest_scan(&self.world.db.reader().unwrap(), self.root)
            .unwrap()
            .map_or(1, |latest| latest.seq + 1);
        let row = WorkspaceScan {
            id: self.world.ids.next_id(),
            workspace_id: self.root,
            seq,
            whole,
            state_digest: Some(digest),
            status: WorkspaceScanStatus::Kept,
            coverage: scan.coverage,
            not_kept: scan.not_kept.clone(),
            entries: scan.state.len() as u64,
            stored_bytes: scan.stored_bytes,
            taken_at: self.world.now(),
        };
        let changes = before.holder_changes(&scan.state);
        let event = NewEvent::builder(
            StreamRef::session(self.world.session_id),
            self.world.now(),
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline("a scan").unwrap(),
                attachments: Vec::new(),
            }),
        )
        .id(self.world.ids.next_id())
        .session(self.world.session_id)
        .build();
        {
            let scanned = &scan;
            self.store
                .commit_naming(
                    &self.world.writer,
                    &scanned.reused,
                    &mut |digest| scanned.restage(digest),
                    &mut || {
                        vec![(
                            event.clone(),
                            vec![
                                StateMutation::InsertWorkspaceScan(Box::new(row.clone())),
                                StateMutation::HoldRestoreContents {
                                    workspace_id: self.root,
                                    seq,
                                    changes: changes.clone(),
                                },
                            ],
                        )]
                    },
                )
                .unwrap();
        }
        if tell {
            self.service.remember_scan(&scan, &row).unwrap();
        }
        drop(scan.release());
        row
    }

    /// The content the store keeps for `digest`.
    pub(crate) fn content(&self, entry: &EntryState) -> Vec<u8> {
        self.store
            .read(entry.digest.as_ref().expect("kept"))
            .unwrap()
    }
}

/// Who opens the root.
pub(crate) fn by(world: &World) -> Attribution {
    Attribution {
        principal_id: world.principal_id,
        session_id: Some(world.session_id),
        task_id: Some(world.task_id),
        agent_id: Some(world.agent_id),
    }
}

/// The host's bounds with no tick and no disk floor, so a test's files,
/// made a moment before, are trusted by the next scan, and a small test
/// disk stores what it is given.
pub(crate) fn bounds() -> ScanBounds {
    ScanBounds {
        tick: Duration::ZERO,
        disk_floor: 0,
        ..ScanBounds::HOST
    }
}

pub(crate) fn entry<'s>(scan: &'s RestoreScan, path: &str) -> &'s EntryState {
    scan.state
        .get(path)
        .unwrap_or_else(|| panic!("{path} is not recorded: {:?}", paths(scan)))
}

pub(crate) fn paths(scan: &RestoreScan) -> Vec<String> {
    scan.state.iter().map(|(path, _)| path.to_owned()).collect()
}

pub(crate) fn write(at: &Path, relative: &str, content: &str) {
    let path = at.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

pub(crate) fn mode(at: &Path, relative: &str, mode: u32) {
    std::fs::set_permissions(at.join(relative), std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Run host Git's own `git` at `dir`, as a person would, for a fixture.
pub(crate) fn git_at(dir: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A repository at `dir`, everything in it committed.
pub(crate) fn committed(dir: &Path) {
    git_at(dir, &["init", "-q"]);
    git_at(dir, &["add", "-A"]);
    git_at(dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
}

pub(crate) fn fifo(at: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        at,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
}
