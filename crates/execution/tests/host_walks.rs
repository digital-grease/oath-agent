//! The host's walks of a folder a process can write are bounded in bytes,
//! entries and time, and say a result past a bound is partial, or refuse it,
//! rather than take it for whole (the review's).
//!
//! The swaps between a walk's listing and its opening are in
//! `handle_races.rs`, which needs the failpoints; these need none.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use common::World;
use oath_core::time::Clock;
use oath_core::workspace::WorkspaceMode;
use oath_execution::capability::filesystem::{FilesystemCapability, PatchRequest};
use oath_execution::isolation::manifest;
use oath_execution::isolation::walk::{Bounds, Partial, TooLarge};
use oath_execution::isolation::{Attribution, WorkspaceError, WorkspaceService};
use oath_execution::{CapabilityContext, LocalFilesystem, Unjournaled, WorkspaceRoot};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

/// A gibibyte, the most a sandbox lets one file be.
const GIB: u64 = 1024 * 1024 * 1024;

struct Lab {
    world: World,
    workspace: std::path::PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "one\ntwo\n").unwrap();
        for capability in ["filesystem.read", "filesystem.write"] {
            world.store_grant(&world.host_grant(capability));
        }
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                Arc::clone(&world.db),
                world.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            world,
            workspace,
            artifacts,
        }
    }

    fn filesystem(&self) -> LocalFilesystem {
        LocalFilesystem::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            Arc::new(self.world.broker(Vec::new())),
            Arc::clone(&self.artifacts),
        )
    }

    fn patch(&self, fs: &LocalFilesystem) -> oath_execution::capability::filesystem::PatchOutcome {
        let request: PatchRequest = serde_json::from_value(serde_json::json!({
            "path": "src/lib.rs",
            "operations": [{ "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                             "content": "ONE" }],
        }))
        .unwrap();
        let context = CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        };
        let authorization = fs.authorize_patch(&context, &request).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(fs.patch_authorized(authorization, &request, &mut Unjournaled))
            .unwrap()
    }

    /// A sparse file of `size` bytes at `relative`: no disk, and a size the
    /// host would read whole without a bound.
    fn sparse(&self, relative: &str, size: u64) {
        let file = std::fs::File::create(self.workspace.join(relative)).unwrap();
        file.set_len(size).unwrap();
    }

    fn service(&self, bounds: Bounds) -> (WorkspaceService, Attribution) {
        let service = WorkspaceService::new(
            Arc::clone(&self.world.db),
            Arc::clone(&self.world.writer),
            Arc::clone(&self.artifacts),
            self.world.clock.clone() as Arc<dyn Clock>,
            &self.world.dir.path().join("state"),
        )
        .unwrap()
        .without_git()
        .with_walk_bounds(bounds);
        let by = Attribution {
            principal_id: self.world.principal_id,
            session_id: Some(self.world.session_id),
            task_id: Some(self.world.task_id),
            agent_id: Some(self.world.agent_id),
        };
        (service, by)
    }
}

// A thousand sparse 1 GiB files, which cost no disk, leave a patch completing
// within its bound: its revision is absent, and the patch says it was not
// computed and why.
#[test]
fn a_thousand_sparse_files_leave_a_patch_complete_its_revision_absent_and_said_so() {
    let lab = Lab::new();
    std::fs::create_dir(lab.workspace.join("sparse")).unwrap();
    for i in 0..1000 {
        lab.sparse(&format!("sparse/{i:04}"), GIB);
    }
    let started = std::time::Instant::now();
    let outcome = lab.patch(&lab.filesystem());
    assert!(
        started.elapsed() < Bounds::HOST.time,
        "within its bound: {:?}",
        started.elapsed()
    );
    assert_eq!(outcome.workspace_revision, None, "{outcome:?}");
    let why = outcome.revision_not_computed.unwrap();
    assert!(why.contains("4096 MiB"), "{why}");
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("src/lib.rs")).unwrap(),
        "ONE\ntwo\n",
        "the patch itself is done"
    );
}

// A scan stops at each of its bounds and says which; the manifest a caller
// takes whole is refused past one.
#[test]
fn a_scan_past_each_bound_is_partial_and_says_which() {
    let lab = Lab::new();
    for i in 0..10 {
        std::fs::write(lab.workspace.join(format!("f{i}")), "0123456789").unwrap();
    }
    let whole = manifest::scan_within(&lab.workspace, Bounds::HOST).unwrap();
    assert_eq!(whole.partial, None);
    assert_eq!(whole.manifest.files.len(), 11);
    let bytes = Bounds {
        bytes: 50,
        ..Bounds::HOST
    };
    assert_eq!(
        manifest::scan_within(&lab.workspace, bytes)
            .unwrap()
            .partial,
        Some(Partial::Bytes(50))
    );
    let entries = Bounds {
        entries: 5,
        ..Bounds::HOST
    };
    let scanned = manifest::scan_within(&lab.workspace, entries).unwrap();
    assert_eq!(scanned.partial, Some(Partial::Entries(5)));
    assert!(scanned.manifest.files.len() <= 5);
    let time = Bounds {
        time: Duration::ZERO,
        ..Bounds::HOST
    };
    assert_eq!(
        manifest::scan_within(&lab.workspace, time).unwrap().partial,
        Some(Partial::Time(Duration::ZERO))
    );
    // Past the host's bytes, a whole manifest is refused, never partial.
    lab.sparse("huge", 5 * GIB);
    let error = manifest::scan(&lab.workspace).unwrap_err();
    assert_eq!(
        TooLarge::of(&error),
        Some(TooLarge(Partial::Bytes(Bounds::HOST.bytes)))
    );
}

// A copy view past its bound is refused, the folder said too large to copy,
// rather than given as a partial copy taken for whole; and a change set made of
// a view past its bound is refused as unpublishable.
#[test]
fn a_copy_view_past_its_bound_is_refused_as_too_large() {
    let lab = Lab::new();
    for i in 0..10 {
        std::fs::write(lab.workspace.join(format!("f{i}")), "0123456789").unwrap();
    }
    let small = Bounds {
        entries: 5,
        ..Bounds::HOST
    };
    let (service, by) = lab.service(small);
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    for mode in [WorkspaceMode::OverlayRw, WorkspaceMode::SnapshotRo] {
        let refused = service.create_view(root.id, mode, None, &by).unwrap_err();
        assert!(
            matches!(&refused, WorkspaceError::Refused { reason }
                if reason.contains("too large to copy") && reason.contains("5 entries")),
            "{refused}"
        );
    }
    // Past its bytes as well as its entries.
    let (by_bytes, by) = lab.service(Bounds {
        bytes: 50,
        ..Bounds::HOST
    });
    let refused = by_bytes
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &by)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason }
            if reason.contains("too large to copy") && reason.contains("MiB")),
        "{refused}"
    );
    let staging = lab.world.dir.path().join("state/workspaces/.staging");
    assert_eq!(
        std::fs::read_dir(staging).unwrap().count(),
        0,
        "no partial copy is left"
    );

    let (whole, by) = lab.service(Bounds::HOST);
    let root = whole.open_root(&lab.workspace, Some(&by)).unwrap();
    let view = whole
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &by)
        .unwrap();
    for i in 0..10 {
        std::fs::write(whole.directory(&view).join(format!("g{i}")), "x").unwrap();
    }
    let (bounded, by) = lab.service(Bounds {
        entries: 15,
        ..Bounds::HOST
    });
    let refused = bounded.finalize(view.id, Vec::new(), &by).unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Unpublishable { reason }
            if reason.contains("15 entries")),
        "{refused}"
    );
}

// A search follows a link inside the folder, to a file or a directory, and
// keeps it only inside; it enters each directory once, by its own path first,
// so a cycle of links ends and a file is found once under its own name.
#[test]
fn a_search_follows_links_inside_once_and_a_cycle_of_links_ends() {
    let lab = Lab::new();
    std::fs::write(lab.workspace.join("src/lib.rs"), "needle\n").unwrap();
    std::os::unix::fs::symlink("src", lab.workspace.join("alias")).unwrap();
    std::os::unix::fs::symlink("..", lab.workspace.join("src/up")).unwrap();
    std::os::unix::fs::symlink("src/lib.rs", lab.workspace.join("top.rs")).unwrap();
    let outside = lab.world.dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("far.rs"), "needle\n").unwrap();
    std::os::unix::fs::symlink(&outside, lab.workspace.join("far")).unwrap();
    let fs = lab.filesystem();
    let context = CapabilityContext {
        principal_id: lab.world.principal_id,
        agent_id: lab.world.agent_id,
        task_id: lab.world.task_id,
        session_id: lab.world.session_id,
        workspace_id: lab.world.workspace_id,
        operation: None,
    };
    let results = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(fs.search(
            &context,
            &oath_execution::capability::filesystem::SearchRequest {
                query: "needle".into(),
                root: None,
                glob: None,
                limit: None,
            },
        ))
        .unwrap();
    let hits: Vec<&str> = results.hits.iter().map(|hit| hit.path.as_str()).collect();
    assert_eq!(hits, ["src/lib.rs", "top.rs"], "{results:?}");
    assert!(!results.truncated);
}

/// This process's soft bound on descriptors lowered to `limit` until it is
/// dropped, then given back, so a test's directory is removed whole: a
/// removal holds a descriptor for each level of a tree, and one past the
/// bound would leave the tree behind, silently. Declared after the lab, so it
/// is dropped first.
struct FewerDescriptors(Option<u64>);

impl FewerDescriptors {
    fn to(limit: u64) -> Self {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let was = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(limit),
                maximum: was.maximum,
            },
        )
        .unwrap();
        Self(was.current)
    }
}

impl Drop for FewerDescriptors {
    fn drop(&mut self) {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let maximum = getrlimit(Resource::Nofile).maximum;
        let _ = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: self.0,
                maximum,
            },
        );
    }
}

// The protected walk's discipline: a walk holds a bounded set of directory
// handles, so a chain of directories deeper than a process's descriptors are
// many is walked whole, each directory let go on the way down opened again on
// the way up.
#[test]
fn a_walk_deeper_than_the_descriptors_a_process_may_hold_is_walked_whole() {
    let lab = Lab::new();
    let mut deep = lab.workspace.join("chain");
    for _ in 0..300 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("bottom.rs"), "x").unwrap();
    std::fs::write(lab.workspace.join("chain/top.rs"), "x").unwrap();
    // This test's own process, which nextest gives it alone: far fewer
    // descriptors than the chain is deep, given back before the lab's
    // directory is removed, whose removal holds one a level.
    let _fewer = FewerDescriptors::to(128);
    let scanned = manifest::scan(&lab.workspace).unwrap();
    assert_eq!(scanned.files.len(), 3, "{:?}", scanned.files.keys());
    assert!(
        scanned
            .files
            .keys()
            .any(|path| path.ends_with("/d/bottom.rs") && path.len() > 600)
    );
    assert!(scanned.files.contains_key("chain/top.rs"));
}

// A walk's time is counted while a file is hashed, not only between entries, so
// one large file cannot hold it past its bound.
#[test]
fn a_walk_hashing_a_large_file_stops_at_its_time() {
    let lab = Lab::new();
    lab.sparse("large", 3 * GIB);
    let bounds = Bounds {
        time: Duration::from_millis(100),
        ..Bounds::HOST
    };
    let started = std::time::Instant::now();
    let scanned = manifest::scan_within(&lab.workspace, bounds).unwrap();
    assert_eq!(
        scanned.partial,
        Some(Partial::Time(Duration::from_millis(100)))
    );
    assert!(!scanned.manifest.files.contains_key("large"));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

// A search past its walk's bounds says it was cut short.
#[test]
fn a_search_past_its_walks_bounds_says_it_was_truncated() {
    let lab = Lab::new();
    for i in 0..10 {
        std::fs::write(lab.workspace.join(format!("f{i}.rs")), "needle\n").unwrap();
    }
    let fs = lab.filesystem().with_walk_bounds(Bounds {
        entries: 3,
        ..Bounds::HOST
    });
    let context = CapabilityContext {
        principal_id: lab.world.principal_id,
        agent_id: lab.world.agent_id,
        task_id: lab.world.task_id,
        session_id: lab.world.session_id,
        workspace_id: lab.world.workspace_id,
        operation: None,
    };
    let results = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(fs.search(
            &context,
            &oath_execution::capability::filesystem::SearchRequest {
                query: "needle".into(),
                root: None,
                glob: None,
                limit: None,
            },
        ))
        .unwrap();
    assert!(results.truncated, "{results:?}");
    assert!(results.hits.len() <= 3, "{results:?}");
}

/// Run git in `dir`, configured by nothing of the person's.
fn git(dir: &std::path::Path, args: &[&str]) {
    let ran = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(ran.status.success(), "{ran:?}");
}

// A read-only snapshot made as a worktree, which no copy bounded, is refused
// when making it read-only passes its bound, so no view is recorded read-only
// that is not.
#[test]
fn a_worktree_snapshot_past_its_bound_is_refused_not_left_writable() {
    let lab = Lab::new();
    for i in 0..10 {
        std::fs::write(lab.workspace.join(format!("f{i}")), "x").unwrap();
    }
    git(&lab.workspace, &["init", "-q"]);
    git(&lab.workspace, &["add", "-A"]);
    git(&lab.workspace, &["commit", "-q", "-m", "init"]);
    let service = WorkspaceService::new(
        Arc::clone(&lab.world.db),
        Arc::clone(&lab.world.writer),
        Arc::clone(&lab.artifacts),
        lab.world.clock.clone() as Arc<dyn Clock>,
        &lab.world.dir.path().join("state"),
    )
    .unwrap()
    .with_walk_bounds(Bounds {
        entries: 5,
        ..Bounds::HOST
    });
    let by = Attribution {
        principal_id: lab.world.principal_id,
        session_id: Some(lab.world.session_id),
        task_id: Some(lab.world.task_id),
        agent_id: Some(lab.world.agent_id),
    };
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    let refused = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &by)
        .unwrap_err();
    assert!(
        matches!(&refused, WorkspaceError::Refused { reason }
            if reason.contains("too large to make read-only")),
        "{refused}"
    );
}

// A read-only view with a directory its process made unreadable is removed
// whole, each directory given its owner's bits back through a handle that names
// it.
#[test]
fn a_read_only_view_with_an_unreadable_directory_is_removed_whole() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace.join("src/inner")).unwrap();
    std::fs::write(lab.workspace.join("src/inner/x"), "x").unwrap();
    let (service, by) = lab.service(Bounds::HOST);
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    let view = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &by)
        .unwrap();
    let dir = service.directory(&view);
    std::fs::set_permissions(dir.join("src"), std::fs::Permissions::from_mode(0o000)).unwrap();
    service.discard(view.id, "done", &by).unwrap();
    assert!(
        std::fs::symlink_metadata(&dir).is_err(),
        "the view is removed whole"
    );
}

// A fixture's directory holding a tree made read-only, one directory of it
// unreadable and a link in it to a directory outside, is removed whole by this
// binary's helper, and the directory the link reaches is given nothing.
#[test]
fn a_fixtures_read_only_tree_is_removed_whole_and_nothing_outside_is_changed() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let outside = tempfile::tempdir().unwrap();
    mode(outside.path(), 0o555);
    let dir = crate::common::tempdir().unwrap();
    let view = dir.path().join("state/workspaces/view");
    std::fs::create_dir_all(view.join("src/inner")).unwrap();
    std::fs::write(view.join("src/inner/lib.rs"), "pub fn f() {}\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), view.join("out")).unwrap();
    mode(&view.join("src/inner"), 0o000);
    mode(&view.join("src"), 0o555);
    mode(&view, 0o555);
    let left = dir.path().to_owned();
    drop(dir);
    assert!(
        std::fs::symlink_metadata(&left).is_err(),
        "nothing of the fixture is left behind"
    );
    let given = std::fs::metadata(outside.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    mode(outside.path(), 0o755);
    assert_eq!(given, 0o555, "the directory outside is given nothing");
}
