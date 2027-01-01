//! The file tools and the host's walkers act on what they authorized, however
//! a process writing the same folder swaps a directory or a file for a link
//! while they run (the review's).
//!
//! Each swap is made at the exact moment between the host's resolution, or
//! its walk's listing, and its use, by a function the test arms at the
//! failpoint `file.resolved` or `isolation.listed`, never by racing a loop against
//! the host. So this binary is built only with the `fault-injection` feature:
//!
//! ```text
//! cargo nextest run -p oath-execution --features fault-injection --test handle_races
//! ```
//!
//! Host Git too: an ignore file swapped for a FIFO between the host's judgement of it
//! on its handle and Git's read of it by name, at `git.ignore_asked`, which the
//! deadline ends.
//!
//! An armed function runs at every reach of its point in this process, so
//! each acts only on a subject naming its own temporary directory.

#[path = "common/mod.rs"]
mod common;
#[path = "restore_races.rs"]
mod restore_races;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::World;
use oath_core::event::DispatchedFile;
use oath_core::failpoint::call_at;
use oath_core::time::Clock;
use oath_core::workspace::{WorkspaceManifest, WorkspaceMode};
use oath_execution::capability::content_hash;
use oath_execution::capability::filesystem::{
    CHANGED_SINCE_RESOLVED, FilesystemCapability, PatchRequest, ReadRequest, SearchRequest,
};
use oath_execution::isolation::manifest;
use oath_execution::isolation::{Attribution, WorkspaceService};
use oath_execution::{
    CapabilityContext, CapabilityError, CapabilityResult, DispatchMark, LocalFilesystem,
    WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

/// What an outside file holds: never to be read, sent, hashed or changed.
const SECRET: &str = "outside the folder\n";

/// Records each mark it is asked to make.
#[derive(Default)]
struct Marks(Vec<Vec<DispatchedFile>>);

impl DispatchMark for Marks {
    fn dispatched(&mut self, files: Vec<DispatchedFile>) -> CapabilityResult<()> {
        self.0.push(files);
        Ok(())
    }
}

struct Lab {
    world: World,
    /// The workspace, canonical, as the host names it in a subject.
    workspace: PathBuf,
    /// A directory beside it, outside the folder, holding what a swapped
    /// link points at.
    outside: PathBuf,
    fs: LocalFilesystem,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "one\ntwo\n").unwrap();
        let workspace = workspace.canonicalize().unwrap();
        let outside = world.dir.path().join("outside");
        std::fs::create_dir_all(outside.join("src")).unwrap();
        // The outside directory a swapped `src` points at holds what the
        // tools would reach through it, to be tempted.
        std::fs::write(outside.join("src/lib.rs"), SECRET).unwrap();
        std::fs::write(outside.join("secret.txt"), SECRET).unwrap();
        let outside = outside.canonicalize().unwrap();
        for capability in [
            "filesystem.read",
            "filesystem.create",
            "filesystem.write",
            "filesystem.delete",
            "filesystem.rename",
        ] {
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
        let fs = LocalFilesystem::new(
            WorkspaceRoot::open(&workspace).unwrap(),
            Arc::new(world.broker(Vec::new())),
            artifacts,
        );
        Self {
            world,
            workspace,
            outside,
            fs,
        }
    }

    fn context(&self) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: None,
        }
    }

    fn patch(
        &self,
        request: serde_json::Value,
        marks: &mut Marks,
    ) -> CapabilityResult<oath_execution::capability::filesystem::PatchOutcome> {
        let request: PatchRequest = serde_json::from_value(request).unwrap();
        let authorization = self.fs.authorize_patch(&self.context(), &request)?;
        runtime().block_on(self.fs.patch_authorized(authorization, &request, marks))
    }

    /// Every file outside the folder, with its content and mode: what no
    /// call may change.
    fn outside_now(&self) -> Vec<(PathBuf, Vec<u8>, u32)> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut found = Vec::new();
        let mut stack = vec![self.outside.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    stack.push(path.clone());
                    found.push((path, Vec::new(), metadata.permissions().mode()));
                } else {
                    let bytes = std::fs::read(&path).unwrap_or_default();
                    found.push((path, bytes, metadata.permissions().mode()));
                }
            }
        }
        found.sort();
        found
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Put a link to `to` where `at` is, the original moved aside within the
/// folder, as a process writing the folder would.
fn swap_for_link(at: &Path, to: &Path) {
    let aside = at.with_extension("aside");
    std::fs::rename(at, &aside).unwrap();
    std::os::unix::fs::symlink(to, at).unwrap();
}

/// Arm `point` to run `swap` once, at the first reach whose subject is
/// `subject`, and count the reaches of that subject.
fn arm_once(
    point: &'static str,
    subject: String,
    swap: impl Fn() + Send + Sync + 'static,
) -> (oath_core::failpoint::CallGuard, Arc<AtomicUsize>) {
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reached);
    let guard = call_at(point, move |at| {
        if at == subject && seen.fetch_add(1, Ordering::SeqCst) == 0 {
            swap();
        }
    });
    (guard, reached)
}

/// The two swaps: the directory on the way, `src`, for a link to a directory
/// outside; and the file itself for a link to a file outside.
#[derive(Debug, Clone, Copy)]
enum Swap {
    Ancestor,
    Leaf,
}

impl Swap {
    const ALL: [Self; 2] = [Self::Ancestor, Self::Leaf];

    fn make(self, lab: &Lab, leaf: &str) -> impl Fn() + Send + Sync + 'static {
        let workspace = lab.workspace.clone();
        let outside = lab.outside.clone();
        let leaf = leaf.to_owned();
        move || match self {
            Self::Ancestor => swap_for_link(&workspace.join("src"), &outside.join("src")),
            Self::Leaf => {
                let at = workspace.join(&leaf);
                if at.exists() || std::fs::symlink_metadata(&at).is_ok() {
                    swap_for_link(&at, &outside.join("secret.txt"));
                } else {
                    std::os::unix::fs::symlink(outside.join("secret.txt"), &at).unwrap();
                }
            }
        }
    }
}

fn changed(error: &CapabilityError) -> bool {
    matches!(error, CapabilityError::PatchConflict { detail, .. } if detail == CHANGED_SINCE_RESOLVED)
}

// ── The file tools ───────────────────────────────────────────────────

// A read whose directory or file is swapped for a link out of the folder after
// its resolution reads nothing outside, and fails as a changed precondition.
#[test]
fn a_read_swapped_after_its_resolution_reads_nothing_outside_and_fails_as_changed() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let before = lab.outside_now();
        let subject = format!("read {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let read = runtime().block_on(lab.fs.read_authorized(
            authorization,
            &ReadRequest {
                path: "src/lib.rs".into(),
                first_line: None,
                last_line: None,
            },
        ));
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
        let error = read.unwrap_err();
        assert!(changed(&error), "{swap:?}: {error}");
        assert_eq!(lab.outside_now(), before, "{swap:?}");
    }
}

// A remote delegation's file swapped for a link out of the folder after its
// resolution is never read to be sent.
#[test]
fn a_file_to_send_swapped_after_its_resolution_is_never_read() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let subject = format!("read {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let sent = lab.fs.read_to_send(&authorization, "src/lib.rs", 1 << 20);
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
        let error = sent.unwrap_err();
        assert!(changed(&error), "{swap:?}: {error}");
    }
}

// A repository's configuration judged clean when a read was authorized, and
// given a credential between that judgment and the read, is not returned: the
// read and a file sent away judge again from the bytes they read.
#[test]
fn a_configuration_given_a_credential_before_its_read_is_not_returned() {
    let lab = Lab::new();
    let credential = "[remote \"o\"]\n\turl = https://u:s3cr3t@example.com/r.git\n";
    std::fs::create_dir_all(lab.workspace.join(".git")).unwrap();
    std::fs::write(lab.workspace.join(".git/config"), "[core]\n").unwrap();
    for dir in ["vendor/repo.git/objects", "vendor/repo.git/refs"] {
        std::fs::create_dir_all(lab.workspace.join(dir)).unwrap();
    }
    std::fs::write(
        lab.workspace.join("vendor/repo.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    std::fs::write(lab.workspace.join("vendor/repo.git/config"), "[core]\n").unwrap();
    for path in [".git/config", "vendor/repo.git/config"] {
        let at = lab.workspace.join(path);
        let subject = format!("read {}", at.display());
        let (_guard, reached) = arm_once("file.resolved", subject, move || {
            // In place: the same file, as the resolution found it.
            std::fs::write(&at, credential).unwrap();
        });
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let refused = if path == ".git/config" {
            runtime()
                .block_on(lab.fs.read_authorized(
                    authorization,
                    &ReadRequest {
                        path: path.into(),
                        first_line: None,
                        last_line: None,
                    },
                ))
                .map(|_| ())
                .unwrap_err()
        } else {
            lab.fs
                .read_to_send(&authorization, path, 1 << 20)
                .map(|_| ())
                .unwrap_err()
        };
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{path}");
        assert!(
            matches!(&refused, CapabilityError::NotAuthorized { capability } if capability.to_string() == "workspace.secret_path_read"),
            "{path}: {refused:?}"
        );
    }
}

// A file looked at rather than read as text is held to what was resolved alike: one
// swapped in from outside is never shown.
#[test]
fn a_look_swapped_after_its_resolution_shows_nothing_outside() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let subject = format!("read {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let looked = runtime().block_on(lab.fs.read_bytes_authorized(&authorization, "src/lib.rs"));
        assert!(looked.is_err(), "{swap:?}: {looked:?}");
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");

        let lab = Lab::new();
        let subject = format!("read {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let held = runtime().block_on(lab.fs.open_to_look_authorized(&authorization, "src/lib.rs"));
        assert!(held.is_err(), "{swap:?}: {held:?}");
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
    }
}

// The host's own hash of a file, which it takes to tell a fragment stale, never
// hashes a file outside the folder swapped in.
#[test]
fn a_hash_swapped_after_its_resolution_hashes_nothing_outside() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let subject = format!("read {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        assert_eq!(lab.fs.current_hash("src/lib.rs"), None, "{swap:?}");
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
    }
}

// A write in place swapped after its mark writes nothing outside and fails as
// changed; the mark was made, its target the file the resolution reached, and
// nothing written.
#[test]
fn a_write_swapped_after_its_mark_writes_nothing_outside_and_fails_as_changed() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let before = lab.outside_now();
        let subject = format!("write {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let mut marks = Marks::default();
        let error = lab
            .patch(
                serde_json::json!({ "path": "src/lib.rs", "operations": [
                    { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": "ONE" }] }),
                &mut marks,
            )
            .unwrap_err();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
        assert!(changed(&error), "{swap:?}: {error}");
        assert_eq!(marks.0.len(), 1, "{swap:?}: marked before the swap");
        assert_eq!(marks.0[0][0].target.as_deref(), Some("src/lib.rs"));
        assert_eq!(lab.outside_now(), before, "{swap:?}");
        // The file the call read, moved aside within the folder, is as it
        // was: nothing was written anywhere.
        let aside = match swap {
            Swap::Ancestor => lab.workspace.join("src.aside/lib.rs"),
            Swap::Leaf => lab.workspace.join("src/lib.aside"),
        };
        assert_eq!(std::fs::read_to_string(aside).unwrap(), "one\ntwo\n");
    }
}

// A file created, with directories on the way that do not exist yet or that do,
// whose directory is swapped for a link, or at whose name a link appears, after
// its mark, creates nothing outside.
#[test]
fn a_creation_swapped_after_its_mark_creates_nothing_outside_and_fails_as_changed() {
    for path in ["src/new.rs", "src/deeper/new.rs"] {
        for swap in Swap::ALL {
            let lab = Lab::new();
            if path.contains("deeper") && matches!(swap, Swap::Leaf) {
                // A link at a name under a directory not yet made: made in
                // the directory instead, a name the creation will make.
                let workspace = lab.workspace.clone();
                let outside = lab.outside.clone();
                let subject = format!("create {}", lab.workspace.join(path).display());
                let (_guard, reached) = arm_once("file.resolved", subject, move || {
                    std::os::unix::fs::symlink(outside.join("src"), workspace.join("src/deeper"))
                        .unwrap();
                });
                let before = lab.outside_now();
                let error = lab
                    .patch(
                        serde_json::json!({ "path": path, "operations": [
                            { "op": "CREATE_FILE", "content": "made\n" }] }),
                        &mut Marks::default(),
                    )
                    .unwrap_err();
                assert_eq!(reached.load(Ordering::SeqCst), 1);
                assert!(changed(&error), "{error}");
                assert_eq!(lab.outside_now(), before);
                continue;
            }
            let before = lab.outside_now();
            let subject = format!("create {}", lab.workspace.join(path).display());
            let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, path));
            let mut marks = Marks::default();
            let error = lab
                .patch(
                    serde_json::json!({ "path": path, "operations": [
                        { "op": "CREATE_FILE", "content": "made\n" }] }),
                    &mut marks,
                )
                .unwrap_err();
            assert_eq!(reached.load(Ordering::SeqCst), 1, "{path} {swap:?}");
            assert!(changed(&error), "{path} {swap:?}: {error}");
            assert_eq!(marks.0.len(), 1);
            assert_eq!(lab.outside_now(), before, "{path} {swap:?}");
        }
    }
}

// A deletion swapped after its mark removes nothing outside, and nothing inside
// but what it read.
#[test]
fn a_deletion_swapped_after_its_mark_removes_nothing_outside_and_fails_as_changed() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        let before = lab.outside_now();
        let subject = format!("delete {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let error = lab
            .patch(
                serde_json::json!({ "path": "src/lib.rs", "operations": [{ "op": "DELETE_FILE" }] }),
                &mut Marks::default(),
            )
            .unwrap_err();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
        assert!(changed(&error), "{swap:?}: {error}");
        assert_eq!(lab.outside_now(), before, "{swap:?}");
        let link = match swap {
            Swap::Ancestor => lab.workspace.join("src"),
            Swap::Leaf => lab.workspace.join("src/lib.rs"),
        };
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "{swap:?}: the link a process put there is left"
        );
    }
}

// A rename swapped after its mark creates nothing outside and removes nothing:
// the source's directory, the destination's name, or the source itself put in a
// link's place.
#[test]
fn a_rename_swapped_after_its_mark_moves_nothing_outside_and_fails_as_changed() {
    // Each case: what is swapped, the rename's destination, and where a
    // file written by mistake inside the folder would be.
    let cases: [(&str, &str, &str); 4] = [
        ("ancestor", "src/moved.rs", "src.aside/moved.rs"),
        ("destination", "src/moved.rs", "src/moved.rs"),
        ("source", "src/moved.rs", "src/moved.rs"),
        (
            "destination's directory",
            "other/moved.rs",
            "other.aside/moved.rs",
        ),
    ];
    for (case, to, written) in cases {
        let lab = Lab::new();
        std::fs::create_dir(lab.workspace.join("other")).unwrap();
        let before = lab.outside_now();
        let subject = format!("rename {}", lab.workspace.join(to).display());
        let swap: Box<dyn Fn() + Send + Sync> = match case {
            "ancestor" => Box::new(Swap::Ancestor.make(&lab, "src/lib.rs")),
            "destination" => Box::new(Swap::Leaf.make(&lab, "src/moved.rs")),
            "source" => Box::new(Swap::Leaf.make(&lab, "src/lib.rs")),
            _ => {
                let workspace = lab.workspace.clone();
                let outside = lab.outside.clone();
                Box::new(move || swap_for_link(&workspace.join("other"), &outside.join("src")))
            }
        };
        let (_guard, reached) = arm_once("file.resolved", subject, swap);
        let error = lab
            .patch(
                serde_json::json!({ "path": "src/lib.rs", "operations": [
                    { "op": "RENAME", "to": to }] }),
                &mut Marks::default(),
            )
            .unwrap_err();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{case}");
        assert!(changed(&error), "{case}: {error}");
        assert_eq!(lab.outside_now(), before, "{case}");
        assert!(
            !lab.outside.join("src/moved.rs").exists(),
            "{case}: nothing made outside"
        );
        assert!(
            std::fs::symlink_metadata(lab.workspace.join(written))
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
                || std::fs::symlink_metadata(lab.workspace.join(written)).is_err(),
            "{case}: nothing written inside either"
        );
    }
}

// A search whose file is swapped for a link out of the folder after the walk
// judged it, or whose directory is, reads nothing outside.
#[test]
fn a_search_swapped_after_its_walk_judged_a_file_reads_nothing_outside() {
    for swap in Swap::ALL {
        let lab = Lab::new();
        std::fs::write(
            lab.workspace.join("src/lib.rs"),
            "one\noutside the folder? no\n",
        )
        .unwrap();
        let subject = format!("search {}", lab.workspace.join("src/lib.rs").display());
        let (_guard, reached) = arm_once("file.resolved", subject, swap.make(&lab, "src/lib.rs"));
        let authorization = lab.fs.authorize_read(&lab.context()).unwrap();
        let results = runtime()
            .block_on(lab.fs.search_authorized(
                authorization,
                &SearchRequest {
                    query: "outside the folder".into(),
                    root: None,
                    glob: None,
                    limit: None,
                },
            ))
            .unwrap();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{swap:?}");
        for hit in &results.hits {
            assert_ne!(hit.text, SECRET.trim_end(), "{swap:?}: {:?}", results.hits);
        }
        let outside_hash = content_hash(SECRET.as_bytes());
        assert!(
            results.files.iter().all(|f| f.content_hash != outside_hash),
            "{swap:?}"
        );
    }
}

// Every link test's meaning is unchanged with the swaps armed elsewhere: a link
// inside the folder is still followed, read and written, and the mark names the
// file it reached.
#[test]
fn a_link_inside_the_folder_is_followed_and_marked_by_the_file_it_reaches() {
    let lab = Lab::new();
    std::fs::write(lab.workspace.join("AGENTS.md"), "rules\n").unwrap();
    std::os::unix::fs::symlink("AGENTS.md", lab.workspace.join("CLAUDE.md")).unwrap();
    std::os::unix::fs::symlink("src", lab.workspace.join("alias")).unwrap();
    let mut marks = Marks::default();
    lab.patch(
        serde_json::json!({ "path": "CLAUDE.md", "operations": [
            { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": "more rules" }] }),
        &mut marks,
    )
    .unwrap();
    lab.patch(
        serde_json::json!({ "path": "alias/lib.rs", "operations": [
            { "op": "INSERT", "before_line": 1, "content": "zero" }] }),
        &mut marks,
    )
    .unwrap();
    let targets: Vec<_> = marks
        .0
        .iter()
        .flatten()
        .map(|f| (f.path.as_str(), f.target.as_deref()))
        .collect();
    assert_eq!(
        targets,
        [
            ("CLAUDE.md", Some("AGENTS.md")),
            ("alias/lib.rs", Some("src/lib.rs"))
        ]
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("AGENTS.md")).unwrap(),
        "more rules\n"
    );
    assert!(
        std::fs::symlink_metadata(lab.workspace.join("CLAUDE.md"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("src/lib.rs")).unwrap(),
        "zero\none\ntwo\n"
    );
}

// ── The walkers ──────────────────────────────────────────────────────

/// What a walker meets in a regular file's place after it listed it.
#[derive(Debug, Clone, Copy)]
enum Planted {
    Fifo,
    Socket,
    LinkOut,
    LinkToZero,
}

impl Planted {
    const ALL: [Self; 4] = [Self::Fifo, Self::Socket, Self::LinkOut, Self::LinkToZero];

    /// Replace `at` with this, the regular file moved aside.
    fn plant(self, at: &Path, outside: &Path) -> Option<std::os::unix::net::UnixListener> {
        std::fs::rename(at, at.with_extension("aside")).unwrap();
        match self {
            Self::Fifo => {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    at,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o644),
                    0,
                )
                .unwrap();
                None
            }
            Self::Socket => Some(std::os::unix::net::UnixListener::bind(at).unwrap()),
            Self::LinkOut => {
                std::os::unix::fs::symlink(outside.join("secret.txt"), at).unwrap();
                None
            }
            Self::LinkToZero => {
                std::os::unix::fs::symlink("/dev/zero", at).unwrap();
                None
            }
        }
    }
}

/// `scan` run over `root` on a thread of its own, its answer awaited for 20
/// seconds: a walk that waited on a FIFO fails the test rather than hang it.
fn within<T: Send + 'static>(root: &Path, scan: impl FnOnce(PathBuf) -> T + Send + 'static) -> T {
    let root = root.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(scan(root));
    });
    rx.recv_timeout(std::time::Duration::from_secs(20))
        .expect("the walk never waits on a FIFO")
}

/// A walker's subject for `relative` under `root`.
fn walked(what: &str, root: &Path, relative: &str) -> String {
    format!("{what} {}", root.join(relative).display())
}

/// Arm `isolation.listed` to plant `planted` at `relative` under `root`
/// once, when the walk named `what` lists it.
fn plant_once(
    what: &str,
    root: &Path,
    relative: &str,
    planted: Planted,
    outside: &Path,
) -> (
    oath_core::failpoint::CallGuard,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<std::os::unix::net::UnixListener>>>,
) {
    let at = root.join(relative);
    let outside = outside.to_path_buf();
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = Arc::clone(&kept);
    let (guard, reached) = arm_once(
        "isolation.listed",
        walked(what, root, relative),
        move || {
            if let Some(listener) = planted.plant(&at, &outside) {
                keep.lock().unwrap().push(listener);
            }
        },
    );
    (guard, reached, kept)
}

// A revision scan meeting a FIFO, a socket, a link out of the folder or a link
// to `/dev/zero` where it listed a regular file finishes, reads nothing, and
// counts the entry as something other than a file.
#[test]
fn a_revision_scan_meeting_a_swapped_file_finishes_and_counts_it_as_other() {
    for planted in Planted::ALL {
        let lab = Lab::new();
        let (_guard, reached, _kept) =
            plant_once("scan", &lab.workspace, "src/lib.rs", planted, &lab.outside);
        let scanned = within(&lab.workspace, |workspace| {
            manifest::scan(&workspace).unwrap()
        });
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{planted:?}");
        assert!(!scanned.files.contains_key("src/lib.rs"), "{planted:?}");
        assert!(scanned.others.contains("src/lib.rs"), "{planted:?}");
        let outside_hash = manifest::hash_bytes(SECRET.as_bytes());
        assert!(
            scanned
                .files
                .values()
                .all(|entry| entry.hash != outside_hash),
            "{planted:?}"
        );
    }
}

// A directory a scan listed and then finds swapped for a link to a tree outside
// the folder is never entered.
#[test]
fn a_directory_swapped_for_a_link_after_the_listing_is_never_entered() {
    let lab = Lab::new();
    let workspace = lab.workspace.clone();
    let outside = lab.outside.clone();
    let (_guard, reached) = arm_once("isolation.listed", walked("scan", &workspace, "src"), {
        let workspace = workspace.clone();
        move || swap_for_link(&workspace.join("src"), &outside.join("src"))
    });
    let scanned: WorkspaceManifest = manifest::scan(&workspace).unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(scanned.others.contains("src"), "{scanned:?}");
    assert!(
        scanned.files.keys().all(|path| !path.starts_with("src/")),
        "{scanned:?}"
    );
}

/// A workspace service over `lab`'s workspace, with the copy backend.
fn service(lab: &Lab) -> (WorkspaceService, Attribution) {
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(
            lab.world.dir.path().join("view-artifacts"),
            Arc::clone(&lab.world.db),
            lab.world.clock.clone(),
        )
        .unwrap(),
    );
    let service = WorkspaceService::new(
        Arc::clone(&lab.world.db),
        Arc::clone(&lab.world.writer),
        artifacts,
        lab.world.clock.clone() as Arc<dyn Clock>,
        &lab.world.dir.path().join("state"),
    )
    .unwrap()
    .without_git();
    let by = Attribution {
        principal_id: lab.world.principal_id,
        session_id: Some(lab.world.session_id),
        task_id: Some(lab.world.task_id),
        agent_id: Some(lab.world.agent_id),
    };
    (service, by)
}

// A copy view meeting a swapped file finishes and copies nothing of it; one
// meeting a directory swapped for a link copies nothing of the tree outside, so
// a child's view is never filled from outside.
#[test]
fn a_copy_view_meeting_a_swapped_entry_copies_nothing_from_outside() {
    for planted in Planted::ALL {
        let lab = Lab::new();
        let (service, by) = service(&lab);
        let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
        let (_guard, reached, _kept) =
            plant_once("copy", &lab.workspace, "src/lib.rs", planted, &lab.outside);
        let view = service
            .create_view(root.id, WorkspaceMode::OverlayRw, None, &by)
            .unwrap();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{planted:?}");
        let dir = service.directory(&view);
        assert!(
            std::fs::symlink_metadata(dir.join("src/lib.rs")).is_err(),
            "{planted:?}: nothing copied in its place"
        );
    }
    let lab = Lab::new();
    let (service, by) = service(&lab);
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    let workspace = lab.workspace.clone();
    let outside = lab.outside.clone();
    let (_guard, reached) = arm_once(
        "isolation.listed",
        walked("copy", &lab.workspace, "src"),
        move || swap_for_link(&workspace.join("src"), &outside.join("src")),
    );
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &by)
        .unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    let dir = service.directory(&view);
    assert!(std::fs::symlink_metadata(dir.join("src")).is_err());
    assert!(!dir.join("src/lib.rs").exists());
}

// A verifier's copy of a target meeting a swapped file finishes and copies
// nothing of it from outside.
#[test]
fn a_verifiers_copy_meeting_a_swapped_file_copies_nothing_from_outside() {
    for planted in Planted::ALL {
        let lab = Lab::new();
        std::fs::write(lab.workspace.join("other.txt"), "other\n").unwrap();
        let (service, by) = service(&lab);
        let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
        let view = service
            .create_view(
                root.id,
                WorkspaceMode::OverlayRw,
                Some(lab.world.agent_id),
                &by,
            )
            .unwrap();
        std::fs::write(service.directory(&view).join("added.txt"), "added\n").unwrap();
        let changeset = service.finalize(view.id, Vec::new(), &by).unwrap();
        let (_guard, reached, _kept) =
            plant_once("copy", &lab.workspace, "other.txt", planted, &lab.outside);
        let verifier = service
            .create_verification_view(changeset.id, lab.world.agent_id, &by)
            .unwrap();
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{planted:?}");
        let dir = service.directory(&verifier);
        assert!(
            std::fs::symlink_metadata(dir.join("other.txt")).is_err(),
            "{planted:?}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("added.txt")).unwrap(),
            "added\n"
        );
    }
}

// Making a snapshot read-only over an entry swapped for a link out of the
// folder changes the mode of nothing outside.
#[test]
fn making_a_snapshot_read_only_over_a_swapped_entry_changes_nothing_outside() {
    use std::os::unix::fs::PermissionsExt as _;
    for relative in ["src/lib.rs", "src"] {
        let lab = Lab::new();
        let (service, by) = service(&lab);
        let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
        let outside = lab.outside.clone();
        let views = lab.world.dir.path().join("state");
        let suffix = format!("/{relative}");
        let swapped = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&swapped);
        let target = if relative == "src" {
            outside.join("src")
        } else {
            outside.join("secret.txt")
        };
        let _guard = call_at("isolation.listed", move |subject| {
            let Some(path) = subject.strip_prefix("read-only ") else {
                return;
            };
            let path = Path::new(path);
            if path.starts_with(&views)
                && subject.ends_with(&suffix)
                && seen.fetch_add(1, Ordering::SeqCst) == 0
            {
                swap_for_link(path, &target);
            }
        });
        let before = lab.outside_now();
        let view = service
            .create_view(root.id, WorkspaceMode::SnapshotRo, None, &by)
            .unwrap();
        assert_eq!(swapped.load(Ordering::SeqCst), 1, "{relative}");
        assert_eq!(lab.outside_now(), before, "{relative}");
        let mode = std::fs::metadata(lab.outside.join("secret.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o200, 0, "{relative}: still writable");
        service.discard(view.id, "done", &by).unwrap();
        writable_again(lab.world.dir.path());
    }
}

// Removing a read-only view gives its directories their owner's bits back
// through their own handles, so a directory a process swapped for a link to one
// outside the folder keeps its mode.
#[test]
fn removing_a_read_only_view_gives_no_bits_to_a_directory_outside() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    let (service, by) = service(&lab);
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    let view = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &by)
        .unwrap();
    let held = lab.outside.join("src");
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
    let dir = service.directory(&view);
    let at = dir.join("src");
    let (_guard, reached) = arm_once("isolation.listed", walked("writable", &dir, "src"), {
        let held = held.clone();
        move || swap_for_link(&at, &held)
    });
    service.discard(view.id, "done", &by).unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    let mode = std::fs::metadata(&held).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o500, "nothing outside was given its bits");
    writable_again(lab.world.dir.path());
}

/// Give every directory under `dir` its owner's bits again, following no
/// link, so a test's temporary directory can be removed whole: a view the host
/// made read-only, or one left half removed.
fn writable_again(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(metadata) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if !metadata.is_dir() {
        return;
    }
    let mode = metadata.permissions().mode();
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o700));
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            writable_again(&entry.path());
        }
    }
}

// A patch's revision scan meeting a FIFO in a regular file's place finishes,
// and the patch completes with a revision of what it saw.
#[test]
fn a_patchs_revision_scan_meeting_a_fifo_finishes_and_the_patch_completes() {
    let lab = Lab::new();
    std::fs::write(lab.workspace.join("other.txt"), "other\n").unwrap();
    let (_guard, reached, _kept) = plant_once(
        "scan",
        &lab.workspace,
        "other.txt",
        Planted::Fifo,
        &lab.outside,
    );
    let outcome = lab
        .patch(
            serde_json::json!({ "path": "src/lib.rs", "operations": [
                { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": "ONE" }] }),
            &mut Marks::default(),
        )
        .unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(outcome.workspace_revision.is_some(), "{outcome:?}");
}

// The swap made by a process the folder's own grants let write it, a root's
// background process in a real sandbox, at the moment between a write's mark
// and its use: the test's function at `file.resolved` tells the process to swap
// and waits until it has, so the order is fixed and no loop races the host.
// Nothing outside is written, and the call fails as changed.
#[test]
fn a_background_process_swapping_a_directory_between_a_mark_and_its_write_turns_nothing_outside() {
    use oath_core::capability::{
        Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer,
        GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
    };
    use oath_core::ids::PolicyRuleId;
    use oath_core::time::{FixedClock, Timestamp};
    use oath_execution::capability::process::{LocalProcess, ProcessCapability, StartRequest};
    use oath_execution::{BubblewrapBackend, ProcessSupervisor, Unjournaled};

    let lab = Lab::new();
    let context = lab.context();
    let grants: Vec<CapabilityGrant> = [
        "filesystem.read",
        "filesystem.write",
        "filesystem.create",
        "filesystem.rename",
        "filesystem.delete",
        "process.spawn_background",
    ]
    .iter()
    .map(|capability| CapabilityGrant {
        id: lab.world.ids.next_id(),
        principal_id: context.principal_id,
        subject: GrantSubject::Agent(context.agent_id),
        capability: capability.parse::<Capability>().unwrap(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: context.workspace_id,
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: PolicyRuleId::generate(),
        },
        reason: "a process writing the folder".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: DelegationPolicy::default(),
        created_at: Timestamp::UNIX_EPOCH,
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    })
    .collect();
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(
            lab.world.dir.path().join("process-artifacts"),
            Arc::clone(&lab.world.db),
            lab.world.clock.clone(),
        )
        .unwrap(),
    );
    let supervisor = Arc::new(ProcessSupervisor::new(
        Arc::new(BubblewrapBackend::locate()),
        Arc::clone(&lab.world.writer),
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        artifacts,
    ));
    let process = LocalProcess::new(
        WorkspaceRoot::open(&lab.workspace).unwrap(),
        Arc::new(lab.world.broker(grants)),
        Arc::clone(&supervisor),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    // Inside the sandbox the folder is its working directory; the link's
    // target names the host's directory outside it, which only the host
    // could follow.
    let script = format!(
        "while [ ! -e go ]; do sleep 0.01; done; mv src src.aside; ln -s '{}' src; touch done; \
         while true; do sleep 1; done",
        lab.outside.join("src").display()
    );
    runtime.block_on(async {
        let authorization = process
            .authorize_start(&context, &Default::default())
            .unwrap();
        process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec!["/bin/sh".into(), "-c".into(), script],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await
            .unwrap();
    });
    let workspace = lab.workspace.clone();
    let subject = format!("write {}", lab.workspace.join("src/lib.rs").display());
    let (_guard, reached) = arm_once("file.resolved", subject, move || {
        std::fs::write(workspace.join("go"), "").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !workspace.join("done").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the process never swapped"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let before = lab.outside_now();
    let error = lab
        .patch(
            serde_json::json!({ "path": "src/lib.rs", "operations": [
                { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": "ONE" }] }),
            &mut Marks::default(),
        )
        .unwrap_err();
    runtime.block_on(supervisor.shutdown());
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(changed(&error), "{error}");
    assert!(
        std::fs::symlink_metadata(lab.workspace.join("src"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the process swapped the directory"
    );
    assert_eq!(lab.outside_now(), before, "nothing outside was written");
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("src.aside/lib.rs")).unwrap(),
        "one\ntwo\n"
    );
}

/// A chain `c0/…/c18` holding `f`, deeper than the handles a walk keeps
/// open (sixteen), and a directory `elsewhere` beside it.
fn deep_chain(workspace: &Path) -> String {
    let chain: Vec<String> = (0..19).map(|i| format!("c{i}")).collect();
    let chain = chain.join("/");
    std::fs::create_dir_all(workspace.join(&chain)).unwrap();
    std::fs::write(workspace.join(&chain).join("f"), "deep\n").unwrap();
    std::fs::create_dir_all(workspace.join("elsewhere")).unwrap();
    chain
}

// A walk opens a directory it let go on its way down again only as the same
// directory: a child moved elsewhere since, whose `..` is now another
// directory, never makes the walk act on that one, so a snapshot made read-only
// takes the write bits of every directory it walked; and a directory replaced
// at its path since is a change that fails the walk rather than one it walks
// on.
#[test]
fn a_walk_opens_a_directory_it_let_go_again_only_as_the_same_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    for replaced in [false, true] {
        let lab = Lab::new();
        let chain = deep_chain(&lab.workspace);
        let (service, by) = service(&lab);
        let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
        let views = lab.world.dir.path().join("state");
        let bottom = format!("/{chain}/f");
        let seen = Arc::new(AtomicUsize::new(0));
        let reached = Arc::clone(&seen);
        let _guard = call_at("isolation.listed", move |subject| {
            let Some(path) = subject.strip_prefix("read-only ") else {
                return;
            };
            if !(path.starts_with(&*views.to_string_lossy()) && path.ends_with(&bottom))
                || reached.fetch_add(1, Ordering::SeqCst) > 0
            {
                return;
            }
            let view = Path::new(path.strip_suffix(&bottom).unwrap());
            // `c3`, below the handles let go, moved beside the chain.
            std::fs::rename(view.join("c0/c1/c2/c3"), view.join("elsewhere/c3")).unwrap();
            if replaced {
                std::fs::rename(view.join("c0/c1/c2"), view.join("c0/c1/c2.old")).unwrap();
                std::fs::create_dir(view.join("c0/c1/c2")).unwrap();
            }
        });
        let made = service.create_view(root.id, WorkspaceMode::SnapshotRo, None, &by);
        assert_eq!(seen.load(Ordering::SeqCst), 1, "replaced {replaced}");
        if replaced {
            let refused = made.unwrap_err().to_string();
            assert!(refused.contains("changed while it was walked"), "{refused}");
        } else {
            let view = made.unwrap();
            let dir = service.directory(&view);
            for walked in ["c0/c1/c2", "elsewhere", "elsewhere/c3"] {
                let mode = std::fs::metadata(dir.join(walked))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o222, 0, "{walked} is read-only");
            }
            service.discard(view.id, "done", &by).unwrap();
        }
        writable_again(lab.world.dir.path());
    }
}

// ── A project's server's program kept as digested ──────────────────

// A file the program names and a pin names again is digested and kept
// once, the first time it is hashed. A process rewrites it between the two
// reads; what is kept is the copy whose digest is the one recorded, so the
// launch binds what was checked.
#[test]
fn a_program_file_rewritten_between_two_reads_is_kept_as_its_digest_says() {
    use oath_execution::isolation::program::{Named, program_files_kept};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    std::fs::create_dir_all(root.join("srv/lib")).unwrap();
    std::fs::write(root.join("srv/lib/util.py"), "WHO = 'world'\n").unwrap();
    let file = root.join("srv/lib/util.py");
    let (_guard, reached) = arm_once(
        "isolation.listed",
        format!("pin {}", file.display()),
        move || std::fs::write(&file, "WHO = 'a writer'\n").unwrap(),
    );
    let (files, kept) = program_files_kept(
        &root,
        &[Named {
            path: "srv/lib/util.py".to_owned(),
            required: false,
        }],
        Some("srv"),
        &["lib/*.py".to_owned()],
        None,
    )
    .unwrap();
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "rewritten between the reads"
    );
    assert_eq!(files.len(), 1);
    let (path, copy) = kept.files().next().unwrap();
    assert_eq!(path, "srv/lib/util.py");
    let copied = std::fs::read(copy).unwrap();
    assert_eq!(copied, b"WHO = 'world'\n", "the first read is kept");
    assert_eq!(
        files[0].digest,
        oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            blake3::hash(&copied).as_bytes().to_vec(),
        )
        .unwrap()
    );
}

// ── Host Git that cannot hang ──────────────────

/// Run host Git's own `git` at `dir`, as a person would, for a fixture.
fn git_at(dir: &Path, args: &[&str]) {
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

/// `lab`'s workspace made a repository with a commit, holding `sub/` and
/// its regular `sub/.gitignore`.
fn a_repository(lab: &Lab) {
    std::fs::create_dir_all(lab.workspace.join("sub")).unwrap();
    std::fs::write(lab.workspace.join("sub/.gitignore"), "*.log\n").unwrap();
    git_at(&lab.workspace, &["init", "-q"]);
    git_at(&lab.workspace, &["add", "-A"]);
    git_at(&lab.workspace, &["commit", "-q", "-m", "base"]);
}

/// Arm `git.ignore_asked` to swap `ignore`, under `top`, for a
/// FIFO once, when Git is about to be asked about `asked`: after the host
/// judged the file on its handle and before Git reads it by name, the
/// residual the deadline ends.
fn fifo_once_asked(
    top: &Path,
    asked: &str,
    ignore: &str,
) -> (oath_core::failpoint::CallGuard, Arc<AtomicUsize>) {
    let at = top.join(ignore);
    arm_once(
        "git.ignore_asked",
        top.join(asked).display().to_string(),
        move || {
            std::fs::remove_file(&at).unwrap();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &at,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o644),
                0,
            )
            .unwrap();
        },
    )
}

fn host_git() -> oath_execution::isolation::git::Git {
    oath_execution::isolation::git::Git::find()
        .expect("host Git is installed where the backend looks")
}

// A Git made to stall where it is asked, its ignore file swapped for a FIFO
// between the host's judgement and its own read, gives no answer within the
// host's deadline: it is ended with its whole process group at the deadline,
// long before `timeout`'s bound, no `git` and no `timeout` left, and the
// co-process asks nothing more.
#[test]
fn a_git_that_stops_answering_is_ended_with_its_group_at_the_deadline() {
    use oath_execution::isolation::git::{GitError, IgnoreBounds, Unanswered};
    let lab = Lab::new();
    a_repository(&lab);
    // `timeout`'s bound far enough past the deadline that a Git ended at
    // the one is never taken for one ended at the other.
    let bounds = IgnoreBounds {
        whole: std::time::Duration::from_secs(30),
        answer: std::time::Duration::from_secs(2),
    };
    let (_guard, reached) = fifo_once_asked(&lab.workspace, "sub/x.log", "sub/.gitignore");
    let mut asked = host_git()
        .with_ignore_bounds(bounds)
        .check_ignore(&lab.workspace)
        .unwrap();
    assert!(!asked.ask("a.c").unwrap(), "Git answers before it stalls");
    assert!(
        !common::git_processes_naming(lab.world.dir.path()).is_empty(),
        "the co-process runs"
    );
    let start = std::time::Instant::now();
    let stalled = asked.ask("sub/x.log");
    let took = start.elapsed();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            stalled,
            Err(GitError::Unanswered(Unanswered::Deadline(deadline))) if deadline == bounds.answer
        ),
        "{stalled:?}"
    );
    assert!(
        took < std::time::Duration::from_secs(10),
        "ended at the host's deadline, not timeout's bound: {took:?}"
    );
    assert!(
        common::no_git_left_naming(lab.world.dir.path()),
        "{:?}",
        common::git_processes_naming(lab.world.dir.path())
    );
    assert!(matches!(asked.ask("b.c"), Err(GitError::Failed { .. })));
}

// The second bound, kept apart from the first: Git runs under the system's
// `timeout` with the whole bound, so a Git stalled past it is ended by
// `timeout` even while the host would wait longer for its answer, as it would
// end one a killed host left, and nothing is left.
#[test]
fn a_git_past_its_whole_bound_is_ended_by_timeout() {
    use oath_execution::isolation::git::{GitError, IgnoreBounds, Unanswered};
    let lab = Lab::new();
    a_repository(&lab);
    let bounds = IgnoreBounds {
        whole: std::time::Duration::from_secs(5),
        answer: std::time::Duration::from_secs(60),
    };
    let (_guard, reached) = fifo_once_asked(&lab.workspace, "sub/x.log", "sub/.gitignore");
    let start = std::time::Instant::now();
    let mut asked = host_git()
        .with_ignore_bounds(bounds)
        .check_ignore(&lab.workspace)
        .unwrap();
    assert!(!asked.ask("a.c").unwrap(), "Git answers before it stalls");
    let stalled = asked.ask("sub/x.log");
    let took = start.elapsed();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            stalled,
            Err(GitError::Unanswered(Unanswered::PastBound(whole))) if whole == bounds.whole
        ),
        "{stalled:?}"
    );
    assert!(
        took < std::time::Duration::from_secs(30),
        "ended at timeout's bound, not the host's deadline: {took:?}"
    );
    assert!(common::no_git_left_naming(lab.world.dir.path()));
}

// A view's change set asks Git through the same co-process, every path at once:
// Git made to stall where it is asked, the change set is refused at the
// deadline as a Git failure is, never held, and no `git` or `timeout` is left.
#[test]
fn a_views_change_set_is_refused_when_git_stops_answering() {
    use oath_execution::isolation::git::IgnoreBounds;
    let lab = Lab::new();
    a_repository(&lab);
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(
            lab.world.dir.path().join("view-artifacts"),
            Arc::clone(&lab.world.db),
            lab.world.clock.clone(),
        )
        .unwrap(),
    );
    let service = WorkspaceService::new(
        Arc::clone(&lab.world.db),
        Arc::clone(&lab.world.writer),
        artifacts,
        lab.world.clock.clone() as Arc<dyn Clock>,
        &lab.world.dir.path().join("state"),
    )
    .unwrap()
    .with_ignore_bounds(IgnoreBounds {
        whole: std::time::Duration::from_secs(120),
        answer: std::time::Duration::from_secs(2),
    });
    let by = Attribution {
        principal_id: lab.world.principal_id,
        session_id: Some(lab.world.session_id),
        task_id: Some(lab.world.task_id),
        agent_id: Some(lab.world.agent_id),
    };
    let root = service.open_root(&lab.workspace, Some(&by)).unwrap();
    let view = service
        .create_view(root.id, WorkspaceMode::OverlayRw, None, &by)
        .unwrap();
    assert_eq!(
        view.backend,
        oath_core::workspace::WorkspaceBackendKind::GitWorktree
    );
    let dir = service.directory(&view);
    std::fs::write(dir.join("sub/new.log"), "new\n").unwrap();
    let (_guard, reached) = fifo_once_asked(&dir, "sub/new.log", "sub/.gitignore");
    let start = std::time::Instant::now();
    let prepared = service.prepare_changeset(view.id, Vec::new());
    let took = start.elapsed();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    match prepared {
        Err(oath_execution::isolation::WorkspaceError::Unpublishable { reason }) => {
            assert!(reason.contains("did not answer within"), "{reason}");
        }
        other => panic!("not refused: {other:?}"),
    }
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    assert!(
        common::no_git_left_naming(lab.world.dir.path()),
        "{:?}",
        common::git_processes_naming(lab.world.dir.path())
    );
}

// ── A restore point's scan ─────────────────────

use common::restore_lab as scanning;

/// Count every reach of `point` whose subject begins with `prefix`, keeping
/// each subject.
fn counting(
    point: &'static str,
    prefix: String,
) -> (
    oath_core::failpoint::CallGuard,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = Arc::clone(&seen);
    let guard = call_at(point, move |at| {
        if at.starts_with(&prefix) {
            keep.lock().unwrap().push(at.to_owned());
        }
    });
    (guard, seen)
}

/// Whether anything a scan of `lab` holds is the outside file's content.
fn holds_the_outside(
    lab: &scanning::Lab,
    scan: &oath_execution::isolation::restore::RestoreScan,
) -> bool {
    let outside = manifest::hash_bytes(scanning::SECRET.as_bytes());
    lab.store.contains(&outside).unwrap()
        || scan
            .state
            .iter()
            .any(|(_, entry)| entry.digest.as_ref() == Some(&outside))
}

// A scan meeting a FIFO, a socket, a link out of the folder or a link to
// `/dev/zero` where it listed a regular file, swapped in after the listing or
// after the file was judged and before it is opened, records something other
// than a file and reads nothing; and a directory swapped for a link to a tree
// outside the folder after the listing is never entered. Nothing outside the
// folder is read.
#[test]
fn a_scan_never_reads_outside_the_folder_however_an_entry_is_swapped() {
    for point in ["isolation.listed", "restore_point.file_read"] {
        for planted in Planted::ALL {
            let lab = scanning::Lab::new(|folder| {
                scanning::write(folder, "src/lib.rs", "inside\n");
                scanning::write(folder, "a.txt", "a\n");
            });
            let at = lab.folder.join("src/lib.rs");
            let outside = lab.outside.clone();
            let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
            let keep = Arc::clone(&kept);
            let (_guard, reached) = arm_once(
                point,
                walked("restore-scan", &lab.folder, "src/lib.rs"),
                move || {
                    if let Some(listener) = planted.plant(&at, &outside) {
                        keep.lock().unwrap().push(listener);
                    }
                },
            );
            let scan = lab.scan();
            assert_eq!(reached.load(Ordering::SeqCst), 1, "{point} {planted:?}");
            let found = scanning::entry(&scan, "src/lib.rs");
            assert_eq!(
                found.kind,
                oath_core::restore::EntryKind::Other,
                "{point} {planted:?}"
            );
            assert!(!holds_the_outside(&lab, &scan), "{point} {planted:?}");
            assert!(scanning::entry(&scan, "a.txt").digest.is_some());
        }
    }
    let lab = scanning::Lab::new(|folder| scanning::write(folder, "src/lib.rs", "inside\n"));
    let (src, tree) = (lab.folder.join("src"), lab.outside.join("tree"));
    let (_guard, reached) = arm_once(
        "isolation.listed",
        walked("restore-scan", &lab.folder, "src"),
        move || swap_for_link(&src, &tree),
    );
    let scan = lab.scan();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert_eq!(
        scanning::entry(&scan, "src").kind,
        oath_core::restore::EntryKind::Other
    );
    assert!(
        scanning::paths(&scan)
            .iter()
            .all(|path| !path.starts_with("src/")),
        "{:?}",
        scanning::paths(&scan)
    );
    assert!(!holds_the_outside(&lab, &scan));
}

// An ignored directory's measure is a walk of its own through handles: a
// directory in it swapped for a link to a tree outside the folder after the
// measure listed it is never entered or counted, and the scan records the link
// it finds, never following it.
#[test]
fn a_measure_never_counts_outside_the_folder_however_an_entry_is_swapped() {
    let lab = scanning::Lab::new(|folder| {
        scanning::write(folder, ".gitignore", "build/\n");
        scanning::committed(folder);
        scanning::write(folder, "build/a.o", "a\n");
        scanning::write(folder, "build/sub/b.o", "b\n");
    });
    for index in 0..30 {
        std::fs::write(lab.outside.join(format!("tree/f{index}")), scanning::SECRET).unwrap();
    }
    let (sub, tree) = (lab.folder.join("build/sub"), lab.outside.join("tree"));
    let (_guard, reached) = arm_once(
        "isolation.listed",
        walked("restore-measure", &lab.folder, "build/sub"),
        move || swap_for_link(&sub, &tree),
    );
    let scan = lab.scan_within(
        oath_execution::isolation::restore::ScanBounds {
            ignored_directory_entries: 20,
            ..scanning::bounds()
        },
        oath_execution::isolation::restore::UndoPaths::none(),
    );
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert_eq!(
        scanning::entry(&scan, "build").not_kept,
        None,
        "within its bound"
    );
    let link = scanning::entry(&scan, "build/sub");
    assert_eq!(link.kind, oath_core::restore::EntryKind::Link);
    assert!(
        scanning::paths(&scan)
            .iter()
            .all(|path| !path.starts_with("build/sub/"))
    );
    assert!(!holds_the_outside(&lab, &scan));
}

// A span's scans read exactly what changed: the point `restore_point.file_read`
// is reached once for each file a scan reads, every file the first time and
// only the changed ones after.
#[test]
fn a_spans_scans_read_exactly_what_changed() {
    let lab = scanning::Lab::new(|folder| {
        for index in 0..40 {
            scanning::write(
                folder,
                &format!("d{}/f{index}.txt", index % 4),
                &format!("{index}\n"),
            );
        }
    });
    let prefix = format!("restore-scan {}/", lab.folder.display());
    let (guard, read) = counting("restore_point.file_read", prefix.clone());
    let first = lab.scan();
    assert_eq!(read.lock().unwrap().len(), 40);
    lab.record(first);
    read.lock().unwrap().clear();
    let changed = ["d3/f3.txt", "d1/f13.txt", "d3/f23.txt", "d1/f33.txt"];
    for path in changed {
        scanning::write(&lab.folder, path, "changed\n");
    }
    let second = lab.scan();
    let mut subjects = read.lock().unwrap().clone();
    subjects.sort();
    let mut expected: Vec<String> = changed
        .iter()
        .map(|path| format!("{prefix}{path}"))
        .collect();
    expected.sort();
    assert_eq!(subjects, expected);
    assert_eq!(second.read, 4);
    drop(guard);
}

// A large ignored directory is measured once, and not again while it stands,
// nor for a day after its change time moved; then measured again.
#[test]
fn a_large_ignored_directory_is_measured_once_while_it_stands() {
    let lab = scanning::Lab::new(|folder| {
        scanning::write(folder, ".gitignore", "big/\n");
        scanning::committed(folder);
        for index in 0..30 {
            scanning::write(folder, &format!("big/f{index}"), "b\n");
        }
    });
    // Past its bound in bytes, so the measure judges entries before it
    // stops, each reaching the point.
    let bounds = oath_execution::isolation::restore::ScanBounds {
        ignored_directory_bytes: 10,
        ..scanning::bounds()
    };
    let none = oath_execution::isolation::restore::UndoPaths::none;
    let (guard, measured) = counting(
        "isolation.listed",
        format!("restore-measure {}/big", lab.folder.display()),
    );
    let first = lab.scan_within(bounds, none());
    assert!(!measured.lock().unwrap().is_empty());
    assert_eq!(
        scanning::entry(&first, "big").not_kept,
        Some(oath_core::restore::NotKept::Ignored)
    );
    lab.record(first);
    measured.lock().unwrap().clear();
    let second = lab.scan_within(bounds, none());
    assert!(measured.lock().unwrap().is_empty(), "not measured again");
    assert!(
        second
            .left_out
            .iter()
            .any(|left| left.path == "big" && left.bytes > 10)
    );
    lab.record(second);
    scanning::write(&lab.folder, "big/new", "n\n");
    let third = lab.scan_within(bounds, none());
    assert!(measured.lock().unwrap().is_empty(), "within the day");
    assert_eq!(
        scanning::entry(&third, "big").not_kept,
        Some(oath_core::restore::NotKept::Ignored)
    );
    drop(third);
    let again = oath_execution::isolation::restore::ScanBounds {
        remeasure_after: std::time::Duration::ZERO,
        ..bounds
    };
    let _fourth = lab.scan_within(again, none());
    assert!(!measured.lock().unwrap().is_empty(), "measured again");
    drop(guard);
}

// Git's verdicts are kept beside the identity of each ignore file it read for
// them: a scan finding them all unchanged asks Git nothing.
#[test]
fn a_verdict_whose_ignore_files_stand_is_never_asked_again() {
    let lab = scanning::Lab::new(|folder| {
        scanning::write(folder, ".gitignore", "*.log\n");
        scanning::write(folder, "sub/a.rs", "a\n");
        committed_with(folder);
    });
    scanning::write(&lab.folder, "sub/b.log", "b\n");
    let (guard, asked) = counting("git.ignore_asked", lab.folder.display().to_string());
    let first = lab.scan();
    assert!(!asked.lock().unwrap().is_empty());
    lab.record(first);
    asked.lock().unwrap().clear();
    let second = lab.scan();
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    assert_eq!(
        scanning::entry(&second, "sub/b.log").not_kept,
        None,
        "a loose ignored file, kept by its verdict"
    );
    drop(second);
    // Ignore files that changed within the tick of the scan that read them
    // are never trusted.
    let ticking = oath_execution::isolation::restore::ScanBounds {
        tick: std::time::Duration::from_secs(3600),
        ..scanning::bounds()
    };
    let _third = lab.scan_within(
        ticking,
        oath_execution::isolation::restore::UndoPaths::none(),
    );
    assert!(!asked.lock().unwrap().is_empty(), "asked again");
    drop(guard);
}

/// A repository at `dir`, everything in it committed.
fn committed_with(dir: &Path) {
    scanning::committed(dir);
}

// A scan's Git made to stall where it is asked, an ignore file swapped for a
// FIFO between the host's judgement and Git's read, is ended at the deadline
// with its group, no `git` left; the scan goes on with no Git judgment and
// stores nothing it could not judge.
#[test]
fn a_scan_whose_git_stops_answering_goes_on_without_its_judgment() {
    use oath_execution::isolation::git::IgnoreBounds;
    let lab = scanning::Lab::built(
        true,
        |folder| {
            scanning::write(folder, "sub/.gitignore", "*.log\n");
            scanning::write(folder, "sub/keep.rs", "kept\n");
            scanning::committed(folder);
            for index in 0..30 {
                scanning::write(folder, &format!("sub/deps/d{index}"), "dep\n");
            }
        },
        |service| {
            service.with_ignore_bounds(IgnoreBounds {
                whole: std::time::Duration::from_secs(30),
                answer: std::time::Duration::from_secs(2),
            })
        },
    );
    let (_guard, reached) = fifo_once_asked(&lab.folder, "sub/.gitignore", "sub/.gitignore");
    let started = std::time::Instant::now();
    let scan = lab.scan_within(
        oath_execution::isolation::restore::ScanBounds {
            ignored_directory_entries: 20,
            ..scanning::bounds()
        },
        oath_execution::isolation::restore::UndoPaths::none(),
    );
    let took = started.elapsed();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    assert!(
        common::no_git_left_naming(lab.world.dir.path()),
        "{:?}",
        common::git_processes_naming(lab.world.dir.path())
    );
    assert!(
        matches!(
            &scan.ignore,
            oath_execution::isolation::restore::IgnoreJudgment::Unanswered { why }
                if why.contains("did not answer")
        ),
        "{:?}",
        scan.ignore
    );
    assert_eq!(
        scanning::entry(&scan, "sub/deps").not_kept,
        Some(oath_core::restore::NotKept::IgnoreUnanswered)
    );
    assert!(!lab.store.contains(&manifest::hash_bytes(b"dep\n")).unwrap());
    assert!(
        scanning::entry(&scan, "sub/keep.rs").digest.is_some(),
        "tracked, kept"
    );
}

// A directory its owner can no longer search, closed by a process after the
// walk listed it and while it judges its entries, is recorded `UNREADABLE` and
// the scan goes on past it; a revision scan meeting the same fails, as every
// other walk does.
#[test]
fn a_directory_closed_while_it_is_walked_is_unreadable_and_the_scan_goes_on() {
    use std::os::unix::fs::PermissionsExt as _;
    for what in ["restore-scan", "scan"] {
        let lab = scanning::Lab::new(|folder| {
            scanning::write(folder, "d/x1", "1\n");
            scanning::write(folder, "d/x2", "2\n");
            scanning::write(folder, "d/x3", "3\n");
            scanning::write(folder, "z/after", "after\n");
        });
        // Closed once the walk has judged `x2`: `x1` was recorded, the
        // scan's own look at `x2` and the walk's at `x3` are refused.
        let dir = lab.folder.join("d");
        let (_guard, reached) = arm_once(
            "isolation.listed",
            walked(what, &lab.folder, "d/x2"),
            move || {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o600)).unwrap();
            },
        );
        if what == "scan" {
            let failed = manifest::scan(&lab.folder).map(|_| ());
            assert_eq!(reached.load(Ordering::SeqCst), 1);
            assert_eq!(
                failed.map_err(|error| error.kind()),
                Err(std::io::ErrorKind::PermissionDenied)
            );
        } else {
            let scan = lab.scan();
            assert_eq!(reached.load(Ordering::SeqCst), 1);
            assert_eq!(
                scanning::entry(&scan, "d").not_kept,
                Some(oath_core::restore::NotKept::Unreadable)
            );
            for inside in ["d/x1", "d/x2", "d/x3"] {
                assert!(scan.state.get(inside).is_none(), "{inside}");
            }
            assert!(
                scanning::entry(&scan, "z/after").digest.is_some(),
                "the scan went on"
            );
        }
        std::fs::set_permissions(lab.folder.join("d"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
}

// A directory gone after the walk listed it and before it is entered is not
// recorded: nothing stands there.
#[test]
fn a_directory_gone_after_it_was_listed_is_never_recorded() {
    let lab = scanning::Lab::new(|folder| {
        scanning::write(folder, "gone/inside", "x\n");
        scanning::write(folder, "kept", "k\n");
    });
    let gone = lab.folder.join("gone");
    let (_guard, reached) = arm_once(
        "isolation.listed",
        walked("restore-scan", &lab.folder, "gone"),
        move || std::fs::remove_dir_all(&gone).unwrap(),
    );
    let scan = lab.scan();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(
        scanning::paths(&scan)
            .iter()
            .all(|path| !path.starts_with("gone")),
        "{:?}",
        scanning::paths(&scan)
    );
    assert!(!scan.cut());
}

// A scan's content reaches `restore_point.stored` once it is renamed into the
// restore store and its directory synced, and before its rows commit: the
// blob's file is there and no row names it yet.
#[test]
fn a_scans_content_reaches_its_stored_point_before_its_rows() {
    let lab = scanning::Lab::new(|folder| scanning::write(folder, "a.txt", "stored\n"));
    let digest = manifest::hash_bytes(b"stored\n");
    let blob = lab.store.blob_path(&digest);
    let db = Arc::clone(&lab.world.db);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = Arc::clone(&seen);
    let root = lab.store.root().display().to_string();
    let _guard = call_at("restore_point.stored", move |at| {
        if at == root {
            let row = oath_store::repository::restore::blob(&db.reader().unwrap(), &digest)
                .unwrap()
                .is_some();
            keep.lock().unwrap().push((blob.exists(), row));
        }
    });
    let scan = lab.scan();
    assert_eq!(*seen.lock().unwrap(), [(true, false)]);
    assert!(scan.stored.contains(&manifest::hash_bytes(b"stored\n")));
}
