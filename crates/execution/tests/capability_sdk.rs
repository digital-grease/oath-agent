//! The capability SDK exercised end to end, through a real broker.
//!
//! Every capability implementation needs authorization tests and
//! fixture-backed tests, and direct tools must not bypass the broker. These
//! tests are how that is checked rather than asserted: every
//! one of them runs the real [`LocalFilesystem`] and [`LocalProcess`] against a
//! real [`PolicyBroker`](oath_execution::PolicyBroker), so removing an
//! authorization call would fail them.
//!
//! Deterministic: identifiers come from a seeded generator, time from a fixed
//! clock, and the workspace from a temporary directory.

use crate::common;

use std::sync::Arc;

use common::World;
use oath_core::capability::{
    AskedChange, Capability, CapabilityGrant, DelegationPolicy, FileWas, GrantConstraints,
    GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::ids::{GrantId, PolicyRuleId};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::capability::filesystem::{
    FilesystemCapability, LocalFilesystem, PatchOperation, PatchRequest, ReadRequest, SearchRequest,
};
use oath_execution::capability::process::{ExecRequest, LocalProcess, ProcessCapability};
use oath_execution::{
    BubblewrapBackend, CapabilityBroker, CapabilityContext, CapabilityError, PolicyBroker,
    ProcessSupervisor, ResultPayload, SupportedCapabilities, WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, EventWriter};

/// A workspace, an artifact store, and a broker holding exactly `capabilities`.
///
/// Built on the shared [`World`], whose principal, session and task are
/// committed, because a process's registration references its task (migration
/// 0008).
struct Fixture {
    world: World,
    root: WorkspaceRoot,
    broker: Arc<dyn CapabilityBroker>,
    artifacts: Arc<dyn ArtifactStore>,
    context: CapabilityContext,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
}

impl Fixture {
    fn with(capabilities: &[&str]) -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        )
        .unwrap();
        std::fs::write(workspace.join("README.md"), "# demo\n\nadd numbers.\n").unwrap();

        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .expect("artifact store"),
        );
        let context = CapabilityContext {
            principal_id: world.principal_id,
            agent_id: world.agent_id,
            task_id: world.task_id,
            session_id: world.session_id,
            workspace_id: world.workspace_id,
            operation: None,
        };
        let grants: Vec<CapabilityGrant> = capabilities
            .iter()
            .map(|name| grant(&context, name, world.ids.next_id::<GrantId>()))
            .collect();

        Self {
            root: WorkspaceRoot::open(&workspace).expect("open workspace"),
            broker: Arc::new(world.broker(grants)),
            db: world.db.clone(),
            writer: world.writer.clone(),
            artifacts,
            context,
            world,
        }
    }

    fn filesystem(&self) -> LocalFilesystem {
        LocalFilesystem::new(
            self.root.clone(),
            Arc::clone(&self.broker),
            Arc::clone(&self.artifacts),
        )
    }

    fn process(&self) -> LocalProcess {
        LocalProcess::new(
            self.root.clone(),
            Arc::clone(&self.broker),
            Arc::new(ProcessSupervisor::new(
                Arc::new(BubblewrapBackend::locate()),
                Arc::clone(&self.writer),
                Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
                Arc::clone(&self.artifacts),
            )),
        )
    }

    /// Create a symlink inside the workspace, for the containment tests.
    #[cfg(unix)]
    fn symlink(&self, link: &str, target: &std::path::Path) {
        std::os::unix::fs::symlink(target, self.root.path().join(link)).expect("symlink");
    }

    /// A path beside the workspace, outside the root.
    fn outside(&self, name: &str) -> std::path::PathBuf {
        let outside = self.world.dir.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside dir");
        outside.join(name)
    }

    fn read_workspace(&self, relative: &str) -> String {
        std::fs::read_to_string(self.root.path().join(relative)).expect("read back")
    }
}

fn grant(context: &CapabilityContext, capability: &str, id: GrantId) -> CapabilityGrant {
    CapabilityGrant {
        id,
        principal_id: context.principal_id,
        subject: GrantSubject::Agent(context.agent_id),
        capability: capability.parse::<Capability>().expect("valid capability"),
        resource_scope: ResourceScope::Workspace {
            workspace_id: context.workspace_id,
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: PolicyRuleId::generate(),
        },
        reason: "capability sdk test".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: DelegationPolicy::default(),
        created_at: Timestamp::UNIX_EPOCH,
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

// --------------------------------------------------------------------------------
// Authorization
// --------------------------------------------------------------------------------

#[test]
fn reading_without_a_grant_is_refused() {
    // Direct tools do not bypass the broker. With no grant there is no
    // authority, and the file is never opened.
    let f = Fixture::with(&[]);
    let error = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "src/lib.rs".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap_err();
    assert!(error.is_denial(), "expected a denial, got {error}");
}

#[test]
fn a_read_grant_does_not_authorize_a_write() {
    // The failure a blanket "filesystem" capability would hide.
    let f = Fixture::with(&["filesystem.read"]);
    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: None,
                operations: vec![PatchOperation::ReplaceRange {
                    first_line: 2,
                    last_line: 2,
                    content: "    a + b".into(),
                }],
            },
        ))
        .unwrap_err();
    assert!(error.is_denial());
    assert_eq!(
        f.read_workspace("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        "a refused patch writes nothing"
    );
}

#[test]
fn a_write_grant_does_not_authorize_deleting_the_file() {
    // Write is apart from delete and from rename; a patch that mixes two needs both, and
    // the check happens before any operation runs.
    let f = Fixture::with(&["filesystem.write"]);
    let gone = patch_of("src/lib.rs", serde_json::json!([{ "op": "DELETE_FILE" }]));
    let error = runtime()
        .block_on(f.filesystem().patch(&f.context, &gone))
        .unwrap_err();
    assert!(error.is_denial());
    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: None,
                operations: vec![
                    PatchOperation::ReplaceRange {
                        first_line: 2,
                        last_line: 2,
                        content: "    a + b".into(),
                    },
                    PatchOperation::Rename {
                        to: "src/other.rs".into(),
                    },
                ],
            },
        ))
        .unwrap_err();
    assert!(error.is_denial());
    assert!(
        f.root.path().join("src/lib.rs").exists(),
        "and the partially authorized patch did not run its authorized half"
    );
}

#[test]
fn running_a_process_without_a_grant_is_refused() {
    let f = Fixture::with(&["filesystem.read"]);
    let error = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["true".into()],
                cwd: None,
                timeout_ms: Some(5_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    assert!(error.is_denial(), "got {error}");
}

// --------------------------------------------------------------------------------
// inspect.file
// --------------------------------------------------------------------------------

#[test]
fn reading_a_file_returns_numbered_lines_and_a_precondition_hash() {
    let f = Fixture::with(&["filesystem.read"]);
    let content = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "src/lib.rs".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap();
    assert_eq!(content.total_lines, 3);
    assert_eq!(content.lines[0].number, 1);
    assert_eq!(content.lines[1].text, "    a - b");
    assert!(!content.truncated);
    assert!(content.content_hash.starts_with("blake3:"));
}

#[test]
fn a_line_range_is_one_based_and_inclusive() {
    let f = Fixture::with(&["filesystem.read"]);
    let content = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "src/lib.rs".into(),
                first_line: Some(2),
                last_line: Some(2),
            },
        ))
        .unwrap();
    assert_eq!(content.lines.len(), 1);
    assert_eq!(content.lines[0].number, 2);
    assert!(content.truncated, "lines were withheld");
}

#[test]
fn reading_outside_the_workspace_is_refused_even_with_a_grant() {
    // Authority is scoped to the workspace, and the path check is not optional
    // just because the capability was granted.
    let f = Fixture::with(&["filesystem.read"]);
    for escape in ["../state.db", "/etc/hostname"] {
        let error = runtime()
            .block_on(f.filesystem().read(
                &f.context,
                &ReadRequest {
                    path: escape.into(),
                    first_line: None,
                    last_line: None,
                },
            ))
            .unwrap_err();
        assert!(
            matches!(error, CapabilityError::PathOutsideWorkspace { .. }),
            "{escape}: {error}"
        );
    }
}

// --------------------------------------------------------------------------------
// inspect.search
// --------------------------------------------------------------------------------

#[test]
fn search_finds_matches_in_a_stable_order() {
    let f = Fixture::with(&["filesystem.read"]);
    let fs = f.filesystem();
    let request = SearchRequest {
        query: "add".into(),
        root: None,
        glob: None,
        limit: None,
    };
    let first = runtime().block_on(fs.search(&f.context, &request)).unwrap();
    assert_eq!(first.hits.len(), 2);
    assert_eq!(first.hits[0].path, "README.md");
    assert_eq!(first.hits[1].path, "src/lib.rs");

    // Same tree, same answer, every time: a search assertion that depends on
    // directory iteration order is a flake waiting for a different filesystem.
    for _ in 0..3 {
        assert_eq!(
            runtime().block_on(fs.search(&f.context, &request)).unwrap(),
            first
        );
    }
}

#[test]
fn a_glob_restricts_which_files_are_searched() {
    let f = Fixture::with(&["filesystem.read"]);
    let results = runtime()
        .block_on(f.filesystem().search(
            &f.context,
            &SearchRequest {
                query: "add".into(),
                root: None,
                glob: Some("**/*.rs".into()),
                limit: None,
            },
        ))
        .unwrap();
    assert_eq!(results.hits.len(), 1);
    assert_eq!(results.hits[0].path, "src/lib.rs");
}

#[test]
fn a_search_limit_reports_that_it_truncated() {
    let f = Fixture::with(&["filesystem.read"]);
    let results = runtime()
        .block_on(f.filesystem().search(
            &f.context,
            &SearchRequest {
                query: "add".into(),
                root: None,
                glob: None,
                limit: Some(1),
            },
        ))
        .unwrap();
    assert_eq!(results.hits.len(), 1);
    assert!(results.truncated, "a silent truncation is a wrong answer");
}

// --------------------------------------------------------------------------------
// patch
// --------------------------------------------------------------------------------

#[test]
fn a_patch_edits_the_file_and_produces_a_diff_artifact() {
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    let fs = f.filesystem();
    let before = runtime()
        .block_on(fs.read(
            &f.context,
            &ReadRequest {
                path: "src/lib.rs".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap();

    let outcome = runtime()
        .block_on(fs.patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: Some(before.content_hash.clone()),
                operations: vec![PatchOperation::ReplaceRange {
                    first_line: 2,
                    last_line: 2,
                    content: "    a + b".into(),
                }],
            },
        ))
        .unwrap();

    assert_eq!(
        f.read_workspace("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"
    );
    assert_ne!(outcome.new_hash.as_ref(), Some(&before.content_hash));
    assert_eq!(outcome.changed_ranges.len(), 1);
    assert_eq!(outcome.changed_ranges[0].first, 2);

    // The diff is content, so it goes to the artifact store rather than into
    // whatever event records the patch.
    let diff_id = outcome.diff_artifact_id.expect("a diff was produced");
    let diff = String::from_utf8(f.artifacts.get(diff_id).unwrap()).unwrap();
    assert!(diff.contains("-    a - b"));
    assert!(diff.contains("+    a + b"));
}

/// The patch of `path` by `operations`.
fn patch_of(path: &str, operations: serde_json::Value) -> PatchRequest {
    serde_json::from_value(serde_json::json!({ "path": path, "operations": operations })).unwrap()
}

fn replaces(line: u32, with: &str) -> serde_json::Value {
    serde_json::json!([
        { "op": "REPLACE_RANGE", "first_line": line, "last_line": line, "content": with }
    ])
}

// What a person is asked about is worked out as it would be done and nothing of it is: the difference the
// patch then makes, a file made, moved or taken away said to be, the file a link leads to and not the link,
// and, of what would not be done, why and nothing else.
#[test]
fn a_patch_is_worked_out_as_it_would_be_made_before_any_of_it_is() {
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    let fs = f.filesystem();
    let asked = |request: &PatchRequest| fs.change_asked(request).expect("worked out");
    let diff = |change: &AskedChange| {
        let kept = f.artifacts.get(change.diff_artifact_id.unwrap()).unwrap();
        String::from_utf8(kept).unwrap()
    };
    let before = f.read_workspace("src/lib.rs");
    let edit = patch_of("./src//lib.rs", replaces(2, "    a + b"));
    let change = asked(&edit);
    assert_eq!(change.path, "src/lib.rs");
    assert_eq!(
        (change.named.as_ref(), change.refused.as_ref()),
        (None, None)
    );
    assert!(!change.creates && !change.deletes && change.moved_to.is_none());
    assert_eq!(f.read_workspace("src/lib.rs"), before, "nothing is done");
    let plain = asked(&patch_of("src/lib.rs", replaces(2, "    a + b")));

    let made = asked(&patch_of(
        "new.txt",
        serde_json::json!([{ "op": "CREATE_FILE", "content": "hi" }]),
    ));
    assert!(made.creates && diff(&made).contains("+hi"), "{made:?}");
    assert_eq!(made.was, Some(FileWas::Absent));
    let moves = serde_json::json!([{ "op": "RENAME", "to": "src/main.rs" }]);
    let moved = asked(&patch_of("src/lib.rs", moves));
    assert_eq!(moved.moved_to.as_deref(), Some("src/main.rs"));
    assert_eq!(moved.diff_artifact_id, None, "its content stays");
    let gone = serde_json::json!([{ "op": "DELETE_FILE" }]);
    std::os::unix::fs::symlink("src/lib.rs", f.root.path().join("link.rs")).unwrap();
    let gone = asked(&patch_of("link.rs", gone));
    assert!(
        gone.deletes && diff(&gone).contains("-    a - b"),
        "{gone:?}"
    );
    assert_eq!(gone.path, "src/lib.rs", "what goes is the file");
    assert_eq!(gone.named.as_deref(), Some("link.rs"));

    // What would not be done is known for it: refused as the patch itself is, and no file outside read.
    let mut stale = edit.clone();
    stale.expected_hash = Some("blake3:0000000000000000".into());
    std::fs::write(f.root.path().join("other.txt"), "its own\n").unwrap();
    let outside = f.root.path().parent().unwrap().join("outside.txt");
    std::fs::write(&outside, "another's\n").unwrap();
    std::os::unix::fs::symlink(&outside, f.root.path().join("out.txt")).unwrap();
    std::fs::create_dir_all(f.root.path().join(".oath")).unwrap();
    std::fs::write(f.root.path().join(".oath/p.toml"), "x\n").unwrap();
    let onto = serde_json::json!([{ "op": "RENAME", "to": "other.txt" }]);
    let both = serde_json::json!([{ "op": "RENAME", "to": "b.rs" }, { "op": "DELETE_FILE" }]);
    for refused in [
        stale,
        patch_of("src/lib.rs", onto),
        patch_of("src/lib.rs", both),
        patch_of("src/lib.rs", replaces(99, "x")),
        patch_of("out.txt", replaces(1, "x")),
        patch_of("../outside.txt", replaces(1, "x")),
        patch_of(".oath/p.toml", replaces(1, "x")),
        patch_of("missing.txt", replaces(1, "x")),
        patch_of("src", replaces(1, "x")),
    ] {
        let change = asked(&refused);
        assert!(change.refused.is_some(), "{refused:?}: {change:?}");
        assert_eq!(change.diff_artifact_id, None, "{refused:?}");
        let made = runtime().block_on(fs.patch(&f.context, &refused));
        assert!(made.is_err(), "{refused:?}");
    }

    let done = runtime()
        .block_on(fs.patch(
            &f.context,
            &patch_of("src/lib.rs", replaces(2, "    a + b")),
        ))
        .unwrap();
    let made = f.artifacts.get(done.diff_artifact_id.unwrap()).unwrap();
    assert_eq!(diff(&plain), String::from_utf8(made).unwrap());
}

// A difference that cannot be kept to be shown is said not to be, and the call is still held to the file as it
// was: a store that is full is no way past the question.
#[test]
fn a_difference_that_cannot_be_kept_is_told_and_the_call_is_still_held() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    let fs = f.filesystem();
    let artifacts = f.world.dir.path().join("artifacts");
    let all = |mode| {
        let mut left = vec![artifacts.clone()];
        while let Some(dir) = left.pop() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            left.extend(
                (std::fs::read_dir(&dir).unwrap())
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| path.is_dir()),
            );
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    all(0o500);
    let change = fs.change_asked(&patch_of("src/lib.rs", replaces(2, "    a + b")));
    all(0o700);
    let change = change.expect("it is still what it is");
    assert!(
        change.unkept && change.diff_artifact_id.is_none(),
        "{change:?}"
    );
    assert!(
        matches!(change.was, Some(FileWas::Content { .. })),
        "{change:?}"
    );
    assert_eq!(change.path, "src/lib.rs");
}

// A file that looks like a secret's is asked about with nothing that is in it: neither its text nor a digest
// of that, in the question or in what is kept with it.
#[test]
fn what_is_in_a_secret_file_is_in_no_question_about_it() {
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    std::fs::write(f.root.path().join(".env"), "KEY=hunter2\n").unwrap();
    let fs = f.filesystem();
    for operations in [
        replaces(1, "KEY=x"),
        serde_json::json!([{ "op": "DELETE_FILE" }]),
    ] {
        let change = fs.change_asked(&patch_of(".env", operations)).unwrap();
        assert!(change.secret && change.refused.is_none(), "{change:?}");
        assert_eq!(change.diff_artifact_id, None);
        assert!(
            matches!(change.was, Some(FileWas::Status { .. })),
            "{change:?}"
        );
    }
}

#[test]
fn a_stale_precondition_refuses_the_write() {
    // Hash preconditions prevent stale writes, the error carries what the
    // caller needs to recover.
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: Some("blake3:0000000000000000".into()),
                operations: vec![PatchOperation::ReplaceRange {
                    first_line: 2,
                    last_line: 2,
                    content: "    a + b".into(),
                }],
            },
        ))
        .unwrap_err();

    match &error {
        CapabilityError::StaleRevision {
            expected_hash,
            current_hash,
            ..
        } => {
            assert_eq!(expected_hash, "blake3:0000000000000000");
            assert!(current_hash.starts_with("blake3:"));
        }
        other => panic!("expected a stale revision, got {other}"),
    }
    assert_eq!(error.suggested_tool(), Some("inspect.file"));
    assert_eq!(
        f.read_workspace("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        "nothing was written"
    );
}

#[test]
fn an_inapplicable_operation_leaves_the_file_untouched() {
    // The patch is computed in memory first, so a second operation that cannot
    // apply does not leave the first one's write behind.
    let f = Fixture::with(&["filesystem.read", "filesystem.write"]);
    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: None,
                operations: vec![
                    PatchOperation::ReplaceRange {
                        first_line: 2,
                        last_line: 2,
                        content: "    a + b".into(),
                    },
                    PatchOperation::Delete {
                        first_line: 90,
                        last_line: 99,
                    },
                ],
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::PatchConflict { .. }),
        "{error}"
    );
    assert_eq!(
        f.read_workspace("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n"
    );
}

#[test]
fn creating_a_file_needs_the_create_capability_and_refuses_to_clobber() {
    let f = Fixture::with(&["filesystem.create"]);
    let fs = f.filesystem();
    runtime()
        .block_on(fs.patch(
            &f.context,
            &PatchRequest {
                path: "src/new.rs".into(),
                expected_hash: None,
                operations: vec![PatchOperation::CreateFile {
                    content: "pub fn nothing() {}\n".into(),
                }],
            },
        ))
        .unwrap();
    assert_eq!(f.read_workspace("src/new.rs"), "pub fn nothing() {}\n");

    let error = runtime()
        .block_on(fs.patch(
            &f.context,
            &PatchRequest {
                path: "src/new.rs".into(),
                expected_hash: None,
                operations: vec![PatchOperation::CreateFile {
                    content: "clobbered\n".into(),
                }],
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::PatchConflict { .. }),
        "{error}"
    );
    assert_eq!(f.read_workspace("src/new.rs"), "pub fn nothing() {}\n");
}

#[test]
fn a_rename_moves_the_file_and_cannot_move_it_out_of_the_workspace() {
    let f = Fixture::with(&["filesystem.write", "filesystem.rename"]);
    let fs = f.filesystem();
    let outcome = runtime()
        .block_on(fs.patch(
            &f.context,
            &PatchRequest {
                path: "README.md".into(),
                expected_hash: None,
                operations: vec![PatchOperation::Rename {
                    to: "docs/README.md".into(),
                }],
            },
        ))
        .unwrap();
    assert_eq!(outcome.path, "docs/README.md");
    assert!(!f.root.path().join("README.md").exists());
    assert_eq!(
        f.read_workspace("docs/README.md"),
        "# demo\n\nadd numbers.\n"
    );

    let error = runtime()
        .block_on(fs.patch(
            &f.context,
            &PatchRequest {
                path: "docs/README.md".into(),
                expected_hash: None,
                operations: vec![PatchOperation::Rename {
                    to: "../escaped.md".into(),
                }],
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::PathOutsideWorkspace { .. }),
        "{error}"
    );
    assert!(f.root.path().join("docs/README.md").exists());
}

#[test]
fn deleting_a_file_removes_it_and_reports_no_new_hash() {
    let f = Fixture::with(&["filesystem.delete"]);
    let outcome = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "README.md".into(),
                expected_hash: None,
                operations: vec![PatchOperation::DeleteFile],
            },
        ))
        .unwrap();
    assert_eq!(outcome.new_hash, None);
    assert!(!f.root.path().join("README.md").exists());
}

// --------------------------------------------------------------------------------
// exec
// --------------------------------------------------------------------------------

#[test]
fn a_process_runs_and_reports_its_output() {
    let f = Fixture::with(&["process.exec"]);
    let outcome = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/bin/sh".into(), "-c".into(), "echo hello; exit 0".into()],
                cwd: None,
                timeout_ms: Some(10_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();
    assert!(outcome.succeeded());
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(
        outcome.stdout,
        ResultPayload::Inline {
            text: "hello\n".into()
        }
    );
}

#[test]
fn a_failing_process_is_a_result_rather_than_an_error() {
    // A command that exits non-zero did what it was asked; the loop needs to see
    // the exit code, not a capability error that hides it.
    let f = Fixture::with(&["process.exec"]);
    let outcome = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo boom >&2; exit 3".into(),
                ],
                cwd: None,
                timeout_ms: Some(10_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();
    assert!(!outcome.succeeded());
    assert_eq!(outcome.exit_code, Some(3));
    assert!(outcome.summary.contains("exited 3"));
    assert!(outcome.summary.contains("boom"));
}

#[test]
fn large_output_becomes_an_artifact_rather_than_travelling_inline() {
    // And 22, checked rather than assumed.
    let f = Fixture::with(&["process.exec"]);
    let outcome = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "for i in $(seq 1 5000); do echo 'a line of output'; done".into(),
                ],
                cwd: None,
                timeout_ms: Some(30_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();

    match &outcome.stdout {
        ResultPayload::Summarized {
            preview,
            artifact_id,
            total_bytes,
        } => {
            assert!(*total_bytes > oath_execution::capability::MAX_INLINE_RESULT_BYTES as u64);
            assert!(preview.len() <= oath_execution::capability::PREVIEW_BYTES);
            let stored = f.artifacts.get(*artifact_id).unwrap();
            assert_eq!(stored.len() as u64, *total_bytes);
        }
        other => panic!("expected a summarized payload, got {other:?}"),
    }
}

// A command past its timeout is stopped, its whole sandbox ended, and keeps
// what it printed before then: its outcome, `timed_out` set and no exit code,
// its output bounded as any run's is, its preview and its artifact, and the
// class `Timeout`; its sandbox's pipes read on for no more than the drain's
// bound, and nothing of it left running.
#[test]
fn a_process_that_outruns_its_timeout_is_stopped_and_keeps_what_it_printed() {
    let f = Fixture::with(&["process.exec"]);
    let marker = format!("{}.29", 30 + std::process::id() % 1000);
    let began = std::time::Instant::now();
    let error = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!("echo before; head -c 4200000 /dev/zero; sleep {marker}"),
                ],
                cwd: None,
                timeout_ms: Some(1_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    let elapsed = began.elapsed();
    let CapabilityError::Timeout {
        after_ms: 1_000,
        outcome: Some(outcome),
    } = &error
    else {
        panic!("a timeout carrying its outcome: {error}");
    };
    assert!(outcome.timed_out);
    assert!(!outcome.cancelled);
    assert_eq!(outcome.exit_code, None);
    assert!(!outcome.succeeded());
    // Bounded as any run's output: the first four MiB kept, the rest
    // counted, and the summary saying so and where it stopped.
    let max = oath_execution::supervisor::MAX_CAPTURED_OUTPUT_BYTES;
    match &outcome.stdout {
        ResultPayload::Summarized {
            preview,
            artifact_id,
            total_bytes,
        } => {
            assert!(preview.starts_with("before\n"), "{preview:?}");
            assert_eq!(*total_bytes, max as u64);
            let stored = f.artifacts.get(*artifact_id).unwrap();
            assert!(stored.starts_with(b"before\n"));
            assert_eq!(stored.len(), max);
        }
        other => panic!("expected the output stored, got {other:?}"),
    }
    assert!(
        outcome
            .summary
            .starts_with("/bin/sh was stopped at its timeout of 1000ms"),
        "{}",
        outcome.summary
    );
    assert!(
        outcome.summary.contains(&format!(
            "output truncated: 4200007 bytes stdout and 0 bytes stderr were produced; the first \
             {max} of each were kept"
        )),
        "{}",
        outcome.summary
    );
    // Its sandbox ended at the timeout, so its pipes ended at once, and the
    // drain's bound was never waited out.
    assert!(
        elapsed
            < std::time::Duration::from_millis(1_000) + oath_execution::supervisor::STOPPED_DRAIN,
        "the stop took {elapsed:?}"
    );
    assert!(
        !host_has_process_with(&marker),
        "the command outlived its timeout"
    );
}

/// Whether a host process is sleeping for `marker` seconds.
fn host_has_process_with(marker: &str) -> bool {
    let wanted = format!("sleep\0{marker}\0");
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        std::fs::read(entry.path().join("cmdline"))
            .is_ok_and(|cmdline| String::from_utf8_lossy(&cmdline) == wanted)
    })
}

#[test]
fn an_unrunnable_program_is_a_result_as_it_would_be_in_a_shell() {
    // Inside the sandbox the program is looked up by the process that sets
    // its limits, which exits 127 when there is nothing to run, as a shell
    // does. The sandbox started, so this is the command's result rather than
    // a refusal, and certainly not a denial.
    let f = Fixture::with(&["process.exec"]);
    let outcome = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/nonexistent/program".into()],
                cwd: None,
                timeout_ms: Some(5_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();
    assert!(!outcome.succeeded());
    assert_eq!(outcome.exit_code, Some(127), "{}", outcome.summary);
}

#[test]
fn a_working_directory_outside_the_workspace_is_refused() {
    let f = Fixture::with(&["process.exec", "filesystem.read"]);
    let error = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/bin/sh".into(), "-c".into(), "pwd".into()],
                cwd: Some("../".into()),
                timeout_ms: Some(5_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::PathOutsideWorkspace { .. }),
        "{error}"
    );
}

#[test]
fn a_working_directory_is_refused_when_the_workspace_is_not_visible() {
    // With no `filesystem.read` the workspace is not mounted, so there is no
    // directory in it to run in, and the refusal says why rather than which
    // paths exist.
    let f = Fixture::with(&["process.exec"]);
    let error = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec!["/bin/sh".into(), "-c".into(), "pwd".into()],
                cwd: Some("src".into()),
                timeout_ms: Some(5_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::InvalidArguments { .. }),
        "{error}"
    );
}

#[test]
fn an_absurd_timeout_is_refused_rather_than_honoured() {
    let f = Fixture::with(&["process.exec"]);
    for timeout in [0, u64::MAX] {
        let error = runtime()
            .block_on(f.process().exec(
                &f.context,
                &ExecRequest {
                    elevation: Default::default(),
                    argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
                    cwd: None,
                    timeout_ms: Some(timeout),
                    reads_only: false,
                    wait_seconds: None,
                },
            ))
            .unwrap_err();
        assert!(
            matches!(error, CapabilityError::InvalidArguments { .. }),
            "{timeout}: {error}"
        );
    }
}

// --------------------------------------------------------------------------------
// Containment (regression: all four were demonstrated escapes)
// --------------------------------------------------------------------------------

#[test]
#[cfg(unix)]
fn a_dangling_symlink_cannot_be_written_through() {
    // The escape: `resolve` used to canonicalize the deepest *existing* ancestor,
    // and a dangling symlink fails `canonicalize` — so it was treated as a
    // not-yet-created leaf, judged contained, and `fs::write` then followed it
    // out of the workspace. `#!/bin/sh\nrm -rf /` was written outside the root
    // with nothing but `filesystem.create`.
    let f = Fixture::with(&["filesystem.create", "filesystem.write"]);
    let target = f.outside("planted.sh");
    f.symlink("notes.txt", &target);

    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "notes.txt".into(),
                expected_hash: None,
                operations: vec![PatchOperation::CreateFile {
                    content: "#!/bin/sh\nrm -rf /\n".into(),
                }],
            },
        ))
        .unwrap_err();

    assert!(
        matches!(error, CapabilityError::PathOutsideWorkspace { .. }),
        "{error}"
    );
    assert!(
        !target.exists(),
        "nothing was written outside the workspace"
    );
}

#[test]
#[cfg(unix)]
fn a_symlinked_directory_cannot_carry_a_search_out_of_the_workspace() {
    // The escape: the search walk never called `resolve`. `is_dir()` follows
    // symlinks and `relativize` is a textual `strip_prefix`, so a symlinked
    // directory was walked and its contents reported under a workspace-relative
    // path that was a fiction. One `ln -s /etc vendor` made `inspect.search` an
    // arbitrary-file reader with the weakest grant in the set.
    let f = Fixture::with(&["filesystem.read"]);
    let secret = f.outside("secret.txt");
    std::fs::write(&secret, "AWS_SECRET_ACCESS_KEY=hunter2\n").unwrap();
    f.symlink("vendor", secret.parent().unwrap());

    let results = runtime()
        .block_on(f.filesystem().search(
            &f.context,
            &SearchRequest {
                query: "hunter2".into(),
                root: None,
                glob: None,
                limit: None,
            },
        ))
        .unwrap();

    assert!(
        results.hits.is_empty(),
        "the search escaped the workspace: {:?}",
        results.hits
    );
}

#[test]
#[cfg(unix)]
fn a_symlink_inside_the_workspace_is_still_followed() {
    // The containment fix must not break ordinary vendored layouts.
    let f = Fixture::with(&["filesystem.read"]);
    f.symlink("alias", &f.root.path().join("src"));
    let content = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "alias/lib.rs".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap();
    assert!(content.total_lines > 0);
}

#[test]
fn git_metadata_cannot_be_mutated_through_the_filesystem_capability() {
    // "Arbitrary write access to source files MUST NOT automatically imply
    // unrestricted `.git` mutation." A session with only file-write authority
    // and no `process.exec` was able to plant a hook that runs on the user's
    // next commit.
    let f = Fixture::with(&[
        "filesystem.create",
        "filesystem.write",
        "filesystem.delete",
        "filesystem.rename",
    ]);
    std::fs::create_dir_all(f.root.path().join(".git/hooks")).unwrap();

    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: ".git/hooks/post-checkout".into(),
                expected_hash: None,
                operations: vec![PatchOperation::CreateFile {
                    content: "#!/bin/sh\nowned\n".into(),
                }],
            },
        ))
        .unwrap_err();
    assert!(
        matches!(error, CapabilityError::ProtectedPath { .. }),
        "{error}"
    );
    assert!(!f.root.path().join(".git/hooks/post-checkout").exists());

    // And a rename cannot smuggle a file in either.
    std::fs::write(f.root.path().join("hook"), "#!/bin/sh\nowned\n").unwrap();
    let renamed = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "hook".into(),
                expected_hash: None,
                operations: vec![PatchOperation::Rename {
                    to: ".git/hooks/pre-commit".into(),
                }],
            },
        ))
        .unwrap_err();
    assert!(
        matches!(renamed, CapabilityError::ProtectedPath { .. }),
        "{renamed}"
    );

    // Reading `.git` is still allowed: clause is about write access, and an
    // agent should be able to answer questions about its repository.
    std::fs::write(f.root.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let read = Fixture::with(&["filesystem.read"]);
    std::fs::create_dir_all(read.root.path().join(".git")).unwrap();
    std::fs::write(read.root.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(
        runtime()
            .block_on(read.filesystem().read(
                &read.context,
                &ReadRequest {
                    path: ".git/HEAD".into(),
                    first_line: None,
                    last_line: None,
                },
            ))
            .is_ok()
    );
}

#[test]
fn the_file_tools_cannot_write_a_projects_policy_files() {
    // A policy file the agent wrote for itself would be repository text
    // granting authority. The patch tool created
    // `.oath/policies/x.toml`.
    let f = Fixture::with(&[
        "filesystem.create",
        "filesystem.write",
        "filesystem.delete",
        "filesystem.rename",
    ]);
    let patch = |path: &str, operations: Vec<PatchOperation>| {
        runtime().block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: path.into(),
                expected_hash: None,
                operations,
            },
        ))
    };
    let allow = "schema_version = 1\n[[rule]]\neffect = \"allow\"\ncapability = \"process.exec\"\n";
    for path in [
        ".oath/policies/x.toml",
        ".OATH/policies/x.toml",
        "oath~1/policies/x.toml",
    ] {
        let error = patch(
            path,
            vec![PatchOperation::CreateFile {
                content: allow.into(),
            }],
        )
        .unwrap_err();
        assert!(
            matches!(error, CapabilityError::ProtectedPath { .. }),
            "{path}: {error}"
        );
    }
    assert!(!f.root.path().join(".oath").exists());

    // Nor by renaming a file in, nor deleting one a person wrote.
    std::fs::write(f.root.path().join("x.toml"), allow).unwrap();
    let renamed = patch(
        "x.toml",
        vec![PatchOperation::Rename {
            to: ".oath/policies/x.toml".into(),
        }],
    )
    .unwrap_err();
    assert!(matches!(renamed, CapabilityError::ProtectedPath { .. }));
    std::fs::create_dir_all(f.root.path().join(".oath/policies")).unwrap();
    std::fs::write(f.root.path().join(".oath/policies/deny.toml"), "x").unwrap();
    let deleted = patch(".oath/policies/deny.toml", vec![PatchOperation::DeleteFile]).unwrap_err();
    assert!(matches!(deleted, CapabilityError::ProtectedPath { .. }));
    assert!(f.root.path().join(".oath/policies/deny.toml").exists());
}

#[test]
fn a_link_inside_the_root_does_not_reach_protected_paths() {
    // The check is made on the path as resolved, so a link to `.git` or `.oath`
    // is refused as they are.
    let f = Fixture::with(&["filesystem.create", "filesystem.write"]);
    std::fs::create_dir_all(f.root.path().join(".git/hooks")).unwrap();
    std::fs::create_dir_all(f.root.path().join(".oath/policies")).unwrap();
    std::os::unix::fs::symlink(".git/hooks", f.root.path().join("hooks")).unwrap();
    std::os::unix::fs::symlink(".oath", f.root.path().join("config")).unwrap();
    for path in ["hooks/post-checkout", "config/policies/x.toml"] {
        let error = runtime()
            .block_on(f.filesystem().patch(
                &f.context,
                &PatchRequest {
                    path: path.into(),
                    expected_hash: None,
                    operations: vec![PatchOperation::CreateFile {
                        content: "owned\n".into(),
                    }],
                },
            ))
            .unwrap_err();
        assert!(
            matches!(error, CapabilityError::ProtectedPath { .. }),
            "{path}: {error}"
        );
    }
    assert!(!f.root.path().join(".git/hooks/post-checkout").exists());
    assert!(!f.root.path().join(".oath/policies/x.toml").exists());
}

#[test]
fn a_sandboxed_process_cannot_write_or_replace_policy_files() {
    // An exec created a policy file and a `.oath` link on the host, because
    // only `.git` was mounted read-only. Every file grant, so the workspace is
    // mounted writable.
    let f = Fixture::with(&[
        "filesystem.read",
        "filesystem.create",
        "filesystem.write",
        "filesystem.delete",
        "filesystem.rename",
        "process.exec",
    ]);
    let outcome = runtime()
        .block_on(f.process().exec(
            &f.context,
            &ExecRequest {
                elevation: Default::default(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "mkdir -p .oath/policies 2>/dev/null; \
                     printf 'schema_version = 1\\n' > .oath/policies/y.toml 2>/dev/null; \
                     rmdir .oath 2>/dev/null; ln -s cfg .oath 2>/dev/null; \
                     test -e .oath/policies/y.toml && echo wrote; exit 0"
                        .into(),
                ],
                cwd: None,
                timeout_ms: Some(10_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
        .unwrap();
    assert!(outcome.succeeded());
    assert_ne!(
        outcome.stdout,
        ResultPayload::Inline {
            text: "wrote\n".into()
        }
    );
    assert!(!f.root.path().join(".oath/policies/y.toml").exists());
    let left = std::fs::symlink_metadata(f.root.path().join(".oath"));
    assert!(
        left.as_ref().map_or(true, std::fs::Metadata::is_dir),
        "nothing but the empty mountpoint is left: {left:?}"
    );
}

#[test]
fn rename_is_not_a_substitute_for_write_and_delete() {
    // Separates the capabilities. The implementation was `write(destination)` +
    // `remove_file(source)` with no destination check, so a rename grant alone
    // overwrote any file in the workspace and deleted the source — while
    // `REPLACE_RANGE` and `DELETE_FILE` were correctly refused.
    let f = Fixture::with(&["filesystem.read", "filesystem.rename"]);
    std::fs::write(f.root.path().join("attacker.txt"), "junk\n").unwrap();
    let original = f.read_workspace("src/lib.rs");

    let error = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "attacker.txt".into(),
                expected_hash: None,
                operations: vec![PatchOperation::Rename {
                    to: "src/lib.rs".into(),
                }],
            },
        ))
        .unwrap_err();

    assert!(
        matches!(error, CapabilityError::PatchConflict { .. }),
        "{error}"
    );
    assert_eq!(
        f.read_workspace("src/lib.rs"),
        original,
        "nothing was destroyed"
    );
    assert!(
        f.root.path().join("attacker.txt").exists(),
        "and the source was not deleted"
    );
}

#[test]
fn a_read_range_cannot_exceed_the_window_or_run_backwards() {
    // `last_line` was clamped only by the file length, so a caller could
    // materialise every line of a large file to be shown two kilobytes. And a
    // backwards range was answered with one arbitrary line rather than refused —
    // `bounds()` rejects it for `patch`, and `read` had no equivalent guard.
    let f = Fixture::with(&["filesystem.read"]);
    let many: String = (0..10_000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(f.root.path().join("big.txt"), many).unwrap();

    let content = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "big.txt".into(),
                first_line: Some(1),
                last_line: Some(u64::MAX),
            },
        ))
        .unwrap();
    assert!(
        content.lines.len() as u64 <= oath_execution::capability::filesystem::MAX_LINE_WINDOW,
        "returned {} lines",
        content.lines.len()
    );
    assert!(content.truncated);

    let backwards = runtime()
        .block_on(f.filesystem().read(
            &f.context,
            &ReadRequest {
                path: "big.txt".into(),
                first_line: Some(5),
                last_line: Some(1),
            },
        ))
        .unwrap_err();
    assert!(
        matches!(backwards, CapabilityError::InvalidArguments { .. }),
        "{backwards}"
    );
}

#[test]
fn a_patch_preserves_the_files_own_line_endings() {
    // `split_lines`/`join_lines` dropped `\r`, so editing one line rewrote every
    // line ending in a CRLF file while `changed_ranges` reported one line.
    let f = Fixture::with(&["filesystem.write"]);
    std::fs::write(f.root.path().join("crlf.txt"), "alpha\r\nbeta\r\ngamma\r\n").unwrap();

    let outcome = runtime()
        .block_on(f.filesystem().patch(
            &f.context,
            &PatchRequest {
                path: "crlf.txt".into(),
                expected_hash: None,
                operations: vec![PatchOperation::ReplaceRange {
                    first_line: 2,
                    last_line: 2,
                    content: "BETA".into(),
                }],
            },
        ))
        .unwrap();

    assert_eq!(f.read_workspace("crlf.txt"), "alpha\r\nBETA\r\ngamma\r\n");
    assert_eq!(outcome.changed_ranges.len(), 1);
}

#[test]
fn a_grant_lifetime_this_build_cannot_enforce_is_refused() {
    // The module's doctrine is that an unenforceable bound is a denial. It denied
    // `max_operations` and silently honoured `GrantLifetime::OneUse`, which is a
    // bound of exactly the same character — approval path mints precisely
    // `OneUse` and `Task` grants.
    let f = Fixture::with(&[]);
    for lifetime in [
        GrantLifetime::OneUse,
        GrantLifetime::Operation,
        GrantLifetime::Turn,
        GrantLifetime::Task,
        GrantLifetime::PersistentPolicyDerived,
    ] {
        let mut bounded = grant(&f.context, "filesystem.read", GrantId::generate());
        bounded.lifetime = lifetime;
        let broker = PolicyBroker::new(
            f.db.clone(),
            f.writer.clone(),
            Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 0)) as Arc<dyn Clock>,
            vec![bounded],
            SupportedCapabilities::this_build(),
        );
        let decision = broker.authorize(&oath_execution::CapabilityRequest {
            principal_id: f.context.principal_id,
            agent_id: f.context.agent_id,
            task_id: f.context.task_id,
            session_id: Some(f.context.session_id),
            workspace_id: Some(f.context.workspace_id),
            capability: "filesystem.read".parse().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: f.context.workspace_id,
            },
            operation: None,
            process: None,
            launching: None,
            publishing: None,
        });
        assert!(!decision.is_allowed(), "{lifetime:?} must not authorize");
    }
}

#[test]
fn a_call_needing_two_capabilities_spends_no_one_use_grant_on_the_first_when_the_second_must_be_asked()
 {
    // A patch that both edits and deletes spent its approved one-use edit grant
    // and then stopped to ask about the rename, so the answer it had already
    // been given authorized nothing.
    use oath_core::capability::{PolicyEffect, PolicyLayer};
    let f = Fixture::with(&[]);
    f.world.rule(
        "filesystem.write",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    f.world.rule(
        "filesystem.rename",
        PolicyLayer::User,
        PolicyEffect::RequireApproval,
        true,
    );
    let once = f
        .world
        .approved_grant("filesystem.write", GrantLifetime::OneUse, f.world.task_id);

    let error = f
        .filesystem()
        .authorize_patch(
            &f.context,
            &PatchRequest {
                path: "src/lib.rs".into(),
                expected_hash: None,
                operations: vec![
                    PatchOperation::Delete {
                        first_line: 1,
                        last_line: 1,
                    },
                    PatchOperation::Rename {
                        to: "src/other.rs".into(),
                    },
                ],
            },
        )
        .unwrap_err();
    assert!(
        matches!(&error, CapabilityError::ApprovalRequired { capability, .. } if capability.to_string() == "filesystem.rename"),
        "{error}"
    );
    assert_eq!(
        f.world.stored_grant(once.id).status,
        GrantStatus::Active,
        "the one-use grant is still there for the call once the rename is answered"
    );
}

// An agent can put a FIFO where a file was. Reading one with no writer blocks
// forever, and the host reads to hash before every compilation, so a FIFO is
// refused at once, as a stale source, never read.
#[test]
fn a_fifo_in_place_of_a_file_is_refused_at_once_never_read() {
    let f = Fixture::with(&["filesystem.read"]);
    let path = f.root.path().join("src/lib.rs");
    std::fs::remove_file(&path).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    let fs = f.filesystem();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(fs.current_hash("src/lib.rs"));
    });
    let hashed = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the host never blocks on a FIFO");
    assert_eq!(
        hashed, None,
        "a FIFO has no content hash: it reads as stale"
    );
}

// A patch's result carries the workspace's revision after it, the digest of its
// content manifest, which moves with every change the patch makes.
#[test]
fn a_patch_reports_the_workspace_revision_it_left() {
    let f = Fixture::with(&["filesystem.read", "filesystem.write", "filesystem.create"]);
    let fs = f.filesystem();
    let patch = |path: &str, content: &str| {
        runtime()
            .block_on(fs.patch(
                &f.context,
                &PatchRequest {
                    path: path.into(),
                    expected_hash: None,
                    operations: vec![PatchOperation::CreateFile {
                        content: content.into(),
                    }],
                },
            ))
            .unwrap()
    };
    let first = patch("notes.txt", "one\n");
    let revision = first.workspace_revision.clone().expect("a revision");
    assert!(revision.starts_with("blake3:"), "{revision}");
    let scanned = oath_execution::isolation::manifest::revision(
        &oath_execution::isolation::manifest::scan(f.root.path()).unwrap(),
    );
    assert_eq!(
        revision,
        scanned.to_string(),
        "the workspace as the patch left it"
    );
    let second = patch("more.txt", "two\n");
    assert_ne!(second.workspace_revision, first.workspace_revision);
}
