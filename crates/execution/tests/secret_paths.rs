//! Secret paths, a protected class for reading.
//!
//! The file tools ask `workspace.secret_path_read` before reading one, or
//! patching one that exists, and a search leaves one out unless its read is
//! held standing, saying how many it left out; a remote delegation never
//! sends one unasked. A sandboxed process reads none it was not granted
//! among its own grants: each is masked at launch, under a read-only mount
//! as under a writable one, through a link, a hard link, a rename of its
//! parent before launch and a case or 8.3 spelling, and a `.git/config`
//! holding a credential is shown without it, so `git remote -v` names the
//! remote's address alone.
//!
//! **The sandbox's tests need bubblewrap, and fail without it**, as the
//! adversarial suite does.

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;

use common::World;
use oath_core::capability::{
    ApprovalRequest, ApprovalRisk, ApprovalStatus, GrantIssuer, GrantLifetime, ResourceScope,
};
use oath_core::event::{ApprovalRequested, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::ApprovalRequestId;
use oath_execution::capability::filesystem::{
    FilesystemCapability, LocalFilesystem, PatchOperation, PatchRequest, ReadRequest, SearchRequest,
};
use oath_execution::capability::process::{
    ExecOutcome, ExecRequest, LocalProcess, ProcessCapability, ProcessElevation,
    ProcessGrantRequest,
};
use oath_execution::protected::ClassifiedPaths;
use oath_execution::{
    BubblewrapBackend, CapabilityContext, CapabilityError, ProcessSupervisor, ResultPayload,
    Unjournaled, WorkspaceRoot,
};
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};

const FULL: &[&str] = &[
    "process.exec",
    "process.spawn_background",
    "filesystem.read",
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

/// What a process may do over a read-only mount: read, and run.
const READ_ONLY: &[&str] = &["process.exec", "filesystem.read"];

/// The secret's own bytes, which nothing a test reads back may hold.
const SECRET: &str = "TOKEN=s3cr3t-value";

struct Lab {
    world: World,
    workspace: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
    classified: ClassifiedPaths,
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "pub fn one() {} // TOKEN\n").unwrap();
        std::fs::write(workspace.join(".env"), format!("{SECRET}\n")).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        Self {
            world,
            workspace,
            artifacts,
            classified: ClassifiedPaths::none(),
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

    fn filesystem(&self) -> LocalFilesystem {
        LocalFilesystem::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            Arc::new(
                self.world
                    .broker(FULL.iter().map(|g| self.world.host_grant(g)).collect()),
            ),
            Arc::clone(&self.artifacts),
        )
        .with_classified(self.classified.clone())
    }

    fn write(&self, relative: &str, content: &str) {
        let path = self.workspace.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A standing answer for reading `path`, as a person's "for the
    /// session" mints one: the built-in rule asks about every such read, so
    /// only an approval's grant stands.
    fn approve_secret_read(&self, path: &str) {
        let scope = ResourceScope::workspace_path(self.world.workspace_id, path).unwrap();
        let approval_id: ApprovalRequestId = self.world.ids.next_id();
        let request = ApprovalRequest {
            id: approval_id,
            principal_id: self.world.principal_id,
            requesting_agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            operation_id: None,
            capability: "workspace.secret_path_read".parse().unwrap(),
            resource_scope: scope.clone(),
            reason: "the agent asked".into(),
            risk: ApprovalRisk::Medium,
            status: ApprovalStatus::Pending,
            created_at: self.world.now(),
            expires_at: None,
            resolved_at: None,
            resolution: None,
            resolved_by: None,
            extension_id: None,
            resolved_via: None,
            taint: None,
            change: None,
        };
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(self.world.task_id),
                    self.world.now(),
                    DomainEvent::ApprovalRequested(ApprovalRequested::from(&request)),
                )
                .build(),
                vec![StateMutation::InsertApprovalRequest(Box::new(request))],
            )
            .unwrap();
        let mut grant = self.world.grant(
            "workspace.secret_path_read",
            GrantLifetime::Session,
            GrantIssuer::Approval { approval_id },
        );
        grant.resource_scope = scope;
        self.world.store_grant(&grant);
    }

    fn read(&self, path: &str) -> Result<String, CapabilityError> {
        let fs = self.filesystem();
        let request = ReadRequest {
            path: path.into(),
            first_line: None,
            last_line: None,
        };
        let authorization = fs.authorize_read_file(&self.context(), path)?;
        runtime()
            .block_on(fs.read_authorized(authorization, &request))
            .map(|content| {
                content
                    .lines
                    .iter()
                    .map(|l| l.text.clone())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
    }

    /// A call journaled `REQUESTED`, as a turn journals one: a process's
    /// own grants are asked for by an operation.
    fn operation(&self, kind: &str) -> oath_execution::OperationBinding {
        let operation_id: oath_core::ids::OperationId = self.world.ids.next_id();
        let w = &self.world;
        let requested = w
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    w.now(),
                    DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                        operation_id,
                        tool_name: kind.into(),
                        arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                        place: None,
                    }),
                )
                .principal(w.principal_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(
                    oath_core::operation::Operation {
                        id: operation_id,
                        kind: kind.into(),
                        principal_id: w.principal_id,
                        agent_id: Some(w.agent_id),
                        task_id: Some(w.task_id),
                        status: oath_core::operation::OperationStatus::Requested,
                        idempotency_key: None,
                        recovery_strategy: oath_core::operation::RecoveryStrategy::JournalReconcile,
                        input_ref: None,
                        output_ref: None,
                        requested_at: w.now(),
                        started_at: None,
                        dispatched_at: None,
                        finished_at: None,
                        error: None,
                        resolution: None,
                        resolved_by: None,
                        resolved_at: None,
                    },
                ))],
            )
            .unwrap();
        oath_execution::OperationBinding {
            operation_id,
            requested_by: requested.id,
        }
    }

    /// Where its supervisor writes each process's masks' files.
    fn masks(&self) -> PathBuf {
        let masks = self.world.dir.path().join("masks");
        std::fs::create_dir_all(&masks).unwrap();
        masks
    }

    fn process(&self, grants: &[&str]) -> LocalProcess {
        let supervisor = Arc::new(
            ProcessSupervisor::new(
                Arc::new(bubblewrap()),
                self.world.writer.clone(),
                self.world.clock.clone(),
                Arc::clone(&self.artifacts),
            )
            .with_masks_in(self.masks()),
        );
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            Arc::new(
                self.world
                    .broker(grants.iter().map(|g| self.world.host_grant(g)).collect()),
            ),
            supervisor,
        )
        .with_classified(self.classified.clone())
    }

    /// Run `script` in `/workspace` under `grants`, the process asking for
    /// the read of `reading` among its own.
    fn exec(
        &self,
        grants: &[&str],
        reading: &[&str],
        script: &str,
    ) -> Result<ExecOutcome, CapabilityError> {
        let elevation = if reading.is_empty() {
            ProcessElevation::default()
        } else {
            ProcessElevation {
                grants: vec![ProcessGrantRequest {
                    capability: "workspace.secret_path_read".into(),
                    destinations: Vec::new(),
                    paths: reading.iter().map(|p| (*p).to_owned()).collect(),
                }],
                env_refs: Default::default(),
            }
        };
        let process = self.process(grants);
        let mut context = self.context();
        if !reading.is_empty() {
            context = context.for_operation(self.operation("exec"));
        }
        runtime().block_on(process.exec(
            &context,
            &ExecRequest {
                elevation,
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!("cd /workspace && {script}"),
                ],
                cwd: None,
                timeout_ms: Some(30_000),
                reads_only: false,
                wait_seconds: None,
            },
        ))
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) =
        runtime().block_on(oath_execution::sandbox::SandboxBackend::probe(&backend))
    {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {}). \
             Install bubblewrap; the tests fail rather than skip.",
            refusal.reason, refusal.detail
        );
    }
    backend
}

fn stdout(outcome: &ExecOutcome) -> String {
    match &outcome.stdout {
        ResultPayload::Inline { text } => text.clone(),
        other => panic!("expected inline output, got {other:?}"),
    }
}

/// The path an approval was asked for, when `error` is a secret path's
/// question.
fn asked(error: &CapabilityError) -> Option<String> {
    match error {
        CapabilityError::ApprovalRequired {
            capability,
            resource_scope: ResourceScope::WorkspacePath { path, .. },
            ..
        } if capability.to_string() == "workspace.secret_path_read" => Some(path.clone()),
        _ => None,
    }
}

// `inspect.file` of a secret path asks its read before `filesystem.read`'s own
// grant is spent, as named in any case and as reached through a link or another
// name of the file; once a person has answered for the path it is read.
#[test]
fn inspect_file_of_a_secret_path_asks_and_reads_once_answered() {
    let lab = Lab::new();
    std::os::unix::fs::symlink(".env", lab.workspace.join("pointer")).unwrap();
    std::fs::hard_link(
        lab.workspace.join(".env"),
        lab.workspace.join("src/plain.txt"),
    )
    .unwrap();
    for (path, question) in [
        (".env", ".env"),
        ("./.env", ".env"),
        ("pointer", ".env"),
        ("src/plain.txt", "src/plain.txt"),
        (".ENV", ".ENV"),
        ("ENV~1", "ENV~1"),
    ] {
        let refused = lab.read(path).unwrap_err();
        assert_eq!(
            asked(&refused).as_deref(),
            Some(question),
            "{path}: {refused:?}"
        );
    }
    assert!(lab.read("src/lib.rs").unwrap().contains("pub fn one"));
    // A link named as a secret is one, whatever it reaches.
    std::os::unix::fs::symlink("src/lib.rs", lab.workspace.join(".env.local")).unwrap();
    assert_eq!(
        asked(&lab.read(".env.local").unwrap_err()).as_deref(),
        Some(".env.local")
    );
    lab.approve_secret_read(".env");
    assert_eq!(lab.read(".env").unwrap(), SECRET);
    assert_eq!(lab.read("pointer").unwrap(), SECRET);
    // An answer for `.env` is not one for a name it begins, at the
    // authorization or at the read.
    assert!(asked(&lab.read(".env.local").unwrap_err()).is_some());
    let fs = lab.filesystem();
    let authorization = fs.authorize_read_file(&lab.context(), ".env").unwrap();
    let refused = runtime()
        .block_on(fs.read_authorized(
            authorization,
            &ReadRequest {
                path: ".env.local".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { .. }),
        "{refused:?}"
    );
    // The other name is its own path to answer for.
    assert!(asked(&lab.read("src/plain.txt").unwrap_err()).is_some());
}

// A file with another name, in a folder too large to look through for a secret
// one, is judged secret, since that cannot be ruled out.
#[test]
fn a_linked_file_in_a_folder_too_large_to_search_is_judged_secret() {
    let lab = Lab::new();
    lab.write("a.txt", "plain\n");
    std::fs::hard_link(lab.workspace.join("a.txt"), lab.workspace.join("b.txt")).unwrap();
    let fs = lab
        .filesystem()
        .with_walk_bounds(oath_execution::isolation::walk::Bounds {
            entries: 1,
            ..oath_execution::isolation::walk::Bounds::HOST
        });
    let refused = fs.authorize_read_file(&lab.context(), "a.txt").unwrap_err();
    assert_eq!(asked(&refused).as_deref(), Some("a.txt"));
    // Whole, it is not.
    lab.filesystem()
        .authorize_read_file(&lab.context(), "a.txt")
        .unwrap();
}

// A patch authorized for a path that was not secret patches nothing once the
// path is swapped for a link to a secret one.
#[test]
fn a_patch_authorized_before_its_path_became_a_secret_one_writes_nothing() {
    let lab = Lab::new();
    lab.write("notes.txt", "plain\n");
    let fs = lab.filesystem();
    let request = PatchRequest {
        path: "notes.txt".into(),
        expected_hash: None,
        operations: vec![PatchOperation::ReplaceRange {
            first_line: 1,
            last_line: 1,
            content: "TOKEN=gone".into(),
        }],
    };
    let authorization = fs.authorize_patch(&lab.context(), &request).unwrap();
    std::fs::remove_file(lab.workspace.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink(".env", lab.workspace.join("notes.txt")).unwrap();
    let refused = runtime()
        .block_on(fs.patch_authorized(authorization, &request, &mut Unjournaled))
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { .. }),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join(".env")).unwrap(),
        format!("{SECRET}\n")
    );
}

// A read authorized for a path that was not secret reads nothing once the path
// is swapped for a link to a secret one: the effect judges again from the
// resolution it acts on.
#[test]
fn a_read_authorized_before_its_path_became_a_secret_one_reads_nothing() {
    let lab = Lab::new();
    lab.write("notes.txt", "plain\n");
    let fs = lab.filesystem();
    let authorization = fs.authorize_read_file(&lab.context(), "notes.txt").unwrap();
    std::fs::remove_file(lab.workspace.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink(".env", lab.workspace.join("notes.txt")).unwrap();
    let refused = runtime()
        .block_on(fs.read_authorized(
            authorization,
            &ReadRequest {
                path: "notes.txt".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { ref capability } if capability.to_string() == "workspace.secret_path_read"),
        "{refused:?}"
    );
}

// `inspect.search` leaves a secret path out, its name and its content, through
// a link and another name too, says how many, and searches one whose read is
// held standing.
#[test]
fn inspect_search_leaves_secret_paths_out_and_counts_them() {
    let lab = Lab::new();
    lab.write("config/tls.key", "TOKEN key\n");
    std::os::unix::fs::symlink("../.env", lab.workspace.join("config/linked")).unwrap();
    std::fs::hard_link(
        lab.workspace.join(".env"),
        lab.workspace.join("config/alias.txt"),
    )
    .unwrap();
    let search = |lab: &Lab| {
        let fs = lab.filesystem();
        let authorization = fs.authorize_read(&lab.context()).unwrap();
        runtime()
            .block_on(fs.search_authorized(
                authorization,
                &SearchRequest {
                    query: "TOKEN".into(),
                    root: None,
                    glob: None,
                    limit: None,
                },
            ))
            .unwrap()
    };
    let results = search(&lab);
    let paths: Vec<&str> = results.hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, ["src/lib.rs"]);
    assert!(results.hits.iter().all(|h| !h.text.contains("s3cr3t")));
    assert_eq!(results.secret_paths_left_out, 4);
    let encoded = serde_json::to_value(&results).unwrap();
    assert_eq!(encoded["secret_paths_left_out"], 4);
    // Held standing, it is searched.
    lab.approve_secret_read(".env");
    let results = search(&lab);
    let paths: Vec<&str> = results.hits.iter().map(|h| h.path.as_str()).collect();
    assert!(paths.contains(&".env"), "{paths:?}");
    assert!(paths.contains(&"config/linked"), "{paths:?}");
    // The key, and the other name, a path of its own to answer for.
    assert_eq!(results.secret_paths_left_out, 2);
    // None left out says nothing.
    std::fs::remove_dir_all(lab.workspace.join("config")).unwrap();
    std::fs::remove_file(lab.workspace.join(".env")).unwrap();
    let results = search(&lab);
    assert_eq!(results.secret_paths_left_out, 0);
    assert!(
        serde_json::to_value(&results)
            .unwrap()
            .get("secret_paths_left_out")
            .is_none()
    );
}

/// A remote whose URL carries a password, as a configuration holds one.
const CREDENTIAL_CONFIG: &str =
    "[remote \"origin\"]\n\turl = https://alice:s3cr3t-pw@example.com/a.git\n";

/// The same remote, with no credential.
const CLEAN_CONFIG: &str = "[remote \"origin\"]\n\turl = https://example.com/a.git\n";

/// Make `relative` a directory git takes as a repository without a `.git`:
/// a `HEAD`, with `objects` and `refs`.
fn repository(lab: &Lab, relative: &str) {
    lab.write(&format!("{relative}/HEAD"), "ref: refs/heads/main\n");
    for dir in ["objects", "refs"] {
        std::fs::create_dir_all(lab.workspace.join(relative).join(dir)).unwrap();
    }
}

/// A search for `query` from `root` holding only `filesystem.read`.
fn search_for(
    lab: &Lab,
    query: &str,
    root: Option<&str>,
) -> oath_execution::capability::filesystem::SearchResults {
    let fs = lab.filesystem();
    let authorization = fs.authorize_read(&lab.context()).unwrap();
    runtime()
        .block_on(fs.search_authorized(
            authorization,
            &SearchRequest {
                query: query.into(),
                root: root.map(str::to_owned),
                glob: None,
                limit: None,
            },
        ))
        .unwrap()
}

// A repository's configuration that holds a credential is a secret path to the
// file tools, judged from what it holds: `inspect.file` asks its read for the
// root's `.git/config`, a nested repository's, a submodule's under
// `.git/modules` and a bare repository's, for a password in a remote's URL and
// for an `extraheader` naming `Authorization`, and reads it once answered; a
// clean one, and a `config` that is no repository's, read as before.
#[test]
fn inspect_file_of_a_repository_configuration_holding_a_credential_asks() {
    let lab = Lab::new();
    lab.write(".git/config", CREDENTIAL_CONFIG);
    lab.write(
        "sub/.git/config",
        "[http]\n\textraheader = AUTHORIZATION: bearer s3cr3t-token\n",
    );
    repository(&lab, ".git/modules/lib");
    lab.write(".git/modules/lib/config", CREDENTIAL_CONFIG);
    repository(&lab, "vendor/repo.git");
    lab.write("vendor/repo.git/config", CREDENTIAL_CONFIG);
    lab.write("clean/.git/config", CLEAN_CONFIG);
    lab.write("notes/config", CREDENTIAL_CONFIG);
    // One the host cannot read is judged to hold one, failing closed.
    lab.write("locked/.git/config", CLEAN_CONFIG);
    std::fs::set_permissions(
        lab.workspace.join("locked/.git/config"),
        std::os::unix::fs::PermissionsExt::from_mode(0o000),
    )
    .unwrap();
    for path in [
        ".git/config",
        "sub/.git/config",
        ".git/modules/lib/config",
        "vendor/repo.git/config",
        "locked/.git/config",
    ] {
        let refused = lab.read(path).unwrap_err();
        assert_eq!(asked(&refused).as_deref(), Some(path), "{refused:?}");
    }
    assert!(
        lab.read("clean/.git/config")
            .unwrap()
            .contains("example.com")
    );
    assert!(lab.read("notes/config").unwrap().contains("s3cr3t-pw"));
    lab.approve_secret_read(".git/config");
    assert!(lab.read(".git/config").unwrap().contains("s3cr3t-pw"));
    assert!(asked(&lab.read(".git/modules/lib/config").unwrap_err()).is_some());
}

// A clean configuration authorized for reading, given a credential before the
// read, is not handed back: the effect judges again from the bytes it read.
#[test]
fn a_configuration_given_a_credential_after_its_read_was_authorized_reads_nothing() {
    let lab = Lab::new();
    lab.write(".git/config", CLEAN_CONFIG);
    let fs = lab.filesystem();
    let authorization = fs
        .authorize_read_file(&lab.context(), ".git/config")
        .unwrap();
    std::fs::write(lab.workspace.join(".git/config"), CREDENTIAL_CONFIG).unwrap();
    let refused = runtime()
        .block_on(fs.read_authorized(
            authorization,
            &ReadRequest {
                path: ".git/config".into(),
                first_line: None,
                last_line: None,
            },
        ))
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { ref capability } if capability.to_string() == "workspace.secret_path_read"),
        "{refused:?}"
    );
}

// `inspect.search` leaves a repository's configuration holding a credential out
// and counts it, searches a clean one, and searches it once its read is held
// standing.
#[test]
fn inspect_search_leaves_a_repository_configuration_holding_a_credential_out() {
    let lab = Lab::new();
    std::fs::remove_file(lab.workspace.join(".env")).unwrap();
    lab.write(".git/config", CREDENTIAL_CONFIG);
    repository(&lab, "vendor/repo.git");
    lab.write("vendor/repo.git/config", CREDENTIAL_CONFIG);
    lab.write("clean/.git/config", CLEAN_CONFIG);
    // A link to one is judged at the configuration it reaches.
    std::os::unix::fs::symlink(".git/config", lab.workspace.join("remote")).unwrap();
    let results = search_for(&lab, "example.com", None);
    let paths: Vec<&str> = results.hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, ["clean/.git/config"]);
    assert_eq!(results.secret_paths_left_out, 3);
    lab.approve_secret_read(".git/config");
    let results = search_for(&lab, "s3cr3t", None);
    let paths: Vec<&str> = results.hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, [".git/config", "remote"]);
    assert_eq!(results.secret_paths_left_out, 1);
}

// A file `inspect.search` reaches under a linked directory is judged by where
// it is as well as by the link's name, so a secret a directory names,
// `**/.kube/config`, is left out and counted whether the link is met before its
// target or the search starts at the link's side, and is searched once its read
// is held standing.
#[test]
fn inspect_search_judges_a_file_under_a_linked_directory_by_where_it_is() {
    let lab = Lab::new();
    lab.write("zzz/.kube/config", "token: KUBESECRET\n");
    std::fs::create_dir_all(lab.workspace.join("aaa")).unwrap();
    std::os::unix::fs::symlink("../zzz/.kube", lab.workspace.join("aaa/lnk")).unwrap();
    for (root, left_out) in [(None, 2), (Some("aaa"), 1)] {
        let results = search_for(&lab, "KUBESECRET", root);
        assert!(results.hits.is_empty(), "{root:?}: {:?}", results.hits);
        // The kubeconfig, and `.env` from the start.
        assert_eq!(results.secret_paths_left_out, left_out, "{root:?}");
    }
    lab.approve_secret_read("zzz/.kube/config");
    let results = search_for(&lab, "KUBESECRET", Some("aaa"));
    let paths: Vec<&str> = results.hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, ["aaa/lnk/config"]);
    assert_eq!(results.secret_paths_left_out, 0);
}

// A patch of an existing secret path asks its read, since a patch reads what it
// changes and stores its diff; deleting one does too; creating one does not.
#[test]
fn a_patch_of_an_existing_secret_path_asks_and_creating_one_does_not() {
    let lab = Lab::new();
    let fs = lab.filesystem();
    let patch = |path: &str, operations: Vec<PatchOperation>| {
        let request = PatchRequest {
            path: path.into(),
            expected_hash: None,
            operations,
        };
        fs.authorize_patch(&lab.context(), &request)
            .and_then(|authorization| {
                runtime().block_on(fs.patch_authorized(authorization, &request, &mut Unjournaled))
            })
    };
    let replace = vec![PatchOperation::ReplaceRange {
        first_line: 1,
        last_line: 1,
        content: "TOKEN=other".into(),
    }];
    let refused = patch(".env", replace.clone()).unwrap_err();
    assert_eq!(asked(&refused).as_deref(), Some(".env"), "{refused:?}");
    let refused = patch(".env", vec![PatchOperation::DeleteFile]).unwrap_err();
    assert_eq!(asked(&refused).as_deref(), Some(".env"), "{refused:?}");
    assert!(lab.workspace.join(".env").is_file());
    patch(
        "deploy/.env.production",
        vec![PatchOperation::CreateFile {
            content: "TOKEN=new\n".into(),
        }],
    )
    .unwrap();
    lab.approve_secret_read(".env");
    patch(".env", replace).unwrap();
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join(".env")).unwrap(),
        "TOKEN=other\n"
    );
}

// A remote delegation's files never carry a secret path unasked: its read is
// asked with the files', and a file sent under an authorization that does not
// cover it is refused.
#[test]
fn a_file_sent_away_is_never_a_secret_path_unasked() {
    let lab = Lab::new();
    let fs = lab.filesystem();
    let refused = fs
        .authorize_send(&lab.context(), &["src/lib.rs".into(), ".env".into()])
        .unwrap_err();
    assert_eq!(asked(&refused).as_deref(), Some(".env"));
    let authorization = fs.authorize_read(&lab.context()).unwrap();
    let refused = fs
        .read_to_send(&authorization, ".env", 1 << 20)
        .unwrap_err();
    assert!(
        matches!(refused, CapabilityError::NotAuthorized { .. }),
        "{refused:?}"
    );
    fs.read_to_send(&authorization, "src/lib.rs", 1 << 20)
        .unwrap();
    lab.approve_secret_read(".env");
    let authorization = fs
        .authorize_send(&lab.context(), &["src/lib.rs".into(), ".env".into()])
        .unwrap();
    assert_eq!(
        fs.read_to_send(&authorization, ".env", 1 << 20)
            .unwrap()
            .text,
        format!("{SECRET}\n")
    );
}

// A glob a policy file adds is secret, and an exemption takes a built-in entry
// away and never an added one.
#[test]
fn an_added_glob_asks_and_an_exemption_takes_a_built_in_entry_away() {
    let mut lab = Lab::new();
    lab.write("config/master.key.enc", "x\n");
    lab.write("fixtures/test.pem", "x\n");
    lab.classified = ClassifiedPaths::none();
    lab.classified.replace_secrets(
        vec!["config/*.enc".to_owned()],
        vec!["fixtures/**".to_owned()],
    );
    assert_eq!(
        asked(&lab.read("config/master.key.enc").unwrap_err()).as_deref(),
        Some("config/master.key.enc")
    );
    assert_eq!(lab.read("fixtures/test.pem").unwrap(), "x");
    assert!(asked(&lab.read(".env").unwrap_err()).is_some());
}

// A process names a secret path it would read among its own grants, which is
// asked; one that is not a secret path, or past the bound, is refused before
// anything is asked.
#[test]
fn a_process_asks_for_a_secret_paths_read_among_its_own_grants() {
    let lab = Lab::new();
    let refused = lab.exec(FULL, &[".env"], "true").unwrap_err();
    assert_eq!(asked(&refused).as_deref(), Some(".env"), "{refused:?}");
    let refused = lab.exec(FULL, &["src/lib.rs"], "true").unwrap_err();
    assert!(
        matches!(refused, CapabilityError::InvalidArguments { .. }),
        "{refused:?}"
    );
    for grant in [
        ProcessGrantRequest {
            capability: "workspace.secret_path_read".into(),
            destinations: Vec::new(),
            paths: Vec::new(),
        },
        ProcessGrantRequest {
            capability: "workspace.secret_path_read".into(),
            destinations: vec!["crates.io:443".into()],
            paths: vec![".env".into()],
        },
        ProcessGrantRequest {
            capability: "network.connect".into(),
            destinations: vec!["crates.io:443".into()],
            paths: vec![".env".into()],
        },
        ProcessGrantRequest {
            capability: "workspace.secret_path_read".into(),
            destinations: Vec::new(),
            paths: vec!["/home/someone/.env".into()],
        },
    ] {
        let elevation = ProcessElevation {
            grants: vec![grant.clone()],
            env_refs: Default::default(),
        };
        let refused =
            oath_execution::capability::process::check_elevation(&elevation).and_then(|_| {
                oath_execution::capability::process::check_secret_paths(
                    &elevation,
                    &oath_execution::secret_paths::SecretRules::built_in(),
                )
            });
        assert!(
            matches!(refused, Err(CapabilityError::InvalidArguments { .. })),
            "{grant:?}: {refused:?}"
        );
    }
    let many: Vec<String> = (0..9).map(|i| format!("k{i}.pem")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let refused = lab.exec(FULL, &many, "true").unwrap_err();
    assert!(
        matches!(refused, CapabilityError::InvalidArguments { .. }),
        "{refused:?}"
    );
}

/// What `script`'s output holds of the secret.
fn leaks(outcome: &ExecOutcome) -> bool {
    stdout(outcome).contains("s3cr3t")
}

// A sandboxed shell reads no secret path, under a writable mount and a
// read-only one: each is an empty file, or an empty directory, through a link,
// another name of the file, a rename of its parent before launch, and a case or
// 8.3 spelling; what is not secret reads as before.
#[test]
fn a_sandboxed_shell_reads_no_secret_path_under_either_mount() {
    let mut lab = Lab::new();
    lab.write("app/.env.local", &format!("{SECRET}\n"));
    lab.write("keys/deploy.key", &format!("{SECRET}\n"));
    lab.write("vault/inner/notes.txt", &format!("{SECRET}\n"));
    lab.write("deep/er/.ENV", &format!("{SECRET}\n"));
    lab.write("deep/er/ENV~1", &format!("{SECRET}\n"));
    lab.write("app/.env.example", "TOKEN=example\n");
    std::os::unix::fs::symlink("../.env", lab.workspace.join("app/pointer")).unwrap();
    std::fs::hard_link(
        lab.workspace.join(".env"),
        lab.workspace.join("src/plain.txt"),
    )
    .unwrap();
    // Moved before launch: found where it is now.
    std::fs::rename(lab.workspace.join("keys"), lab.workspace.join("moved")).unwrap();
    lab.classified = ClassifiedPaths::none();
    lab.classified
        .replace_secrets(vec!["vault".to_owned()], Vec::new());
    let script = "cat .env app/.env.local moved/deploy.key deep/er/.ENV deep/er/ENV~1 \
                  app/pointer src/plain.txt 2>&1; ls -A vault; test -s .env && echo FULL; \
                  cat app/.env.example src/lib.rs";
    for grants in [FULL, READ_ONLY] {
        let outcome = lab.exec(grants, &[], script).unwrap();
        assert!(outcome.succeeded(), "{grants:?}: {}", outcome.summary);
        assert!(!leaks(&outcome), "{grants:?}: {}", stdout(&outcome));
        let printed = stdout(&outcome);
        assert!(!printed.contains("FULL"), "{printed}");
        assert!(printed.contains("TOKEN=example"), "{printed}");
        assert!(printed.contains("pub fn one"), "{printed}");
    }
    // A writable mount's process cannot write a secret path, nor remove it.
    let outcome = lab
        .exec(FULL, &[], "echo x > .env; rm -f .env; ls .env")
        .unwrap();
    assert!(stdout(&outcome).contains(".env"), "{}", stdout(&outcome));
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join(".env")).unwrap(),
        format!("{SECRET}\n")
    );
}

// A process granted a secret path's read, among its own grants, reads that one
// and no other.
#[test]
fn a_granted_process_reads_its_own_secret_path_and_no_other() {
    let lab = Lab::new();
    lab.write("keys/deploy.key", "OTHER=s3cr3t-key\n");
    lab.approve_secret_read(".env");
    let outcome = lab
        .exec(FULL, &[".env"], "cat .env keys/deploy.key")
        .unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let printed = stdout(&outcome);
    assert!(printed.contains(SECRET), "{printed}");
    assert!(!printed.contains("s3cr3t-key"), "{printed}");
}

// A `.git/config` whose remote carries a password is read in the sandbox
// without it, so `git remote -v` names the remote's address and its user, never
// its password.
#[test]
fn git_remote_in_the_sandbox_names_the_remote_without_its_password() {
    let lab = Lab::new();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&lab.workspace)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
    };
    git(&["init", "-q"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://alice:s3cr3t-password@example.com/team/repo.git",
    ]);
    for grants in [FULL, READ_ONLY] {
        let outcome = lab
            .exec(
                grants,
                &[],
                "git -c safe.directory='*' remote -v; cat .git/config",
            )
            .unwrap();
        assert!(outcome.succeeded(), "{}", outcome.summary);
        let printed = stdout(&outcome);
        assert!(!printed.contains("s3cr3t"), "{printed}");
        assert!(
            printed.contains("https://alice@example.com/team/repo.git"),
            "{printed}"
        );
    }
    assert!(
        std::fs::read_to_string(lab.workspace.join(".git/config"))
            .unwrap()
            .contains("s3cr3t-password"),
        "the host's own file is unchanged"
    );
}

// The same credential in a submodule's repository under `.git/modules`, where
// git writes a superproject's when the submodule's URL is relative, and in a
// bare repository's configuration, is read in the sandbox without it under
// either mount, `git remote -v` naming the remote and its user alone.
#[test]
fn a_submodules_and_a_bare_repositorys_configuration_are_read_in_the_sandbox_without_their_credential()
 {
    let lab = Lab::new();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&lab.workspace)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
    };
    let url = "https://alice:s3cr3t-password@example.com/team/lib.git";
    git(&["init", "-q"]);
    for repository in [".git/modules/lib", "vendor/repo.git"] {
        git(&["init", "-q", "--bare", repository]);
        git(&["-C", repository, "remote", "add", "origin", url]);
    }
    for grants in [FULL, READ_ONLY] {
        let outcome = lab
            .exec(
                grants,
                &[],
                "cat .git/modules/lib/config vendor/repo.git/config; \
                 git -c safe.directory='*' -C vendor/repo.git remote -v",
            )
            .unwrap();
        assert!(outcome.succeeded(), "{}", outcome.summary);
        let printed = stdout(&outcome);
        assert!(!printed.contains("s3cr3t"), "{printed}");
        assert_eq!(
            printed
                .matches("https://alice@example.com/team/lib.git")
                .count(),
            4,
            "{printed}"
        );
    }
}

// A long-running process's masks' files, in a directory of its own, are held
// while it runs, so its sandbox never binds one that is gone, and removed once
// it ends.
#[test]
fn a_running_process_holds_its_masks_files_until_it_ends() {
    use oath_execution::capability::process::{ControlOutcome, ProcessControl, StartRequest};
    let lab = Lab::new();
    let mut grants = FULL.to_vec();
    grants.push("process.signal");
    let process = lab.process(&grants);
    let context = lab.context();
    let held = |lab: &Lab| {
        std::fs::read_dir(lab.masks())
            .unwrap()
            .flatten()
            .filter(|entry| entry.path().join("empty").is_file())
            .count()
    };
    runtime().block_on(async {
        let authorization = process
            .authorize_start(&context, &Default::default())
            .unwrap();
        let started = process
            .start_authorized(
                authorization,
                &StartRequest {
                    elevation: Default::default(),
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "touch /workspace/ready; exec sleep 1717.42".into(),
                    ],
                    cwd: None,
                },
                &mut Unjournaled,
            )
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !lab.workspace.join("ready").exists() {
            assert!(std::time::Instant::now() < deadline, "never started");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(held(&lab), 1, "held while it runs");
        let control = ProcessControl::Stop {
            process_id: started.process_id,
            grace_ms: Some(0),
        };
        let authorization = process.authorize_control(&context, &control).unwrap();
        let outcome = process
            .control_authorized(authorization, &control, &mut Unjournaled)
            .await
            .unwrap();
        assert!(matches!(outcome, ControlOutcome::Report(_)), "{outcome:?}");
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while held(&lab) != 0 {
        assert!(std::time::Instant::now() < deadline, "kept after its end");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

// With no secret path in the workspace, a launch masks nothing and writes no
// files for masks: every spec reads as before.
#[test]
fn a_workspace_holding_no_secret_path_is_launched_as_before() {
    let lab = Lab::new();
    std::fs::remove_file(lab.workspace.join(".env")).unwrap();
    let outcome = lab.exec(FULL, &[], "cat src/lib.rs").unwrap();
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let sandboxes = oath_store::repository::sandbox::list_for_task(
        &lab.world.db.reader().unwrap(),
        lab.world.task_id,
    )
    .unwrap();
    assert!(!sandboxes.is_empty());
    assert!(
        sandboxes
            .iter()
            .all(|s| s.spec.mounts.iter().all(|m| !matches!(
                m.source,
                oath_core::sandbox::MountSource::SecretPath
                    | oath_core::sandbox::MountSource::SecretRedacted
            )))
    );
}
