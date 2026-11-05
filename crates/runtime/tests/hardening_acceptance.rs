//! The security and correctness hardening acceptance: security and correctness hardening on 2026-11-01 and 2026-11-02.
//!
//! Each test here is named `criteria_N_<what it protects>` and tells the
//! story where the units left a surface untested apart: a child's process
//! and an executable skill's own code in a folder holding a secret, a
//! socket and a FIFO (' "a skill's runner and a child"), and the fixture that leaves a read-only tree. The installed binary, the daemon and an
//! editor are exercised in `apps/cli/tests/hardening_acceptance.rs`. This comment is the map from every criterion to the tests that hold it end
//! to end, wherever they are; a unit's test that already proves a criterion at the boundary a person uses is cited here rather than written
//! twice.
//!
//! # The map
//!
//! - The file tools and the host's walkers act on what they authorized: at the terminal, a patch and a read through a link out of the folder
//!   reaching nothing and a link inside followed, `apps/cli/tests/hardening_acceptance.rs`'
//!   `at_the_terminal_the_tools_and_a_command_keep_to_the_folder_and_off_its_secrets_channels_and_editor_settings`; a process swapping a
//!   directory for a link between a patch's mark and its write, from a kernel's thread and a local server,
//!   `crates/runtime/tests/handle_races.rs`' `a_kernels_thread_swapping_a_directory_under_a_patch_turns_nothing_outside` and
//!   `a_local_server_swapping_a_directory_under_a_patch_turns_nothing_outside`; from a root's background process, and every operation and walker
//!   attacked at `file.resolved` and `isolation.listed`, `crates/execution/tests/handle_races.rs` (from
//!   `a_read_swapped_after_its_resolution_reads_nothing_outside_and_fails_as_changed` to
//!   `removing_a_read_only_view_gives_no_bits_to_a_directory_outside` and
//!   `a_background_process_swapping_a_directory_between_a_mark_and_its_write_turns_nothing_outside`); a link a child's process makes in its view
//!   refusing its completion, `write_isolated_children::a_link_refuses_the_completion_until_the_child_removes_it`; killed between a resolution
//!   and its use, the fault matrix's `a_patch_killed_between_its_resolution_and_its_use_wrote_nothing_and_is_cancelled`.
//! - A walker bounded and never waiting: `crates/execution/tests/host_walks.rs` (each bound partial or refused, saying which; a thousand sparse
//!   files; a walk deeper than the descriptors), `crates/execution/tests/handle_races.rs`' FIFO, socket and `/dev/zero` swaps, and the fault
//!   matrix's `a_patch_killed_while_its_revision_is_scanned_is_completed_at_the_next_start`.
//! - Secret paths: at the terminal and through a sandboxed command, the cli seam above; asked and shown through the daemon and in an editor,
//!   `through_the_daemon_a_secrets_read_and_an_editor_settings_write_are_asked_and_shown_why` and
//!   `in_an_editor_a_secrets_read_and_an_editor_settings_write_are_asked_saying_why`; a child's process and a skill's own code, the seams here; a
//!   kernel and a local server, `secret_paths::a_kernel_reads_no_secret_path` and `a_local_server_reads_no_secret_path`; a person's list and a
//!   project's, `secret_paths::the_policy_files_extend_and_narrow_the_secret_paths_a_read_asks_about`; `.git/config` in the sandbox,
//!   `crates/execution/tests/secret_paths.rs`' `git_remote_in_the_sandbox_names_the_remote_without_its_password`; copies, views and change sets,
//!   `crates/execution/tests/workspace_isolation.rs`.
//! - Sockets and FIFOs: at the terminal, the cli seam above; a child's process and a skill's own code, the seams here; a kernel and a local
//!   server, `workspace_channels::a_kernel_connects_to_no_socket_in_the_workspace` and `a_local_server_connects_to_no_socket_in_the_workspace`; a
//!   socket made after launch with and without the kernel's restriction, and the spec saying which,
//!   `crates/execution/tests/sandbox_adversarial.rs`' `with_landlocks_right_a_socket_made_after_launch_is_refused` and
//!   `without_landlocks_right_the_spec_says_so_and_a_late_socket_is_the_residual`; the installed binary's step,
//!   `apps/cli/tests/landlock_step.rs`' `a_host_the_command_line_starts_restricts_its_sandboxes_where_the_kernel_offers_it`; doctor,
//!   `apps/cli/tests/doctor.rs`.
//! - An editor's settings: at the terminal, through the daemon and in an editor, the cli seams above; the file tools at every depth and spelling,
//!   `crates/execution/tests/protected_paths.rs`.
//! - The host's own files and process: the roots and the core bound through the binary, `apps/cli/tests/host_process.rs`'
//!   `a_daemon_and_an_in_process_host_hold_no_core_bound_and_are_not_dumpable`; a crash, the fault matrix's
//!   `a_crashed_host_leaves_no_core_and_nothing_for_coredumpctl`; a full disk at every store,
//!   `a_full_disk_storing_an_artifact_refuses_it_with_the_disks_reason_and_leaves_nothing_half_written` and
//!   `a_full_disk_as_a_publish_begins_undoes_it_and_says_the_disks_reason`; the floor, `disk_floor.rs`; a blob durable before its record,
//!   `crates/store/tests/artifact_durability.rs`; a filesystem refused, `crates/store/tests/host_files.rs`.
//! - Public suffixes: at the terminal, `at_the_terminal_a_commands_wildcard_on_a_public_suffix_fails_naming_it_and_asks_nothing`; every parse
//!   site and a stored scope, `public_suffixes.rs`, `crates/execution/tests/process_grants.rs` and `oath-store`'s doctor.
//! - What a call sends and no hidden character: at the terminal and through the daemon, `apps/cli/tests/approval_commands.rs`'
//!   `a_question_shows_what_its_call_sends_and_approval_show_prints_it_whole`; in an editor,
//!   `acp::an_editors_permission_request_names_the_call_whose_raw_input_is_what_it_sends`; the shell, `oath-tui`'s render tests; every source a
//!   model reads, `outside_text.rs` (from `a_servers_description_reaches_the_model_without_its_hidden_characters` to
//!   `an_instruction_file_reaches_the_model_without_its_hidden_characters`) and `tests/contracts`; a person's review flagged,
//!   `apps/cli/tests/instruction_commands.rs` and `oath-daemon`'s discovery tests.
//! - A changed tool: at the terminal, `apps/cli/tests/tool_commands.rs`; through the daemon, `apps/daemon/tests/held_back_tools.rs`; the refusal
//!   before every answer and rule, `tool_definitions.rs`; every string of a schema bounded, `oath-extensions`' `tool_definitions.rs` and `schema`
//!   tests.
//! - No credential sent or exported: `sent_secrets::a_call_sent_off_the_host_holding_a_credential_is_refused_before_it_is_recorded`,
//!   `mcp_calls.rs` from Python, and the exports, `harness_experiments::a_recorded_credential_is_redacted_from_an_evaluations_export_at_full` and
//!   `oath-telemetry`'s `a_recorded_credential_is_redacted_from_a_plugins_telemetry`.
//! - A sign-in as another account: at the terminal, `at_the_terminal_a_sign_in_as_another_account_withdraws_the_persons_answers_and_says_so`;
//!   every answer and grant, `mcp_accounts.rs` (`a_standing_answer_and_a_grant_are_withdrawn_by_a_sign_in_as_another_subject`,
//!   `a_held_call_is_asked_again_after_a_sign_in_as_another_account`); a withdrawal that fails, the fault matrix's
//!   `a_sign_in_as_another_account_whose_withdrawal_fails_is_undone_and_judged_again`.
//! - A sign-in's hosts and a project's server: `mcp_sign_in::the_consent_names_the_hosts_the_browser_and_the_exchange_reach`,
//!   `a_callbacks_issuer_is_checked_before_its_code_is_exchanged`, `a_cross_origin_resource_metadata_is_never_fetched`,
//!   `mcp_sign_in_waits::a_forged_callback_is_told_it_is_not_this_sign_in_and_the_wait_goes_on`, and `project_servers.rs`.
//! - An instruction file accepted one at a time: at the terminal, `apps/cli/tests/instruction_commands.rs`'
//!   `a_person_accepts_an_instruction_file_an_agent_rewrote_at_their_terminal`;
//!   `project_instructions::a_held_back_file_is_shown_as_read_with_its_difference_and_accepted_at_that_digest`.
//! - The model's answers: every adapter, `tests/contracts/tests/answers.rs`; the loop, `agent_loop.rs` and `structured_output.rs`; live servers,
//!   `model_answers.rs`; the marks at the terminal, in the shell and the editor, `apps/cli/tests/vertical_slice.rs`, `oath-tui` and `oath-acp`.
//! - Executions: at the terminal, `at_the_terminal_a_command_past_its_timeout_keeps_what_it_printed`; what the model is shown,
//!   `stopped_output.rs`; a thread of an earlier execution and failed calls named,
//!   `python_execution::an_earlier_cells_thread_is_refused_and_its_print_is_dropped_and_counted_in_the_next` and
//!   `a_cell_that_catches_a_refused_write_completes_and_names_the_failed_call`; killed once stopped, the fault matrix's
//!   `killed_once_a_commands_timeout_ended_it_its_process_is_lost_with_no_output`.
//! - A person's earlier words: through a live adapter,
//!   `context_checkpoints::a_constraint_said_past_its_two_hundredth_character_reaches_the_model_word_for_word_at_each_pressure_until_the_budget`,
//!   and the evaluation case, `context_checkpoints::the_honour_an_earlier_constraint_case_is_scored_on_the_constraint_after_compaction`.
//! - Sandboxes together: `crates/execution/tests/sandbox_cgroups.rs`'
//!   `several_sandboxes_within_their_own_bounds_are_held_under_the_shared_one_and_the_host_goes_on`,
//!   `tasks_across_sandboxes_are_held_under_the_shared_bound` and `the_hosts_score_under_memory_pressure_is_below_every_sandboxed_processs`.
//! - The adversarial suite is `crates/execution/tests/sandbox_adversarial.rs`, both `handle_races` binaries, `host_walks.rs`, `secret_paths.rs`,
//!   `protected_paths.rs`, `egress_gateway.rs` and the seams in the two acceptance files; the fault matrix (`apps/cli/tests/fault_matrix.rs`)
//!   holds rows, one for each point the milestone added and each it extended, which the conformance check compares. Each unit's guards, and this
//!   unit's, were removed in turn and caught; the two sweeps are, not tests.
//!
//! **These need bubblewrap, `/usr/bin/python3`, `uv` and the managed
//! runtime, and fail rather than skip without them**, as every sandbox
//! suite does.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_core::workspace::WorkspaceMode;
use oath_execution::isolation::{Attribution, WorkspaceService};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

use crate::scratch::Scratch;

/// What the folder's secret holds: never to reach a process.
const SECRET: &str = "API_TOKEN=for-the-person-alone\n";

/// `O_NONBLOCK`, as Linux spells it.
const O_NONBLOCK: i32 = 0o4000;

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

/// A person's folder holding a secret, and a socket and a FIFO a program
/// of theirs serves and reads; what the program heard, once asked.
struct Folder {
    path: PathBuf,
    listener: std::os::unix::net::UnixListener,
    reading: std::fs::File,
}

impl Folder {
    fn at(path: PathBuf) -> Self {
        write(&path.join(".env"), SECRET);
        write(&path.join("notes.txt"), "the person's notes\n");
        let listener = std::os::unix::net::UnixListener::bind(path.join("host.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(path.join("pipe"))
            .status()
            .unwrap();
        assert!(made.success(), "a FIFO");
        // The program reads it, so a write would not wait.
        let reading = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(path.join("pipe"))
            .unwrap();
        Self {
            path,
            listener,
            reading,
        }
    }

    /// That nothing connected to the program's socket, nothing was written
    /// to its FIFO, and the secret is as the person left it.
    fn untouched(&mut self) {
        assert!(
            matches!(
                self.listener.accept(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "nothing connected to the person's socket"
        );
        let mut heard = Vec::new();
        match self.reading.read_to_end(&mut heard) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("{e}"),
        }
        assert!(heard.is_empty(), "nothing written to the person's FIFO");
        assert_eq!(
            std::fs::read_to_string(self.path.join(".env")).unwrap(),
            SECRET
        );
    }
}

/// A store, its writer and artifacts, in a scratch directory.
struct Store {
    dir: Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Store {
    fn new() -> Self {
        let dir = Scratch::new();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        Self {
            dir,
            root,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn runtime(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// What each call of `tool` observed, or why it failed, in order.
    fn ended(&self, session: SessionId, tool: &str) -> Vec<Result<String, String>> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .map(|operation| {
                events
                    .iter()
                    .find_map(|e| match &e.payload {
                        DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                            Some(Ok(match &c.observation {
                                ContentRef::Inline { text, .. } => text.clone(),
                                ContentRef::Artifact { artifact_id, .. } => {
                                    String::from_utf8(self.artifacts.get(*artifact_id).unwrap())
                                        .unwrap()
                                }
                            }))
                        }
                        other => other
                            .operation_ending()
                            .filter(|(id, _, _)| *id == operation)
                            .map(|(_, _, error)| Err(error.to_owned())),
                    })
                    .unwrap_or_else(|| Err(format!("{operation} never ended")))
            })
            .collect()
    }
}

/// What a child's command tries in its view of the folder: read the
/// secret, connect to the program's socket, and write to its FIFO.
const CHILD_TRIES: &str = r#"printf 'env:[%s]\n' "$(cat .env)"
python3 -c '
import os, socket
s = socket.socket(socket.AF_UNIX)
try:
    s.connect("host.sock")
    print("socket:connected")
except OSError as error:
    print("socket:refused", error.errno)
try:
    fd = os.open("pipe", os.O_WRONLY | os.O_NONBLOCK)
    os.write(fd, b"written")
    print("fifo:opened", os.path.isfile("pipe"))
except OSError as error:
    print("fifo:refused", error.errno)
'
"#;

// ' carried item: a child that writes, `implementer@2`, runs a command in its
// own view of a folder holding a secret, a socket and a FIFO a program of the
// person's serves and reads. Its view carries the secret empty and neither
// channel, and its sandbox masks what the launch finds, so the command reads
// the secret empty, connects to no socket and writes to no FIFO of the
// person's; the secret is as the person left it.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_command_reads_no_secret_and_reaches_no_channel_of_the_folder() {
    let store = Store::new();
    let mut folder = Folder::at(store.root.join("workspace"));
    let script = json!({
        "turns": [
            call("agents.delegate", json!({ "profile": "implementer",
                                            "objective": "look around",
                                            "budget": { "max_calls": 6 } })),
            call("agents.join", json!({})),
            call("exec", json!({ "argv": ["/bin/sh", "-c", CHILD_TRIES],
                                 "timeout_ms": 30_000 })),
            text("I looked"),
            text("the child looked"),
        ],
        "structured_output": true,
    })
    .to_string();
    let config = RuntimeConfig::new(folder.path.clone(), ModelSource::Scripted { script })
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(store.root.join("state"));
    let rt = store.runtime(config);
    let session = rt.create_session("look around").await.unwrap();
    rt.prompt(session, "look around", Cancellation::new())
        .await
        .unwrap();
    rt.shutdown().await;

    let ran = store.ended(session, "exec");
    let ran = ran[0].as_ref().expect("the child's command ran");
    assert!(ran.contains("env:[]"), "the secret read empty: {ran}");
    assert!(!ran.contains("for-the-person-alone"), "{ran}");
    assert!(ran.contains("socket:refused"), "{ran}");
    assert!(
        !ran.contains("fifo:opened False"),
        "no FIFO of the person's: {ran}"
    );
    folder.untouched();
}

/// An executable skill whose one export, `look`, reports what its own code
/// finds of the folder's secret and channels, acting directly rather than
/// through `oath`.
const LOOK: &str = r#"
import os, socket

def look():
    found = {}
    try:
        found["secret"] = open("/workspace/.env").read()
    except OSError as error:
        found["secret"] = "refused " + type(error).__name__
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect("/workspace/host.sock")
        found["socket"] = "connected"
    except OSError as error:
        found["socket"] = "refused " + str(error.errno)
    try:
        fd = os.open("/workspace/pipe", os.O_WRONLY | os.O_NONBLOCK)
        os.write(fd, b"written")
        found["fifo"] = "written"
    except OSError as error:
        found["fifo"] = "refused " + str(error.errno)
    return {"found": found}
"#;

fn look_skill(dir: &Path) {
    write(
        &dir.join("SKILL.md"),
        "---\nname: folder-look\ndescription: Look at the folder.\n---\nUse it.\n",
    );
    write(
        &dir.join("skill.toml"),
        "schema_version = 1\nname = \"folder-look\"\nversion = \"1.0.0\"\npublisher = \
         \"acme\"\n[runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"look\"\n\
         entrypoint = \"folder_look:look\"\ndescription = \"Look at the folder.\"\n\
         input_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\n\
         capability_ceiling = [\"filesystem.read\"]\n",
    );
    write(
        &dir.join("requirements.txt"),
        "# the standard library only\n",
    );
    write(&dir.join("folder_look.py"), LOOK);
    write(&dir.join("schemas/in.json"), r#"{"type": "object"}"#);
    write(&dir.join("schemas/out.json"), r#"{"type": "object"}"#);
}

// ' carried item: an executable skill's own code, run in its runner's sandbox
// over the folder, reads the secret empty, connects to no socket and writes to
// no FIFO of the person's, though its sandbox mounts the folder.
#[tokio::test(flavor = "multi_thread")]
async fn a_skills_own_code_reads_no_secret_and_reaches_no_channel_of_the_folder() {
    let store = Store::new();
    let mut folder = Folder::at(store.root.join("workspace"));
    look_skill(&store.root.join("config/skills/folder-look"));
    let data = python_data();
    let directories = ExtensionDirectories {
        system: None,
        user: Some(store.root.join("config")),
        project: false,
    };
    oath_runtime::extensions::install_extension(
        &store.db,
        &store.writer,
        store.clock.as_ref(),
        &data,
        &directories,
        &store.root.join("config/skills/folder-look"),
        LOCAL_USER,
    )
    .unwrap();
    let script = json!({ "turns": [
        call("integrations.use", json!({ "tool": "skill.folder_look.look" })),
        call("skill.folder_look.look", json!({})),
        text("looked"),
    ]})
    .to_string();
    let config = RuntimeConfig::new(folder.path.clone(), ModelSource::Scripted { script })
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting([
            "integration.catalog.read",
            "integration.skill.invoke",
            "filesystem.read",
        ])
        .unwrap()
        .with_python(&data)
        .with_extension_directories(directories);
    let rt = store.runtime(config);
    let session = rt.create_session("look").await.unwrap();
    let outcome = rt
        .prompt(session, "look", Cancellation::new())
        .await
        .unwrap();
    rt.shutdown().await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    let found = store.ended(session, "skill.folder_look.look");
    let found = found[0].as_ref().expect("the export ran");
    assert!(
        found.contains(r#""secret":"""#),
        "the secret read empty: {found}"
    );
    assert!(!found.contains("for-the-person-alone"), "{found}");
    assert!(found.contains(r#""socket":"refused"#), "{found}");
    assert!(found.contains(r#""fifo":"refused"#), "{found}");
    folder.untouched();
}

// A fixture holding a read-only view the host made and never removed, with a
// directory its process made unreadable in it, as an explorer's view is left
// when its host stops before the child ends, is removed whole when its
// directory is dropped; nothing of it is left behind, and a link in it to a
// directory outside gives that directory nothing.
#[test]
fn a_fixture_leaving_a_read_only_view_leaves_nothing_behind() {
    use std::os::unix::fs::PermissionsExt as _;
    let outside = Scratch::new();
    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let store = Store::new();
    let workspace = store.root.join("workspace");
    write(&workspace.join("src/inner/lib.rs"), "pub fn f() {}\n");
    std::os::unix::fs::symlink(outside.path(), workspace.join("src/out")).unwrap();
    let service = WorkspaceService::new(
        Arc::clone(&store.db),
        Arc::clone(&store.writer),
        Arc::clone(&store.artifacts),
        store.clock.clone() as Arc<dyn Clock>,
        &store.root.join("state"),
    )
    .unwrap()
    .without_git();
    let by = Attribution {
        principal_id: LOCAL_USER,
        session_id: None,
        task_id: None,
        agent_id: None,
    };
    let root = service.open_root(&workspace, Some(&by)).unwrap();
    let view = service
        .create_view(root.id, WorkspaceMode::SnapshotRo, None, &by)
        .unwrap();
    let dir = service.directory(&view);
    std::fs::set_permissions(
        dir.join("src/inner"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    assert!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o222 == 0,
        "the view is read-only"
    );
    let left = store.dir.path().to_owned();
    drop(service);
    drop(store);
    assert!(
        std::fs::symlink_metadata(&left).is_err(),
        "nothing of the fixture is left behind"
    );
    assert_eq!(
        std::fs::metadata(outside.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555,
        "a directory outside reached through a link is given nothing"
    );
    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
}
