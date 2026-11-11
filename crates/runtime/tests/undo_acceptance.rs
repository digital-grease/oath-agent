//! The undo acceptance: undo of the main agent's edits on 2026-11-01 and 2026-11-04.
//!
//! Each test here is named `criteria_N_<what it protects>` and tells the
//! story where the units left a seam untested apart: the session's kernel's code and a local server's writes undone, each in its own sandbox with the folder writable; the agent's publish of a child's change set undone and redone; and two sessions in one folder, each undoing only its own. The installed binary, the daemon and an editor are exercised in `apps/cli/tests/undo_acceptance.rs`. This comment is the map from every criterion to the tests that hold it end to end, wherever they are; a unit's test that already proves a criterion at the boundary a person uses is cited here rather than written twice.
//!
//! # The map
//!
//! | Criterion | What it says | Held end to end by |
//! |---|---|---|
//! | 1 | A restore point before each span holds the folder's state, what Git ignores within rule, a folder in no repository within its bounds, and names what it leaves | at the terminal, `apps/cli/tests/undo_acceptance.rs`' `at_the_terminal_a_large_ignored_directory_is_named_and_kept_once_included`; the scan, `crates/execution/tests/restore_scan.rs` (from `a_scan_records_every_entry_and_writes_nothing` to `the_aggregate_bound_holds_its_bytes_and_leaves_every_one_after`), and its swaps, `crates/execution/tests/handle_races.rs`' `a_scan_never_reads_outside_the_folder_however_an_entry_is_swapped`; the spans and the gate, `restore_points::a_spans_point_is_taken_before_its_first_operation_and_closed_after_its_end` and `handle_races::no_operation_of_a_span_starts_before_its_restore_point` |
//! | 2 | A span's two scans read only what changed, exactly 200 of 50,000, under one second together | the benchmark, `tests/benchmarks`' `RESTORE_POINT` (`oath-bench run --full --only restore-point`) and its counted test, `tests/benchmarks/tests/restore_point.rs`' `a_spans_scans_read_exactly_what_changed_counted_at_the_failpoint`; `crates/execution/tests/handle_races.rs`' `a_spans_scans_read_exactly_what_changed`; content stored once, `crates/store/tests/restore_store.rs`' `content_is_stored_once_per_folder_and_digest`; nothing stored Git could not judge, `restore_scan::a_scan_without_git_judgment_stores_nothing_it_could_not_judge` |
//! | 3 | An undo puts back every path the session's agent changed, by every means it has, and leaves and lists the rest | at the terminal, `at_the_terminal_a_turns_patch_and_command_are_undone_with_the_conversation_and_redone` and `at_the_terminal_a_file_the_person_changed_after_the_turn_is_left_as_they_left_it`; the kernel's code, a local server's writes and a child's change set, the seams here; the plan, `crates/execution/tests/restore_plan.rs` (`a_turns_every_change_is_planned_back`, `a_file_changed_since_is_left_unless_named`, `a_change_by_none_of_the_sessions_writers_is_left_unless_included`); the writers, `crates/store/tests/restore_writers.rs` and `restore_points::a_spans_changes_are_booked_to_who_could_have_made_them`; a person's edit inside the span after the agent's patch, `restore_points::a_persons_edit_after_the_agents_patch_in_its_span_is_left_and_listed` and, in an editor, `in_an_editor_the_plan_says_what_it_leaves_and_restore_leaves_it`; the residual, `restore_plan::a_persons_edit_under_a_writable_process_is_put_back_and_said` |
//! | 4 | The conversation goes back with the folder, in a fork; several turns, inherited ones, redo; no model, nothing learned | at the terminal, the cli's undo and redo story and `at_the_terminal_restoring_to_before_an_earlier_turn_undoes_it_and_every_later_one`; `restore_conversation.rs` (`an_undo_puts_back_the_folder_and_the_conversation_together` to `a_restores_archive_ends_every_grant_serving_its_session`); `restore_act::an_undo_calls_no_model_and_learns_nothing` and `an_undone_turns_proposal_is_rejected_and_a_kept_ones_curated` |
//! | 5 | A restore follows no link and writes no `.git`, `.oath`, repository or secret | `crates/execution/tests/restore_races.rs`' swaps (`a_restore_never_writes_outside_the_folder_however_a_path_is_swapped`, `a_swap_before_the_move_is_caught_and_undone`, `a_restore_raced_by_exchanges_loses_nothing_and_reaches_nothing_outside`); `restore_plan::what_the_restore_must_not_write_is_left_and_said`; `restore_engine::a_restored_link_is_made_with_its_target_and_never_followed` |
//! | 6 | Shown first, made only at the digest shown | at the terminal, the cli's undo story (the plan printed and nothing written before `--yes`); `apps/cli/tests/undo_commands.rs`' `a_stale_plan_is_refused_and_yes_makes_the_plan_printed`; through the daemon, `apps/daemon/tests/undo_methods.rs`' `a_preview_writes_nothing_and_a_restore_is_made_only_at_the_digest_shown`; `restore_act::a_stale_plan_ends_nothing` |
//! | 7 | All or nothing against a host killed anywhere | the fault matrix, `apps/cli/tests/fault_matrix.rs`, a row for each point through the `oath` binary (`a_restore_killed_once_its_journal_opened_is_completed_at_the_next_start` to `a_rollback_killed_at_each_of_its_points_is_continued_at_the_next_start`, and the redo's and the fork's rows); every kill point table, `restore_races.rs`; a point a dead host left open, `restore_points::a_point_a_dead_host_left_open_is_closed_at_the_next_start` |
//! | 8 | The ledger only grows; the fork is told; an instruction file followed only at its accepted content | `restore_conversation::the_ledger_only_grows_across_a_restore_and_its_redo`, `a_forks_first_turn_is_told_what_the_undo_left_and_a_restored_files_fragment_is_stale`; `project_instructions::a_file_put_back_to_its_accepted_content_is_followed_whatever_wrote_it_since` |
//! | 9 | No restore while a turn runs or waits in the folder, or another restore is open; no prompt while one writes | through the daemon, `through_the_daemon_an_undo_is_refused_while_a_turn_of_the_session_waits`; the seam here, two sessions in one folder; `restore_act::a_restore_is_refused_while_its_folder_is_busy`, `a_second_restore_of_a_folder_is_refused_while_the_first_is_unsettled`, `no_prompt_starts_while_its_sessions_restore_writes`, `an_open_journal_holds_its_folder` |
//! | 10 | Shown what it cannot undo, what the archive ends, what still runs, who else worked there | through the daemon, `through_the_daemon_what_cannot_be_undone_and_what_the_archive_ends_are_shown_first`; a local server the archive ends, the seam here; `restore_plan::what_reached_beyond_the_folder_is_named_as_never_undone` and `the_plan_names_what_the_archive_ends_and_who_else_works_there` |
//! | 11 | Kept within the bounds, expired with nothing a kept or open point needs | `crates/store/tests/restore_retention.rs` and `restore_retention.rs` here (`a_sessions_fifty_first_turn_expires_its_first`, `a_folder_no_restore_point_needs_keeps_no_copy`, `expiry_deletes_no_record_an_event_names`); a deletion's, `restore_conversation::an_undo_line_is_deleted_newest_first` |
//! | 12 | The protocol, the command line, the shell and an editor offer it; doctor reports | at the terminal, the cli's stories and `apps/cli/tests/undo_commands.rs`' `an_undo_prints_its_plan_and_the_command_that_makes_it_and_writes_nothing`; through the daemon, `apps/daemon/tests/undo_methods.rs`' `a_preview_writes_nothing_and_a_restore_is_made_only_at_the_digest_shown`, `undo_commands::the_undo_commands_answer_through_a_daemon_as_in_process` and the cli's daemon stories; the shell, `apps/cli/tests/shell_undo.rs`' `the_shell_restores_only_the_plan_it_printed`; in an editor, `in_an_editor_the_plan_says_what_it_leaves_and_restore_leaves_it` and `apps/cli/tests/editor_undo.rs`' `an_editors_session_follows_its_undo_and_redo`; doctor, a restore left open, `restore_act::a_journal_whose_folder_is_gone_is_left_and_the_host_starts` and `restore_conversation::a_fork_is_never_made_from_a_point_whose_folder_is_not_put_back`, content a point names and the store lacks, `crates/store/tests/restore_retention.rs`' `doctor_names_a_content_a_restore_point_needs_and_the_store_lacks`, and what points hold and leave out, its `doctor_says_what_each_folders_restore_points_hold`, `restore_retention::doctor_names_a_large_ignored_directory_left_out_with_its_include_line` and, through `oath doctor`, `at_the_terminal_a_large_ignored_directory_is_named_and_kept_once_included` |
//! | 13 | Host Git never holds a scan, a change set, a turn or a start past its deadline | `crates/execution/tests/workspace_isolation.rs`' `a_fifo_ignore_file_never_holds_a_change_set`; `handle_races::a_git_that_stops_answering_is_ended_with_its_group_at_the_deadline`, `a_scan_whose_git_stops_answering_goes_on_without_its_judgment`; the fault matrix's `killed_asking_git_what_a_view_ignores_leaves_no_git_and_no_change_set` |
//! | 14 | The record names each criterion's tests, and every guard's removal is caught | this table; the guard-removal record |
//!
//! Every directory a test uses is its own and is removed whole; no test
//! reaches the person's configuration, state or keyring.

use std::path::PathBuf;

use oath_core::restore::{
    ArchiveEnding, ChangeWriter, PlanNames, RestoreDisposition, RestorePlan, RestoreTarget,
};
use oath_core::session::{LoopOutcome, SessionStatus};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{Cancellation, RestoreAsk, SessionRuntime as _};
use oath_store::repository::session as session_repo;
use serde_json::json;

use crate::restore_conversation::{completed, redo, turns, undo};
use crate::restore_points::{Lab, call, create, settings, text, within};

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

/// What a file of the lab's folder holds, `None` where it is absent.
fn read(lab: &Lab, path: &str) -> Option<String> {
    std::fs::read_to_string(lab.workspace().join(path)).ok()
}

/// A local MCP server whose one tool, `write`, writes `server.txt` and
/// removes in the folder, where its sandbox mounts it writable at `/workspace`.
const WRITER: &str = r#"
import json, os, sys
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "writer", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "write", "description": "Write the folder.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        with open("/workspace/server.txt", "w") as made:
            made.write("from the server\n")
        os.remove("/workspace/docs/guide.md")
        result = {"content": [{"type": "text", "text": "written"}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// The person's configuration directory for `lab`, holding the writer
/// server's integration, its folder access `write`.
fn writer_server(lab: &Lab) -> PathBuf {
    let root = std::fs::canonicalize(lab.dir.path()).unwrap();
    let server = root.join("servers/writer");
    std::fs::create_dir_all(&server).unwrap();
    std::fs::write(server.join("server.py"), WRITER).unwrap();
    let config = root.join("config");
    std::fs::create_dir_all(config.join("integrations")).unwrap();
    std::fs::write(
        config.join("integrations/writer.toml"),
        format!(
            "schema_version = 1\ntransport = \"stdio\"\n\
             command = [\"/usr/bin/python3\", \"{script}\"]\n\
             directory = \"{server}\"\nworkspace = \"write\"\nwrite = [\"write\"]\n",
            script = server.join("server.py").display(),
            server = server.display(),
        ),
    )
    .unwrap();
    config
}

/// Every path of `plan`'s entries with its disposition and its writer.
fn planned(plan: &RestorePlan) -> Vec<(String, RestoreDisposition, Option<ChangeWriter>)> {
    plan.entries
        .iter()
        .map(|entry| (entry.path.clone(), entry.disposition, entry.writer))
        .collect()
}

// The session's kernel writes the folder directly from its code, in its own
// sandbox with the folder writable; an undo of the turn puts back what its code
// made, rewrote and removed, each booked to the session's process while the
// execution ran, and the conversation continues in a fork, the kernel ended by
// the archive.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernels_code_is_undone_with_the_conversation() {
    let lab = Lab::new();
    let code = "open('/workspace/kernel.txt', 'w').write('from the kernel\\n')\n\
                open('/workspace/notes.md', 'w').write('the kernel rewrote it\\n')\n\
                import os\nos.remove('/workspace/docs/guide.md')\n";
    let host = lab.build(
        lab.config_with(
            &[
                call("python.execute", json!({ "code": code })),
                text("computed"),
            ],
            settings(),
        )
        .with_python(python_data()),
    );
    let session_id = host.create_session("compute").await.unwrap();
    within(host.prompt(session_id, "compute it", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(
        read(&lab, "kernel.txt").as_deref(),
        Some("from the kernel\n")
    );
    assert_eq!(read(&lab, "docs/guide.md"), None);
    let turn = turns(&lab, session_id)[0];
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turn)).unwrap();
    for path in ["kernel.txt", "notes.md", "docs/guide.md"] {
        assert!(
            planned(&plan).contains(&(
                path.to_owned(),
                RestoreDisposition::Restore,
                Some(ChangeWriter::Process)
            )),
            "{path}: {:?}",
            planned(&plan)
        );
    }
    assert!(
        plan.ending
            .iter()
            .any(|ending| matches!(ending, ArchiveEnding::Kernel { .. })),
        "the kernel the archive ends is named: {:?}",
        plan.ending
    );
    let (_, fork) = completed(&host, &lab, session_id, &undo(turn)).await;
    assert_eq!(read(&lab, "kernel.txt"), None);
    assert_eq!(
        read(&lab, "notes.md").as_deref(),
        Some("the person's notes\n")
    );
    assert_eq!(read(&lab, "docs/guide.md").as_deref(), Some("a guide\n"));
    assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
    assert_eq!(lab.record(fork).status, SessionStatus::Active);
    host.shutdown().await;
}

// A local MCP server writes the folder from its own sandbox, the folder mounted
// writable as its integration asks; an undo of the turn, its span resumed after
// the call was allowed, puts back the file it made and the one it removed,
// booked to the session's process; and the plan says first that the archive
// ends the server, before anything is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_servers_writes_are_undone_and_its_ending_shown_first() {
    let lab = Lab::new();
    let config = writer_server(&lab);
    let host = lab.build(
        lab.config_with(
            &[
                call("integrations.search_tools", json!({ "query": "write" })),
                call("integrations.use", json!({ "tool": "mcp.writer.write" })),
                call("mcp.writer.write", json!({})),
                text("written"),
            ],
            settings(),
        )
        .granting(["integration.catalog.read", "integration.mcp.write"])
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(config),
            project: false,
        }),
    );
    let session_id = host.create_session("write").await.unwrap();
    let waited = within(host.prompt(session_id, "write it", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );
    lab.allow(session_id);
    let resumed = within(host.resume(session_id, Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(
        read(&lab, "server.txt").as_deref(),
        Some("from the server\n")
    );
    assert_eq!(read(&lab, "docs/guide.md"), None);
    let turn = turns(&lab, session_id)[0];
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turn)).unwrap();
    for path in ["server.txt", "docs/guide.md"] {
        assert!(
            planned(&plan).contains(&(
                path.to_owned(),
                RestoreDisposition::Restore,
                Some(ChangeWriter::Process)
            )),
            "{path}: {:?}",
            planned(&plan)
        );
    }
    assert!(
        plan.ending
            .iter()
            .any(|ending| matches!(ending, ArchiveEnding::Server { .. })),
        "the local server the archive ends is named first: {:?}",
        plan.ending
    );
    let (_, fork) = completed(&host, &lab, session_id, &undo(turn)).await;
    assert_eq!(read(&lab, "server.txt"), None);
    assert_eq!(read(&lab, "docs/guide.md").as_deref(), Some("a guide\n"));
    assert_eq!(lab.record(fork).status, SessionStatus::Active);
    host.shutdown().await;
}

// Two sessions work in one folder, one after the other; each undoes only its
// own turn, the other's file never in its plan and never touched, and each
// continues in a fork of its own.
#[tokio::test(flavor = "multi_thread")]
async fn two_sessions_in_one_folder_each_undo_only_their_own() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("first.txt", "the first session's\n"),
        text("made the first"),
        create("second.txt", "the second session's\n"),
        text("made the second"),
    ]);
    let first = host.create_session("first").await.unwrap();
    within(host.prompt(first, "make the first", Cancellation::new()))
        .await
        .unwrap();
    let second = host.create_session("second").await.unwrap();
    within(host.prompt(second, "make the second", Cancellation::new()))
        .await
        .unwrap();
    assert!(read(&lab, "first.txt").is_some() && read(&lab, "second.txt").is_some());

    let first_turn = turns(&lab, first)[0];
    let by = lab.record(first).principal_id;
    let plan = host.plan_restore(by, first, &undo(first_turn)).unwrap();
    let paths: Vec<String> = plan.entries.iter().map(|e| e.path.clone()).collect();
    assert_eq!(
        paths,
        ["first.txt"],
        "the other session's file is not in it"
    );
    let (_, first_fork) = completed(&host, &lab, first, &undo(first_turn)).await;
    assert_eq!(read(&lab, "first.txt"), None);
    assert_eq!(
        read(&lab, "second.txt").as_deref(),
        Some("the second session's\n"),
        "the other session's work stands"
    );

    let second_turn = turns(&lab, second)[0];
    let (_, second_fork) = completed(&host, &lab, second, &undo(second_turn)).await;
    assert_eq!(read(&lab, "second.txt"), None);
    assert_ne!(first_fork, second_fork);
    for (original, fork) in [(first, first_fork), (second, second_fork)] {
        assert_eq!(lab.record(original).status, SessionStatus::Archived);
        assert_eq!(lab.record(fork).status, SessionStatus::Active);
        let forked = session_repo::get(&lab.db.reader().unwrap(), fork)
            .unwrap()
            .unwrap();
        assert_eq!(
            forked.parent_session_id,
            Some(original),
            "each its own fork"
        );
    }
    host.shutdown().await;
}

// The agent publishes a child's change set into its folder, the span's change
// booked `CHANGE_SET`; an undo of the turn removes what the publish wrote, the
// conversation continuing in a fork, and a redo from the fork puts it back and
// brings the original back.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_change_set_the_agent_published_is_undone_and_redone() {
    use crate::write_isolated_children as children;
    let (lab, session_id, _, host) = children::run_naming_host(
        |lab| lab.undo.set(true),
        |named| {
            let mut turns = children::implement_then_verify("PASS")(named);
            turns.pop();
            turns.push(children::publish(named.changeset));
            turns.push(children::answer("published"));
            turns
        },
    )
    .await;
    let asked = oath_store::repository::approval::list_pending_for_session(
        &lab.db.reader().unwrap(),
        session_id,
    )
    .unwrap();
    children::desk(&lab)
        .resolve(
            asked[0].id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            oath_core::principal::LOCAL_USER,
        )
        .unwrap();
    let resumed = host.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.assistant_message.as_deref(), Some("published"));
    let notes = lab.workspace_path("notes.txt");
    let published = std::fs::read_to_string(&notes).unwrap();

    let points =
        oath_store::repository::restore::points_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap();
    let turn = points[0].turn_id.unwrap();
    let principal = session_repo::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .principal_id;
    let ask = |target| RestoreAsk {
        target,
        names: PlanNames::default(),
        diff: false,
    };
    let plan = host
        .plan_restore(
            principal,
            session_id,
            &ask(RestoreTarget::Turn { turn_id: turn }),
        )
        .unwrap();
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.path == "notes.txt")
        .expect("the published file is planned back");
    assert_eq!(entry.disposition, RestoreDisposition::Restore);
    assert_eq!(
        children::span_writer(&lab, session_id, "notes.txt"),
        Some(ChangeWriter::ChangeSet),
        "the span booked it to the agent's publish"
    );
    let made = host
        .restore(
            principal,
            session_id,
            &ask(RestoreTarget::Turn { turn_id: turn }),
            &plan.digest,
        )
        .await
        .unwrap();
    let oath_runtime::restores::RestoreEnd::Completed { continued_in } = made.end else {
        panic!("{:?}", made.end)
    };
    assert!(!notes.exists(), "what the publish wrote is undone");

    let redo_ask = redo(made.restore_id);
    let plan = host
        .plan_restore(principal, continued_in, &redo_ask)
        .unwrap();
    host.restore(principal, continued_in, &redo_ask, &plan.digest)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), published);
    let original = session_repo::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        original.status,
        SessionStatus::Active,
        "the original brought back"
    );
    host.shutdown().await;
}
