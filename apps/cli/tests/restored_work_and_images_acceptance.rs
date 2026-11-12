//! The restored work and images acceptance, restored work held and images scaled, through the installed executable (on 2026-11-11 and the five questions of the sweep).
//!
//! Each test here is named `criterion_N_<what it protects>` and closes a
//! clause of a criterion no unit's or fix group's test held whole: both
//! terminal clients saying a restored task waits and how to continue it,
//! from a daemon's snapshot; a task its person resumed after the restore,
//! then left by a host that died, continued by itself; and the codec's
//! crates as the lockfile resolves them, with every library crate's
//! refusal of `unsafe`. This comment is the map from every criterion to the
//! tests that hold it end to end, wherever they are; a test that already
//! proves a clause at the boundary a person uses is cited rather than
//! written twice.
//!
//! # The map
//!
//! | Criterion | What it says | Held end to end by |
//! |---|---|---|
//! | 1 | A backup taken while a root turn runs, restored after another host ran and stopped, then a daemon: the turn interrupted, its task held `RESTORED` and not continued by itself, and `oath status`, the listing, the snapshot, both terminal clients and the editor saying why and how to continue it; the same within a minute of the backup | through the binary, a running and an interrupted turn, another host's record, the restore and a daemon, the backup and the restore seconds apart, `backup_commands::work_a_restore_brings_back_waits_for_its_person_and_no_host_before_is_named` (the turn interrupted, both tasks held `RESTORED` naming the backup, no turn begun by itself, `oath status` and the listing's words, the person's resume); the rule by the ledger's order whatever the clocks said, `startup_recovery::a_task_restored_mid_turn_is_held_by_the_ledgers_order_though_the_clock_went_back`, `interruption::a_task_restored_mid_turn_is_held_before_the_count_and_the_hour`, `interruption::a_turn_is_restored_by_the_ledgers_order_whatever_the_clocks_said`; within the minute, a child waiting on its interrupted root, `fault_matrix::a_task_whose_child_waited_on_its_interrupted_root_is_held_once_restored`, and a restore killed before it cuts the record of a host alive a moment ago, `fault_matrix::a_restore_killed_before_it_clears_the_host_record_still_holds_the_restored_task`; a root the backup caught waiting, its wait ended by the start, `startup_recovery::a_restored_turn_joined_on_a_running_child_waits_for_its_person`, `startup_recovery::a_restored_turn_waiting_on_a_running_process_waits_for_its_person`, `startup_recovery::a_restored_turn_joined_on_a_child_whose_approval_lapsed_waits_for_its_person`, `startup_recovery::a_restored_turn_waiting_on_an_approval_is_left_within_its_day_and_held_once_it_lapses`, and a wait that is its person's own left as it is, `startup_recovery::a_restored_turn_waiting_for_its_persons_answer_or_resume_is_left_as_it_is`; the record and the hold on the wire and in the snapshot, `payload::a_restores_record_keeps_the_backups_version_bounded_and_a_hold_names_its_backup`, `exposure_registry::a_restores_record_is_withheld_and_the_hold_it_decides_names_the_backups_time`; the words, `held::a_task_held_by_a_restore_is_listed_naming_the_backup_and_how_to_continue_it`, `render::a_task_held_by_a_restore_names_the_backups_time_and_how_to_continue_it`; the editor, through a daemon, `acp::an_editor_reopening_a_task_held_by_a_restore_is_told_why_and_how_to_go_on`, its listing's mark, `adapter::a_listed_sessions_title_is_its_objective_marked_when_its_folder_is_gone`; both terminal clients from the daemon's snapshot, and `:resume` continuing the task, `both_terminal_clients_say_a_restored_task_waits_and_how_to_continue_it` |
//! | 2 | A backup holding a task interrupted within the hour, not yet continued, is held the same way once restored | `backup_commands::work_a_restore_brings_back_waits_for_its_person_and_no_host_before_is_named` (its interrupted session, its host last alive a moment before the backup); `startup_recovery::an_interrupted_task_is_held_after_a_restore_and_the_restore_is_no_sign_of_life` (down ten seconds, the latest restore deciding); a task a daemon held before the backup for another reason, held `RESTORED` once restored and once only, `startup_recovery::a_task_held_before_its_backup_is_held_restored_once_the_store_is_restored`, `interruption::a_hold_is_recorded_again_only_for_another_turn_reason_or_backup` |
//! | 3 | After a restore `host.lock` holds no heartbeat of the host before, the next recovery's previous_host_last_alive_at is the restored store's latest event, and `oath status` names no host | `backup_commands::work_a_restore_brings_back_waits_for_its_person_and_no_host_before_is_named` (the file empty, the daemon's recovery reading the backup's latest event, `daemon    not running`); the second half of `startup_recovery::an_interrupted_task_is_held_after_a_restore_and_the_restore_is_no_sign_of_life` (the restore's own record no sign of life); the cut itself, `host_lock::a_lock_taken_as_found_clears_the_record_it_found_and_no_other_does`; a restore killed before the cut, the hold standing by the event alone, `fault_matrix::a_restore_killed_before_it_clears_the_host_record_still_holds_the_restored_task` |
//! | 4 | A task resumed after the restore, then interrupted by a host's death, is continued by itself within the hour as before | the person's resume through the binary, then a host dying in the task's next turn and a daemon continuing it, `a_task_resumed_after_the_restore_then_left_by_a_dead_host_is_continued_by_itself`; the rule, a turn begun after the restore whatever the clocks said, `startup_recovery::a_turn_begun_after_a_restore_is_continued_by_itself_though_the_clock_was_ahead`, and a restored wait its person let go on after the restore, `startup_recovery::a_wait_written_after_the_restore_is_resumed_by_itself`; the resume lifting the hold, the resume halves of `startup_recovery::a_task_restored_mid_turn_is_held_by_the_ledgers_order_though_the_clock_went_back` and `backup_commands::work_a_restore_brings_back_waits_for_its_person_and_no_host_before_is_named` |
//! | 5 | `oath restore` refuses as before, beside a serving daemon and for an incomplete backup, and a refused or failed restore writes no `store.restored` and changes no host record | refused beside a daemon and failed on a content the backup lacks, nothing recorded and the record's bytes kept, `backup_commands::a_refused_or_failed_restore_records_nothing_and_keeps_the_host_record`; as before, `backup_commands::a_restore_is_refused_while_another_host_holds_the_data_directory`, `backup_commands::a_backup_that_is_not_whole_is_refused_and_one_is_never_taken_of_missing_content`, `backup_commands::a_backup_without_its_manifest_or_from_a_newer_schema_is_refused`, `fault_matrix::a_backup_killed_after_its_stores_are_copied_is_refused_as_incomplete`, and a manifest whose time cannot be read, `backup::a_manifest_this_build_cannot_restore_is_refused`; a staged migration that fails, `backup_commands::a_restore_whose_staged_migration_fails_moves_nothing_and_records_nothing`, and one that passes, recorded before the renames, `backup_commands::a_backup_behind_this_build_is_migrated_and_recorded_before_it_is_put_in_place` and `backup::a_staged_migrations_copy_is_kept_beside_the_stores_copies_and_never_over_one`; a restore killed before its first rename, `fault_matrix::a_restore_killed_before_its_first_rename_changes_nothing_and_its_staging_holds_its_record`; a failure after the renames saying where what it replaced is, `backup_commands::a_restore_that_fails_after_its_renames_says_where_what_it_replaced_is`, and a restored process whose ending walks the folder a defect said before any host starts, `backup_commands::a_restored_process_whose_ending_walks_its_folder_is_a_defect_said_before_any_host_starts`, `backup_commands::a_restored_process_with_no_writable_folder_is_information`, `doctor::findings_writing_to_a_folder_are_counted_past_the_listing_bound`; the backups a restore would have to settle against a moved folder refused, `backup::a_stopped_hosts_store_with_work_open_on_a_folder_is_refused_and_leaves_nothing`, `backup::a_backup_beside_a_host_takes_its_snapshot_again_once_the_open_work_settles`, `backup::a_backup_beside_a_host_whose_open_work_does_not_settle_is_refused_naming_it`, `fault_matrix::a_backup_of_a_store_a_publish_was_killed_in_is_refused_until_a_host_settles_it`, `fault_matrix::a_backup_of_a_store_an_undo_was_killed_in_is_refused_until_a_host_settles_it`, `fault_matrix::a_backup_beside_a_host_waits_for_the_publish_it_holds_open_and_takes_its_snapshot_again`, and an earlier build's backup holding such work still restored, saying what the next start does, `fault_matrix::an_earlier_builds_backup_holding_an_open_publish_restores_saying_what_the_start_does`, `fault_matrix::an_earlier_builds_backup_holding_an_open_undo_restores_saying_what_the_start_does` |
//! | 6 | An image past its deployment's model's native long edge reaches the provider at that edge, aspect kept, never upscaled; one at or under it is sent as its own bytes | `image_scaling::an_image_past_the_models_native_edge_is_sent_at_that_edge_its_aspect_kept`, `image_scaling::an_image_at_or_under_the_native_edge_is_sent_as_its_own_bytes`, `image_scaling::a_jpeg_is_scaled_as_a_jpeg_a_gif_as_a_png_and_a_lossless_webp_sent_as_itself_or_withheld`, `image_scaling::a_scaled_jpeg_is_turned_as_its_camera_recorded`, `image_scaling::an_adapters_call_sends_the_scaled_copy`, `image_scaling::every_adapters_call_and_stream_send_the_scaled_copy`, `scale::scaling_keeps_the_aspect_rounds_to_the_nearest_pixel_and_never_scales_up`, `scale::an_image_at_its_target_is_never_decoded`, `scale::a_copy_not_smaller_than_its_source_gives_way_to_it_where_only_the_native_edge_asked`, `scale::a_lossless_webp_is_sent_as_itself_where_only_the_native_edge_asks`, `scale::a_lossy_webp_is_scaled_within_the_bound_and_a_malformed_one_refused`; the edge declared, `configuration::a_models_image_long_edge_is_claimed_and_refused_at_its_line_past_its_bounds`, `catalog::a_declared_image_long_edge_reaches_the_constraints_and_a_malformed_one_does_not`, drafted from the catalog, `known_models::a_catalog_entry_out_of_shape_is_refused`, `discovery::every_catalog_entry_drafts_a_model_the_host_reads`, and written by a first run, `first_run::setup_by_flags_ends_in_a_verified_answer_and_keeps_the_key_in_one_file`; the catalog's shape, `scripts/check_model_catalog.py --self-test` |
//! | 7 | A request of 21 images, one of 4,000 pixels a side, sends every image, none past 3,000 pixels, no text block replacing one | `image_scaling::a_request_of_more_than_twenty_images_sends_every_one_none_past_three_thousand_pixels`, `anthropic_adapter::a_request_of_more_than_twenty_images_sends_none_past_three_thousand_pixels`, `image_scaling::the_many_image_threshold_counts_an_image_sent_twice_in_one_request`, `scale::a_target_is_the_smaller_of_the_native_edge_and_the_bound`; a copy the bound requires sent though larger than its source, withheld only past the bounds on one image and one call, `scale::a_copy_the_providers_bound_requires_is_sent_or_withheld_never_the_source`, `scale::scaled_copies_never_take_a_call_past_its_bound_on_images`, `scale::scaled_copies_never_take_a_call_past_its_bound_on_images_whatever_their_order`, `scale::a_repeated_image_past_the_call_bound_is_withheld_only_where_it_passes_it`; a lossless WebP the bound requires a copy of withheld, `scale::a_lossless_webp_the_providers_bound_requires_a_copy_of_is_withheld` |
//! | 8 | The same image scaled twice, in two calls and across a host's restart, gives the same bytes | `image_scaling::the_same_image_scaled_twice_or_after_a_restart_gives_the_same_bytes` (two calls, and a fresh store standing for a restarted host's, below), `scale::a_kept_copy_is_used_again_and_the_least_recently_used_goes_first`, `scale::an_entry_past_the_whole_store_is_not_kept` |
//! | 9 | An image whose header passes the core's checks but whose decoding would pass the allocation bound, or that does not decode, is withheld with a text block saying why, where a copy is required; one the decode bound refuses is sent as its own bytes where only the native edge asks; nothing panics and no worker thread of the async executor decodes | `image_scaling::an_image_that_cannot_be_decoded_within_the_bounds_is_withheld_saying_why`, `image_scaling::an_image_the_decode_bound_refuses_is_sent_as_itself_where_only_the_native_edge_asks`, `scale::an_image_the_decode_bound_refuses_is_sent_as_itself_where_only_the_native_edge_asks`, `scale::an_image_the_decode_bound_refuses_is_withheld_where_the_providers_bound_requires_a_copy`, `image_scaling::a_withheld_image_leaves_the_rest_of_a_many_image_request_sent`, `image_scaling::a_withheld_image_is_a_line_in_the_compatible_adapters_text`, `scale::the_decoder_refuses_a_side_past_the_bound_before_it_decodes`, `scale::the_decoder_refuses_pixels_past_the_allocation_bound_before_it_decodes`, `wire::an_image_its_call_did_not_prepare_is_never_sent_unprepared`; the bound made true for everything one decoding holds, `scale::a_sixteen_bit_image_counts_its_eight_bit_copy_against_the_decode_bound`, `scale::a_gif_frame_off_its_screen_is_held_to_what_the_output_leaves`, `scale::a_jpegs_coefficients_count_against_the_decode_bound_where_its_decoder_holds_them`, `scale::a_webp_whose_decoders_memory_its_header_does_not_bound_is_never_decoded`, `scale::an_image_near_the_bound_is_decoded_only_where_its_copy_fits_beside_it`, `scale::a_pngs_transparency_is_read_before_its_decoder_is_made`, `scale::a_pngs_own_budget_is_what_its_pixels_and_rows_leave`, `scale::each_decoders_working_memory_is_counted_from_its_header`, `scale::a_copy_past_the_bound_on_one_image_is_not_written_whole`, one decoding at a time, `scale::images_are_decoded_one_at_a_time_however_many_calls_scale_them`; nothing panics, `scale::a_panic_while_scaling_is_a_failure_of_the_image_not_of_the_call`; off the executor, `scale::a_call_scales_its_images_off_the_async_executor`, and at each adapter's call and stream, `scale::every_adapters_call_and_stream_decode_off_the_async_executor` |
//! | 10 | The Anthropic adapter applies the many-image bound; the OpenAI and compatible adapters only the native edge their deployment declares, none where none is | `image_scaling::the_openai_and_compatible_adapters_scale_only_to_a_declared_edge`, `image_scaling::a_request_of_more_than_twenty_images_sends_every_one_none_past_three_thousand_pixels`, `image_scaling::every_adapters_call_and_stream_send_the_scaled_copy`, `scale::a_target_is_the_smaller_of_the_native_edge_and_the_bound` |
//! | 11 | `cargo deny check` passes with no ignore added; the codec's crates are the four formats' and their own dependencies, no C library, no `unsafe` added to a library crate | the lockfile's crates beneath the codec and each library crate's refusal of `unsafe`, `the_codec_brings_no_c_library_and_no_library_crate_admits_unsafe`; in CI, `cargo deny check` (`deny.toml` unchanged by the milestone) and the dependency script, `scripts/check_dependency_direction.py` and its `--self-test` (the codec forbidden in `core`, its defaults off, exactly its four features); the release's notices of every crate linked, `scripts/third_party_notices.py --self-test` and `--check` |
//! | 12 | Each criterion's tests named in a map the conformance script checks; every guard's removal caught | this table, which the conformance script holds (every criterion a row, each but this one citing a test, every cited test a function of its file); the guard-removal record |
//!
//! Three clauses rest on a judgment rather than a test of their own. A
//! restore that fails after its renames, on doctor's check or a credential,
//! leaves the restored store in place, its record written and the record of
//! the host before cut: the check judges the data directory's own parts,
//! which staging does not hold, so "writes no `store.restored`" holds for every failure before the renames, and one after them says where what it replaced is. Restart is held by a fresh store of scaled copies: the store is the only state of the process that scaling reads, the one decoding at a time orders and holds nothing, no seed, clock or thread count enters an encoder (the codec builds without `rayon`), and the lockfile pins the codec, so a restarted host scales again exactly as the fresh store does; the decoders choosing a processor's own instructions at run time choose the same on the same machine, which is all the criterion asks. `cargo deny check` and scripts run in CI, not in this binary.
//!
//! Every directory a test uses is its own and is removed whole; each
//! process is given the lab's configuration, data, state and runtime
//! directories, never the machine's, and no test reaches a keyring.

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use oath_core::event::{DomainEvent, TaskContinuationHeld};
use oath_core::time::Timestamp;

use crate::backup_commands::{a_turn_left_in, ledger};
use crate::client::{ALTERNATE, Lab, Terminal};

/// How long a step may take before the test fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// The clients' terminal: wide enough that a hold's line is drawn on one
/// row beside the panel, and the status bar holds its words whole.
const COLUMNS: u16 = 200;
const ROWS: u16 = 40;

/// `oath` with `arguments` in `lab`'s folder and directories, in process:
/// the lab's own commands name its daemon's socket, where a command starts
/// a daemon when none serves, so this one names none, and its default
/// socket, under the lab's runtime directory, has none serving.
fn run(lab: &Lab, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(lab.path("data"))
        .args(arguments)
        .current_dir(lab.path("ws"))
        .env("HOME", lab.path("home"))
        .env("XDG_CONFIG_HOME", lab.path("config"))
        .env("XDG_RUNTIME_DIR", lab.path("run"))
        .env("XDG_STATE_HOME", lab.path("state"))
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .output()
        .expect("run oath")
}

fn succeed(lab: &Lab, arguments: &[&str]) -> String {
    let output = run(lab, arguments);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{arguments:?}:\n{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn database(lab: &Lab) -> PathBuf {
    lab.path("data/state.db")
}

/// Every `task.continuation.held` of `lab`'s store.
fn holds(lab: &Lab) -> Vec<TaskContinuationHeld> {
    ledger(&database(lab))
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::TaskContinuationHeld(held) => Some(held),
            _ => None,
        })
        .collect()
}

/// Wait until `done`, failing with `what` past [`PATIENCE`].
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A session of `lab`'s folder whose root turn its host left running,
/// backed up then; another host run and stopped on the machine, leaving its
/// record; and the backup restored, no host serving: the session, and when
/// the backup was taken, as the restore recorded it.
fn restored_mid_turn(lab: &Lab) -> (String, Timestamp) {
    let folder = lab.path("ws").display().to_string();
    let session = succeed(
        lab,
        &[
            "session",
            "new",
            "--objective",
            "running when the backup was taken",
            "--workspace",
            &folder,
        ],
    )
    .trim()
    .to_owned();
    a_turn_left_in(&database(lab), &session, false);
    let backup = lab.path("backup").display().to_string();
    succeed(lab, &["backup", &backup]);
    succeed(lab, &["session", "list"]);
    assert!(oath_daemon::HostRecord::read(&lab.path("data")).is_some());
    succeed(lab, &["restore", &backup, "--yes"]);
    let taken = ledger(&database(lab))
        .into_iter()
        .rev()
        .find_map(|event| match event.payload {
            DomainEvent::StoreRestored(restored) => Some(restored.backup_taken_at),
            _ => None,
        })
        .expect("the restore recorded itself");
    (session, taken)
}

/// What a terminal of `columns` by `rows` shows after `bytes`: each row's
/// text, its escapes read as a terminal reads the client's (a cursor's
/// place, a clear, and the styles, modes and titles, which draw nothing).
fn screen(bytes: &[u8], columns: u16, rows: u16) -> Vec<String> {
    let (columns, rows) = (usize::from(columns), usize::from(rows));
    let mut grid = vec![vec![' '; columns]; rows];
    let (mut row, mut column) = (0usize, 0usize);
    let text: Vec<char> = String::from_utf8_lossy(bytes).chars().collect();
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            '\x1b' if text.get(at + 1) == Some(&'[') => {
                let start = at + 2;
                let mut end = start;
                while end < text.len() && !('\x40'..='\x7e').contains(&text[end]) {
                    end += 1;
                }
                let parameters: String = text[start..end.min(text.len())].iter().collect();
                let numbers: Vec<usize> = parameters
                    .split(';')
                    .map(|n| n.parse().unwrap_or(0))
                    .collect();
                match text.get(end) {
                    Some('H') => {
                        row = numbers.first().copied().unwrap_or(1).max(1) - 1;
                        column = numbers.get(1).copied().unwrap_or(1).max(1) - 1;
                    }
                    Some('J') if parameters == "2" => {
                        grid = vec![vec![' '; columns]; rows];
                    }
                    Some('K') if row < rows => {
                        for cell in &mut grid[row][column.min(columns)..] {
                            *cell = ' ';
                        }
                    }
                    _ => {}
                }
                at = end + 1;
            }
            '\x1b' if text.get(at + 1) == Some(&']') => {
                while at < text.len() && text[at] != '\x07' {
                    if text[at] == '\x1b' && text.get(at + 1) == Some(&'\\') {
                        at += 1;
                        break;
                    }
                    at += 1;
                }
                at += 1;
            }
            '\x1b' => at += 2,
            '\r' => {
                column = 0;
                at += 1;
            }
            '\n' => {
                if row + 1 == rows {
                    grid.remove(0);
                    grid.push(vec![' '; columns]);
                } else {
                    row += 1;
                }
                at += 1;
            }
            c if c < ' ' => at += 1,
            c => {
                if row < rows && column < columns {
                    grid[row][column] = c;
                }
                column += 1;
                at += 1;
            }
        }
    }
    grid.into_iter()
        .map(|cells| cells.into_iter().collect::<String>().trim_end().to_owned())
        .collect()
}

/// Wait until what `terminal` shows passes `drawn`; then what it shows.
fn shown_until(terminal: &Terminal, mut drawn: impl FnMut(&[String]) -> bool) -> Vec<String> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let shown = screen(&terminal.seen(), COLUMNS, ROWS);
        if drawn(&shown) {
            return shown;
        }
        assert!(
            Instant::now() < deadline,
            "never drawn:\n{}",
            shown.join("\n")
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The full-screen client's status bar, its last row.
fn status_bar(shown: &[String]) -> &str {
    shown.last().map_or("", String::as_str)
}

// A backup taken while a root turn ran, restored after another host ran and
// stopped on the machine, and a daemon started: both terminal clients, opened
// in the folder, read the hold from the daemon's snapshot and say the task
// waits because the store was restored, naming the backup by when it was taken,
// and that `:resume` continues it: the line shell in its snapshot's line, the
// full-screen client in its transcript and its status bar. `:resume` then
// continues the task, and the status bar says it is held no longer.
#[test]
fn both_terminal_clients_say_a_restored_task_waits_and_how_to_continue_it() {
    let lab = Lab::new();
    let (_, taken) = restored_mid_turn(&lab);
    let _daemon = lab.daemon();
    until("the daemon holds the task", || !holds(&lab).is_empty());
    let why = format!(
        "the store was restored from a backup taken {}",
        oath_tui::render::minute_utc(taken)
    );
    let line = format!("held      waiting for you: {why}; `:resume` continues");

    let mut shell = Terminal::open(lab.command(&["--plain"], true), COLUMNS, ROWS);
    shown_until(&shell, |shown| shown.iter().any(|row| row.contains(&line)));
    shell.type_in(b":quit\r");
    let (status, _) = shell.wait();
    assert!(status.success(), "{}", shell.text());

    let mut client = Terminal::open(lab.command(&[], true), COLUMNS, ROWS);
    client.wait_for(ALTERNATE, 1);
    let bar = format!("held: {why}");
    shown_until(&client, |shown| {
        shown.iter().any(|row| row.contains(&line)) && status_bar(shown).contains(&bar)
    });
    client.type_in(b":resume\r");
    client.wait_for(b"fixed", 1);
    shown_until(&client, |shown| !status_bar(shown).contains("held"));
    client.type_in(b":quit\r");
    let (status, after) = client.wait();
    assert!(status.success(), "{}", client.text());
    client.given_back(&after, true);
    let held = holds(&lab);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(
        held[0].reason,
        oath_core::session::ContinuationHeldReason::Restored
    );
}

/// Whether a turn begun after `left`'s own beginning was completed: the
/// task continued past the turn its host died in.
fn continued_after(lab: &Lab, left: oath_core::ids::TurnId) -> bool {
    let events = ledger(&database(lab));
    let Some(begun) = events.iter().position(|event| {
        matches!(&event.payload, DomainEvent::TurnStarted(started) if started.turn_id == left)
    }) else {
        return false;
    };
    let later: Vec<_> = events[begun + 1..]
        .iter()
        .filter_map(|event| match &event.payload {
            DomainEvent::TurnStarted(started) => Some(started.turn_id),
            _ => None,
        })
        .collect();
    events.iter().any(|event| {
        matches!(&event.payload, DomainEvent::TurnCompleted(done)
            if later.contains(&done.turn_id)
                && done.outcome == oath_core::session::LoopOutcome::TurnComplete)
    })
}

// Work after the restore follows the ordinary rule. The task the restore
// brought back mid-turn is held; its person resumes it, and the hold is said no
// longer; the task's next turn is then left running by a host that dies in it,
// and a daemon started a moment later ends that turn interrupted and continues
// the task by itself, within the hour as before, holding it no second time.
#[test]
fn a_task_resumed_after_the_restore_then_left_by_a_dead_host_is_continued_by_itself() {
    let lab = Lab::new();
    let (session, _) = restored_mid_turn(&lab);
    {
        let _daemon = lab.daemon();
        until("the daemon holds the task", || !holds(&lab).is_empty());
    }
    let held = "waits for you: the store was restored";
    let status = succeed(&lab, &["status"]);
    assert!(status.contains(held), "{status}");

    let answer = lab.path("answer.json");
    std::fs::write(
        &answer,
        serde_json::json!({ "turns": [{ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "going on as asked" }] }] })
        .to_string(),
    )
    .unwrap();
    let folder = lab.path("ws").display().to_string();
    let resumed = succeed(
        &lab,
        &[
            "session",
            "resume",
            &session,
            "--workspace",
            &folder,
            "--model-script",
            &answer.display().to_string(),
        ],
    );
    assert!(resumed.contains("going on as asked"), "{resumed}");
    let status = succeed(&lab, &["status"]);
    assert!(!status.contains(held), "{status}");

    let left = a_turn_left_in(&database(&lab), &session, false);
    let _daemon = lab.daemon();
    until("the daemon continues the task by itself", || {
        continued_after(&lab, left)
    });
    let interrupted = ledger(&database(&lab)).into_iter().any(|event| {
        matches!(&event.payload, DomainEvent::TurnCompleted(done)
            if done.turn_id == left
                && done.outcome == oath_core::session::LoopOutcome::Interrupted)
    });
    assert!(interrupted, "the turn its host died in ended interrupted");
    let held = holds(&lab);
    assert_eq!(held.len(), 1, "held once, by the restore: {held:?}");
}

/// Each crate the lockfile resolves beneath `root`, itself among them: its
/// name, version and source.
fn beneath(lock: &toml::Value, root: &str) -> Vec<(String, String, String)> {
    let packages = lock["package"].as_array().expect("the lockfile's packages");
    let field = |package: &toml::Value, key: &str| {
        package
            .get(key)
            .and_then(toml::Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut found: Vec<(String, String, String)> = Vec::new();
    let mut waiting: Vec<(String, Option<String>)> = vec![(root.to_owned(), None)];
    while let Some((name, version)) = waiting.pop() {
        let package = packages
            .iter()
            .find(|package| {
                field(package, "name") == name
                    && version
                        .as_ref()
                        .is_none_or(|v| field(package, "version") == *v)
            })
            .unwrap_or_else(|| panic!("{name} {version:?} is in the lockfile"));
        let key = (name, field(package, "version"), field(package, "source"));
        if found.contains(&key) {
            continue;
        }
        found.push(key);
        for dependency in package
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            let mut parts = dependency.split(' ');
            let name = parts.next().unwrap_or("").to_owned();
            waiting.push((name, parts.next().map(str::to_owned)));
        }
    }
    found
}

// The codec brings no C library and no `unsafe` into a library crate of this
// project. Every crate the lockfile resolves beneath `image` comes from the
// registry, none a `-sys` crate and none that builds or finds C, the four
// formats' decoders among them; and each library crate of the workspace forbids
// `unsafe`, the inference crate, which holds the codec, among them.
#[test]
fn the_codec_brings_no_c_library_and_no_library_crate_admits_unsafe() {
    const BUILDS_C: &[&str] = &["cc", "cmake", "pkg-config", "bindgen", "vcpkg"];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lock: toml::Value =
        toml::from_str(&std::fs::read_to_string(root.join("Cargo.lock")).unwrap()).unwrap();
    let codec = beneath(&lock, "image");
    let names: Vec<&str> = codec.iter().map(|(name, _, _)| name.as_str()).collect();
    for format in ["png", "zune-jpeg", "gif", "image-webp"] {
        assert!(
            names.contains(&format),
            "{format} beneath the codec: {names:?}"
        );
    }
    for (name, version, source) in &codec {
        assert!(
            !name.ends_with("-sys") && !BUILDS_C.contains(&name.as_str()),
            "{name} {version} is a C library or builds one"
        );
        assert!(
            source.starts_with("registry+https://github.com/rust-lang/crates.io-index"),
            "{name} {version} from {source}"
        );
    }

    let mut libraries = Vec::new();
    for parent in ["crates", "apps"] {
        for entry in std::fs::read_dir(root.join(parent)).unwrap().flatten() {
            let lib = entry.path().join("src/lib.rs");
            if lib.is_file() {
                libraries.push(lib);
            }
        }
    }
    assert!(
        libraries
            .iter()
            .any(|lib| lib.ends_with("inference/src/lib.rs")),
        "{libraries:?}"
    );
    for lib in &libraries {
        let text = std::fs::read_to_string(lib).unwrap();
        assert!(
            text.lines().any(|line| line == "#![forbid(unsafe_code)]"),
            "{} forbids unsafe",
            lib.display()
        );
    }
}
