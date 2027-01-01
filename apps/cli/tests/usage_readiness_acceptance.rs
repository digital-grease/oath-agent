//! The usage readiness acceptance, usage readiness, through the installed executable.
//!
//! The tests here check end to end, at the boundary a person uses, what no
//! narrower test of the host's parts held whole: the four kinds of first
//! run asking one set of questions in one order, and `oath` answering in
//! the folder after it; the same placed error told to the shell and to the
//! editor when a daemon refuses its start; a daemon started through the
//! user service; an executable replaced told to an attached client; the
//! client inside `tmux` and over SSH; the install recipe and the release
//! workflow; the guide's coverage; and the fixed environment of a daemon
//! the editor's adapter starts. The seams are in
//! `crates/runtime/tests/usage_readiness_acceptance.rs`. This comment is the
//! map from every criterion to the tests that hold it end to end, wherever
//! they are; a narrower test that already proves a clause at the boundary a
//! person uses is cited rather than written twice.
//!
//! # The map
//!
//! | Criterion | What it says | Held end to end by |
//! |---|---|---|
//! | 1 | A first run from nothing to a verified answer for each of the four kinds, by answers and by flags, the same questions in the same order, and `oath` answering in the folder | by flags, an Anthropic key, `first_run::setup_by_flags_ends_in_a_verified_answer_and_keeps_the_key_in_one_file`, an OpenAI key and a compatible server, `an_openai_key_and_a_compatible_server_by_flags_ask_nothing`, a ChatGPT plan, `plan_accounts::setup_on_a_chatgpt_plan_signs_in_and_ends_in_a_verified_answer`; by answers, `first_run::setup_by_answers_asks_in_order_and_ends_in_a_verified_answer`, `first_run::setup_for_a_compatible_server_takes_its_reported_window_and_asks_the_rest`, and the order for every kind, `every_kind_asks_the_same_questions_in_the_same_order_and_oath_answers_in_the_folder` and `plan_accounts::setup_on_a_chatgpt_plan_by_answers_asks_what_every_kind_asks_in_order`; a plan's turn answered, `plan_accounts::a_turn_through_the_binary_is_answered_on_the_plan` (the test issuer's plan calls no tool, so no agent turn routes to it after setup); the key kept in the keyring where one is reachable, else its protected file, `credential::a_key_is_kept_where_the_keyring_is_judged_reachable_else_in_its_file` and `first_run::keys_are_kept_found_and_said_where_without_a_keyring`, and a new key kept by setup run again, `first_run::setup_run_again_with_a_new_key_keeps_it_though_the_files_say_the_same`; beside a serving daemon, the files written and the probe not sent, said with how to verify, `first_run::setup_beside_a_serving_daemon_writes_the_files_and_says_how_to_verify_them`; the run by hand against each live kind is the maintainer's, and the record says which |
//! | 2 | Setup harms nothing: no key in an argument, an event, a log or a file but its own; no `.oath/`; nothing written over a file it could not parse; the difference shown and asked | `first_run::setup_by_flags_ends_in_a_verified_answer_and_keeps_the_key_in_one_file` (the key in no argument, no output and no file under the person's directories but its protected one, the store and its log among them; no `.oath/`), `first_run::setup_harms_nothing_it_was_not_told_to_change`, `first_run::a_refused_key_leaves_the_files_and_says_the_next_step`, `keys::a_key_is_one_visible_line_within_its_bound`, `client::a_key_typed_at_the_terminal_is_never_echoed` |
//! | 3 | Nothing is recorded that nothing can serve | in process, `first_run::nothing_is_recorded_that_nothing_can_serve`; bare `oath`, `sessions::bare_oath_with_nothing_configured_refuses_and_records_nothing`; through a daemon, `daemon_routing::a_daemon_records_no_session_when_nothing_is_configured` |
//! | 4 | Every configuration error says where, quoting no value, and the same text reaches the shell and the editor when the daemon refuses at start | every reader, `config_errors::every_readers_refusal_names_its_file_line_column_and_key_and_never_a_value` and `config_errors::a_projects_file_is_refused_quoting_nothing_it_holds`; the error's own rules, `config_error::an_unknown_key_names_its_place_its_table_and_the_nearest_known_key`, `config_error::a_key_that_does_not_read_as_one_is_never_echoed`, `config_error::a_typed_readers_refusal_names_the_key_and_never_the_value`; an integration, `discovery_sync::an_integration_file_that_is_not_toml_is_refused_at_its_line`; a daemon's refusal told by its starter, `daemon_log::a_daemon_that_stops_before_serving_has_its_logged_lines_shown_by_its_starter`; the shell and the editor told the same place, `a_refused_start_is_told_to_the_shell_and_the_editor_in_the_same_words` |
//! | 5 | The effective configuration: every file looked for and its state, each value with its layer, every directory; `validate` beside a daemon; `config.inspect` | `config_commands::show_names_a_file_set_aside_and_paths_every_directory`, `config_commands::validate_beside_a_serving_daemon_changes_nothing_and_refuses_a_broken_file`, `config_errors::a_value_set_by_both_files_is_shown_with_each_layer_in_order`, `config_errors::a_file_set_aside_is_shown_with_its_reason`, `config_errors::what_a_start_would_refuse_the_inspection_refuses`, `config_watch::a_starts_files_are_listed_with_the_profiles_integrations_and_plugins`, `client_protocol::config_inspect_answers_with_what_the_host_read_at_its_start`; the log among the directories, `daemon_log::a_daemon_logs_to_its_own_file_the_persons_alone_and_never_its_output` |
//! | 6 | Daily settings in the system's and the person's `config.toml`, in process and in the daemon alike, a flag over them, none read from a project | `config_commands::a_daily_setting_applies_in_process_and_through_the_daemon_alike`, `config_commands::the_memory_settings_reach_the_host_a_command_builds`, `config_commands::a_grants_file_that_cannot_be_read_refuses_every_host`, `config_errors::the_daily_settings_are_read_and_a_wrong_value_sets_the_file_aside`, `config_errors::a_grants_narrowing_is_never_dropped_and_an_empty_list_grants_nothing`; the toolchain, `toolchain_settings::the_toolchain_is_read_from_the_systems_and_the_persons_file_key_by_key` and `doctor::doctor_runs_a_program_from_the_persons_toolchain_and_reports_the_build_cache`; the kernels' bounds, `kernel_bounds::the_kernels_bounds_are_read_from_the_systems_and_the_persons_file_key_by_key` and, in a daemon, `fault_matrix::a_daemon_killed_between_an_idle_kernels_save_and_its_end_leaves_the_save_to_restore`; the notifier, `notify::notify_is_read_checked_and_its_wrong_values_set_the_file_aside` and, in a daemon, `notifier::a_notifier_runs_once_per_question_and_once_per_turns_end_and_answers_nothing`; the shell's history, `client_input::the_history_is_kept_across_two_clients_and_history_zero_keeps_none`; no project's, `config_errors::a_projects_memory_and_grants_are_never_read`, `toolchain_settings::a_projects_sandbox_is_never_read`, `kernel_bounds::a_projects_python_is_never_read` and, for every daily section at once, `no_daily_setting_is_read_from_a_projects_file` |
//! | 7 | The daemon is no one's problem: used without a flag, started from the installed binary with a fixed environment or through the user service, `--in-process`, a stop that interrupts and leaves no sandbox, the service delegated, a refused start told | `daemon_routing::with_a_daemon_serving_a_session_command_runs_through_it_without_a_flag`, `daemon_routing::a_command_finding_no_daemon_starts_one_with_the_fixed_environment`, `daemon_routing::a_command_naming_its_own_host_runs_here_and_is_refused_beside_a_daemon`, a read, `oath grant list` and `oath policy rules` among them, answered in process and starting none, `daemon_routing::a_read_with_no_daemon_serving_starts_none`, `daemon_routing::a_stop_interrupts_the_running_turn_and_leaves_no_process_behind`, `daemon_stop::a_stop_interrupts_a_running_turn_and_the_next_daemon_continues_it`, `approval_wait::a_hosts_stop_never_cancels_a_turn_and_one_about_to_wait_waits`, `daemon_routing::the_service_file_runs_the_installed_daemon_and_is_not_written_over` (`Delegate=yes`), `daemon_routing::a_socket_path_too_long_is_refused_with_its_length_and_told_by_its_starter`; the start through the user manager, `with_the_user_service_installed_a_command_starts_its_daemon_through_the_user_manager` |
//! | 8 | A bounded, rotated log in the state directory, never standard output, no credential, named by `oath status` and `oath config show` | `daemon_log::a_daemon_logs_to_its_own_file_the_persons_alone_and_never_its_output`, `daemon_log::a_daemon_oath_acp_starts_writes_its_later_warnings_to_its_log`, `daemon_log::a_credential_in_a_failing_call_never_reaches_the_daemons_log`, `daemon_log::a_commands_log_goes_to_standard_error_and_holds_no_credential`, a command's standard error redacted, scrubbed and cut as the file is, `log::a_commands_standard_error_is_redacted_scrubbed_and_cut`, `daemon_log::a_daemon_whose_log_is_a_link_does_not_start`, `log::a_busy_soak_is_kept_under_its_bounds_and_counts_what_it_dropped`, `log::a_line_never_holds_a_credential`, `daemon_turn_failures::a_key_a_provider_echoes_reaches_no_record_and_no_output` |
//! | 9 | A changed configuration or a replaced executable said by `oath status` and to every attached client, the sandboxes binding the executable the daemon started from | `daemon_log::an_edit_under_a_serving_daemon_is_said_by_status_and_told_to_a_client_once`, `config_watch::a_file_changed_appeared_or_gone_since_the_start_is_marked_by_its_bytes`, a profile appearing noticed by its watched directory, `config_watch::a_profile_that_appears_after_the_start_is_noticed_by_its_directory`, `daemon_log::the_executable_replaced_under_a_serving_daemon_is_said_and_its_own_build_runs_from_a_copy`, `sandbox_adversarial::a_step_bound_from_its_descriptor_runs_the_hosts_build_and_never_another`; doctor judging a replacement by the rule status uses, `environment::a_hard_link_or_a_chmod_is_no_replacement_for_doctor_as_for_status`; the replacement told to a client, `an_executable_replaced_under_a_serving_daemon_is_told_to_an_attached_client` |
//! | 10 | `oath doctor` beside a daemon: the environment's checks, each with its consequence and fix, changing nothing; its redacted JSON; the store's check waiting | `doctor::doctor_beside_a_serving_daemon_checks_the_machine_and_leaves_the_store_waiting`, `doctor::the_redacted_report_holds_no_home_path_no_folder_and_no_token`, `doctor::the_machine_alone_needs_no_store_and_says_whether_each_program_ran`, `doctor::each_deployment_is_asked_for_its_listing_and_charged_nothing`, `environment::each_missing_part_is_its_own_finding_weighed_as_the_list_says`, `environment::a_refused_user_namespace_is_reported_distinctly_and_names_apparmor`, `environment::a_long_runtime_directory_is_reported_with_its_length` |
//! | 11 | Continuing where one was: the folder's latest session, `last` and short ids, listings with objectives, an unreadable session listed | `sessions::oath_in_a_folder_starts_no_session_until_a_prompt_and_then_opens_it`, the replay held and only the last exchange shown, once, `sessions::a_reopened_sessions_replay_is_held_and_its_last_exchange_shown_once`, `sessions::last_and_short_ids_name_sessions_and_a_listing_says_its_folder`, `sessions::last_follows_the_session_that_last_worked_and_names_an_archived_one`, `sessions::a_session_whose_records_cannot_be_read_is_listed_unreadable_with_the_rest`, `sessions::an_approval_and_an_operation_are_named_by_their_short_ids`, `reference::an_ambiguous_suffix_is_refused_naming_each_it_matches` |
//! | 12 | The full-screen client: its four parts at every size, inside `tmux` and over SSH; the terminal given back however it leaves; scrolling, search and copy; paste and the editor's prompt; the input box and its history; opening a file; one table of keys and commands; the line shell for input that is not a terminal; each screen a `TestBackend` test | the screens, `tests::the_screen_at_eighty_by_twenty_four_is_the_transcript_the_input_and_the_status_bar`, `tests::the_screen_at_one_hundred_and_twenty_by_forty_gives_the_transcript_every_column`, `tests_panel::the_panel_stands_beside_the_transcript_at_one_hundred_and_twenty_by_forty`, `tests::the_layout_folds_below_its_least_full_size`, `tests::a_long_transcript_scrolls_and_counts_what_arrives_below`, `tests::a_search_finds_ignoring_case_unless_it_holds_a_capital_and_walks_its_matches`, `tests::a_selected_message_is_copied_whole_and_capital_y_copies_the_latest_answer`, `tests_input::a_pasted_block_of_ten_lines_is_one_prompt_holding_all_ten`, `tests_input::the_input_box_edits_as_a_line_editor_over_several_lines`, `tests_input::the_dispatcher_the_key_table_and_the_guide_hold_one_list`, `tests_input::f1_question_mark_and_help_show_every_key_and_question_mark_types_in_the_box`, `tests_panel::help_lists_every_command_and_the_clients_parser_is_held_to_the_table`, `client_commands::the_table_names_each_command_once_and_says_why_one_is_not_offered`, `undo::the_editors_commands_are_the_one_tables_and_its_parser_reads_each`; at a terminal, `client::quitting_gives_the_terminal_back_and_leaves_the_transcript_in_the_scrollback`, `client::a_hangup_and_a_terminate_give_the_terminal_back`, `client::the_daemon_going_away_gives_the_terminal_back`, `client::a_panic_gives_the_terminal_back_before_its_message_then_prints_the_transcript`, `client::a_copy_reaches_the_terminal_as_its_clipboard_escape`, `client::a_resize_redraws_at_once_and_the_settings_are_followed`, `client::a_dumb_terminal_and_plain_get_the_line_shell`, `client_input::a_paste_and_added_lines_are_each_one_prompt`, `client_input::a_prompt_composed_in_the_editor_is_sent_once_and_an_empty_one_sends_nothing`, `client_input::the_history_is_kept_across_two_clients_and_history_zero_keeps_none`, `client_input::o_opens_a_changed_file_at_its_line_and_a_path_outside_the_folder_is_refused`; inside `tmux` and over SSH at the least full size, `inside_tmux_and_over_ssh_the_client_takes_only_what_they_forward` |
//! | 13 | Each approval answered in the panel with each answer its reach stated; a prompt typed meanwhile kept; cancel and pause; a question's whole payload | `tests_panel::each_answer_is_given_by_its_letter_by_the_arrows_and_by_colon_a`, `tests_panel::an_answer_whose_reach_was_not_given_is_never_sent`, `tests_panel::a_prompt_typed_while_a_question_waits_is_held_then_sent_when_the_turn_ends`, `tests_panel::a_prompt_is_held_while_a_question_waits_however_it_begins_or_wherever_it_was_composed`, `tests_status::a_typed_cancel_shows_cancelling_as_ctrl_c_does_until_the_turn_ends`, `tests_panel::an_approval_whole_and_a_commands_lines_open_an_overlay`, `answers::each_answer_is_shown_with_its_reach_and_one_without_is_never_offered`, `client_answers::an_approval_answered_from_the_panel_lets_the_turn_go_on_with_what_was_said_meanwhile`, `client_answers::a_policy_answer_is_made_only_after_its_second_yes`, `client_answers::a_turn_is_cancelled_from_the_client`, `client_answers::new_leaves_for_a_new_session_and_pause_and_status_act_on_the_turn`, `client_answers::the_line_shell_answers_by_colon_a_and_sends_no_command_as_a_prompt`, `authority_methods::a_client_learns_what_a_turn_waits_for_from_the_socket_alone` |
//! | 14 | Every client says why a turn ended and how much it used; the status bar; no raw event name; a notifier once per question and per turn's end, none a project's | `tests_status::the_status_bar_says_the_turns_state_in_each_state`, `tests_status::the_sessions_usage_is_not_priced_never_zero_and_a_plans_is_plan`, `tests_status::the_fills_colour_changes_at_eighty_and_ninety_five_percent`, `tests_status::a_failed_call_is_drawn_failed_and_no_raw_name_is_drawn`, `ending::a_turns_end_reads_as_two_lines`, `ending::every_outcome_is_said_with_a_reason`, `ending::the_line_shell_shows_no_raw_event_name_for_any_event`, `client_endings::the_title_says_waiting_then_finished_and_the_bell_rings_for_each`, `client_endings::the_line_shell_says_a_turns_end_in_two_lines_and_no_raw_event_name`, `turn_usage::each_turns_end_carries_its_own_usage_unpriced_never_zero`, `notifier::a_notifier_runs_once_per_question_and_once_per_turns_end_and_answers_nothing`, `acp::a_failed_turns_error_names_its_reason`, `headless::a_prompt_through_a_daemon_waits_for_its_end_and_exits_by_the_table`; no project's notifier, `no_daily_setting_is_read_from_a_projects_file` |
//! | 15 | Every standing answer and live grant listed with its origin; one withdrawn asks again; one resource's answer covers no other | `standing_answers::a_withdrawn_standing_answer_makes_the_next_identical_call_ask_again`, `standing_answers::only_the_persons_own_rules_and_live_grants_are_listed_and_withdrawn`, `standing_answers::a_standing_answer_is_listed_with_its_origin_and_withdrawn_by_its_short_id`, `authority_methods::a_standing_answer_is_listed_and_withdrawn_over_the_socket`, `process_grants::a_standing_answer_covers_its_destination_and_another_asks_again` |
//! | 16 | Approval fatigue measured against a budget per case | `eval_fatigue::each_fatigue_case_reports_its_counts_and_fails_past_its_budget`, `eval_fatigue::a_denial_covers_nothing_and_a_case_without_a_budget_has_no_gate`, `eval_fatigue::a_standing_answer_counts_as_covering_only_in_its_own_run`, `decision_keys::no_configuration_key_allows_more_empty_or_absent_than_today`; third case, an issue read through an MCP server, is carried (the record says why) |
//! | 17 | The person's toolchain read-only in the sandbox, a second build with no network question, secrets masked, the refusals, nothing declared as before | `toolchain_build::a_crate_with_a_dependency_builds_with_the_persons_toolchain_and_again_with_no_network`, `sandbox_adversarial::a_toolchain_folder_is_read_only_its_secrets_masked_and_its_links_lead_nowhere`, `sandbox_adversarial::a_secret_file_a_toolchain_folder_gains_between_two_launches_is_masked_at_the_second`, `sandbox_adversarial::the_build_cache_is_writable_shared_by_launches_and_never_a_workspace`, `sandbox_adversarial::a_declared_home_a_folder_holding_it_or_a_link_to_etc_is_refused_and_nothing_bound`, `sandbox_adversarial::with_nothing_declared_the_spec_and_the_environment_are_as_before`, `toolchain_settings::a_projects_sandbox_is_never_read` |
//! | 18 | Kernels bounded: idle ended and restored, at most four, none ended running or waiting | `kernel_bounds::an_idle_kernel_is_saved_ended_and_restored_at_its_sessions_next_execution`, `kernel_bounds::five_sessions_never_run_more_than_four_kernels_and_the_least_recently_used_is_evicted`, `kernel_bounds::a_kernel_running_an_execution_is_never_ended_for_idleness`, `kernel_bounds::a_kernel_whose_code_waits_on_its_person_is_never_ended_and_another_waits_its_timeout`, `fault_matrix::a_daemon_killed_between_an_idle_kernels_save_and_its_end_leaves_the_save_to_restore` |
//! | 19 | A task continued by itself only after an outage under an hour, else held and said why, `session resume` continuing it | `fault_matrix::a_host_killed_mid_turn_is_continued_by_a_daemon_started_half_an_hour_later`, `fault_matrix::a_host_killed_mid_turn_is_held_by_a_daemon_started_two_hours_later_until_resumed`, `fault_matrix::a_daemon_stopped_and_started_within_the_hour_continues_the_task`, `fault_matrix::a_task_interrupted_three_times_in_a_row_is_not_continued_by_itself`, `held_tasks::the_shell_says_why_a_task_waits_and_resume_continues_it`, `startup_recovery::a_task_whose_host_was_down_an_hour_waits_measured_from_the_dead_hosts_last_sign_of_life`, `fault_matrix::a_host_failing_before_its_recovery_leaves_the_dead_hosts_last_sign_of_life_to_the_next`, `fault_matrix::a_daemon_killed_past_its_recovery_start_leaves_the_dead_hosts_last_sign_of_life_to_the_next`, `fault_matrix::a_command_killed_past_its_recovery_start_leaves_the_dead_hosts_last_sign_of_life_to_the_next` (a host failing between the lock and its recovery) |
//! | 20 | Provider failures named, classed and routed; a chain naming every attempt; overflow classed; the prompt's prefix shared and cached | `provider_failures::each_provider_failure_names_its_deployment_host_class_and_next_step`, `provider_failures::a_chain_failing_on_its_primarys_credential_and_its_fallbacks_rate_names_both`, `provider_failures::a_missing_model_falls_back_and_its_deployment_is_tried_again_after_its_hold`, `provider_failures::a_refused_payment_falls_back_and_its_deployment_is_tried_again_after_its_hold` (a `402` holding its deployment out), `transport_failures::an_untrusted_certificate_is_told_as_not_accepted` (the bad certificate below the sessions), `suite::every_error_fixture_is_classed_as_the_table_says_on_its_wires`, `prompt_prefix::the_rendered_prefix_is_stable_through_the_last_stable_fragment`, `anthropic_adapter::a_request_marks_the_system_and_the_stable_fragments_for_the_cache` |
//! | 21 | The store safe across upgrades: a copy before migrating, a failed migration at a boundary, a backup while a turn runs restoring clean, a restore onto data asking and keeping | `migration_copies::a_store_at_0044_opened_by_this_build_leaves_a_copy_at_0044_that_the_0044_schema_opens`, `fault_matrix::a_host_killed_after_its_stores_copy_copies_it_again_and_migrates`, `fault_matrix::a_host_killed_between_two_migrations_leaves_the_store_at_a_boundary_and_its_copy_whole`, `fault_matrix::a_backup_killed_after_its_stores_are_copied_is_refused_as_incomplete`, `backup_commands::a_backup_taken_while_a_turn_runs_restores_to_a_store_doctor_finds_clean`, `backup_commands::a_backup_holds_credentials_only_when_asked_and_says_so`, `backup_commands::a_restore_onto_a_store_with_data_asks_and_keeps_what_it_replaced`, `backup_commands::a_backup_without_its_manifest_or_from_a_newer_schema_is_refused` |
//! | 22 | `just install` installs `oath`; the dry run lists exactly what uninstall removes, every file and entry of a first run; a tag builds a release and its checksum | `uninstall::after_a_whole_first_run_uninstall_lists_and_removes_everything_it_made`, `uninstall::the_list_names_every_directory_and_only_oaths_keyring_entries`, `uninstall::removal_follows_no_link_and_takes_a_read_only_tree`; the recipe and the workflow, `just_install_installs_oath_alone_and_a_tag_builds_a_release_with_its_checksum`; `just install` run and the first tag pushed are the maintainer's, and the record says when |
//! | 23 | Documentation ships: the guide's subjects, the examples read without a warning, no help text citing the design | `examples::every_example_file_is_read_by_the_hosts_own_reader_without_a_notice`, `help_text::no_help_text_cites_the_design`, `help_text::a_citation_is_told_from_plain_words`, `tests_input::the_dispatcher_the_key_table_and_the_guide_hold_one_list`, `headless::the_exit_codes_are_one_closed_table`, `acp::the_guides_neovim_blocks_are_the_launch_the_smoke_test_runs`; the guide's coverage, `the_guide_covers_each_subject_every_machine_finding_and_every_provider_class` |
//! | 24 | Headless use: exit codes, a limit its own; `--json` ending in a result; `--no-wait`; a prompt on standard input | `headless::each_ending_has_its_exit_code_and_a_rate_limit_its_own`, `headless::a_command_that_stops_before_its_turn_takes_its_code_from_why`, `headless::a_prompt_on_standard_input_is_bounded_text_and_never_empty`, `headless::a_prompt_through_a_daemon_waits_for_its_end_and_exits_by_the_table`, `headless::no_wait_ends_promptly_with_six_and_the_turn_goes_on_once_answered`, `headless::in_process_a_wait_is_six_under_no_wait_and_detach_is_usage`; an answer exiting by the table, `headless::an_answer_follows_the_turn_it_lets_go_on_and_exits_by_the_table`; each turn's command's help naming the table, and resume's the hour and the count it holds a task by, `help_text::a_turns_commands_help_names_its_exit_codes_and_resume_the_hold`; a refused configuration `3` through a daemon as in process, `headless::a_refused_configuration_is_three_through_a_daemon_as_in_process` |
//! | 25 | The editor path: Neovim's launch as the guide gives it, Fresh's orchestrator running the client, a failed turn's reason, a prompt cancel, a gone folder read only, the adapter's daemon with the fixed environment and its log | `acp::neovim_launches_oath_acp_as_its_plugins_do`, `acp::the_guides_neovim_blocks_are_the_launch_the_smoke_test_runs`, `fresh_orchestrator::fresh_runs_the_client_as_its_agent_and_the_same_command_resumes_it`, `fresh_orchestrator::the_guides_fresh_command_is_the_one_the_smoke_test_runs`, `fresh_orchestrator::every_client_key_fresh_keeps_is_a_reported_clash_with_another_way`, `acp::a_failed_turns_error_names_its_reason`, `acp::a_cancel_during_a_running_tool_call_is_answered_promptly_with_its_outcome`, `acp::a_session_whose_folder_is_gone_loads_read_only`, `daemon_log::a_daemon_oath_acp_starts_writes_its_later_warnings_to_its_log`; the adapter's daemon's environment, `a_daemon_the_editor_starts_has_the_fixed_environment_and_its_log` |
//! | 26 | `oath-bench` measures a loop iteration at 1,000, 10,000 and 100,000 events and the writer's longest hold, its baselines recorded | the benchmarks of `tests/benchmarks` (`oath-bench run --full --only loop-iteration`, `writer-hold`, `prompt-cache`), `smoke::each_long_session_benchmark_measures_what_it_names_at_its_sizes`, `smoke::a_long_session_is_seeded_to_exactly_its_count_or_refused`, `smoke::a_calls_shared_bytes_are_its_prefix_in_the_caches_order`, `smoke::every_benchmark_runs_at_its_smoke_size_and_its_result_is_kept`, `smoke::a_baseline_is_the_latest_result_from_the_same_environment`; the baselines in `84` |
//! | 27 | The record names each criterion's tests, and every guard's removal is caught | this table, which the conformance script holds (every criterion a row, every cited test a function of its file); the guard-removal record |
//!
//! Every directory a test uses is its own and is removed whole; the
//! person's configuration, data, state and runtime directories are set for
//! each process, never the machine's, and no test reaches a keyring: a
//! first run's processes have no session bus.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::scratch::{Scratch, Started};
use crate::stub_providers::{Stub, Wire};

/// A key no real provider issued.
const KEY: &str = "sk-acceptance-23-0123456789-abcdefghij";

/// How long a step may take before the test fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// A person's directories, empty at the start: their home, configuration,
/// data, state and runtime directories, and the folder they work in.
struct Person {
    dir: Scratch,
}

impl Person {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["home", "config", "share", "state", "run", "work"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn data(&self) -> PathBuf {
        self.path("data")
    }

    fn models(&self) -> PathBuf {
        self.path("config/oath/models.toml")
    }

    /// `oath` as a first run's: in process, with no session bus, so no
    /// keyring is ever reached and a key lands in its protected file.
    fn first_run(&self) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.data())
            .current_dir(self.path("work"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("share"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("OPENAI_API_KEY")
            .env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE)
            .stdin(Stdio::null());
        command
    }

    /// `program`, routed as a person's command is, with the person's
    /// directories and nothing else of the test's environment but `PATH`
    /// and the session bus, which a host's sandboxes reach their cgroup
    /// through; `data` whether it names its data directory.
    fn routed_from(&self, program: &Path, data: bool) -> Command {
        let mut command = Command::new(program);
        command.env_clear();
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            command.env("DBUS_SESSION_BUS_ADDRESS", bus);
        }
        command
            .env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("share"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .current_dir(self.path("work"))
            .stdin(Stdio::null());
        if data {
            command.arg("--data-dir").arg(self.data());
        }
        command
    }

    fn routed(&self) -> Command {
        self.routed_from(Path::new(env!("CARGO_BIN_EXE_oath")), true)
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.routed().args(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(output.status.success(), "{arguments:?}: {}", said(&output));
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The default socket, under the person's runtime directory.
    fn socket(&self) -> PathBuf {
        oath_store::paths::socket_path(&self.path("run/oath"))
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("state/oath/log/daemon.log")).unwrap_or_default()
    }

    /// A scripted model's turns, each a plain answer.
    fn script(&self, answers: &[&str]) -> String {
        let turns: Vec<Value> = answers
            .iter()
            .map(|text| {
                json!({ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
            })
            .collect();
        let path = self.path("m.json");
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// The person's `models.toml` declaring one scripted deployment over
    /// `script`.
    fn declare(&self, script: &str) {
        std::fs::create_dir_all(self.path("config/oath")).unwrap();
        std::fs::write(
            self.models(),
            format!(
                "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 8192\n\
                 [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
                 script = \"{script}\"\n"
            ),
        )
        .unwrap();
    }

    /// Wait until a daemon serves and its first mining pass, which reads
    /// the evaluation store `oath status` reads too, is over.
    fn serving(&self) {
        until("the daemon serves", || {
            std::os::unix::net::UnixStream::connect(self.socket()).is_ok()
        });
        until("its first mining pass is over", || {
            let logged = self.log();
            logged.contains("mined the sessions") || logged.contains("could not mine")
        });
    }
}

/// A daemon this test did not start as its child, ended with `SIGTERM`
/// when dropped if the lock's record still names it running.
struct Detached(PathBuf);

impl Drop for Detached {
    fn drop(&mut self) {
        let Some(record) = oath_daemon::HostRecord::read(&self.0) else {
            return;
        };
        if !record.is_running() {
            return;
        }
        if let Some(pid) = i32::try_from(record.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while record.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `command` run with `input` on its standard input.
fn fed(command: &mut Command, input: &str) -> Output {
    let mut child = Started::new(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run oath"),
    );
    child
        .child()
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output()
}

/// `oath`, bare, in the person's folder at a pipe, routed as a person's
/// is: a client of the daemon it starts, in the line shell, which starts
/// the folder's session at its first prompt; `prompt` typed, and what it
/// drew once `until` was drawn and `:quit` typed. The daemon is stopped
/// after.
fn bare_oath_answers(person: &Person, prompt: &str, until: &str) -> String {
    let _stopped = Detached(person.data());
    let mut child = Started::new(
        person
            .first_run()
            .env_remove(oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run oath"),
    );
    let mut stdin = child.child().stdin.take().unwrap();
    writeln!(stdin, "{prompt}").unwrap();
    let mut stdout = child.child().stdout.take().unwrap();
    let (found_tx, found_rx) = std::sync::mpsc::channel();
    let needle = until.to_owned();
    let reader = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut byte = [0_u8; 1];
        let mut told = false;
        while stdout.read(&mut byte).unwrap_or(0) == 1 {
            seen.push(byte[0]);
            if !told && String::from_utf8_lossy(&seen).contains(&needle) {
                told = true;
                let _ = found_tx.send(());
            }
        }
        String::from_utf8_lossy(&seen).into_owned()
    });
    let found = found_rx.recv_timeout(PATIENCE);
    let _ = stdin.write_all(b":quit\n");
    drop(stdin);
    let output = child.wait_with_output();
    let drawn = reader.join().expect("the reader finished");
    assert!(
        found.is_ok() && output.status.success(),
        "the shell never drew {until:?}:\n{drawn}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stopped = person
        .first_run()
        .args(["daemon", "stop"])
        .output()
        .unwrap();
    assert!(stopped.status.success(), "{}", said(&stopped));
    drawn
}

/// A question setup asks, as it prints it, and the kinds that ask it.
const QUESTIONS: &[&str] = &[
    "Which provider?",
    "Provider (1 to 5): ",
    "Deployment name [",
    "Anthropic API key (not shown): ",
    "Google Gemini API key (not shown): ",
    "OpenAI API key (not shown): ",
    "Endpoint (for example http://127.0.0.1:11434): ",
    "Does it need a key? [y/N]: ",
    "Which model?",
    "Model (a number, or its name): ",
    "The model's context_limit, in tokens: ",
    "The model's output_limit, in tokens [8192]: ",
    "How does oath get access to Claude?",
    "Endpoint, or a gateway's in its place [",
    "Settings (a number, or Enter to go on): ",
    "Write these changes? [y/N]: ",
];

/// Every question `printed` asks, in the order it asked them.
fn asked(printed: &str) -> Vec<&'static str> {
    let mut found: Vec<(usize, &'static str)> = QUESTIONS
        .iter()
        .flat_map(|q| printed.match_indices(q).map(move |(at, _)| (at, *q)))
        .collect();
    found.sort_unstable();
    found.into_iter().map(|(_, q)| q).collect()
}

/// What every kind asks, in order, with the kind's own steps where they
/// stand: the kind, its name, its credential or endpoint, the model, any
/// limit no listing or catalog gave, every other setting, and the write.
fn the_flow(credential: &[&'static str], limits: &[&'static str]) -> Vec<&'static str> {
    let mut flow = vec![
        "Which provider?",
        "Provider (1 to 5): ",
        "Deployment name [",
    ];
    flow.extend_from_slice(credential);
    flow.extend(["Which model?", "Model (a number, or its name): "]);
    flow.extend_from_slice(limits);
    flow.extend([
        "Settings (a number, or Enter to go on): ",
        "Write these changes? [y/N]: ",
    ]);
    flow
}

// From empty directories, the three kinds this binary can reach without a
// sign-in, each by answers, ask the one flow's questions in its one order,
// differing only in the kind's own step (a key, or an endpoint and whether it
// needs one) and in a limit no listing reported; each ends in a verified
// answer; and bare `oath` in the folder then starts the folder's session at its
// first prompt, answered. The ChatGPT plan's order is `plan_accounts`', beside
// its test issuer.
#[test]
fn every_kind_asks_the_same_questions_in_the_same_order_and_oath_answers_in_the_folder() {
    struct Kind {
        number: &'static str,
        wire: Wire,
        listed: Value,
        key: Option<&'static str>,
        model: &'static str,
        credential: &'static [&'static str],
        limits: &'static [&'static str],
    }
    let kinds = [
        Kind {
            number: "1",
            wire: Wire::Messages,
            listed: json!([{ "id": "claude-opus-5-5", "display_name": "Claude Opus 5.5" }]),
            key: Some(KEY),
            model: "claude-opus-5-5",
            credential: &["Anthropic API key (not shown): "],
            limits: &[],
        },
        Kind {
            number: "3",
            wire: Wire::Interactions,
            listed: json!([{ "name": "models/gemini-4-neon", "displayName": "Gemini Neon",
                             "supportedGenerationMethods": ["generateContent"],
                             "inputTokenLimit": 1_048_576, "outputTokenLimit": 1_048_576 }]),
            key: Some(KEY),
            model: "gemini-4-neon",
            credential: &["Google Gemini API key (not shown): "],
            limits: &[],
        },
        Kind {
            number: "4",
            wire: Wire::Responses,
            listed: json!([{ "id": "gpt-6.1-terra" }]),
            key: Some(KEY),
            model: "gpt-6.1-terra",
            credential: &["OpenAI API key (not shown): "],
            limits: &[],
        },
        Kind {
            number: "5",
            wire: Wire::ChatCompletions,
            listed: json!([{ "id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768 }]),
            key: None,
            model: "Qwen/Qwen3-8B",
            credential: &[
                "Endpoint (for example http://127.0.0.1:11434): ",
                "Does it need a key? [y/N]: ",
            ],
            limits: &["The model's output_limit, in tokens [8192]: "],
        },
    ];
    for kind in kinds {
        let person = Person::new();
        let stub = Stub::start(kind.wire, kind.listed, kind.key, None);
        // The kind, the default name, its own step, the model by name, a
        // limit where one is asked, the other settings passed over, and a yes: exactly the lines asked for,
        // so a question more would find no answer and fail the run.
        let mut lines = vec![kind.number.to_owned(), String::new()];
        let mut command = person.first_run();
        command.arg("setup");
        if let Some(key) = kind.key {
            command.args(["--endpoint", &stub.endpoint(kind.wire)]);
            lines.push(key.to_owned());
        } else {
            lines.extend([stub.base.clone(), "n".to_owned()]);
        }
        lines.push(kind.model.to_owned());
        lines.extend(kind.limits.iter().map(|_| "4096".to_owned()));
        lines.extend([String::new(), "y".to_owned()]);
        let output = fed(&mut command, &format!("{}\n", lines.join("\n")));
        let printed = said(&output);
        assert!(output.status.success(), "{}: {printed}", kind.number);
        assert_eq!(
            asked(&printed),
            the_flow(kind.credential, kind.limits),
            "kind {}: {printed}",
            kind.number
        );
        assert!(printed.contains(" answered: \"READY\""), "{printed}");
        assert!(!printed.contains(KEY), "the key is never shown");
        assert!(person.models().is_file());

        // `oath` in the folder: no session until its first prompt, which
        // makes one there and is answered by the deployment set up.
        let drawn = bare_oath_answers(&person, "say hello", "READY");
        let work = std::fs::canonicalize(person.path("work")).unwrap();
        assert!(
            drawn.contains(&format!("started in {}", work.display())),
            "{drawn}"
        );
        assert!(
            stub.seen()
                .iter()
                .filter(|seen| seen.line.starts_with("POST "))
                .any(|seen| seen.body.contains("say hello")),
            "the prompt reached the deployment set up"
        );
    }
}

// "the same with every answer given as flags" for the two kinds the first-run
// tests drive only by answers: an OpenAI key on standard input and a compatible
// server with no key, each asking nothing and ending in a verified answer.
#[test]
fn an_openai_key_and_a_compatible_server_by_flags_ask_nothing() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::Responses,
        json!([{ "id": "gpt-6.1-terra" }]),
        Some(KEY),
        None,
    );
    let endpoint = stub.endpoint(Wire::Responses);
    let output = fed(
        person.first_run().args([
            "setup",
            "--provider",
            "openai",
            "--endpoint",
            &endpoint,
            "--model",
            "gpt-6.1-terra",
            "--key-stdin",
            "--yes",
        ]),
        &format!("{KEY}\n"),
    );
    let printed = said(&output);
    assert!(output.status.success(), "{printed}");
    assert!(asked(&printed).is_empty(), "nothing asked: {printed}");
    assert!(printed.contains("openai answered: \"READY\""), "{printed}");
    assert_eq!(
        std::fs::read_to_string(person.path("state/oath/keys/openai.key")).unwrap(),
        KEY
    );

    let person = Person::new();
    let stub = Stub::start(
        Wire::ChatCompletions,
        json!([{ "id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768 }]),
        None,
        None,
    );
    let output = person
        .first_run()
        .args([
            "setup",
            "--provider",
            "compatible",
            "--deployment",
            "local",
            "--endpoint",
            &stub.base,
            "--no-key",
            "--model",
            "Qwen/Qwen3-8B",
            "--output-limit",
            "4096",
            "--yes",
        ])
        .output()
        .unwrap();
    let printed = said(&output);
    assert!(output.status.success(), "{printed}");
    assert!(asked(&printed).is_empty(), "nothing asked: {printed}");
    assert!(printed.contains("local answered: \"READY\""), "{printed}");
    let models = std::fs::read_to_string(person.models()).unwrap();
    assert!(models.contains("context_limit = 32768"), "{models}");
    assert!(models.contains("output_limit = 4096"), "{models}");
}

/// What an editor's adapter answers: `oath acp` started for the person,
/// asked `initialize` and then to open a session in their folder; the
/// answer to that, and whatever the adapter wrote to its standard error.
fn editor_opens_a_session(person: &Person, mut command: Command) -> (Value, String) {
    let mut adapter = Started::new(
        command
            .arg("acp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut input = adapter.child().stdin.take().unwrap();
    let mut output = BufReader::new(adapter.child().stdout.take().unwrap());
    let mut ask = |id: i64, method: &str, params: Value| -> Value {
        writeln!(
            input,
            "{}",
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        )
        .unwrap();
        loop {
            let mut line = String::new();
            assert!(
                output.read_line(&mut line).unwrap() > 0,
                "the adapter ended"
            );
            let message: Value = serde_json::from_str(&line).expect("only ACP on stdout");
            if message["id"] == id && message.get("method").is_none() {
                return message;
            }
        }
    };
    ask(1, "initialize", json!({ "protocolVersion": 1 }));
    let opened = ask(
        2,
        "session/new",
        json!({ "cwd": person.path("work"), "mcpServers": [] }),
    );
    drop(input);
    let mut child = adapter.into_child();
    let deadline = Instant::now() + PATIENCE;
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the adapter did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    (opened, stderr)
}

// A `models.toml` the host refuses, a value of the wrong type, refuses a
// daemon's start, and the shell and the editor are each told the same placed
// words `oath config validate` prints: the file's absolute path, its line and
// column, and the key, quoting no value. `oath` in the folder reads the file
// before it starts a daemon and refuses in those words; `oath acp` starts the
// editor's daemon, which refuses its start, and the adapter answers the editor
// with what the daemon said. Nothing serves afterwards and nothing was
// recorded.
#[test]
fn a_refused_start_is_told_to_the_shell_and_the_editor_in_the_same_words() {
    const CANARY: &str = "CANARY-23-VALUE";
    let person = Person::new();
    let script = person.script(&["never asked"]);
    person.declare(&script);
    let models = std::fs::read_to_string(person.models()).unwrap();
    std::fs::write(
        person.models(),
        models.replace(
            "context_limit = 128000",
            &format!("context_limit = \"{CANARY}\""),
        ),
    )
    .unwrap();
    let _stopped = Detached(person.data());

    let validated = person.oath(&["config", "validate"]);
    assert!(!validated.status.success());
    let place = format!("{}:5:", person.models().display());
    let placed = said(&validated)
        .lines()
        .find_map(|line| line.find(&place).map(|at| line[at..].to_owned()))
        .unwrap_or_else(|| panic!("validate places it: {}", said(&validated)));
    assert!(placed.contains("context_limit"), "{placed}");
    assert!(!placed.contains(CANARY), "{placed}");

    let shell = person.oath(&[]);
    assert!(!shell.status.success(), "{}", said(&shell));
    let told = String::from_utf8_lossy(&shell.stderr).into_owned();
    assert!(told.contains(&placed), "the shell: {told}");
    assert!(!told.contains(CANARY), "{told}");

    let (opened, stderr) = editor_opens_a_session(&person, person.routed());
    let message = opened["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("refused: {opened}"));
    assert!(message.contains(&placed), "the editor: {message}");
    assert!(!message.contains(CANARY) && !stderr.contains(CANARY));

    assert!(
        std::os::unix::net::UnixStream::connect(person.socket()).is_err(),
        "nothing serves"
    );
    let listed = person.succeed(&["--in-process", "session", "list", "--all"]);
    assert_eq!(listed.trim(), "no sessions", "nothing was recorded");
}

// With the user service installed, a command naming no data directory or socket
// of its own that needs a daemon and finds none asks the user manager to start
// the service rather than starting the binary itself, and says why when that
// start fails, naming the service and where its words are. The user manager
// here is a `systemctl` of the test's own on the command's `PATH`.
#[test]
fn with_the_user_service_installed_a_command_starts_its_daemon_through_the_user_manager() {
    use std::os::unix::fs::PermissionsExt as _;
    let person = Person::new();
    let script = person.script(&["never asked"]);
    person.declare(&script);
    let installed = person.succeed(&["daemon", "install-service"]);
    let unit = oath_daemon::service::unit_path(&person.path("config"));
    assert!(
        installed.contains(&unit.display().to_string()),
        "{installed}"
    );
    let bin = person.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let asked = person.path("systemctl-asked");
    let systemctl = bin.join("systemctl");
    std::fs::write(
        &systemctl,
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\necho 'no user manager here' >&2\nexit 3\n",
            asked.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let data = person.path("share/oath");
    let _stopped = Detached(data.clone());

    let output = person
        .routed_from(Path::new(env!("CARGO_BIN_EXE_oath")), false)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .args(["session", "new", "--objective", "x"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{}", said(&output));
    assert_eq!(
        std::fs::read_to_string(&asked).unwrap(),
        format!("--user start {}\n", oath_daemon::service::UNIT),
        "the user manager was asked to start the service"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "the user service {} did not start",
            oath_daemon::service::UNIT
        )) && stderr.contains("no user manager here")
            && stderr.contains(&format!(
                "journalctl --user -u {}",
                oath_daemon::service::UNIT
            )),
        "{stderr}"
    );
    assert!(
        oath_daemon::HostRecord::read(&data).is_none(),
        "no daemon was started from the binary"
    );
}

// The executable a serving daemon started from, moved aside and another file put at its path, is told to a
// client attached over the socket, once, as a change notice naming the replacement and what applies it;
// `oath status` says it too. That its sandboxes keep binding the build it started from is
// `daemon_log::the_executable_replaced_under_a_serving_daemon_is_said_and_its_own_build_runs_from_a_copy`'s.
#[test]
fn an_executable_replaced_under_a_serving_daemon_is_told_to_an_attached_client() {
    use std::os::unix::fs::PermissionsExt as _;
    let person = Person::new();
    let installed = PathBuf::from(env!("CARGO_BIN_EXE_oath"));
    // A second name for the installed binary on its own filesystem, so the
    // build stays on disk under its first name whatever becomes of this.
    let beside = crate::scratch::tempdir_in(installed.parent().unwrap()).unwrap();
    let started_from = beside.path().join("oath");
    std::fs::hard_link(&installed, &started_from).unwrap();
    let script = person.script(&["hi"]);
    person.declare(&script);
    let work = person.path("work").display().to_string();
    let _daemon = Started::new(
        person
            .routed_from(&started_from, true)
            .args([
                "daemon",
                "run",
                "--workspace",
                &work,
                "--model-script",
                &script,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    person.serving();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let endpoint = oath_protocol::transport::Endpoint::UnixSocket(person.socket());
    let (client, mut events) = runtime
        .block_on(oath_protocol::client::Client::connect(
            &endpoint,
            "an attached client",
            Vec::new(),
        ))
        .unwrap();
    let mut told = |within: Duration| -> Vec<oath_protocol::dto::ConfigurationChanged> {
        runtime.block_on(async {
            let mut notices = Vec::new();
            let deadline = tokio::time::Instant::now() + within;
            while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, events.next()).await {
                if frame.event == oath_protocol::event_name::PublicEvent::DaemonConfigurationChanged
                {
                    notices.push(serde_json::from_value(frame.data).unwrap());
                }
            }
            notices
        })
    };
    assert!(!person.succeed(&["status"]).contains("replaced  "));
    assert!(told(Duration::from_secs(1)).is_empty(), "nothing yet");

    std::fs::rename(&started_from, beside.path().join("oath.aside")).unwrap();
    std::fs::write(&started_from, "#!/bin/sh\necho OTHER-BUILD\nexit 97\n").unwrap();
    std::fs::set_permissions(&started_from, std::fs::Permissions::from_mode(0o755)).unwrap();
    let status = person.succeed(&["status"]);
    assert!(
        status.contains("replaced  the oath on disk is not the one running; restart to use it"),
        "{status}"
    );
    person.succeed(&["status"]);
    let notices = told(Duration::from_secs(3));
    assert_eq!(
        notices.len(),
        1,
        "told once though asked twice: {notices:?}"
    );
    assert!(notices[0].executable_replaced, "{notices:?}");
    assert!(notices[0].files.is_empty(), "no file changed: {notices:?}");
    assert_eq!(notices[0].restart, oath_daemon::RESTART_TO_APPLY);
    runtime.block_on(client.close());
}

// Inside `tmux` and over SSH, a terminal named `tmux-256color` with no true
// colour declared and the SSH connection's variables set, at the least size the
// whole client folds to, the client takes the screen with only what they
// forward: bracketed paste, button presses of the mouse and no motion
// reporting, colour as one of the sixteen and never a true colour; its prompt
// is answered, and leaving gives the terminal back with the transcript in its
// scrollback.
#[test]
fn inside_tmux_and_over_ssh_the_client_takes_only_what_they_forward() {
    use crate::client::{ALTERNATE, Lab, Terminal, count, printing_on_exit};
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut command = lab.command(&[], true);
    command
        .env("TERM", "tmux-256color")
        .env("TMUX", "/tmp/tmux-1000/default,1234,0")
        .env("SSH_CONNECTION", "192.0.2.7 50022 192.0.2.1 22")
        .env("SSH_CLIENT", "192.0.2.7 50022 22")
        .env("SSH_TTY", "/dev/pts/7");
    let mut terminal = Terminal::open(command, 60, 16);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"fixed", 1);
    let seen = terminal.seen();
    assert!(count(&seen, b"\x1b[?2004h") > 0, "bracketed paste");
    assert!(count(&seen, b"\x1b[?1000h") > 0, "the mouse's presses");
    for never in [
        &b"\x1b[?1003h"[..],
        b"\x1b[?1002h",
        b"\x1b[38;2;",
        b"\x1b[48;2;",
    ] {
        assert_eq!(
            count(&seen, never),
            0,
            "{:?}: {}",
            String::from_utf8_lossy(never),
            terminal.text()
        );
    }
    assert!(count(&seen, b"\x1b[38;5;") > 0, "a colour of the sixteen");
    assert!(
        !terminal.text().contains("too small"),
        "the least full size is drawn whole"
    );
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    assert!(printed.contains("\nthe build is fixed"), "{printed:?}");
}

// `just install` installs `oath` alone, with `cargo install` from the clone
// into `~/.local`, and then says what the machine still lacks; a pushed tag
// `v*` builds the release binary `--release --locked` after CI's whole gate,
// runs it, and publishes its archive beside its SHA-256. The live halves, the
// install run and the first tag, are done by hand.
#[test]
fn just_install_installs_oath_alone_and_a_tag_builds_a_release_with_its_checksum() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let justfile = std::fs::read_to_string(root.join("justfile")).unwrap();
    let recipe: Vec<&str> = justfile
        .split("\ninstall:\n")
        .nth(1)
        .expect("an install recipe")
        .lines()
        .take_while(|line| line.starts_with("    "))
        .map(str::trim)
        .collect();
    assert_eq!(
        recipe,
        [
            "cargo install --path apps/cli --locked --root \"$HOME/.local\"",
            "-\"$HOME/.local/bin/oath\" doctor --environment",
        ],
        "{justfile}"
    );
    let manifest = std::fs::read_to_string(root.join("apps/cli/Cargo.toml")).unwrap();
    let bins = manifest.matches("[[bin]]").count();
    assert!(
        bins == 0 || (bins == 1 && manifest.contains("name = \"oath\"")),
        "`oath` is the one program installed: {manifest}"
    );

    let release = std::fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    for line in [
        "    tags: [\"v*\"]",
        "    uses: ./.github/workflows/ci.yml",
        "        run: cargo build --release --locked -p oath-cli --target \"$TARGET\"",
        "          (cd dist && sha256sum \"${name}.tar.gz\" > SHA256SUMS)",
        "            dist/SHA256SUMS \\",
    ] {
        assert!(release.lines().any(|l| l == line), "{line:?}: {release}");
    }
    let gate = release.find("uses: ./.github/workflows/ci.yml").unwrap();
    let build = release.find("cargo build --release").unwrap();
    assert!(gate < build, "the gate before the build");
    assert!(
        release.contains("if [ \"$TAG\" != \"v${version}\" ]"),
        "the tag is the workspace's version"
    );
}

// The tracked guide has a page for each subject the criterion names, each
// linked from its index, which the project's README points at; its
// configuration page names every file the host reads; its troubleshooting page
// opens with where every file lives and gives a fix for every finding doctor
// makes about the machine and a next step for every class of provider failure;
// and no page holds an em-dash.
#[test]
fn the_guide_covers_each_subject_every_machine_finding_and_every_provider_class() {
    use oath_store::doctor::FindingKind;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let guide = root.join("guide");
    let index = std::fs::read_to_string(guide.join("README.md")).unwrap();
    for page in [
        "install.md",
        "first-run.md",
        "anthropic-without-a-key.md",
        "clouds.md",
        "configuration.md",
        "shell.md",
        "editor.md",
        "files.md",
        "agent-programs.md",
        "local-models.md",
        "sandbox.md",
        "data.md",
        "headless.md",
        "troubleshooting.md",
        "questions.md",
    ] {
        assert!(guide.join(page).is_file(), "guide/{page}");
        assert!(
            index.contains(&format!("]({page})")),
            "the index links {page}"
        );
    }
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(readme.contains("guide/"), "README.md points at the guide");

    let configuration = std::fs::read_to_string(guide.join("configuration.md")).unwrap();
    for file in [
        "config.toml",
        "models.toml",
        "credentials.toml",
        "harness.toml",
        "eval.toml",
        "plugins.toml",
        "policies/",
        "profiles/",
        "integrations/",
    ] {
        assert!(
            configuration.contains(file),
            "configuration.md names {file}"
        );
    }

    let troubleshooting = std::fs::read_to_string(guide.join("troubleshooting.md")).unwrap();
    assert!(
        troubleshooting.contains("## Where every file lives")
            && troubleshooting.find("## Where every file lives")
                < troubleshooting.find("## What doctor finds"),
        "it opens with where every file lives"
    );
    let row = |name: &str| {
        troubleshooting
            .lines()
            .find(|line| line.starts_with(&format!("| `{name}` |")))
            .map(|line| {
                line.split('|')
                    .filter(|cell| !cell.trim().is_empty())
                    .count()
            })
    };
    for finding in [
        FindingKind::SandboxUnavailable,
        FindingKind::UserNamespacesRefused,
        FindingKind::CgroupUnavailable,
        FindingKind::CoverNotLaidAgain,
        FindingKind::PrlimitMissing,
        FindingKind::UvMissing,
        FindingKind::FileProgramMissing,
        FindingKind::KeyringUnreachable,
        FindingKind::CredentialSourceMissing,
        FindingKind::SocketPathTooLong,
        FindingKind::DeploymentUnreachable,
        FindingKind::ProgramAgentUnready,
        FindingKind::ExecutableReplaced,
        FindingKind::ConfigurationChanged,
        FindingKind::BuildCacheSize,
        FindingKind::ToolchainFolderUnbound,
    ] {
        assert_eq!(
            row(finding.label()),
            Some(3),
            "{} and its fix",
            finding.label()
        );
    }
    for class in oath_core::inference::RetryReason::all() {
        let name = serde_json::to_value(class).unwrap();
        let name = name.as_str().unwrap();
        assert_eq!(row(name), Some(2), "{name} and its next step");
    }

    for entry in std::fs::read_dir(&guide).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains('\u{2014}'), "{}", path.display());
    }
}

// A daemon `oath acp` starts for an editor has the daemon's fixed environment,
// whatever the editor's own held, and writes its log in the person's state
// directory, as one a command starts does.
#[test]
fn a_daemon_the_editor_starts_has_the_fixed_environment_and_its_log() {
    let person = Person::new();
    let script = person.script(&["from the editor's daemon"]);
    person.declare(&script);
    let _stopped = Detached(person.data());
    let mut command = person.routed();
    command
        .env("NVIM", "/run/user/1000/nvim.1234.0")
        .env("VIMRUNTIME", "/usr/share/nvim/runtime")
        .env("EDITOR_NOISE", "not named")
        .env("LC_TIME", "C")
        .env("PATH", "/home/someone/bin:/usr/bin:/bin");
    let (opened, _) = editor_opens_a_session(&person, command);
    assert!(opened["result"]["sessionId"].is_string(), "{opened}");

    let record = oath_daemon::HostRecord::read(&person.data()).expect("the daemon's record");
    assert_eq!(record.role, oath_daemon::HostRole::Daemon);
    assert!(record.is_running(), "it outlives the editor");
    let names: BTreeSet<String> = record.environment.into_iter().collect();
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").map(|_| "DBUS_SESSION_BUS_ADDRESS");
    let expected: BTreeSet<String> = [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_STATE_HOME",
        "LC_TIME",
        "PATH",
        oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE,
    ]
    .into_iter()
    .chain(bus)
    .map(str::to_owned)
    .collect();
    assert_eq!(names, expected, "exactly the fixed list");
    until("its log says it serves", || {
        person.log().contains("serving the client protocol")
    });
    person.succeed(&["daemon", "stop"]);
}
