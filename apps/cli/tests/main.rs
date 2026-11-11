//! oath-cli's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod acp;
mod agent_commands;
mod approval_commands;
mod authority_commands;
mod changeset_commands;
mod config_commands;
mod daemon_client;
mod detach_attach;
mod doctor;
mod editor_undo;
mod egress_forwarder;
mod eval_commands;
mod execution_waits;
mod extension_declarations;
mod harness_commands;
mod home_folder;
mod host_process;
mod inherited_descriptors;
mod instruction_commands;
mod kernel_restart_commands;
mod landlock_step;
mod mcp_prompts;
mod mcp_sign_in_commands;
mod memory_commands;
mod plugins_and_interop_acceptance;
mod extensions_acceptance;
mod follow_ups_acceptance;
mod hardening_acceptance;
mod undo_acceptance;
mod mining_commands;
mod plugin_daemon;
mod profile_commands;
mod proposal_commands;
mod python_packages;
mod remote_agents;
mod sandbox_completion_acceptance;
mod scratch;
mod sdk_acceptance;
mod session_delete_commands;
mod session_lifecycle_commands;
mod shell_undo;
mod tool_commands;
mod undo_commands;
mod vertical_slice;
