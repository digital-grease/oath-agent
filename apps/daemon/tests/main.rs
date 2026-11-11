//! oath-daemon's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod common;

mod agent_methods;
mod artifact_bytes;
mod artifact_scope;
mod authority_methods;
mod changeset_methods;
mod client_protocol;
mod daemon_stop;
mod editor_adapter;
mod editor_approvals;
mod editor_context;
mod editor_servers;
mod editor_sessions;
mod extension_methods;
mod grant_sweep;
mod held_back_tools;
mod host_lock;
mod interrupted_tasks;
mod kernel_restart;
mod mcp_sign_in_waits;
mod memory_methods;
mod extensions_acceptance;
mod mining;
mod notifier;
mod operation_resolve;
mod parity;
mod private_data_taint;
mod project_instructions;
mod remote_agents;
mod restore_snapshot;
mod route_pins;
mod sdk_acceptance;
mod session_delete;
mod session_fork;
mod session_lifecycle;
mod session_lifecycle_acceptance;
mod session_waits;
mod undo_methods;
