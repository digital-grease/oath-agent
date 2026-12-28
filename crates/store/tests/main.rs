//! oath-store's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod common;

mod artifact_collection;
mod artifact_store;
mod commit_latency;
mod doctor;
mod eval_store;
mod event_ledger;
mod host_files;
mod instruction_writers;
mod migration_copies;
mod released_migrations;
mod repository_agent_operation;
mod repository_authority;
mod repository_child_agents;
mod repository_context;
mod repository_extensions;
mod repository_inference;
mod repository_kernel;
mod repository_kernel_environment;
mod repository_memory;
mod repository_orchestration;
mod repository_process_sandbox;
mod repository_program_agents;
mod repository_routing;
mod repository_session_lifecycle;
mod repository_session_task;
mod repository_taint_instruction;
mod repository_workspace;
mod restore_records;
mod restore_retention;
mod restore_store;
mod restore_writers;
mod schema_invariants;
mod session_deletion;
