//! oath-execution's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod common;

mod approval_flow;
mod artifact_tools;
mod artifact_view;
mod attenuation;
mod browsers;
mod capability_sdk;
mod denial_constraints;
mod dispatch_mark;
#[cfg(target_os = "linux")]
mod egress_gateway;
#[cfg(target_os = "linux")]
mod egress_stand_ins;
mod handed_items;
mod host_git;
mod host_walks;
mod integration_authority;
mod kernel_displays;
mod kernel_environments;
mod long_running_processes;
mod operation_authorization;
mod policy_broker;
mod policy_settings;
mod private_data_taint;
mod process_grants;
mod program_agents;
mod program_task_authority;
#[cfg(target_os = "linux")]
mod protected_paths;
mod publish_rule;
mod python_runtime;
mod restore_engine;
mod restore_plan;
mod restore_scan;
mod sandbox_adversarial;
#[cfg(target_os = "linux")]
mod sandbox_cgroups;
#[cfg(target_os = "linux")]
mod sandbox_compatibility;
mod searching_the_web;
#[cfg(target_os = "linux")]
mod secret_paths;
mod stored_credentials;
#[cfg(target_os = "linux")]
mod syscall_filter;
#[cfg(target_os = "linux")]
mod toolchain_build;
mod view_scoped_authority;
mod workspace_isolation;
