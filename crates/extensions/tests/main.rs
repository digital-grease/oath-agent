//! oath-extensions's integration tests: each file a module of one test binary,
//! since linking every file as a binary of its own took longer than
//! running the tests in it. A file's tests are named `<file>::<test>`.

mod discovery_sync;
mod enablement;
mod mcp_catalog;
mod mcp_gateway;
mod mcp_resources;
mod plugins;
mod program_agents;
mod project_programs;
mod remote_agents;
mod skill_install;
mod tool_definitions;
