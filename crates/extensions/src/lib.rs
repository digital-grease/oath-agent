//! Skills, plugins, and interoperability gateways.
//!
//! # Ownership
//!
//! This crate owns what an extension *is*: finding and reading skills and MCP
//! integrations, the skill catalog and its search, enablement, install, and
//! the MCP client. What *runs* them is the runtime's, since it needs sessions
//! and the broker: the MCP gateway and its local servers are
//! `oath_runtime::gateway`, and the executable skill manager is
//! `oath_runtime::skills`. A plugin's manifest and records are this crate's,
//! and running it is `oath_runtime`'s.
//!
//! Declarative skills, executable skills, external integrations, and runtime
//! plugins are four *distinct trust classes*. And MCP, A2A, and ACP are
//! boundary adapters that MUST NOT define the internal architecture, so what
//! this crate reads is converted into the domain's own records
//! ([`oath_core::extension`]) at the edge, never carried inward as a
//! protocol's shapes.
//!
//! # Skills and MCP
//!
//! - [`frontmatter`]: a `SKILL.md`'s front matter, read as the small part of
//!   YAML the Agent Skills format uses, and nothing more;
//! - [`skill`]: a declarative skill, and an executable skill's manifest and
//!   hash-locked requirements, with their digests;
//! - [`declaration`]: a local server's or an executable skill's declared
//!   `network` and `env`, naming bindings for processes and never defining one;
//!   a wildcard on a public suffix, there or in a binding for processes'
//!   `destinations`, is refused naming the suffix
//!   ([`refusal::Refusal::PublicSuffix`]);
//! - [`integration`]: an MCP integration's configuration file;
//! - [`credentials`]: credential bindings declared in configuration, naming
//!   where material is read from and never holding it;
//! - [`discovery`]: the system's, the person's and a trusted project's
//!   directories, read through no-follow handles, with a project's paths
//!   kept within it and names shared across sources refused; each found
//!   integration's file and skill's `SKILL.md` naming the characters it holds
//!   that no person can see (`Found::invisible`); a trusted project's local
//!   server's digest covering its program, the scripts its arguments name and
//!   the files its `pin` names ([`discovery::project_program`],
//!   `Found::program`), checked again before every launch
//!   ([`discovery::check_project_program`]), a change disabling it and naming
//!   the file, a script an argument names through the sandbox's workspace
//!   covered too ([`discovery::workspace_arguments`]), and the launch's check
//!   keeping the program as it digested it, for the launch to run;
//! - [`mod@sync`]: what was found, recorded with its events;
//! - [`catalog`]: the catalog fragment, its search over integrations' tools
//!   and resources, skills and executable skills' exports, and their bounds;
//! - [`enablement`]: a person's enable and disable at a digest, and a
//!   project's `.oath/extensions.lock`;
//! - [`install`]: copying an executable skill's package into the data
//!   directory, where its environment is built from;
//! - [`mcp`]: the MCP client, over stdio and streamable HTTP, and an
//!   integration's catalog, its tools, resources and prompts listed and
//!   recorded, with the URIs a resource template names; a resource read and a
//!   prompt got as a tool is called, and a remote server's `401` and `403` read
//!   as the refusals they are, definite even to a call, its credential supplied
//!   at each request and renewed once ([`mcp::auth`]); each tool's definition
//!   digested over its canonical encoding ([`encoding::canonical`]), the first
//!   listing accepted as it stands, a tool changed or listed since held back
//!   and named, and a person's acceptance at the digest shown
//!   ([`mcp::catalog::accept`]);
//! - [`schema`]: a tool's input schema walked before it is stored for a model,
//!   each string bounded, examples and comments dropped, and one cutting cannot
//!   bound refused, for an MCP tool and an executable skill's export alike.
//!
//! # Plugins and interoperability
//!
//! - [`plugin`]: a runtime plugin's `plugin.toml`, its launch, the
//!   interfaces it declares and the visibility it asks for, found under
//!   `plugins/` in the system's and the person's directories and never a
//!   project's, installed as an executable skill is and enabled at its
//!   installed digest;
//! - [`plugin_rpc`]: the host's end of a plugin's JSON-RPC connection, its
//!   interfaces agreed at `initialize`, `export` and each request's deadline;
//! - [`destination`]: where a telemetry exporter's output is sent, read from
//!   the system's and the person's `plugins.toml`;
//! - [`a2a`]: a remote agent's card, read, checked and recorded, and the
//!   host's end of A2A 1.0 over JSON-RPC, outbound only; a remote agent is
//!   an integration whose protocol is A2A, configured by the system or the
//!   person and never a project, and enabled at its card's digest;
//! - [`acp`]: the host's end of the Agent Client Protocol as its client, how
//!   it holds a conversation with an agent program it runs as a worker: its
//!   questions as words, its permissions, and what it does as it does it;
//! - [`http`]: the HTTP an MCP server, a remote agent and an exporter's
//!   destination are reached over, which says whether a failed request may
//!   have reached its server;
//! - [`editor`]: the MCP servers an editor offers for one session, recorded
//!   with source `EDITOR`, each met by that session alone once a person
//!   enables it at its digest.
//!
//! Nothing here grants authority. A skill's text, a manifest's ceiling and a
//! server's annotations are what an extension says about itself; what it may do
//! is the broker's to decide.

#![forbid(unsafe_code)]

pub mod a2a;
pub mod acp;
pub mod catalog;
pub mod credentials;
pub mod declaration;
pub mod destination;
pub mod discovery;
pub mod editor;
pub mod enablement;
pub mod encoding;
pub mod frontmatter;
pub mod http;
pub mod install;
pub mod integration;
pub mod mcp;
pub mod plugin;
pub mod plugin_rpc;
pub mod refusal;
pub mod schema;
pub mod skill;
pub mod sync;

pub use discovery::{
    Discovery, ExtensionDirectories, Found, FoundKind, ProjectRoot, discover, discover_credentials,
    discover_own,
};
pub use refusal::Refusal;
pub use sync::{SyncReport, sync};
