//! Skills, plugins, and interoperability gateways.
//!
//! # Ownership
//!
//! This crate owns the skill catalog, the executable skill manager, plugin
//! interfaces and host, the MCP gateway, and the runtime-facing parts of the
//! A2A and ACP adapters.
//!
//! The design makes declarative skills, executable skills, external integrations, and runtime plugins
//! four *distinct trust classes*. Matter here too: MCP, A2A, and ACP are boundary adapters and MUST
//! NOT define the internal architecture, so what this crate reads is converted into the domain's own
//! records ([`oath_core::extension`]) at the edge, never carried inward as a protocol's shapes.
//!
//! # What has built so far
//!
//! Finding extensions and recording them:
//!
//! - [`frontmatter`]: a `SKILL.md`'s front matter, read as the small part of
//!   YAML the Agent Skills format uses, and nothing more;
//! - [`skill`]: a declarative skill, and an executable skill's manifest and
//!   hash-locked requirements, with their digests;
//! - [`integration`]: an MCP integration's configuration file;
//! - [`credentials`]: credential bindings declared in configuration, naming
//!   where material is read from and never holding it;
//! - [`discovery`]: the system's, the person's and a trusted project's
//!   directories, read through no-follow handles, with a project's paths
//!   kept within it and names shared across sources refused;
//! - [`mod@sync`]: what was found, recorded with its events;
//! - [`mcp`]: the MCP client, over stdio and streamable HTTP, and an
//!   integration's catalog, listed and recorded.
//!
//! The gateway's servers and their sandboxes, the catalog and discovery tools, and executable skills'
//! environments and invocations follow in later units of the milestone.
//! Runtime plugins, A2A and ACP are.
//!
//! Nothing here grants authority. A skill's text, a manifest's ceiling and a server's annotations are
//! what an extension says about itself; what it may do is the broker's to decide.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod credentials;
pub mod discovery;
pub mod enablement;
pub mod frontmatter;
pub mod install;
pub mod integration;
pub mod mcp;
pub mod refusal;
pub mod skill;
pub mod sync;

pub use discovery::{Discovery, ExtensionDirectories, Found, FoundKind, ProjectRoot, discover};
pub use refusal::Refusal;
pub use sync::{SyncReport, sync};
