//! Skills, plugins, and interoperability gateways.
//!
//! # Ownership
//!
//! This crate owns the skill catalog, the executable skill manager, plugin
//! interfaces and host, the MCP gateway, and the runtime-facing parts of the
//! A2A and ACP adapters.
//!
//! # Why it is empty at
//!
//! The design makes declarative skills, executable skills, external integrations,
//! and runtime plugins four *distinct trust classes*, put them — deliberately
//! after the capability boundary is mature enough to host them safely.
//!
//! Also matter here: MCP, A2A, and ACP are boundary adapters and MUST NOT define
//! the internal architecture. A premature "generic extension" interface in this
//! crate is precisely how that invariant gets lost, because the easiest such
//! interface to write is the one that mirrors whichever external protocol was
//! implemented first.

#![forbid(unsafe_code)]
