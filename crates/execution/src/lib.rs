//! Authority enforcement.
//!
//! # Ownership
//!
//! This crate owns the capability broker, policy evaluation, the sandbox
//! abstraction, process supervision, and workspace backends
//! (which asks for security-critical code to be concentrated here).
//!
//! # Scope
//!
//! Enforcement proper arrives. What exists now is the *boundary*:
//! [`CapabilityBroker`], and a default implementation that denies everything.
//!
//! That is not a placeholder for its own sake. The design ends with "denial
//! dominates allowance", and a system whose authority check is absent is a
//! system where the first tool implementation has nothing to call and quietly
//! does without. Having a broker that says no from day one means every effectful
//! path is written against an authority check from its first line, replaces the
//! *answer* rather than introducing the *question*.
//!
//! # What is deliberately absent
//!
//! No sandbox backend, no process supervisor, no workspace backend, no policy
//! engine. The design leaves the Linux sandbox mechanism unresolved, puts all of
//! this. Stubbing them permissively would be the exact failure warns about:
//! "persistent code execution MUST NOT temporarily enter the project as an
//! unsandboxed shortcut".

#![forbid(unsafe_code)]

pub mod broker;

pub use broker::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, DenyAllBroker,
};
