//! Authority enforcement.
//!
//! # Ownership
//!
//! This crate owns the capability broker, policy evaluation, the sandbox
//! abstraction, process supervision, and workspace backends
//! (which asks for security-critical code to be concentrated here).
//!
//! # The boundary came first
//!
//! Shipped [`CapabilityBroker`] and one implementation that denies everything, so that the
//! first tool written had an authority check to call rather than quietly doing without.
//! The design ends with "denial dominates allowance", and [`DenyAllBroker`] remains the
//! default.
//!
//! # Scope
//!
//! The design adds the smallest thing that lets the vertical slice run without weakening
//! that boundary:
//!
//! * [`GrantSetBroker`] — authorization against an explicit set of host-minted
//!   [`oath_core::capability::CapabilityGrant`]s. Grant matching and nothing
//!   else: no policy rules, no approvals, no delegation, no persistence, no
//!   revalidation. An empty grant set authorizes nothing, and a grant carrying a
//!   bound this build cannot enforce is a denial rather than a silently ignored
//!   field;
//! * [`capability`] — the SDK: filesystem and process families that authorize *inside* the
//!   shared implementation, which is what means by a direct action and a Python action
//!   converging;
//! * [`workspace::WorkspaceRoot`] — path containment for one
//!   [`oath_core::workspace::WorkspaceMode::LiveRw`] view.
//!
//! #, in progress
//!
//! * [`policy`] — restrictive merge over [`oath_core::capability::PolicyRule`]s, with the
//!   explanation for. A pure function: it says whether a grant may be minted and why, and
//!   mints nothing.
//!
//! # What is still deliberately absent
//!
//! No sandbox backend, no process supervisor, no overlay or snapshot workspace
//! backend, no approval path, no secret broker, and no broker that consults
//! policy yet: [`GrantSetBroker`] still decides from grants alone. The design leaves the
//! Linux sandbox mechanism unresolved puts the rest. Stubbing them permissively would be
//! the exact failure warns about: "persistent code execution MUST NOT temporarily enter
//! the project as an unsandboxed shortcut".
//!
//! Because there is no sandbox, `process.exec` authority is real authority over
//! the host. That is sequencing — one enforcement plane before two — and it is why the
//! grant is one a host mints deliberately.

#![forbid(unsafe_code)]

pub mod broker;
pub mod capability;
pub mod error;
pub mod grant;
pub mod policy;
pub mod workspace;

pub use broker::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, DenyAllBroker,
};
pub use capability::filesystem::{FilesystemCapability, LocalFilesystem};
pub use capability::process::{LocalProcess, ProcessCapability};
pub use capability::{CapabilityContext, ResultPayload};
pub use error::{CapabilityError, CapabilityResult};
pub use grant::GrantSetBroker;
pub use policy::{Consideration, PolicyEvaluation, PolicyVerdict, Standing, evaluate};
pub use workspace::WorkspaceRoot;
