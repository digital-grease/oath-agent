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
//! Shipped [`CapabilityBroker`] and one implementation that denies everything, so
//! that the first tool written had an authority check to call rather than quietly
//! doing without. The design ends with "denial dominates allowance", and
//! [`DenyAllBroker`] remains the default.
//!
//! # What it holds
//!
//! * [`PolicyBroker`] — the broker describes: it evaluates a request against
//!   stored policy, stored grants, and the host's session grants, and answers
//!   with one four outcomes. It mints a grant when policy allows and none is
//!   held, and spends one-use grants, committing both with their events;
//! * [`policy`] — restrictive merge, with the explanation for. A pure function
//!   the broker calls;
//! * [`ApprovalDesk`] — the approval flow: it raises a request when the broker
//!   answers `APPROVAL_REQUIRED`, and records an answer together with what it
//!   mints, a grant for once, the task or the session, or a standing rule;
//! * [`delegation`] — child-grant derivation: the parent's delegable authority,
//!   intersected with the child's profile ceiling, lifetime table. The broker
//!   checks a derived grant's whole chain at use;
//! * [`SupportedCapabilities`] — what this build can enforce. Anything else
//!   is `UNSUPPORTED` (invariant 8);
//! * [`capability`] — the SDK: filesystem and process families that authorize
//!   *inside* the shared implementation, which is what means by a direct action
//!   and a Python action converging;
//! * [`workspace::WorkspaceRoot`] — path containment for one
//!   [`oath_core::workspace::WorkspaceMode::LiveRw`] view.
//!
//! # What is still deliberately absent
//!
//! No sandbox backend, no process supervisor, no overlay or snapshot workspace
//! backend, no presenter that puts an approval in front of a person, and no
//! secret broker.
//! The design leaves the Linux sandbox mechanism unresolved puts the rest.
//! Stubbing them permissively would be the exact failure warns about: "persistent
//! code execution MUST NOT temporarily enter the project as an unsandboxed
//! shortcut".
//!
//! Because there is no sandbox, `process.exec` authority is real authority over
//! the host. That is sequencing — one enforcement plane before two — and it is
//! why the grant is one a host mints deliberately.

#![forbid(unsafe_code)]

pub mod approval;
pub mod authority;
pub mod broker;
pub mod capability;
pub mod delegation;
mod denial;
pub mod error;
mod grant;
pub mod policy;
pub mod workspace;

pub use approval::{ApprovalDesk, ApprovalError, ApprovalOutcome};
pub use authority::{PolicyBroker, SupportedCapabilities};
pub use broker::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, DenyAllBroker,
    OperationBinding,
};
pub use capability::filesystem::{FilesystemCapability, LocalFilesystem};
pub use capability::process::{LocalProcess, ProcessCapability};
pub use capability::{Authorization, CapabilityContext, ResultPayload};
pub use delegation::{
    ChildGrantRequest, DelegationError, GrantDelegator, derive_child_grant, may_delegate_lifetime,
};
pub use error::{CapabilityError, CapabilityResult};
pub use policy::{Consideration, PolicyEvaluation, PolicyVerdict, Standing, evaluate};
pub use workspace::WorkspaceRoot;
