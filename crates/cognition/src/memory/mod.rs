//! Memory policy (`cognition/10`).
//!
//! The deterministic half of native memory, with no storage and no model:
//!
//! * [`secret`] — the gate that refuses credential material before a proposal
//!   is persisted;
//! * [`remember`] — the "remember" phrase in a person's message;
//! * [`confidence`] — confidence from authority, independent evidence families
//!   and contradictions, and the families themselves;
//! * [`curate`] — the rules curator, and the check a model curator's decision
//!   passes before it is applied;
//! * [`rank`] — scoring recall candidates as a recorded weighted sum, and the
//!   signals it is scored on.
//!
//! The runtime gathers what these need from the store, asks, and records the
//! answer as events. Every number here is provisional and says so; stay open.

pub mod confidence;
pub mod curate;
pub mod rank;
pub mod remember;
pub mod secret;
