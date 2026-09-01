//! The authoritative host service.
//!
//! # Ownership
//!
//! The daemon owns the client protocol endpoint, the canonical database writer,
//! credential store access, the inference broker, global provider health and
//! quota, the capability and grant service, the integration gateway, plugin
//! host coordination, the session registry, worker supervision, global
//! scheduling, and the artifact catalog and store.
//!
//! # Why this is a library with no binary
//!
//! The design prefers **one** installed executable with subcommands. The design
//! is explicit that the separate `apps/*` crates are development and build
//! boundaries, "not a requirement to install several unrelated executables".
//!
//! So the daemon's wiring will live here and be reached through a subcommand of
//! the single `oath` binary in `apps/cli`, rather than shipping a second
//! user-facing program.
//!
//! # Milestone status
//!
//! Empty at. The daemon and the client boundary are.

#![forbid(unsafe_code)]
