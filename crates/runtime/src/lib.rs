//! The agent loop, session runtime, scheduler, and worker abstraction.
//!
//! # Ownership
//!
//! This crate composes cognition, inference, execution, and the stores into a
//! running agent. It is the only crate permitted to depend on all of them.
//!
//! # Why it is empty at
//!
//! Roadmap scopes to the domain and durability foundation, puts the first agent
//! loop. Baseline Phase A is explicit that ids, the event envelope, the SQLite
//! writer, artifact identity, and the task/session/agent identities come first.
//!
//! The `SessionRuntime` abstraction that will live here has one constraint worth
//! recording before it exists: to support both an in-process and a subprocess
//! worker behind one interface, and that **no domain API may assume same-process
//! access**. Writing the loop against an in-process runtime and extracting the
//! interface afterwards is how that constraint gets broken.

#![forbid(unsafe_code)]
