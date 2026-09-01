//! The terminal presentation client.
//!
//! # Ownership
//!
//! Presentation only. The TUI MUST NOT own canonical agent state, and closing it
//! MUST NOT terminate the runtime. The design keeps UI semantics out of the
//! protocol entirely — the server emits `ApprovalRequested(risk=HIGH)`, and what
//! that looks like is decided here.
//!
//! # Milestone status
//!
//! Empty at, and deliberately so: Phase A says "do not begin with a
//! sophisticated TUI", puts a basic TUI shell. Also leaves the TUI library
//! unresolved — Ratatui is the current direction, not a locked dependency — so
//! this crate takes no UI dependency yet.

#![forbid(unsafe_code)]
