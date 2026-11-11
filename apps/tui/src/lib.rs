//! The terminal presentation client.
//!
//! # Ownership
//!
//! Presentation only. The TUI MUST NOT own canonical agent state, and closing it
//! MUST NOT terminate the runtime. The design keeps UI semantics out of the
//! protocol entirely — the server emits `ApprovalRequested(risk=HIGH)`, and what
//! that looks like is decided here.
//!
//! The crate is allowed to depend on `oath-core`, `oath-protocol` and
//! `oath-telemetry` and on nothing else. That is not a technical detail: a
//! presentation client that cannot reach the runtime or the store is a
//! presentation client that *cannot* become a second owner of state, whatever
//! anyone later tries to do in it.
//!
//! # No UI library
//!
//! The design leaves the TUI library unresolved, for a "basic TUI shell" rather
//! than a finished interface. Taking a dependency on Ratatui to draw a line of
//! text would settle an `OPEN` decision for convenience, which the design
//! forbids, so the shell writes lines and reads lines. [`Renderer`] is the seam
//! a real interface replaces: everything the shell knows how to say goes through
//! it, and none of it assumes a cursor position, a colour, or a frame rate.
//!
//! # What it demonstrates
//!
//! Criterion, which is a statement about the *host* rather than about the
//! interface: close the client, reopen it, and the session is where it was. The
//! shell hands its cursor back on reattach, so the second run replays what the
//! first one missed instead of starting blank.
//!
//! # What it shows
//!
//! A display printed as text. A pending sign-in started or declined with a
//! command, its address printed and nothing opened; a person's MCP prompt
//! invoked as `/mcp.<integration>.<prompt>` and listed by `:prompts`. A call
//! held for a sign-in shown as it is held, one from Python saying so, and a
//! decline as what it ended. What a question's call sends, beneath it, behind a
//! fixed gutter, bounded with the command that prints it whole
//! ([`render::sends`]); and every character no person can see in what it prints
//! of a question, a message, a display or a listing written as its escape. A
//! selected tool its server changed since the person accepted it, named with its
//! integration and the commands that show and accept it. `:show <path>` prints
//! one held-back instruction file as the host read it, revealed, its hidden
//! characters named and its difference from the version last accepted
//! ([`render::instruction_review`]), and `:accept <path>` accepts it at the
//! digest `:show` printed, and a file this shell has not shown not at all. A
//! message the provider cut off at its output limit is shown as said, followed
//! by [`render::CUT_OFF_MARK`]. A restore's plan, a session's history as undo
//! sees it and what a restore came to, every path and line revealed
//! ([`render::plan_lines`], [`render::listing_lines`],
//! [`render::outcome_lines`]), which `oath session undo`, `redo` and
//! `restore-points` print. The shell prints them for `:undo`, `:undo
//! <turn>`, `:undo before <turn>`, `:redo` and `:undo list`, and after
//! `:restore`, which makes only the plan it printed last, at its digest,
//! and attaches to the session the conversation continues in, saying so;
//! it says how many paths a turn's span changed, with `:undo`, and when a
//! restore point is partial, holds nothing or leaves a directory out, with
//! the `[undo]` line that would change it; and `:publish <change set>` says
//! when a person's publish waited for its folder.
//!
//! A shell opened by `oath` on a folder with no session reads the person's
//! input until their first prompt, recording nothing before it
//! ([`shell::first_prompt`]), and then sends that prompt as the session's
//! first ([`Shell::with_first_prompt`]); one opened on a session recaps
//! its last exchange from what it replays ([`Shell::recapping`],
//! [`shell::RECAP_LINES`]), and keeps where a later recap replays from;
//! `:sessions` lists the folder's sessions, one line each
//! ([`render::session_line`]).
//!
//! A task a daemon held for its person is shown with the snapshot, as its
//! hold arrives and in a listing's line, saying why it waits and how long
//! its host was down ([`render::held_line`], [`render::held_reason`],
//! [`render::time_down`]), and `:resume` continues it, the person's
//! `session.resume`, never a prompt.

#![forbid(unsafe_code)]

pub mod render;
pub mod shell;

pub use render::{LineRenderer, Renderer};
pub use shell::{Shell, ShellError, ShellOutcome};
