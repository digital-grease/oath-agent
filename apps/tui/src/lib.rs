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
//! # Two clients, one renderer of words
//!
//! Left the TUI library open, so the shell wrote lines and read lines, and
//! [`Renderer`] was the seam a real interface would replace. A full-screen
//! client resolved for Ratatui on crossterm. The [`client`] is that interface:
//! it drives the same session loop ([`Shell::run_from`], its input any
//! [`LineSource`]) through a renderer of its own, and draws what the loop shows
//! in the line shell's words, so the two clients cannot disagree about what
//! happened. `ratatui` and `crossterm` are this crate's alone, never
//! `oath-core`'s, and the crate's internal dependencies are unchanged. The line
//! shell stays for input or output that is not a terminal, `TERM=dumb` and
//! `--plain`.
//!
//! The client's keys are one table, [`KEY_BINDINGS`], which its dispatcher
//! reads, its help shows and `guide/shell.md` holds; its input box, its
//! history and opening a changed file in the person's editor are its own
//! ([`client::input`], [`client::history`], [`client::editor`]). It reads no
//! configuration file: the command line hands it `[shell]` and its themes, every
//! one already read, with the command line's own reading to run again for
//! `:theme reload` ([`theme`]), and the only files it reads are its history and
//! the ones `:edit` makes.
//!
//! **Words, never raw names**: a frame is shown by [`render::words`], or not at
//! all, `:verbose` showing every frame raw; a turn's end is two lines, why it
//! ended and what it used ([`render::turn_end_lines`]), the same in the line
//! shell, the client and the command line; a failed model call is said failed
//! with its class. [`Renderer::wants_person`] rings the bell, `[notify] bell`,
//! for a live question and a root turn's end.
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
//! message cut off part way is shown as said, followed by what cut it off ([`oath_protocol::inference_words::cut_off`]). A restore's plan, a session's history as undo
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

//! An approval, the agent's question and a sign-in waiting for the person
//! are followed from the snapshot and the frames ([`questions`]) and
//! answered by command, in both clients through the one session loop:
//! `:a [<approval>] <answer> [yes]` through `approval.resolve`, a
//! standing rule only with `yes`, an answer whose reach the host did not
//! give refused but `deny` ([`render::reach_lines`]); `:answer <question>
//! <words>` through `question.answer`; `:show approval` an approval whole,
//! and `:status`, `:usage` and `:context` the session's state, each in the
//! full-screen client's overlay ([`Renderer::overlay`]); `:pause`, `:pin`,
//! which with no model named lists in the transcript the models the host
//! gives a pin, through `model.list` ([`render::model_lines`]), `:unpin`,
//! `:new` and `:verbose`. Every command is
//! `oath_protocol::client_commands`'s, one not offered says why and `:` and
//! a letter naming none is refused, never sent as a prompt. The full-screen
//! client's questions panel lists them and answers each in place
//! ([`client::panel`]).

#![forbid(unsafe_code)]

pub mod client;
pub mod giving;
pub mod kept;
pub mod questions;
pub mod render;
pub mod shell;
#[cfg(test)]
mod test_host;
pub mod theme;

pub use client::keys::KEY_BINDINGS;
pub use render::{LineRenderer, Renderer};
pub use shell::{LineSource, Shell, ShellError, ShellOutcome};
