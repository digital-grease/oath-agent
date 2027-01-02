//! The editor adapter: `oath acp`.
//!
//! An editor launches it and speaks the Agent Client Protocol, version 1,
//! on its standard streams; it speaks the client protocol to the daemon,
//! over its socket, as the local user. It is a client like the shell, and the same boundary
//! holds it: it reaches the host only through the protocol, so it can own no canonical
//! state, and the editor closing it leaves every session running.
//!
//! # What it translates
//!
//! - A session opens on the folder the editor names, created at once, loaded with its
//!   history replayed, or resumed without it; closing one in the editor stops what is at work
//!   in it, as the protocol has it, and ends the session itself no more than leaving does.
//! - A prompt is the person's words, with the files the editor attached as
//!   editor context; the answer streams as it arrives, and the prompt ends when the turn its
//!   message started ends.
//! - Each operation is a tool call, a patch shown as a diff.
//! - A question is put to the editor with once, for the task, or no, the answer given as the
//!   person, recording this adapter as the client that gave it.
//! - The editor's MCP servers are offered to the host, which takes each
//!   only once a person enables it.
//! - An image display is shown in its tool call, and any other as a link.
//! - A pending sign-in is asked of the editor, to start or decline, its
//!   address given as a link; each MCP prompt is offered as an available
//!   command and run as the person's. A call from the agent's Python code held for one is
//!   asked as it is held, saying so, and withdrawn once its held calls start, fail or are
//!   cancelled.
//! - A message the provider cut off at its output limit is followed, in the
//!   same message, by a note saying so.
//! - A held-back instruction file is put to the editor as the host read it
//!   (`instructions.show`): the characters no person can see in it named in
//!   the request's title and before its words, its content revealed and its
//!   difference from the version last accepted, each fenced; accepting it
//!   accepts that content's digest, which the host refuses for a file
//!   changed since, and the answer names its hidden characters again. A
//!   file whose content cannot be shown is not offered for acceptance there
//!   (and its sweep).
//!
//! A question's permission request is unchanged by the arguments joins to it: it names the
//! tool call whose `rawInput` is the call's recorded arguments, and a title's quote and the
//! name the host records write or leave out every character no person can see by the table
//! `oath_core::text` keeps.
//!
//! - `/undo`, `/undo <turn>`, `/undo before <turn>` and `/redo` are offered
//!   as commands beside the MCP prompts, each by the name, help and
//!   arguments of the one table of client commands, which says why the
//!   editor offers no other (`oath_protocol::client_commands`), and, typed as a prompt,
//!   taken as the command and never sent as the person's words: the host's plan is put to
//!   the editor as a permission request, "Restore" making it at its digest and "Cancel"
//!   restoring nothing, and the restore shown as a tool call with each restored text file's
//!   difference. The editor's session keeps its identity and works in the session the host's
//!   `continued_in` names, the fork after an undo and the original after a redo: every
//!   prompt, cancel, answer, option and title goes there, and the editor's delete archives it,
//!   never an archived original, followed again on every reconnect and `session/load`; a
//!   continuation that was deleted refuses every request, naming it.
//!
//! - A prompt whose turn failed, or that its host's stop interrupted, is
//!   answered with an error whose message is the turn's own reason, its
//!   ending's detail, and whose data holds the outcome and every attempt
//!   its chain made. One the editor cancelled is answered `cancelled`, whatever
//!   its turn came to and whatever it was: a turn, an undo, a file's password.
//! - Messages are taken in the order they came: a cancel finds the prompt sent
//!   right before it, stops the turn that was meant and none begun since, and a
//!   session closed is closed before it is loaded again. What an editor is told
//!   of a session comes after the answer that opened it, and what a prompt came
//!   to after everything its turn showed.
//! - A session's model, reasoning level and speed are its options, each a list of what the
//!   models it may reach take, known before it is there and set as it is opened; its title
//!   is its person's, its agent's or its first prompt's. Another client's change of any of
//!   them is told, and an editor's own in its answer alone.
//! - The editor's list goes on by a cursor to its end.
//! - What is asked of the session itself, `/status`, `/pause`, `/title` and the rest, is
//!   answered by the host and never sent to the agent, and a command that takes no file is
//!   refused with one.
//! - A session whose folder no longer exists loads read only: its history
//!   shown, every prompt refused naming the folder, and the editor's list marking it.
//!
//! It never calls the editor's file or terminal methods: the agent keeps its own tools,
//! under the host's one privilege system, and it has no more reach into the host than the
//! shell has.
//!
//! # What it is not
//!
//! Not an authority. Nothing an editor sends grants anything: a prompt is a
//! person's words, an attachment is evidence, an editor's server waits for
//! a person, and an answer is the person's answer through their own
//! connection, which the host checks as it checks any.

#![forbid(unsafe_code)]

use std::path::Path;

use oath_protocol::client::{Client, EventStream};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

mod adapter;
mod commands;
mod giving;
mod kept;
mod options;
mod page;
mod rpc;
mod session;
mod translate;
mod undo;
mod waiting;
mod wire;

pub use adapter::CLIENT_NAME;

/// A way for a person to sign in, from their editor, to what answers their agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WayIn {
    /// Its name, which [`Connector::sign_in`] and [`Connector::keep_key`] take.
    pub id: String,
    /// What a person is shown.
    pub name: String,
    /// More of it.
    pub description: String,
    /// What is typed in a terminal instead.
    pub otherwise: String,
    /// How it goes.
    pub by: By,
}

/// How a person signs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// On the provider's own page.
    Page,
    /// By a key they type on a page of this computer's: this one, which is for what `uses` says.
    Key {
        /// Its name.
        called: String,
        /// What it is for.
        uses: String,
    },
    /// In a terminal, the editor running the command it runs this by with these arguments too.
    Terminal {
        /// They.
        arguments: Vec<String>,
    },
}

/// How the adapter reaches the daemon.
///
/// The command line's to provide: it knows the socket, and how to start a
/// daemon where none serves.
#[async_trait::async_trait]
pub trait Connector: Send + Sync + std::fmt::Debug {
    /// A negotiated connection, calling itself `client_name`; when no daemon
    /// serves, one is started, working by default in `near`, the folder the
    /// first session the editor opens works in.
    ///
    /// # Errors
    ///
    /// Says why the host could not be reached, in words the editor shows.
    async fn connect(
        &self,
        client_name: &str,
        near: Option<&Path>,
    ) -> Result<(Client, EventStream), String>;

    /// Where what a person put off is kept, for the next time they open the editor; `None` where it is
    /// not.
    fn put_off(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// The ways a person may sign in to what their configuration names.
    fn ways_in(&self) -> Vec<WayIn> {
        Vec::new()
    }

    /// Sign in by the way `way`, a provider's page, whose address is given to `opens`: done once they are.
    ///
    /// # Errors
    ///
    /// Says why they are not signed in, in words the editor shows.
    async fn sign_in(
        &self,
        way: &str,
        opens: &(dyn for<'a> Fn(&'a str) + Send + Sync),
    ) -> Result<(), String> {
        let _ = opens;
        Err(format!("there is no way to sign in called {way}"))
    }

    /// Keep `key` for the way `way`.
    ///
    /// # Errors
    ///
    /// Says why it is not kept. `Ok(false)` where it is no key, and may be typed again.
    async fn keep_key(&self, way: &str, key: &str) -> Result<bool, String> {
        let _ = key;
        Err(format!("there is no key called {way}"))
    }

    /// Open `address` in the person's browser, for an editor that opens none; whether one was there to.
    async fn open_page(&self, address: &str) -> bool {
        let _ = address;
        false
    }
}

/// Speak ACP on `input` and `output` until the editor closes `input`.
///
/// # Errors
///
/// Returns the input's error, if reading it fails. A request that fails is
/// answered with an error, and the adapter goes on.
pub async fn serve<R, W>(
    input: R,
    output: W,
    connector: std::sync::Arc<dyn Connector>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (peer, _writer) = rpc::Peer::start(output);
    let adapter = adapter::Adapter::new(peer.clone(), connector);
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    while let Some(read) = rpc::read_line(&mut input, &mut line).await? {
        if read == rpc::Line::TooLong {
            peer.respond(
                rpc::id_of(&line),
                Err(rpc::RpcError::new(
                    rpc::code::INVALID_REQUEST,
                    "the message is larger than this agent reads",
                )),
            )
            .await;
            continue;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match rpc::parse(&line) {
            // Answered before anything after it is read, as nothing else is
            // taken before it: it does no I/O, and an editor that sends its
            // first session at once is not refused for the order the two
            // happened to run in.
            rpc::Message::Request { id, method, params } if method == "initialize" => {
                let ticket = adapter.arrives(&id, &method, &params);
                let _held = adapter.until_answered(ticket);
                let reply = adapter.answer(ticket, &method, params).await;
                peer.respond(id, reply.result).await;
            }
            rpc::Message::Request { id, method, params } => {
                let adapter = std::sync::Arc::clone(&adapter);
                let peer = peer.clone();
                // Known, and a close known to what comes after it, before the next
                // message is read: a cancel sent right behind a prompt finds it.
                let ticket = adapter.arrives(&id, &method, &params);
                let held = adapter.until_answered(ticket);
                tokio::spawn(async move {
                    let reply = adapter.answer(ticket, &method, params).await;
                    peer.respond(id, reply.result.clone()).await;
                    drop(held);
                    adapter.follow(reply).await;
                });
            }
            rpc::Message::Notification { method, params } => {
                // Marked before the next message is read, so that a prompt sent right
                // behind a cancel is not what it cancels.
                if let Some(meant) = adapter.marks(&method, &params) {
                    let adapter = std::sync::Arc::clone(&adapter);
                    tokio::spawn(async move { adapter.cancel(meant).await });
                }
            }
            rpc::Message::Response { id, outcome } => peer.answered(&id, outcome),
            rpc::Message::Invalid { id, error } => peer.respond(id, Err(error)).await,
        }
    }
    // The editor has gone. Its questions stay waiting for an answer
    // elsewhere, and its sessions go on.
    peer.abandon();
    adapter.leave().await;
    Ok(())
}
