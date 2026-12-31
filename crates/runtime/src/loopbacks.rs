//! What each agent's processes share: a loopback, and a `/tmp`.
//!
//! A server one command of an agent's starts is reached by its next command, by its Python
//! kernel and by nothing of another agent's, a worker's or the machine's; and what one
//! leaves in `/tmp` the next finds ([`oath_execution::sandbox::shared`]). Nothing leaves the
//! machine by it, so nobody is asked.
//!
//! Each is made when a process of its agent first needs it, in the host's state directory,
//! and goes with the agent's last hold of it: a root's with its session here, a worker's with
//! its work, and what a stopped host left with the next host's start.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use oath_core::ids::{AgentId, SessionId};
use oath_execution::sandbox::shared::{Folder, Own};

/// The folder of the state directory each agent's is in.
const AGENTS: &str = "agents";

/// Every agent's of a host.
#[derive(Debug)]
pub(crate) struct Loopbacks {
    /// Where they are and the program that makes one; none where this host has no state
    /// directory, or no sandbox.
    place: Option<(PathBuf, PathBuf)>,
    held: Mutex<HashMap<(SessionId, AgentId), Arc<Own>>>,
}

impl Loopbacks {
    /// Those of a host whose state directory is `state`, made by the bubblewrap at `launcher`,
    /// with what a stopped host left there removed.
    pub(crate) fn new(state: Option<&Path>, launcher: Option<&Path>) -> Self {
        let place = state.zip(launcher).and_then(|(state, launcher)| {
            let all = state.join(AGENTS);
            match crate::session::private_folder(&all) {
                Ok(()) => {
                    Folder::sweep(&all);
                    Some((all, launcher.to_owned()))
                }
                Err(error) => {
                    tracing::warn!(%error, "each command of an agent's has a loopback of its own");
                    None
                }
            }
        });
        Self {
            place,
            held: Mutex::default(),
        }
    }

    /// `agent`'s of `session`.
    pub(crate) fn of(&self, session: SessionId, agent: AgentId) -> Option<Arc<Own>> {
        let (all, launcher) = self.place.as_ref()?;
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = held.get(&(session, agent)) {
            return Some(Arc::clone(own));
        }
        // Another host may hold this agent's too, each its own.
        let folder = all.join(format!("{agent}-{}", std::process::id()));
        match Own::at(launcher, folder) {
            Ok(own) => {
                let own = Arc::new(own);
                held.insert((session, agent), Arc::clone(&own));
                Some(own)
            }
            Err(error) => {
                tracing::warn!(%error, %agent, "an agent's commands share no loopback");
                None
            }
        }
    }

    /// Let go of `agent`'s, its work done.
    pub(crate) fn end(&self, session: SessionId, agent: AgentId) {
        let own = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(session, agent));
        drop(own);
    }

    /// Let go of every one of `session`'s.
    pub(crate) fn end_session(&self, session: SessionId) {
        let mut ended = Vec::new();
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(of, _), own| {
                let keeps = *of != session;
                if !keeps {
                    ended.push(Arc::clone(own));
                }
                keeps
            });
        drop(ended);
    }
}
