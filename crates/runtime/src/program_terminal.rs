//! The terminals an agent program that speaks the client protocol asks this host
//! for, each a command of its task's run as any other of its is: in the sandbox
//! its commands share, apart from the program's own and so from its sign-in,
//! under its task's authority, recorded, and ended with it.
//!
//! What a terminal has shown is read from the process this host holds, without
//! an operation for each look: a program looks again and again, and reading what
//! its own command printed changes nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oath_core::ids::ProcessId;
use oath_execution::supervisor::ProcessSupervisor;
use oath_extensions::acp::{Exited, TerminalAnswer, TerminalAsked, TerminalCommand};
use serde_json::json;

use crate::program_calls::{ProgramCalls, STOP};

/// How often a command waited for is looked at.
const LOOK: Duration = Duration::from_millis(150);

/// The most of what a terminal printed kept for a program that names no limit.
/// **Provisional**: past it nobody reads a terminal from its start.
const MOST: usize = 1024 * 1024;

/// A program's terminals.
pub(crate) struct Terminals {
    calls: ProgramCalls,
    supervisor: Arc<ProcessSupervisor>,
    open: Mutex<HashMap<String, Terminal>>,
}

#[derive(Clone)]
struct Terminal {
    process_id: ProcessId,
    limit: usize,
    /// What it had shown once its command ended, and how that was: a process
    /// that ended long ago is let go.
    last: Option<(String, bool, Exited)>,
}

/// The last `limit` bytes of `text`, from a character's start, and whether
/// anything before them was left out.
fn last_of(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_owned(), false);
    }
    let mut from = text.len() - limit;
    while !text.is_char_boundary(from) {
        from += 1;
    }
    (text[from..].to_owned(), true)
}

impl Terminals {
    pub(crate) fn of(calls: ProgramCalls, supervisor: Arc<ProcessSupervisor>) -> Self {
        Self {
            calls,
            supervisor,
            open: Mutex::default(),
        }
    }

    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<String, Terminal>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn named(&self, id: &str) -> Result<Terminal, String> {
        self.held()
            .get(id)
            .cloned()
            .ok_or_else(|| "there is no such terminal, or it was released".to_owned())
    }

    /// Answer what the program asks of one.
    pub(crate) async fn answer(&self, asked: TerminalAsked) -> Result<TerminalAnswer, String> {
        match asked {
            TerminalAsked::Create(command) => self.create(command).await,
            TerminalAsked::Output(id) => {
                let (output, truncated, exited) = self.shown(&id)?;
                Ok(TerminalAnswer::Shown {
                    output,
                    truncated,
                    exited,
                })
            }
            TerminalAsked::WaitForExit(id) => loop {
                if let (_, _, Some(exited)) = self.shown(&id)? {
                    return Ok(TerminalAnswer::Exited(exited));
                }
                tokio::time::sleep(LOOK).await;
            },
            TerminalAsked::Kill(id) => {
                self.end(&id).await?;
                Ok(TerminalAnswer::Done)
            }
            TerminalAsked::Release(id) => {
                self.end(&id).await?;
                self.held().remove(&id);
                Ok(TerminalAnswer::Done)
            }
        }
    }

    async fn create(&self, command: TerminalCommand) -> Result<TerminalAnswer, String> {
        let limit = command.limit.unwrap_or(MOST).min(MOST);
        let process_id = self.calls.starts(command).await?;
        let id = process_id.to_string();
        self.held().insert(
            id.clone(),
            Terminal {
                process_id,
                limit,
                last: None,
            },
        );
        Ok(TerminalAnswer::Created(id))
    }

    /// What it has shown so far, whether its start was left out, and how its
    /// command ended if it did.
    fn shown(&self, id: &str) -> Result<(String, bool, Option<Exited>), String> {
        let terminal = self.named(id)?;
        if let Some((output, truncated, exited)) = terminal.last {
            return Ok((output, truncated, Some(exited)));
        }
        let (out, err, report) = self
            .supervisor
            .held()
            .read(terminal.process_id, self.calls.starter(), 0, 0, usize::MAX)
            .map_err(|error| error.to_string())?;
        let missed = out.skipped > 0 || err.skipped > 0;
        let (output, cut) = last_of(&(out.text + &err.text), terminal.limit);
        let truncated = missed || cut;
        let exited = report.status.is_terminal().then(|| Exited {
            code: report.exit_code,
            signal: report.exit_code.is_none().then(|| "SIGKILL".to_owned()),
        });
        if let Some(exited) = &exited
            && let Some(terminal) = self.held().get_mut(id)
        {
            terminal.last = Some((output.clone(), truncated, exited.clone()));
        }
        Ok((output, truncated, exited))
    }

    /// End its command, if it still runs.
    async fn end(&self, id: &str) -> Result<(), String> {
        if self.shown(id)?.2.is_some() {
            return Ok(());
        }
        let process_id = self.named(id)?.process_id;
        self.calls
            .made(STOP, json!({ "process_id": process_id }))
            .await?;
        self.shown(id).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::last_of;

    #[test]
    fn a_terminals_last_words_start_at_a_character() {
        assert_eq!(last_of("héllo", 10), ("héllo".to_owned(), false));
        assert_eq!(last_of("héllo", 4), ("llo".to_owned(), true));
        assert_eq!(last_of("héllo", 5), ("éllo".to_owned(), true));
    }
}
