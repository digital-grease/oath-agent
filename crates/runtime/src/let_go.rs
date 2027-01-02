//! Commands whose call was answered before they ended.
//!
//! A command runs within its turn: under its grant, in its undo, ended by whatever ends it. What
//! changes is when its call is answered. One that has not ended when the model said it would
//! wait no longer is answered "still running", and runs on beside whatever the turn does next;
//! its outcome is given when it comes, once, and the turn does not end before it has.
//!
//! Nothing is spawned for that. The turn's own future runs each of its commands beside its work
//! ([`Commands::beside`]), so a turn given up takes them with it, as it always did.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use oath_core::event::DispatchedFile;
use oath_core::ids::{EventId, OperationId};
use oath_execution::capability::dispatch::{DispatchMark, Printing};
use oath_execution::{CapabilityError, CapabilityResult};
use tokio::sync::{Notify, watch};

use crate::calls::CallLedger;
use crate::error::RuntimeError;
use crate::printing::Printed;
use crate::tools::ToolOutcome;

/// The most commands of a turn that run on after their calls were answered.
///
/// **Provisional**: a build, a test run and a linter, with room for one more.
pub(crate) const MOST: usize = 4;

/// How much of what a command printed so far is told with the word that it still runs.
///
/// **Provisional**: the lines a person would look at to see how far it is.
const SO_FAR_BYTES: usize = 1024;

/// How much of a command, and of the last line it printed, is told where several are told of.
///
/// **Provisional**: enough to know one from another.
const IN_A_LINE_CHARS: usize = 160;

/// What runs a turn's commands beside the rest of its work.
#[derive(Default)]
pub(crate) struct Commands<'a> {
    running: Mutex<FuturesUnordered<Pin<Box<dyn Future<Output = ()> + Send + 'a>>>>,
}

impl std::fmt::Debug for Commands<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Commands")
            .field("running", &locked(&self.running).len())
            .finish()
    }
}

fn locked<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<'a> Commands<'a> {
    /// Run `command` beside whatever [`Self::beside`] is given.
    pub(crate) fn run(&self, command: impl Future<Output = ()> + Send + 'a) {
        locked(&self.running).push(Box::pin(command));
    }

    /// `work`, the turn's, with each of its commands run beside it.
    pub(crate) async fn beside<T>(&self, work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(move |cx| {
            if let std::task::Poll::Ready(done) = work.as_mut().poll(cx) {
                return std::task::Poll::Ready(done);
            }
            // After the work, so that one it has just begun is under way before anything is
            // waited for.
            let mut running = locked(&self.running);
            while let std::task::Poll::Ready(Some(())) = running.poll_next_unpin(cx) {}
            std::task::Poll::Pending
        })
        .await
    }
}

/// What a command and the turn that waits for it share.
#[derive(Default)]
struct Shared {
    /// What it came to, once it has.
    outcome: Mutex<Option<ToolOutcome>>,
    ended: Notify,
    /// The event that says its effect left the host.
    dispatched: Mutex<Option<EventId>>,
    /// Why that could not be recorded, which stops the turn.
    unrecorded: Mutex<Option<RuntimeError>>,
    printed: Printed,
}

/// `text` in a line, cut where it is long.
fn shortened(text: &str) -> String {
    let mut line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(IN_A_LINE_CHARS + 1)
        .collect();
    if line.chars().count() > IN_A_LINE_CHARS {
        line.pop();
        line.push('…');
    }
    line
}

/// One command of a turn, running.
pub(crate) struct Command {
    pub(crate) operation_id: OperationId,
    /// Its call, as the model made it.
    pub(crate) call: oath_inference::contract::ToolCall,
    began: Instant,
    /// Whether it was given a network before its task held anything private.
    pub(crate) reaches_out: bool,
    /// What the turn ended it for, told with its outcome.
    why: Mutex<Option<&'static str>>,
    stop: watch::Sender<bool>,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Command")
            .field("operation_id", &self.operation_id)
            .finish_non_exhaustive()
    }
}

/// What a command's run is given: its end, asked for or to ask for, where its effect is marked,
/// and where what it came to is kept.
pub(crate) struct Given<'a> {
    pub(crate) stopped: watch::Receiver<bool>,
    pub(crate) stop: watch::Sender<bool>,
    pub(crate) mark: Mark<'a>,
    pub(crate) keep: Keep,
    pub(crate) printed: Printed,
}

/// Where what a command came to is kept for the turn.
pub(crate) struct Keep(Arc<Shared>);

impl Keep {
    /// Keep it, and say so.
    pub(crate) fn outcome(&self, outcome: ToolOutcome) {
        *locked(&self.0.outcome) = Some(outcome);
        self.0.ended.notify_waiters();
    }
}

/// A command's own dispatch mark, made while the turn may be about something else.
pub(crate) struct Mark<'a> {
    ledger: CallLedger<'a>,
    operation_id: OperationId,
    caused_by: EventId,
    /// Whether its strategy has it marked at all.
    marked: bool,
    shared: Arc<Shared>,
}

impl DispatchMark for Mark<'_> {
    fn dispatched(&mut self, files: Vec<DispatchedFile>) -> CapabilityResult<()> {
        if self.marked {
            return Ok(());
        }
        match self
            .ledger
            .dispatched(self.operation_id, files, self.caused_by)
        {
            Ok(event) => {
                self.marked = true;
                *locked(&self.shared.dispatched) = Some(event);
                Ok(())
            }
            Err(error) => {
                *locked(&self.shared.unrecorded) = Some(error);
                Err(CapabilityError::UnsupportedOperation {
                    detail: "the host could not record that the call was dispatched, so it was \
                             not sent"
                        .to_owned(),
                })
            }
        }
    }

    fn printing(&mut self, printing: Printing) {
        self.shared.printed.is(printing);
    }
}

impl Command {
    /// A command about to run for `call`, and what its run is given.
    pub(crate) fn new<'a>(
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        ledger: CallLedger<'a>,
        caused_by: EventId,
        reaches_out: bool,
    ) -> (Self, Given<'a>) {
        let (stop, stopped) = watch::channel(false);
        let shared = Arc::<Shared>::default();
        let given = Given {
            stopped,
            stop: stop.clone(),
            mark: Mark {
                ledger,
                operation_id,
                caused_by,
                marked: false,
                shared: Arc::clone(&shared),
            },
            keep: Keep(Arc::clone(&shared)),
            printed: shared.printed.clone(),
        };
        let command = Self {
            operation_id,
            call: call.clone(),
            began: Instant::now(),
            reaches_out,
            why: Mutex::default(),
            stop,
            shared,
        };
        (command, given)
    }

    /// Wait until it has ended.
    pub(crate) async fn ended(&self) {
        loop {
            let mut told = std::pin::pin!(self.shared.ended.notified());
            told.as_mut().enable();
            if self.has_ended() {
                return;
            }
            told.await;
        }
    }

    pub(crate) fn has_ended(&self) -> bool {
        locked(&self.shared.outcome).is_some()
    }

    /// End it, for `why` where its model did not ask.
    pub(crate) fn end(&self, why: Option<&'static str>) {
        if let Some(why) = why {
            locked(&self.why).get_or_insert(why);
        }
        let _ = self.stop.send(true);
    }

    /// The event that marked it, where one did.
    pub(crate) fn dispatched(&self) -> Option<EventId> {
        *locked(&self.shared.dispatched)
    }

    /// Why its mark could not be recorded, where it could not be: said once.
    pub(crate) fn unrecorded(&self) -> Option<RuntimeError> {
        locked(&self.shared.unrecorded).take()
    }

    /// What it came to, given once.
    pub(crate) fn outcome(&self) -> Option<ToolOutcome> {
        locked(&self.shared.outcome).take()
    }

    /// Its call's identity, as its model was given it.
    pub(crate) fn id(&self) -> String {
        crate::observation::call_id(self.operation_id)
    }

    /// It in a line: its name, how long it has run, what it runs, and the last line it printed.
    pub(crate) fn in_a_line(&self) -> String {
        let argv = serde_json::from_str::<serde_json::Value>(&self.call.arguments)
            .ok()
            .and_then(|asked| {
                let words = asked["argv"]
                    .as_array()?
                    .iter()
                    .filter_map(|word| word.as_str());
                Some(words.collect::<Vec<_>>().join(" "))
            })
            .unwrap_or_default();
        let so_far = self.shared.printed.latest(SO_FAR_BYTES);
        let last = so_far
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| !line.is_empty());
        format!(
            "{}, for {} s: `{}`, {}",
            self.id(),
            self.began.elapsed().as_secs(),
            shortened(&argv),
            last.map_or_else(
                || "which has printed nothing yet".to_owned(),
                |last| format!("which printed last: {}", shortened(last))
            )
        )
    }

    /// The answer to its call while it runs on, `then` saying what follows.
    pub(crate) fn still_running(&self, then: &str) -> String {
        let seconds = self.began.elapsed().as_secs();
        let mut said = format!(
            "still running after {seconds} s, as {}; what it comes to is given to you when it \
             ends. `exec.wait` waits for it, and `exec.end` ends it sooner. {then}",
            self.id()
        );
        let so_far = self.shared.printed.latest(SO_FAR_BYTES);
        if so_far.trim().is_empty() {
            said.push_str("\nIt has printed nothing yet.");
        } else {
            said.push_str("\nIt printed last:\n");
            said.push_str(&so_far);
        }
        said
    }

    /// What `outcome` is told as, after its call was answered once.
    pub(crate) fn told(&self, outcome: &ToolOutcome) -> String {
        let why = locked(&self.why).map_or_else(String::new, |why| format!(", {why}"));
        format!(
            "{}, which was still running, has ended{why}:\n{}",
            self.id(),
            outcome.observation
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is run beside a turn's work goes on while the work waits, one the work begins too,
    // and is let go with it.
    #[tokio::test]
    async fn what_runs_beside_the_work_goes_on_while_it_waits() {
        let commands = Commands::default();
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        let dropped = Arc::new(());
        let held = Arc::clone(&dropped);
        let first = tell.clone();
        commands.run(async move {
            tokio::task::yield_now().await;
            first.send("first").unwrap();
        });
        let heard = commands
            .beside(async {
                let one = told.recv().await.unwrap();
                let second = tell.clone();
                commands.run(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    second.send("second").unwrap();
                });
                commands.run(async move {
                    let _held = held;
                    std::future::pending::<()>().await;
                });
                (one, told.recv().await.unwrap())
            })
            .await;
        assert_eq!(heard, ("first", "second"));
        assert_eq!(Arc::strong_count(&dropped), 2);
        drop(commands);
        assert_eq!(Arc::strong_count(&dropped), 1);
    }
}
