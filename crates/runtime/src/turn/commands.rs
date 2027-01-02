//! A command's call answered before the command ends ([`crate::let_go`]): when, what its model is
//! told, and what the turn does about one that still runs.

use std::time::Duration;

use oath_core::ids::{OperationId, TurnId};
use oath_core::operation::OperationStatus;

use super::{SessionHandle, StopReason, TurnProgress, TurnRunner, loop_call};
use crate::budget::TurnBudget;
use crate::let_go::{Command, Given, MOST};
use crate::observation::{Asked, Observation};
use crate::situation;
use crate::tools::{PreparedCall, ToolOutcome};

/// Why a command given a network is ended once its task holds something private.
const PRIVATE_SINCE: &str = "ended by the host because this task has read private data since, and \
                             the network it was given before that answers nothing";

/// How long a command runs before its person's words let it go. **Provisional**: one done by then
/// is given whole, which spares a model call to hear of its end, and nobody who spoke notices the
/// wait.
const SOON_DONE: Duration = Duration::from_secs(1);

/// How long a wait that ended nothing was for a turn to be further for it, and not one of many
/// steps in a row that came to nothing. **Provisional**: a command is worth looking at again after
/// it, and a model that asks each second is not waiting.
const WORTH_WAITING: Duration = Duration::from_secs(10);

/// Wait until `raised` is, which may be never.
async fn raised(mut raised: tokio::sync::watch::Receiver<bool>) {
    if raised.wait_for(|raised| *raised).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Why one more command cannot be let run on beside `commands`, where it cannot: each of those
/// that still runs, as its model is told it, and how to have room.
fn no_room(commands: &[Command]) -> Option<String> {
    let still: Vec<&Command> = commands.iter().filter(|one| !one.has_ended()).collect();
    if still.len() < MOST {
        return None;
    }
    let mut said = format!(
        "{} of your commands still run, the most that may beside your turn, so this one was not \
         begun. Wait for one with `exec.wait`, or end one with `exec.end`, then ask again; or \
         leave out wait_seconds to wait this one out. They are:",
        still.len()
    );
    for command in still {
        said.push_str("\n- ");
        said.push_str(&command.in_a_line());
    }
    Some(said)
}

/// What became of one of the reads run together.
pub(super) enum Ran {
    /// It came to this.
    Ended(Box<ToolOutcome>),
    /// A command that runs on.
    RunsOn(Command),
}

impl<'a> TurnRunner<'a> {
    /// Run the command `prepared` is, and give what it came to; or nothing, where its call is
    /// answered while it runs on, that answer kept as the call's result.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_command(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: PreparedCall,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let wait = prepared
            .command()
            .and_then(|request| request.wait_seconds)
            .map(Duration::from_secs);
        // It could not be let go, and its model said it would not wait it out: told before it
        // begins, not by a silence as long as the command.
        if wait.is_some()
            && let Some(why) = no_room(&progress.commands)
        {
            return Ok(Some(ToolOutcome::not_begun(operation_id, call, why)));
        }
        let command = self.begin(
            handle,
            turn_id,
            progress,
            operation_id,
            call,
            prepared,
            stop,
        );
        let waited_out = async {
            match wait {
                Some(wait) => tokio::time::sleep(wait).await,
                None => std::future::pending().await,
            }
        };
        let (let_go, by_words) = tokio::select! {
            biased;
            () = command.ended() => (false, false),
            () = waited_out => (true, false),
            () = self.spoken_to_since(turn_id) => (true, true),
        };
        // Where they are to be heard at once, it is ended and not let go.
        let let_go = if by_words && self.is_told_now(handle, turn_id) {
            command.end(None);
            command.ended().await;
            false
        } else {
            let_go
        };
        if let Some(error) = command.unrecorded() {
            return Err(StopReason::Host(error));
        }
        if let Some(marked) = command.dispatched() {
            progress.last_event = marked;
        }
        if !let_go {
            return Ok(command.outcome());
        }
        self.let_go(progress, call, command);
        // What the same answer asked for after it was written to follow it.
        if by_words {
            progress.skips = Some(super::said::NOT_RUN_BESIDE);
        }
        Ok(None)
    }

    /// Wait until the turn's person says something, a command that has just begun given time to
    /// end first.
    async fn spoken_to_since(&self, turn_id: TurnId) {
        tokio::time::sleep(SOON_DONE).await;
        self.spoken_to(turn_id).await;
    }

    /// Answer `command`'s call while it runs on, and keep it for what it comes to.
    pub(super) fn let_go(
        &self,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        command: Command,
    ) {
        let then = "Go on with what does not need it.";
        progress.results.push(Observation {
            asked: Some(Asked {
                arguments: call.arguments.clone(),
                response: progress.answering,
                place: progress.place(),
            }),
            ..said_of(&command, command.still_running(then))
        });
        progress.commands.push(command);
    }

    /// Run `reads` beside one another: what each came to, or the command of it that runs on,
    /// its person having spoken, which the second of what is returned says.
    pub(super) async fn run_reads(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &TurnProgress,
        reads: Vec<(
            OperationId,
            &oath_inference::contract::ToolCall,
            PreparedCall,
        )>,
    ) -> (Vec<Ran>, bool) {
        let (halt, halted) = tokio::sync::watch::channel(false);
        let mut each: Vec<Option<Command>> = Vec::with_capacity(reads.len());
        let mut others = Vec::new();
        for (operation_id, call, prepared) in reads {
            if prepared.command().is_some() {
                let stop = halted.clone();
                each.push(Some(self.begin(
                    handle,
                    turn_id,
                    progress,
                    operation_id,
                    call,
                    prepared,
                    stop,
                )));
            } else {
                each.push(None);
                // A read is never marked dispatched: its strategy leaves nothing to settle.
                let stop = halted.clone();
                others.push(async move {
                    self.catalog
                        .execute_until(prepared, Some(stop), &mut oath_execution::Unjournaled)
                        .await
                });
            }
        }
        let mut others = std::pin::pin!(futures_util::future::join_all(others));
        let mut read = None;
        let mut by_words = false;
        loop {
            let commands = async {
                for command in each.iter().flatten() {
                    command.ended().await;
                }
            };
            tokio::select! {
                biased;
                done = &mut others, if read.is_none() => read = Some(done),
                () = commands, if read.is_some() => break,
                () = self.cancellation.cancelled(), if !*halt.borrow() => {
                    let _ = halt.send(true);
                }
                () = self.told_now(handle, turn_id), if !*halt.borrow() => {
                    let _ = halt.send(true);
                }
                () = self.spoken_to_since(turn_id), if read.is_some() && !*halt.borrow() => {
                    if !self.is_told_now(handle, turn_id) {
                        by_words = true;
                        break;
                    }
                }
            }
        }
        let mut read = read.unwrap_or_default().into_iter();
        let ran = each
            .into_iter()
            .filter_map(|command| {
                Some(match command {
                    None => Ran::Ended(Box::new(read.next()?)),
                    Some(command) => match command.outcome() {
                        Some(outcome) => Ran::Ended(Box::new(outcome)),
                        None => Ran::RunsOn(command),
                    },
                })
            })
            .collect();
        (ran, by_words)
    }

    /// Begin the command `prepared` is, beside the turn, ended where `stop` is raised.
    #[allow(clippy::too_many_arguments)]
    fn begin(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: PreparedCall,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Command {
        let reaches_out = prepared
            .command()
            .is_some_and(|request| !request.elevation.is_empty())
            && !self.holds_private(progress);
        let ledger = self.ledger(handle, turn_id, progress);
        let (command, given) =
            Command::new(operation_id, call, ledger, progress.last_event, reaches_out);
        let catalog: &'a crate::tools::ToolCatalog = self.catalog;
        let watched = self.ledger(handle, turn_id, progress);
        self.commands.run(async move {
            let Given {
                stopped,
                stop: end,
                mut mark,
                keep,
                printed,
            } = given;
            let runs = async {
                let mut running =
                    std::pin::pin!(catalog.execute_until(prepared, Some(stopped), &mut mark));
                tokio::select! {
                    biased;
                    outcome = running.as_mut() => outcome,
                    () = raised(stop) => {
                        let _ = end.send(true);
                        running.await
                    }
                }
            };
            keep.outcome(watched.printing(operation_id, &printed, runs).await);
        });
        command
    }

    /// Whether the turn's task holds something private; taken to, where that cannot be read.
    pub(super) fn holds_private(&self, progress: &TurnProgress) -> bool {
        self.writer
            .database()
            .reader()
            .and_then(|reader| {
                oath_store::repository::taint::get(
                    &reader,
                    progress.task.id,
                    oath_core::task::TaintKind::PrivateData,
                )
            })
            .map_or(true, |taint| taint.is_some())
    }

    /// End each command given a network before its task held anything private.
    pub(super) async fn end_commands_before_taint(&self, progress: &TurnProgress) {
        for command in progress.commands.iter().filter(|one| one.reaches_out) {
            command.end(Some(PRIVATE_SINCE));
            command.ended().await;
        }
    }

    /// Record what each command that has ended came to, and give it to the model after the
    /// newest results.
    pub(super) fn collect_commands(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
    ) -> Result<(), StopReason> {
        while let Some(at) = progress.commands.iter().position(Command::has_ended) {
            let command = progress.commands.remove(at);
            if let Some(error) = command.unrecorded() {
                return Err(StopReason::Host(error));
            }
            let Some(outcome) = command.outcome() else {
                continue;
            };
            for usage in &outcome.spent {
                let _ = budget.record_usage(usage);
            }
            self.journal_outcome(handle, turn_id, progress, &outcome)?;
            progress.results.push(Observation {
                artifacts: outcome.artifacts.clone(),
                failed: outcome.status != OperationStatus::Completed,
                after: Some(progress.answering),
                ..said_of(&command, command.told(&outcome))
            });
            self.activate_recorded_constraints(handle, turn_id, progress)?;
        }
        Ok(())
    }

    /// Wait until the turn's person says something to it, looking as often as a call inside an
    /// execution looks for an answer, since another process may be where they say it.
    async fn spoken_to(&self, turn_id: TurnId) {
        while !self.is_spoken_to(turn_id) {
            tokio::time::sleep(crate::waits::ANSWER_POLL).await;
        }
    }

    /// Wait until one of the turn's commands has ended.
    pub(super) async fn one_ends(&self, progress: &TurnProgress) {
        let ending = progress
            .commands
            .iter()
            .map(|command| Box::pin(command.ended()));
        if ending.len() > 0 {
            futures_util::future::select_all(ending).await;
        }
    }

    /// Wait until one of the turn's commands has ended, its person has said something, it is
    /// cancelled or it has run for all it may, `left` of it, either of which ends them.
    pub(super) async fn a_command_ends(
        &self,
        turn_id: TurnId,
        progress: &TurnProgress,
        left: Option<Duration>,
    ) {
        tokio::select! {
            () = self.one_ends(progress) => {}
            () = self.the_turn_is_wanted(turn_id, left) => {}
        }
    }

    /// Carry out `exec.end`: the command it names is ended, and what it came to is given with
    /// the answer.
    pub(super) async fn end_command(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<bool, StopReason> {
        let named = serde_json::from_str::<serde_json::Value>(&call.arguments)
            .ok()
            .and_then(|asked| asked["call"].as_str().map(str::to_owned))
            .unwrap_or_default();
        let found = progress
            .commands
            .iter()
            .find(|command| command.id() == named);
        let (said, failed) = match found {
            Some(command) => {
                command.end(None);
                command.ended().await;
                (format!("{named} is ended; what it came to follows"), false)
            }
            None => (format!("no command of yours still runs as {named:?}"), true),
        };
        let answered = loop_call(turn_id, progress, call, failed);
        progress
            .observations
            .push(situation::observation_fragment(call.name.clone(), &said).answering(answered));
        self.collect_commands(handle, turn_id, progress, budget)?;
        Ok(!failed)
    }

    /// Carry out `exec.wait`: until the command it names has ended, or any has where it names
    /// none, or the time it gives has passed, or the turn has something else to hear. Says
    /// whether the turn is further for it.
    pub(super) async fn wait_for_command(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<bool, StopReason> {
        let began = std::time::Instant::now();
        let asked = WaitFor::read(&call.arguments, &progress.commands);
        let (said, failed, further) = match asked {
            Err(why) => (why, true, false),
            Ok(asked) => {
                let named = asked.named();
                let ended =
                    |one: &&Command| one.has_ended() && named.is_none_or(|named| one.id() == named);
                let it_ends = async {
                    match progress
                        .commands
                        .iter()
                        .find(|one| Some(one.id().as_str()) == named)
                    {
                        Some(command) => command.ended().await,
                        None => self.one_ends(progress).await,
                    }
                };
                let waited_out = async {
                    match asked.seconds {
                        Some(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
                        None => std::future::pending().await,
                    }
                };
                let left = budget.running_left(self.clock.now());
                tokio::select! {
                    biased;
                    () = it_ends => {}
                    () = waited_out => {}
                    () = self.the_turn_is_wanted(turn_id, left) => {}
                }
                let over: Vec<String> = progress
                    .commands
                    .iter()
                    .filter(ended)
                    .map(Command::id)
                    .collect();
                let waited = began.elapsed();
                if over.is_empty() {
                    let mut said =
                        format!("still running after you waited {} s:", waited.as_secs());
                    for command in &progress.commands {
                        said.push_str("\n- ");
                        said.push_str(&command.in_a_line());
                    }
                    (said, false, waited >= WORTH_WAITING)
                } else {
                    (
                        format!("{} has ended; what it came to follows", over.join(" and ")),
                        false,
                        true,
                    )
                }
            }
        };
        let answered = loop_call(turn_id, progress, call, failed);
        progress
            .observations
            .push(situation::observation_fragment(call.name.clone(), &said).answering(answered));
        self.collect_commands(handle, turn_id, progress, budget)?;
        Ok(further)
    }

    /// Wait until the turn's person has said something to it, it is cancelled, or it has run for
    /// all it may, `left` of it.
    async fn the_turn_is_wanted(&self, turn_id: TurnId, left: Option<Duration>) {
        let out_of_time = async {
            match left {
                Some(left) => tokio::time::sleep(left).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = out_of_time => {}
            () = self.spoken_to(turn_id) => {}
            () = self.cancellation.cancelled() => {}
        }
    }
}

/// What `exec.wait` is asked.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitFor {
    /// The call the command runs as; none, or none said, for whichever ends first.
    #[serde(default)]
    call: Option<String>,
    /// The most to wait.
    #[serde(default)]
    seconds: Option<u64>,
}

impl WaitFor {
    /// The one it names, where it names one.
    fn named(&self) -> Option<&str> {
        self.call.as_deref().filter(|call| !call.is_empty())
    }

    /// It, read from `arguments` and held to what runs: what its model is told otherwise.
    fn read(arguments: &str, commands: &[Command]) -> Result<Self, String> {
        let asked: Self = serde_json::from_str(arguments)
            .map_err(|error| format!("invalid arguments: {error}"))?;
        match asked.named() {
            _ if commands.is_empty() => Err("no command of yours still runs".to_owned()),
            Some(named) if !commands.iter().any(|one| one.id() == named) => {
                Err(format!("no command of yours still runs as {named:?}"))
            }
            _ => Ok(asked),
        }
    }
}

/// `text`, said of `command` as a result of its.
fn said_of(command: &Command, text: String) -> Observation {
    Observation {
        tool: command.call.name.clone(),
        operation_id: command.operation_id,
        text,
        artifacts: Vec::new(),
        shown: Vec::new(),
        sources: Vec::new(),
        failed: false,
        evidence: None,
        image: None,
        carried: false,
        notes: Vec::new(),
        asked: None,
        after: None,
    }
}
