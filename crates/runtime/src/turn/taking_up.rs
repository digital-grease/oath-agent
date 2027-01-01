//! What a turn holds while it waits, taken up once what it waited for has come: by a resumption,
//! the turn having waited durably, or in the turn itself, where a command of its runs on and it
//! waits beside that.
//!
//! A wait holds nothing that runs, so a turn never waits durably with a command running: until the
//! last has ended it waits here, at work, and goes on as soon as it can. What it waits for may be
//! its person's answers, a process, or the agents it gave work to, which run meanwhile.

use std::pin::pin;

use oath_core::event::DomainEvent;
use oath_core::ids::{ApprovalRequestId, ExtensionId, OperationId, PersonQuestionId, TurnId};
use oath_core::operation::OperationStatus;
use oath_core::session::LoopOutcome;
use oath_inference::contract::ToolCall;
use oath_store::repository::{approval as approval_repo, person_question, process};

use super::{
    CallOrigin, HeldAnswer, HeldCall, SessionHandle, StopReason, TurnProgress, TurnRunner,
};
use crate::agents::JoinTargets;
use crate::budget::TurnBudget;
use crate::situation;
use crate::tools::ToolOutcome;
use crate::waits::ANSWER_POLL;

/// What a turn held, each call to be decided now by what it waited for.
#[derive(Default)]
pub(super) struct TakingUp {
    /// The calls held for an answer.
    pub(super) held: Vec<HeldCall>,
    /// The joins, each with whether it is the host's own at the turn's end.
    pub(super) joins: Vec<(OperationId, ToolCall, bool)>,
    /// The waits for processes.
    pub(super) waits: Vec<(OperationId, ToolCall)>,
    /// The calls held for a sign-in.
    pub(super) sign_ins: Vec<(OperationId, ToolCall, ExtensionId)>,
}

/// What a turn waits for beside its commands.
#[derive(Debug)]
struct Awaited {
    approvals: Vec<ApprovalRequestId>,
    question: Option<PersonQuestionId>,
    joins: Vec<JoinTargets>,
    processes: Vec<Vec<oath_core::ids::ProcessId>>,
    /// Whether it also waits for what can only be waited for durably: a sign-in, its parent's
    /// answer, or its session to be resumed.
    durably: bool,
}

impl Awaited {
    fn by(progress: &TurnProgress) -> Self {
        Self {
            approvals: progress.held.iter().map(|(id, _)| *id).collect(),
            question: progress.asked,
            joins: progress.held_joins.iter().map(|(_, t)| t.clone()).collect(),
            processes: progress
                .held_waits
                .iter()
                .map(|(_, processes)| processes.clone())
                .collect(),
            durably: progress.paused
                || progress.awaiting.is_some()
                || !progress.held_sign_ins.is_empty(),
        }
    }
}

impl TurnRunner<'_> {
    /// Let the turn's commands end before it does, or before it waits: ended where it is over,
    /// and where its person stops it or has it hear them at once. Nothing where the turn, which
    /// was to wait, goes on: what it waited for has come while a command still ran.
    pub(super) async fn settle_commands(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        mut stop: Result<LoopOutcome, StopReason>,
    ) -> Option<Result<LoopOutcome, StopReason>> {
        while matches!(stop, Ok(LoopOutcome::Waiting)) && !progress.commands.is_empty() {
            let awaited = Awaited::by(progress);
            let (settle, settling) = tokio::sync::watch::channel(false);
            let mut over = pin!(self.over_beside(handle, turn_id, &awaited, settling));
            // Whether what it waited for has come, rather than its commands having ended.
            let came = loop {
                tokio::select! {
                    biased;
                    () = self.one_ends(progress), if !progress.commands.is_empty() => {
                        if let Err(error) =
                            self.collect_commands(handle, turn_id, progress, budget)
                        {
                            return Some(Err(error));
                        }
                    }
                    () = self.cancellation.cancelled(), if !progress.commands.is_empty() => {
                        self.end_all(progress).await;
                    }
                    () = self.told_now(handle, turn_id), if !progress.commands.is_empty() => {
                        self.end_all(progress).await;
                    }
                    came = &mut over => break came,
                }
                // Nothing runs on: it waits durably, once an agent of its at work has finished
                // the turn it is in, which nothing leaves in its middle.
                if progress.commands.is_empty() {
                    let _ = settle.send(true);
                    if awaited.joins.is_empty() {
                        break false;
                    }
                }
            };
            if !came || self.cancellation.is_cancelled() {
                break;
            }
            let taking = match self.taken_from(handle, progress) {
                Ok(taking) => taking,
                Err(error) => return Some(Err(StopReason::Host(error))),
            };
            match Box::pin(self.take_up(handle, turn_id, progress, budget, taking)).await {
                None => return None,
                Some(again) => stop = again,
            }
        }
        // Over, or nothing runs on.
        self.end_all(progress).await;
        match self.collect_commands(handle, turn_id, progress, budget) {
            Ok(()) => Some(stop),
            Err(error) => Some(stop.and(Err(error))),
        }
    }

    /// End every command of the turn's, and wait until each has.
    async fn end_all(&self, progress: &TurnProgress) {
        for command in &progress.commands {
            command.end(None);
        }
        for command in &progress.commands {
            command.ended().await;
        }
    }

    /// Wait until all that `awaited` names has come, its agents' work done meanwhile: whether it
    /// has, `settling` ending the wait otherwise.
    async fn over_beside(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        awaited: &Awaited,
        settling: tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        if awaited.durably {
            std::future::pending::<()>().await;
        }
        let settled = settling.clone();
        let over = || *settled.borrow() || self.has_come(handle, turn_id, awaited);
        while !over() {
            if !awaited.joins.is_empty()
                && let Some(children) = self.children
            {
                // One that cannot be run is told by the join itself.
                let _ = children
                    .run_while_joined(&self.cancellation, settling.clone(), &over)
                    .await;
                if over() {
                    break;
                }
            }
            tokio::time::sleep(ANSWER_POLL).await;
        }
        !*settling.borrow()
    }

    /// Whether everything `awaited` names has come. What cannot be read has not.
    fn has_come(&self, handle: &SessionHandle, turn_id: TurnId, awaited: &Awaited) -> bool {
        let Ok(reader) = self.writer.database().reader() else {
            return false;
        };
        let answered = awaited.approvals.iter().all(|id| {
            approval_repo::get(&reader, *id).is_ok_and(|approval| {
                approval.is_none_or(|approval| {
                    approval.status != oath_core::capability::ApprovalStatus::Pending
                })
            })
        });
        let told = awaited.question.is_none_or(|id| {
            person_question::get(&reader, id).is_ok_and(|question| {
                question.is_none_or(|question| {
                    question.status != oath_core::session::PersonQuestionStatus::Pending
                })
            })
        });
        if !answered || !told {
            return false;
        }
        if awaited.joins.is_empty() && awaited.processes.is_empty() {
            return true;
        }
        // Its person's words end a wait for these.
        if self.is_spoken_to(turn_id) {
            return true;
        }
        let joined = awaited.joins.iter().all(|targets| {
            self.catalog
                .pending_children(targets)
                .is_ok_and(|pending| pending.is_empty())
                || crate::messages::wake_messages(self.writer.database(), handle.agent_id, targets)
                    .is_ok_and(|wake| !wake.is_empty())
        });
        joined
            && awaited.processes.iter().all(|named| {
                named.iter().any(|id| {
                    process::get(&reader, *id).is_ok_and(|process| {
                        process.is_none_or(|process| process.status.is_terminal())
                    })
                })
            })
    }

    /// What `progress` holds, each call with what became of what it waited for; its person's
    /// answer to what it asked given to its model.
    fn taken_from(
        &self,
        handle: &SessionHandle,
        progress: &mut TurnProgress,
    ) -> crate::error::RuntimeResult<TakingUp> {
        use oath_core::capability::{ApprovalResolution, ApprovalStatus};
        use oath_core::session::PersonQuestionStatus;
        let reader = self.writer.database().reader()?;
        if let Some(asked) = progress.asked.take()
            && let Some(question) = person_question::get(&reader, asked)?
            && question.status == PersonQuestionStatus::Answered
        {
            let answers = self.events.read(&oath_store::EventQuery {
                event_type: oath_core::event::EventType::new("session.question.answered").ok(),
                ..oath_store::EventQuery::for_session(handle.session_id)
            })?;
            let (files, declined) = answers
                .into_iter()
                .find_map(|event| match event.payload {
                    DomainEvent::PersonQuestionAnswered(answer) if answer.question_id == asked => {
                        Some((answer.files, answer.declined))
                    }
                    _ => None,
                })
                .unwrap_or_default();
            let text = format!(
                "{}{}",
                crate::questions::answered(&question, declined),
                crate::questions::answered_with(&files, &|artifact| {
                    String::from_utf8(self.artifacts.get(artifact).ok()?).ok()
                })
            );
            let fragment = situation::observation_fragment(crate::questions::TOOL, &text);
            progress
                .observations
                .push(match progress.asked_call.take() {
                    Some(call) => fragment.answering(call),
                    None => fragment,
                });
            progress.given.get_or_insert_default().extend(
                files
                    .into_iter()
                    .filter(|file| !file.media_type.starts_with("text/"))
                    .map(crate::given::ToLook::from),
            );
        }
        let mut taking = TakingUp::default();
        for (approval_id, operation_id) in std::mem::take(&mut progress.held) {
            let Some(call) = progress.kept_calls.remove(&operation_id) else {
                continue;
            };
            let approval = approval_repo::get(&reader, approval_id)?;
            let answer = match approval.map(|one| (one.status, one.resolution)) {
                Some((ApprovalStatus::Resolved, Some(ApprovalResolution::Denied))) => {
                    HeldAnswer::Denied
                }
                Some((ApprovalStatus::Resolved, Some(_))) => HeldAnswer::Granted,
                _ => HeldAnswer::Unanswered,
            };
            taking.held.push(HeldCall {
                operation_id,
                approval_id,
                call,
                answer,
            });
        }
        for (operation_id, _) in std::mem::take(&mut progress.held_joins) {
            if let Some(call) = progress.kept_calls.remove(&operation_id) {
                taking.joins.push((operation_id, call, false));
            }
        }
        for (operation_id, _) in std::mem::take(&mut progress.held_waits) {
            if let Some(call) = progress.kept_calls.remove(&operation_id) {
                taking.waits.push((operation_id, call));
            }
        }
        Ok(taking)
    }

    /// Take up what a turn held: each held call decided by its own answer, then the joins, the
    /// waits for processes and the calls held for a sign-in, each prepared again and run. Why the
    /// turn stops, where it does; nothing where it goes on.
    pub(super) async fn take_up(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        taking: TakingUp,
    ) -> Option<Result<LoopOutcome, StopReason>> {
        let TakingUp {
            held,
            joins,
            waits,
            sign_ins,
        } = taking;
        let mut stop = None;
        let mut held = held.into_iter();
        for call in held.by_ref() {
            if self.cancellation.is_cancelled() {
                stop = Some(Ok(LoopOutcome::Cancelled));
                progress.held.push((call.approval_id, call.operation_id));
                break;
            }
            // A call's own answer decides it: one answered no, or never
            // answered, is refused without asking the broker, where a grant
            // another answer minted could otherwise run it. So is one whose
            // task ended in the response that held it: nothing it was allowed
            // for is still live.
            let refusal = match call.answer {
                HeldAnswer::Granted if progress.state.status.is_terminal() => Some((
                    "its task ended before it could run".to_owned(),
                    OperationStatus::Failed,
                )),
                HeldAnswer::Granted => None,
                HeldAnswer::Denied => Some((
                    "the person asked denied it".to_owned(),
                    OperationStatus::Failed,
                )),
                HeldAnswer::Unanswered => Some((
                    "the approval it waited for expired without an answer".to_owned(),
                    OperationStatus::Failed,
                )),
            };
            if refusal.is_none() {
                match self
                    .authorize_and_run(
                        handle,
                        turn_id,
                        progress,
                        budget,
                        call.operation_id,
                        &call.call,
                        &CallOrigin::Model,
                    )
                    .await
                {
                    // Settled: whatever its answer minted and it did not
                    // spend, because it was refused before it was
                    // authorized, is revoked.
                    Ok(Some(_)) => {
                        if let Err(error) =
                            self.revoke_unspent_answer(handle, progress, call.approval_id)
                        {
                            stop = Some(Err(StopReason::Host(error)));
                            break;
                        }
                    }
                    // Asked again: the answer covered one capability and the
                    // call needs another, which is a new question.
                    Ok(None) => {
                        stop = Some(Ok(LoopOutcome::Waiting));
                        break;
                    }
                    Err(reason) => {
                        stop = Some(Err(reason));
                        break;
                    }
                }
            } else if let Some((why, status)) = refusal {
                let refused = ToolOutcome {
                    operation_id: call.operation_id,
                    kind: call.call.name.clone(),
                    recovery_strategy: self
                        .catalog
                        .recovery_of(&call.call.name, &call.call.arguments),
                    status,
                    observation: format!("{} was not run: {why}", call.call.name),
                    error: Some(why),
                    artifacts: Vec::new(),
                    denied: true,
                    approval_required: None,
                    value: None,
                    error_kind: Some("denied"),
                    sources: Vec::new(),
                    read_messages: Vec::new(),
                    state: Vec::new(),
                    evidence_authority: None,
                    viewed: Vec::new(),
                    spent: Vec::new(),
                    needs_sign_in: false,
                    taints: Vec::new(),
                    to_find: Vec::new(),
                };
                if let Err(reason) = self
                    .record_tool_outcome(handle, turn_id, progress, &call.call, &refused, true)
                    .and_then(|()| {
                        self.revoke_unspent_answer(handle, progress, call.approval_id)
                            .map_err(StopReason::Host)
                    })
                {
                    stop = Some(Err(reason));
                    break;
                }
            }
        }
        // The joins it held run now, against the children they waited for.
        let mut joins = joins.into_iter();
        if stop.is_none() {
            for (operation_id, call, at_turn_end) in joins.by_ref() {
                if self.cancellation.is_cancelled() {
                    progress
                        .held_joins
                        .push((operation_id, crate::agents::JoinTargets::default()));
                    stop = Some(Ok(LoopOutcome::Cancelled));
                    break;
                }
                match self
                    .authorize_and_run(
                        handle,
                        turn_id,
                        progress,
                        budget,
                        operation_id,
                        &call,
                        CallOrigin::of_join(at_turn_end),
                    )
                    .await
                {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        stop = Some(Ok(LoopOutcome::Waiting));
                        break;
                    }
                    Err(reason) => {
                        stop = Some(Err(reason));
                        break;
                    }
                }
            }
        }
        // The waits it held for processes run now, each answering with how
        // its processes did.
        let mut waits = waits.into_iter();
        if stop.is_none() {
            for (operation_id, call) in waits.by_ref() {
                if self.cancellation.is_cancelled() {
                    progress.held_waits.push((operation_id, Vec::new()));
                    stop = Some(Ok(LoopOutcome::Cancelled));
                    break;
                }
                match self
                    .authorize_and_run(
                        handle,
                        turn_id,
                        progress,
                        budget,
                        operation_id,
                        &call,
                        &CallOrigin::Model,
                    )
                    .await
                {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        stop = Some(Ok(LoopOutcome::Waiting));
                        break;
                    }
                    Err(reason) => {
                        stop = Some(Err(reason));
                        break;
                    }
                }
            }
        }
        // The calls it held for a sign-in are prepared again now: each is
        // sent once if its integration needs no sign-in now, held again if
        // it still does, and one the person declined ended already, its
        // failure among the turn's history.
        let mut sign_ins = sign_ins.into_iter();
        if stop.is_none() {
            // Each held call runs, as a response's calls each run when one
            // is held (`execute`), and the turn then waits on what it holds.
            let mut held_again = false;
            for (operation_id, call, integration) in sign_ins.by_ref() {
                if self.cancellation.is_cancelled() {
                    progress.held_sign_ins.push((operation_id, integration));
                    stop = Some(Ok(LoopOutcome::Cancelled));
                    break;
                }
                match self
                    .authorize_and_run(
                        handle,
                        turn_id,
                        progress,
                        budget,
                        operation_id,
                        &call,
                        &CallOrigin::Model,
                    )
                    .await
                {
                    Ok(Some(_)) => {}
                    Ok(None) => held_again = true,
                    Err(reason) => {
                        stop = Some(Err(reason));
                        break;
                    }
                }
            }
            // Held again: the turn waits on what it now holds.
            if stop.is_none() && held_again {
                stop = Some(Ok(LoopOutcome::Waiting));
            }
        }
        // Stopped short of a new wait: the calls not reached end with the
        // turn, recorded cancelled by `finish`. A new wait leaves them
        // requested, for the next resumption to decide.
        if matches!(stop, Some(Ok(LoopOutcome::Cancelled)) | Some(Err(_))) {
            progress
                .held
                .extend(held.map(|call| (call.approval_id, call.operation_id)));
            // And the joins and waits not reached likewise.
            progress.held_joins.extend(
                joins.map(|(operation_id, _, _)| {
                    (operation_id, crate::agents::JoinTargets::default())
                }),
            );
            progress
                .held_waits
                .extend(waits.map(|(operation_id, _)| (operation_id, Vec::new())));
            progress
                .held_sign_ins
                .extend(sign_ins.map(|(operation_id, _, integration)| (operation_id, integration)));
        } else if matches!(stop, Some(Ok(LoopOutcome::Waiting))) {
            // The answered calls not reached stay requested, and the new
            // wait names their questions, so the next resumption decides
            // each by its own answer, never taking one for a call held for
            // a sign-in.
            progress
                .held
                .extend(held.map(|call| (call.approval_id, call.operation_id)));
            // And the calls held for a sign-in not reached, still held.
            progress
                .held_sign_ins
                .extend(sign_ins.map(|(operation_id, _, integration)| (operation_id, integration)));
            // A new wait carries the joins not reached, with the children
            // each waits for, so the next `turn.waiting` still names them and
            // the next resumption shows their results.
            for (operation_id, call, _) in joins {
                let targets = serde_json::from_str::<crate::agents::JoinRequest>(&call.arguments)
                    .map(|request| crate::agents::JoinTargets {
                        agents: request.agent_ids,
                        remote: request.remote_task_ids,
                        programs: request.program_task_ids,
                    })
                    .unwrap_or_default();
                progress.held_joins.push((operation_id, targets));
            }
            // And the waits not reached, with the processes each names.
            for (operation_id, call) in waits {
                let process_ids = serde_json::from_str::<serde_json::Value>(&call.arguments)
                    .ok()
                    .and_then(|v| serde_json::from_value(v["process_ids"].clone()).ok())
                    .unwrap_or_default();
                progress.held_waits.push((operation_id, process_ids));
            }
        }
        stop
    }
}
