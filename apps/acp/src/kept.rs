//! `/processes` in an editor: the programs a person's agents keep running. What one prints is a tool
//! call of its own, written again as more comes; the rest is said as the agent says things.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::ids::{ProcessId, SessionId, short_form};
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response};
use oath_protocol::processes::{
    KeptProcess, MAX_LOOK_WAIT_MS, OfProcesses, Printed, ProcessActParams, ProcessListParams,
    ProcessLookParams, ProcessTypeParams, end_words, how, label, listed, of_processes,
};

use crate::adapter::{Adapter, host_error, mismatched};
use crate::rpc::RpcError;
use crate::translate::fenced;
use crate::wire::{
    ContentBlock, PromptResponse, SessionUpdate, StopReason, ToolCall, ToolCallContent,
    ToolCallStatus, ToolCallUpdate, ToolKind,
};

/// The command, as an editor has it.
pub(crate) const NAME: &str = "/processes";

/// The most of what one prints its call holds: it is sent whole each time.
const SHOWN_BYTES: usize = 8 * 1024;

/// The longest between two writings of a call, however long its program has run.
const AT_LEAST_EVERY: Duration = Duration::from_secs(5);

/// How long to leave a call as it is, followed for `long`: what is new matters less the longer it
/// has been, and an editor draws each writing whole.
fn pace(long: Duration) -> Duration {
    (long / 40).clamp(Duration::from_millis(250), AT_LEAST_EVERY)
}

/// The latest of `lines`, no more than [`SHOWN_BYTES`] of them.
fn latest(lines: &mut Vec<String>) {
    let mut room = SHOWN_BYTES;
    let kept = lines
        .iter()
        .rev()
        .take_while(|line| {
            let fits = line.len() < room;
            room = room.saturating_sub(line.len() + 1);
            fits
        })
        .count();
    lines.drain(..lines.len() - kept.max(1).min(lines.len()));
}

/// The last of `text` that a call holds, a line with no end among it.
fn last_part(text: String) -> String {
    let over = text.len().saturating_sub(SHOWN_BYTES);
    if over == 0 {
        return text;
    }
    let from = (over..text.len()).find(|at| text.is_char_boundary(*at));
    format!("…{}", &text[from.unwrap_or(text.len())..])
}

impl Adapter {
    /// What the person asks of the programs their agents keep running, `rest` being what follows
    /// [`NAME`]. The prompt ends once it is done, or begun to be shown.
    pub(crate) async fn ask_of_processes(
        self: &Arc<Self>,
        session_id: SessionId,
        rest: &str,
    ) -> Result<PromptResponse, RpcError> {
        self.held(session_id)?;
        let client = self.host(None).await?;
        self.refollow(&client, session_id).await?;
        let host = self.usable(session_id)?;
        let request = Request::ProcessList(ProcessListParams { session_id: host });
        let kept = match client.call(request).await {
            Ok(Response::ProcessList(listed)) => listed.processes,
            Ok(_) => return Err(mismatched("process.list")),
            Err(error) => return Err(host_error(error)),
        };
        let asked = of_processes(&kept, rest, NAME).map_err(RpcError::invalid_params)?;
        let named = |id: ProcessId| {
            let one = kept.iter().find(|one| one.process_id == id);
            one.map_or_else(|| id.to_string(), label)
        };
        let said = match asked {
            OfProcesses::List => {
                // One is followed at a time, and a list is asked for by whoever is done with it.
                self.follows(session_id, None);
                let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
                fenced(&listed(&kept, now, &how(NAME)).join("\n"))
            }
            OfProcesses::Show(id) => {
                let Some(one) = kept.iter().find(|one| one.process_id == id) else {
                    return Err(RpcError::invalid_params("no such program"));
                };
                self.show_process(&client, session_id, one).await;
                return Ok(done());
            }
            OfProcesses::Act(process_id, act) => {
                let request = Request::ProcessAct(ProcessActParams { process_id, act });
                match client.call(request).await {
                    Ok(Response::ProcessAct(came)) => match came.ended {
                        Some(end) => format!("{}: {}", named(process_id), end_words(&end)),
                        None => format!("{} is told; it runs on", named(process_id)),
                    },
                    Ok(_) => return Err(mismatched("process.act")),
                    Err(error) => return Err(host_error(error)),
                }
            }
            OfProcesses::TypeHidden(_) => {
                return Err(RpcError::invalid_params(format!(
                    "an editor shows what you type and keeps it: type a secret at a terminal, with \
                     `oath process type <which> --hidden`, or in the shell, with \
                     `:{} type --hidden`",
                    NAME.trim_start_matches('/')
                )));
            }
            OfProcesses::Type(process_id, text, line) => {
                let typed = ProcessTypeParams {
                    process_id,
                    text,
                    line,
                    secret: false,
                    close: false,
                };
                type_to(&client, typed).await?;
                format!("typed to {}", named(process_id))
            }
            OfProcesses::Close(process_id) => {
                let typed = ProcessTypeParams {
                    process_id,
                    text: String::new(),
                    line: false,
                    secret: false,
                    close: true,
                };
                type_to(&client, typed).await?;
                format!("the input of {} is ended", named(process_id))
            }
        };
        self.update(
            session_id,
            SessionUpdate::AgentMessageChunk {
                content: ContentBlock::text(said),
                message_id: None,
            },
        )
        .await;
        Ok(done())
    }

    /// Have `session_id` follow what `next` ends, or nothing: what it followed before is told.
    fn follows(&self, session_id: SessionId, next: Option<tokio::sync::oneshot::Sender<()>>) {
        let mut following = self
            .following
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // What is let go of ends, whoever held it.
        match next {
            Some(next) => following.insert(session_id, next),
            None => following.remove(&session_id),
        };
    }

    /// Show what `one` prints as a call of its own, and write it again as more comes: until it
    /// ends, another is asked for, or the session is closed.
    async fn show_process(
        self: &Arc<Self>,
        client: &Arc<Client>,
        session_id: SessionId,
        one: &KeptProcess,
    ) {
        static SHOWN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nth = SHOWN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let call = format!("kept_{}_{nth}", short_form(&one.process_id));
        self.update(
            session_id,
            SessionUpdate::ToolCall(ToolCall {
                tool_call_id: call.clone(),
                title: label(one),
                name: None,
                kind: ToolKind::Execute,
                status: ToolCallStatus::InProgress,
                locations: Vec::new(),
                raw_input: None,
            }),
        )
        .await;
        let (held, let_go) = tokio::sync::oneshot::channel();
        self.follows(session_id, Some(held));
        let (me, client, id) = (Arc::downgrade(self), Arc::clone(client), one.process_id);
        tokio::spawn(async move {
            let Some(adapter) = me.upgrade() else { return };
            let status = tokio::select! {
                status = adapter.follow_process(&client, session_id, id, &call) => status,
                // Another is asked for: what it showed stays, and it is not said to have ended.
                _ = let_go => ToolCallStatus::Completed,
            };
            let last = ToolCallUpdate {
                tool_call_id: call,
                status: Some(status),
                ..ToolCallUpdate::default()
            };
            adapter
                .update(session_id, SessionUpdate::ToolCallUpdate(last))
                .await;
        });
    }

    /// Write `call` again each time `id` has printed more, until it ends: how the call came out.
    async fn follow_process(
        &self,
        client: &Client,
        session_id: SessionId,
        id: ProcessId,
        call: &str,
    ) -> ToolCallStatus {
        let began = Instant::now();
        let (mut printed, mut lines, mut from) = (Printed::default(), Vec::new(), None);
        loop {
            let request = Request::ProcessLook(ProcessLookParams {
                process_id: id,
                from,
                most: None,
                wait_ms: if from.is_some() { MAX_LOOK_WAIT_MS } else { 0 },
            });
            let first = from.is_none();
            let (more, status) = match client.call(request).await {
                Ok(Response::ProcessLook(look)) => {
                    let more = from != Some(look.to);
                    from = Some(look.to);
                    lines.extend(printed.more(&look.text));
                    if look.more {
                        // Only the latest is shown, so the rest is read before it is.
                        latest(&mut lines);
                        continue;
                    }
                    if let Some(end) = &look.ended {
                        lines.extend(std::mem::take(&mut printed).unfinished());
                        lines.push(format!("({})", end_words(end)));
                    }
                    (more, look.ended.map(|_| ToolCallStatus::Completed))
                }
                Ok(_) => {
                    lines.push("(the host answered something else)".to_owned());
                    (true, Some(ToolCallStatus::Failed))
                }
                Err(error) => {
                    lines.push(format!("({})", host_error(error).message));
                    (true, Some(ToolCallStatus::Failed))
                }
            };
            latest(&mut lines);
            if first || more || status.is_some() {
                let shown: Vec<String> =
                    lines.iter().cloned().chain(printed.unfinished()).collect();
                let text = if shown.is_empty() {
                    "(it has printed nothing yet)".to_owned()
                } else {
                    last_part(shown.join("\n"))
                };
                let update = ToolCallUpdate {
                    tool_call_id: call.to_owned(),
                    content: Some(vec![ToolCallContent::text(fenced(&text))]),
                    ..ToolCallUpdate::default()
                };
                self.update(session_id, SessionUpdate::ToolCallUpdate(update))
                    .await;
            }
            if let Some(status) = status {
                return status;
            }
            if self.held(session_id).is_err() {
                return ToolCallStatus::Completed;
            }
            tokio::time::sleep(pace(began.elapsed())).await;
        }
    }
}

async fn type_to(client: &Client, typed: ProcessTypeParams) -> Result<(), RpcError> {
    match client.call(Request::ProcessType(typed)).await {
        Ok(Response::ProcessType(_)) => Ok(()),
        Ok(_) => Err(mismatched("process.type")),
        Err(error) => Err(host_error(error)),
    }
}

const fn done() -> PromptResponse {
    PromptResponse {
        stop_reason: StopReason::EndTurn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A call holds the latest lines that fit it, and one too long for it all the same.
    #[test]
    fn a_call_holds_the_latest_lines_and_is_written_again_less_often_the_longer_it_is_followed() {
        let mut lines: Vec<String> = (0..3_000).map(|at| format!("line {at}")).collect();
        latest(&mut lines);
        assert_eq!(lines.last().unwrap(), "line 2999");
        let bytes: usize = lines.iter().map(|line| line.len() + 1).sum();
        assert!(bytes <= SHOWN_BYTES && bytes > SHOWN_BYTES - 20, "{bytes}");
        let mut long = vec!["a".to_owned(), "b".repeat(SHOWN_BYTES * 2)];
        latest(&mut long);
        assert_eq!(long.len(), 1);
        latest(&mut Vec::new());
        let shown = last_part("\u{e9}".repeat(SHOWN_BYTES));
        assert!(
            shown.len() <= SHOWN_BYTES + '…'.len_utf8(),
            "{}",
            shown.len()
        );
        assert_eq!(last_part("short".to_owned()), "short");
        assert_eq!(pace(Duration::ZERO), Duration::from_millis(250));
        assert_eq!(pace(Duration::from_secs(3_600)), AT_LEAST_EVERY);
    }
}
