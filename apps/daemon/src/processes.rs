//! A person and the programs their agents keep running, between the protocol and the runtime.

use std::time::Duration;

use oath_core::ids::PrincipalId;
use oath_protocol::processes::{
    KeptEnd, KeptEndState, KeptProcess, MAX_LOOK_BYTES, MAX_LOOK_WAIT_MS, ProcessAct,
    ProcessActParams, ProcessActResult, ProcessListParams, ProcessListResult, ProcessLookParams,
    ProcessLookResult, ProcessTypeParams, ProcessTypeResult,
};
use oath_runtime::RuntimeResult;
use oath_runtime::kept::{Act, End, Kept, KeptPrograms, Typed};

use crate::error::{DaemonError, DaemonResult};

/// How many of one connection's looks may wait at once. One more is answered with what there is, so
/// that following never takes all that a connection may ask for at a time.
pub(crate) const WAITING_LOOKS: usize = 4;

/// The kept programs of `runtime`.
pub(crate) fn of(runtime: &dyn oath_runtime::SessionRuntime) -> DaemonResult<KeptPrograms> {
    runtime.kept_programs().ok_or_else(|| {
        DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
            "this host keeps no program running".to_owned(),
        ))
    })
}

fn end(end: End) -> KeptEnd {
    KeptEnd {
        state: KeptEndState::of(end.status),
        exit_code: end.exit_code,
        at: end.at,
        by_person: end.by_person,
    }
}

fn kept(one: Kept) -> KeptProcess {
    KeptProcess {
        process_id: one.id,
        agent_id: one.keeper.agent_id,
        worker: one.keeper.worker,
        program_task_id: one.keeper.program_task,
        command: one.command,
        started_at: one.started_at,
        last_line: one.last_line,
        ended: one.ended.map(end),
    }
}

/// `process.list`, for `by`.
pub(crate) fn list(
    kept_here: &KeptPrograms,
    by: PrincipalId,
    params: &ProcessListParams,
) -> RuntimeResult<ProcessListResult> {
    let processes = kept_here
        .of_session(by, params.session_id)?
        .into_iter()
        .map(kept)
        .collect();
    Ok(ProcessListResult { processes })
}

/// `process.look`, for `by`: waiting where `may_wait`.
pub(crate) async fn look(
    kept_here: &KeptPrograms,
    by: PrincipalId,
    params: &ProcessLookParams,
    may_wait: bool,
) -> RuntimeResult<ProcessLookResult> {
    let most = params.most.unwrap_or(MAX_LOOK_BYTES).min(MAX_LOOK_BYTES);
    let wait = if may_wait {
        params.wait_ms.min(MAX_LOOK_WAIT_MS)
    } else {
        0
    };
    let looked = kept_here
        .look(
            by,
            params.process_id,
            params.from,
            usize::try_from(most).unwrap_or(usize::MAX),
            Duration::from_millis(u64::from(wait)),
        )
        .await?;
    Ok(ProcessLookResult {
        from: looked.from,
        to: looked.to,
        text: looked.text,
        skipped: looked.skipped,
        more: looked.more,
        ended: looked.ended.map(end),
        from_record: looked.from_record,
    })
}

/// `process.act`, as `by`.
pub(crate) async fn act(
    kept_here: &KeptPrograms,
    by: PrincipalId,
    params: &ProcessActParams,
) -> RuntimeResult<ProcessActResult> {
    let act = match params.act {
        ProcessAct::Stop => Act::Stop,
        ProcessAct::StopNow => Act::StopNow,
        ProcessAct::Interrupt => Act::Interrupt,
        ProcessAct::Reload => Act::Reload,
    };
    let ended = kept_here.act(by, params.process_id, act).await?;
    Ok(ProcessActResult {
        ended: ended.map(end),
    })
}

/// `process.type`, as `by`.
pub(crate) async fn type_to(
    kept_here: &KeptPrograms,
    by: PrincipalId,
    params: ProcessTypeParams,
) -> RuntimeResult<ProcessTypeResult> {
    kept_here
        .type_to(
            by,
            params.process_id,
            Typed {
                secret: params.secret,
                line: params.line,
                close: params.close,
                ..Typed::words(params.text)
            },
        )
        .await?;
    Ok(ProcessTypeResult {})
}
