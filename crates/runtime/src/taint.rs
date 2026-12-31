//! Private-data taint's spread: which results taint a task, recorded with
//! the result that carried the data.
//!
//! A task is tainted, once per task, kind and source, by `task.tainted` and its
//! `TaskTaint` committed in the same transaction as the result that caused
//! it, so a host that stops after the result is recorded finds the taint at its
//! next start, and one that stops before has recorded neither:
//!
//! - **a read from a private source**: a call's result, a resource read, a
//!   prompt its person invoked, of an integration whose configuration says
//!   `data = "private"`; and a remote agent's task, whose local task is
//!   tainted when it is delegated to a private remote agent, since all it
//!   will ever return is that agent's; and a list of steps at a site its person
//!   is signed in to for their agents;
//! - **a tainted task's result, message or change set**, when another task
//!   receives it: a parent joining a child's or a remote task's result, any
//!   recipient reading a message its sender's task was tainted when sent
//!   and still is, and a parent publishing a change set its maker's task was
//!   tainted for;
//! - **a delegation from a tainted task**, tainting the child at its
//!   admission, and a verifier admitted for a tainted maker's change set;
//! - **a fork of a tainted task**, at its cut.
//!
//! A taint is never cleared within its task: nothing here or in the store
//! updates or deletes one, it is not a field of `TaskState`, so no
//! `task.update` touches it, and a new task begins clean. What it
//! constrains is the broker's ([`oath_execution::taint`]).
//!
//! **Not built**: taint from file reads, memory or a kernel, and tainted
//! context kept from cloud deployments.

use oath_core::event::{DomainEvent, NewEvent, NewEventBuilder, StreamRef, TaskTainted};
use oath_core::extension::DataClass;
use oath_core::ids::{ExtensionId, OperationId, TaskId};
use oath_core::task::{TaintKind, TaintSource, TaskTaint};
use oath_core::time::Timestamp;
use oath_store::repository::taint as taint_repo;
use oath_store::{Database, StateMutation};

use crate::error::RuntimeResult;

/// A taint a result carries into a task, before it is recorded there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tainting {
    /// What it says.
    pub kind: TaintKind,
    /// Whose the data is.
    pub source: TaintSource,
    /// The read it descends from; absent for a prompt a person invoked.
    pub operation_id: Option<OperationId>,
    /// The task it passes from, absent for the task's own read.
    pub from_task_id: Option<TaskId>,
}

impl Tainting {
    /// The taint a read from `integration_id` carries, by `operation_id`,
    /// when its configuration's `data` marks it private
    /// ([`oath_core::extension::taints_on_read`]); `None` otherwise.
    #[must_use]
    pub fn on_read(
        integration_id: ExtensionId,
        data: Option<DataClass>,
        operation_id: Option<OperationId>,
    ) -> Option<Self> {
        oath_core::extension::taints_on_read(data).then_some(Self {
            kind: TaintKind::PrivateData,
            source: TaintSource::Integration(integration_id),
            operation_id,
            from_task_id: None,
        })
    }

    /// The taint a read of a page at `site` carries, where its person is signed
    /// in there for their agents, by `operation_id`.
    #[must_use]
    pub fn on_site(site: &str, operation_id: OperationId) -> Self {
        Self {
            kind: TaintKind::PrivateData,
            source: TaintSource::Site(site.to_owned()),
            operation_id: Some(operation_id),
            from_task_id: None,
        }
    }

    /// `taint`, passed on from its task: its source and its read carried
    /// unchanged, naming the task it passes from.
    #[must_use]
    pub fn passed(taint: &TaskTaint) -> Self {
        Self {
            kind: taint.kind,
            source: taint.source.clone(),
            operation_id: taint.operation_id,
            from_task_id: Some(taint.task_id),
        }
    }
}

/// What `from`'s taints pass on to a task that receives from it: each of
/// them, passed ([`Tainting::passed`]).
///
/// # Errors
///
/// Returns the store's error.
pub fn passed_from(db: &Database, from: TaskId) -> RuntimeResult<Vec<Tainting>> {
    Ok(taint_repo::for_task(&db.reader()?, from)?
        .iter()
        .map(Tainting::passed)
        .collect())
}

/// The taints `candidates` would newly record on `task_id` at `now`: the
/// first of each kind and source the task does not already hold, once per task,
/// kind and source, and never one passing from the task itself.
///
/// Read before the commit it joins: a task's results are committed one at
/// a time, by its own turn or at its own creation, so nothing records a
/// taint on it between this read and that commit.
///
/// # Errors
///
/// Returns the store's error.
pub fn new_taints(
    db: &Database,
    task_id: TaskId,
    candidates: &[Tainting],
    now: Timestamp,
) -> RuntimeResult<Vec<TaskTaint>> {
    let held = taint_repo::for_task(&db.reader()?, task_id)?;
    let mut out: Vec<TaskTaint> = Vec::new();
    for candidate in candidates {
        if candidate.from_task_id == Some(task_id)
            || held
                .iter()
                .chain(&out)
                .any(|taint| taint.kind == candidate.kind && taint.source == candidate.source)
        {
            continue;
        }
        out.push(TaskTaint {
            task_id,
            kind: candidate.kind,
            source: candidate.source.clone(),
            operation_id: candidate.operation_id,
            from_task_id: candidate.from_task_id,
            tainted_at: now,
        });
    }
    Ok(out)
}

/// The commits that record `taints`: each its `task.tainted` on its task's
/// stream with the record it inserts, attributed by `attribute`, which
/// names the result that caused it.
pub fn commits(
    taints: &[TaskTaint],
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
) -> Vec<(NewEvent, Vec<StateMutation>)> {
    taints
        .iter()
        .map(|taint| {
            (
                attribute(NewEvent::builder(
                    StreamRef::task(taint.task_id),
                    taint.tainted_at,
                    DomainEvent::TaskTainted(TaskTainted::from(taint)),
                ))
                .build(),
                vec![StateMutation::InsertTaskTaint(taint.clone())],
            )
        })
        .collect()
}

/// The commits that taint `task_id` with what `candidates` carry, at
/// `now`, attributed by `attribute`: [`new_taints`], then [`commits`].
///
/// # Errors
///
/// Returns the store's error.
pub fn record(
    db: &Database,
    task_id: TaskId,
    candidates: &[Tainting],
    now: Timestamp,
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
) -> RuntimeResult<Vec<(NewEvent, Vec<StateMutation>)>> {
    Ok(commits(
        &new_taints(db, task_id, candidates, now)?,
        attribute,
    ))
}
