//! Whose authority a request is made under.
//!
//! An agent's request is its own. A task given to an agent program has no agent
//! of this host's doing it: what the program asks this host to do is asked in
//! the name of the agent that delegated it, for that task. It is answered by
//! what the task holds and never by what the agent does, so a site a person let
//! the agent reach is not the program's, and one they let the program reach is
//! not the agent's.
//!
//! Which it is follows from the task the request is for, read here, and is
//! never said by whoever makes the request.

use oath_core::capability::GrantSubject;
use oath_core::ids::{AgentId, TaskId};
use oath_core::program_agent::ProgramTask;
use oath_store::{Database, StoreError};

/// Whose a request is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Holder {
    /// The agent that makes it.
    Agent(AgentId),
    /// The program's task it is made for.
    Program(Box<ProgramTask>),
}

impl Holder {
    /// What a grant that answers it, or that it is given, names.
    pub(crate) fn subject(&self) -> GrantSubject {
        match self {
            Self::Agent(agent_id) => GrantSubject::Agent(*agent_id),
            Self::Program(task) => GrantSubject::ProgramTask(task.id),
        }
    }

    /// The program's task, where it is one.
    pub(crate) fn program(&self) -> Option<&ProgramTask> {
        match self {
            Self::Agent(_) => None,
            Self::Program(task) => Some(task),
        }
    }
}

/// What a grant that answers a request made in `context` names: for whoever
/// derives something more from what its maker holds.
///
/// # Errors
///
/// Returns the store's error.
pub fn subject_of(
    db: &Database,
    context: &crate::capability::CapabilityContext,
) -> Result<GrantSubject, StoreError> {
    Ok(holder_of(db, context.agent_id, context.task_id)?.subject())
}

/// Whose a request by `agent_id` for `task_id` is.
pub(crate) fn holder_of(
    db: &Database,
    agent_id: AgentId,
    task_id: TaskId,
) -> Result<Holder, StoreError> {
    Ok(
        match oath_store::repository::program_task::for_task(&db.reader()?, task_id)? {
            Some(task) => Holder::Program(Box::new(task)),
            None => Holder::Agent(agent_id),
        },
    )
}
