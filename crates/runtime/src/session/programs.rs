//! What a session's agent programs are given: the authority their tasks hold,
//! and what this host does for each as it works.

use std::sync::Arc;

use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantLifetime, GrantSubject, ResourceScope,
};
use oath_core::ids::{EventId, TurnId};
use oath_core::program_agent::ProgramTask;
use oath_core::workspace::Workspace;
use oath_execution::delegation::{Delegate, derive_child_grant, item_only};
use oath_execution::sandbox::shared::Shared;
use oath_execution::{ChildGrantRequest, WorkspaceRoot};
use oath_store::repository::{
    extension as extension_repo, grant as grant_repo, task as task_repo,
    workspace as workspace_repo,
};

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};
use crate::program_calls::{Heard, Parts, ProgramCalls};

/// A task a program is at work on, as [`InProcessSessionRuntime::program_calls`]
/// is told of it.
pub struct ProgramAtWork {
    /// The task, started in its view.
    pub task: ProgramTask,
    /// The turn it was delegated in.
    pub delegated_in: TurnId,
    /// Its start, which what it has done here is caused by.
    pub started: EventId,
    /// What its commands share with one another.
    pub shared: Shared,
    /// Whether it could be given a search of its own and has not been.
    pub could_search: bool,
    /// The shape its result is to have, where its delegation gave one.
    pub details: Option<serde_json::Value>,
    /// Who hears its report, and that it may search.
    pub heard: Arc<dyn Heard>,
}

impl std::fmt::Debug for ProgramAtWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramAtWork")
            .field("task", &self.task.id)
            .finish_non_exhaustive()
    }
}

impl InProcessSessionRuntime {
    /// What this host does for the agent program at work on `at_work`: its
    /// commands, what it may read, what it was handed, and its report.
    ///
    /// # Errors
    ///
    /// Returns the store's error, and [`RuntimeError::Configuration`] for a
    /// task that has no view or whose program is no longer configured.
    pub fn program_calls(&self, at_work: ProgramAtWork) -> RuntimeResult<ProgramCalls> {
        let task = at_work.task;
        let missing = |what: &str| {
            RuntimeError::Configuration(format!("agent program's task {} has no {what}", task.id))
        };
        let reader = self.db.reader()?;
        let identity = self.identity(task.session_id)?;
        let program = extension_repo::get_program_agent(&reader, task.integration_id)?
            .ok_or_else(|| missing("program"))?;
        let extension =
            extension_repo::get(&reader, task.integration_id)?.ok_or_else(|| missing("program"))?;
        let delegated_by = task_repo::get(&reader, task.task_id)?
            .and_then(|local| local.parent_task_id)
            .ok_or_else(|| missing("task it was delegated from"))?;
        let view = task
            .workspace_id
            .map(|id| workspace_repo::get(&reader, id))
            .transpose()?
            .flatten()
            .ok_or_else(|| missing("view"))?;
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no programs".to_owned())
        })?;
        let folder = workspaces.directory(&view);
        let extensions = self
            .roots
            .get(identity.workspace_id)?
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id));
        let integrations: Arc<dyn oath_execution::capability::integration::IntegrationCapability> =
            Arc::new(
                oath_execution::capability::integration::BrokeredIntegration::new(Arc::new(
                    crate::required_checks::policy_broker(
                        &self.db,
                        &self.writer,
                        &self.clock,
                        &self.config.required_checks,
                    ),
                )),
            );
        let catalog = self
            .catalog_in_view(
                WorkspaceRoot::open(&folder)?,
                &view,
                Some(at_work.shared),
                extensions.as_ref(),
                self.roots.directories().classified(identity.workspace_id),
            )
            // Held to what a child is: what it was handed is all it has.
            .for_child(view.mode)
            .for_program(Arc::clone(&integrations), task.integration_id);
        Ok(ProgramCalls::new(Parts {
            db: Arc::clone(&self.db),
            writer: Arc::clone(&self.writer),
            clock: Arc::clone(&self.clock),
            artifacts: Arc::clone(&self.artifacts),
            approvals: self.approval_desk(),
            waits: Arc::clone(&self.waits),
            catalog,
            integrations,
            principal_id: identity.principal_id,
            workspace_id: identity.workspace_id,
            delegated_by,
            delegated_in: at_work.delegated_in,
            started: at_work.started,
            keeps_private: oath_core::extension::keeps_private(
                extension.source,
                program.config.data,
            ),
            name: program.name,
            commands: program.config.commands,
            memory: self.memory_in_effect().is_some(),
            could_search: at_work.could_search,
            view: folder,
            details: at_work.details,
            heard: at_work.heard,
            task,
        }))
    }

    /// What the program's `task`, which works in `view`, is given of what the
    /// agent that delegates it holds: each capability its role may hold and
    /// that agent may pass on, over the view for what acts on files or runs a
    /// process, for as long as the task lasts. What it is handed by name is its
    /// delegation's to add.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn program_grants(
        &self,
        task: &ProgramTask,
        view: &Workspace,
    ) -> RuntimeResult<Vec<CapabilityGrant>> {
        let now = self.clock.now();
        let held = grant_repo::list_active_for_subject(
            &self.db.reader()?,
            GrantSubject::Agent(task.requested_by_agent_id),
        )?;
        let ceiling = oath_execution::program_agent::ceiling::ceiling(task.role);
        let mut grants = Vec::new();
        for capability in ceiling.allowed.iter().filter(|c| !item_only(c)) {
            let in_view = crate::agents::scoped_to_view(capability);
            // The first held that may be passed on: what cannot is left out,
            // and asked about when it is needed, where asking is.
            let derived = held
                .iter()
                .filter(|grant| &grant.capability == capability)
                .find_map(|parent| {
                    derive_child_grant(
                        parent,
                        &ChildGrantRequest {
                            delegate: Delegate::Program {
                                program_task_id: task.id,
                                delegated_by: task.requested_by_agent_id,
                            },
                            capability: capability.clone(),
                            resource_scope: if in_view {
                                ResourceScope::Workspace {
                                    workspace_id: view.id,
                                }
                            } else {
                                parent.resource_scope.clone()
                            },
                            view: in_view.then(|| view.clone()),
                            lifetime: GrantLifetime::Task,
                            constraints: GrantConstraints::default(),
                            expires_at: None,
                            delegation: DelegationPolicy::default(),
                            reason: format!("given to agent program's task {}", task.id),
                        },
                        &ceiling,
                        self.writer.ids().next(),
                        now,
                    )
                    .ok()
                });
            grants.extend(derived);
        }
        Ok(grants)
    }
}
