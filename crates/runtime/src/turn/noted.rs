//! What a call taught of how its deployment serves that no failure says, told
//! to the person whose turn it was.

use oath_core::event::{DomainEvent, InferenceNoted, NewEvent, StreamRef};
use oath_core::ids::{DeploymentId, InvocationId, TurnId};
use oath_core::inference::ServingNote;

use super::{SessionHandle, TurnProgress, TurnRunner};
use crate::error::RuntimeResult;

impl TurnRunner<'_> {
    /// Record `note` of the deployment that answers `invocation_id`.
    pub(super) fn noted(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        deployment_id: DeploymentId,
        note: ServingNote,
    ) -> RuntimeResult<()> {
        let deployment = self.router.registry().get(deployment_id).map_or_else(
            || deployment_id.to_string(),
            |entry| entry.deployment.name.clone(),
        );
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation_id),
                    self.clock.now(),
                    DomainEvent::InferenceNoted(InferenceNoted { deployment, note }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;
        Ok(())
    }
}
