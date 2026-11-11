//! A span's restore point for the restore-point benchmark alone
//! (tenth): taken and closed by the host's own code, as a root turn's runner
//! takes and closes one, so the benchmark times each scan with its record
//! exactly as a person's host makes it.

use oath_core::ids::{SessionId, TurnId};
use oath_store::repository::session as session_repo;

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};
use crate::restore_points::MeasuredSpan;

impl InProcessSessionRuntime {
    /// Take a resumed span's restore point of `turn_id`, a root turn of
    /// `session_id`, in the session's folder, as its runner takes one, whether
    /// or not `[undo] enabled` has its turns take them: for the restore-point
    /// benchmark alone, which closes it with [`MeasuredSpan::close`]. It blocks
    /// for its scan: call it on a thread that may.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] on a host that keeps no restore
    /// points or where not even a point with nothing could be recorded,
    /// [`RuntimeError::SessionNotFound`] and [`RuntimeError::NotFound`]
    /// for a session or a turn not recorded, and [`RuntimeError::Store`].
    #[doc(hidden)]
    pub fn measured_span(
        &self,
        session_id: SessionId,
        turn_id: TurnId,
    ) -> RuntimeResult<MeasuredSpan> {
        let points = self
            .restore
            .as_ref()
            .ok_or_else(|| RuntimeError::Refused("this host keeps no restore points".to_owned()))?;
        let identity = self.identity(session_id)?;
        let reader = self.db.reader()?;
        session_repo::get_turn(&reader, turn_id)?
            .filter(|turn| turn.session_id == session_id)
            .ok_or_else(|| RuntimeError::NotFound(format!("turn {turn_id}")))?;
        drop(reader);
        MeasuredSpan::take(
            points,
            session_id,
            identity.principal_id,
            identity.workspace_id,
            turn_id,
            identity.agent_id,
        )
        .ok_or_else(|| RuntimeError::Refused("no restore point could be recorded".to_owned()))
    }
}
