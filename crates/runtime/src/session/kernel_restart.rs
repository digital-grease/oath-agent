//! A restart of a session's Python kernel that its person asks for.
//!
//! The person's act, recorded with their principal: `kernel.ended`
//! `REQUESTED` names who asked, and a clean restart's
//! `kernel.namespace.discarded` does too. What the kernel does is
//! `crate::kernels`'; what is checked first is here: the session is the
//! person's, and it has a kernel to restart, so an archived or deleted one
//! is refused. It is not offered to the model, which has no tool for it:
//! a model's kernel is replaced when its view changes and when it is lost.

use oath_core::ids::{PrincipalId, SessionId};
use oath_core::session::SessionStatus;
use oath_store::repository::session_deletion as deletion_repo;

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};
use crate::kernels::KernelRestarted;

impl InProcessSessionRuntime {
    /// Restart `session_id`'s kernel as `by`, its person, clean or not: an
    /// execution running is interrupted and ends `UNKNOWN`, the namespace is
    /// saved unless `clean`, and the kernel ends `REQUESTED`; with `clean` the
    /// saved namespace is set aside so the next kernel restores none of it. The
    /// next kernel starts at the session's next execution. A host that runs no
    /// kernel for the session, a command-line host whose kernels end with each
    /// command or one that runs no Python, answers that none ran, and still
    /// sets the namespace aside when asked to.
    ///
    /// Answered at once, not behind the session's work: a hung execution is
    /// when a person needs it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, is archived or
    /// was deleted, which have no kernel, and for a second clean restart
    /// with no kernel running and nothing saved since the first.
    pub async fn restart_kernel(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        clean: bool,
    ) -> RuntimeResult<KernelRestarted> {
        // A deleted session leaves only its tombstone, which says so.
        if deletion_repo::get(&self.db.reader()?, session_id)?.is_some() {
            return Err(RuntimeError::Refused(
                "the session was deleted, and has no kernel".to_owned(),
            ));
        }
        let session = self.persons_session(by, session_id, "restart the kernel of")?;
        if session.status == SessionStatus::Archived {
            return Err(RuntimeError::Refused(
                "the session is archived, and has no kernel; unarchive it first".to_owned(),
            ));
        }
        match &self.python {
            Some(python) => python.restart(session_id, by, clean).await,
            None => crate::kernels::none_running(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                session_id,
                by,
                clean,
            ),
        }
    }
}
