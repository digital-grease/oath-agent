//! Expiry's passes and the restore store's orphans, the rules themselves the
//! store's (`oath_store::restore::expiry`).
//!
//! **When a pass runs.** After each restore point's close: a turn's span's,
//! on the close's own thread once its locks are let go, and a restore's,
//! once the restore lets the folder's locks go; after a session's
//! deletion, so a deletion's full purge leaves no copy of a folder no other
//! session's restore point needs; and at a host's start, in recovery's step 12
//! ([`crate::recovery`]), over every folder the restore store holds anything
//! of, after which the store's orphans are removed. Each pass is one folder's, under its locks, so no scan of it is
//! half recorded meanwhile, and removes at most
//! [`oath_store::restore::PASS_BLOBS`] blobs, the rest left to the next: a
//! turn's end waits for its span's close and then for that one pass, which
//! never lengthens it without bound. A deletion runs passes until one leaves
//! nothing more, each its own bounded commit, since no close in the folder may
//! follow to run the next.
//!
//! A choice: a pass after a close is the closed point's folder's alone.
//! The bounds that move at a close, a session's count and a folder's bytes,
//! are that folder's; one whose restore points only age is passed over at
//! each start. A pass that fails is logged and changes nothing: what it
//! would have removed is the next pass's, and undo's bookkeeping never
//! stops a turn or a start, as the collection of the artifacts nothing
//! references does not.

use oath_core::ids::{EventId, WorkspaceId};
use oath_store::DeferredCause;
use oath_store::restore::{Expired, Retention};

use super::{RestorePoints, UndoSettings};

impl UndoSettings {
    /// What expiry keeps: `keep_turns`, `keep_days` and `keep_bytes`.
    /// `keep_present_bytes` bounds the scan instead.
    #[must_use]
    pub const fn retention(&self) -> Retention {
        Retention {
            keep_turns: self.keep_turns,
            keep_days: self.keep_days,
            keep_bytes: self.keep_bytes,
        }
    }
}

impl RestorePoints {
    /// One expiry pass over `workspace_id`, under its locks, its event
    /// caused by `caused_by`: a close's `workspace.restore_point.closed`, a
    /// restore's start, or a session's deletion. On the calling thread,
    /// which must hold none of the folder's locks. Returns what it did, or
    /// `None` where it could not run, which is logged.
    pub(crate) fn expire(
        &self,
        workspace_id: WorkspaceId,
        caused_by: Option<EventId>,
    ) -> Option<Expired> {
        self.pass(workspace_id, &|| Ok(caused_by))
    }

    /// Expiry passes over `workspace_id`, one after another, each under its
    /// locks and caused by `caused_by`, until one leaves nothing for the
    /// next: after a session's deletion, so its full purge leaves no copy
    /// of a folder no other session's restore point needs however much of
    /// it there was, each commit still bounded by the pass's blobs. A pass that
    /// changes nothing, or cannot run, ends it, so it never turns without
    /// progress. Returns how many passes changed something.
    pub(crate) fn expire_all(
        &self,
        workspace_id: WorkspaceId,
        caused_by: Option<EventId>,
    ) -> usize {
        let mut changed = 0;
        while let Some(expired) = self.expire(workspace_id, caused_by) {
            if expired.event_id.is_none() {
                break;
            }
            changed += 1;
            if !expired.more {
                break;
            }
        }
        changed
    }

    /// One pass over `workspace_id`, its cause asked of `caused_by` only
    /// where it changes something.
    fn pass(
        &self,
        workspace_id: WorkspaceId,
        caused_by: &dyn Fn() -> oath_store::StoreResult<Option<EventId>>,
    ) -> Option<Expired> {
        let locks = match self.workspaces.lock_folder(workspace_id) {
            Ok(locks) => locks,
            Err(error) => {
                tracing::warn!(%error, folder = %workspace_id,
                    "a folder's restore points could not be expired: its locks could not be taken");
                return None;
            }
        };
        let expired = self.store.expire(
            &self.writer,
            workspace_id,
            &self.settings.retention(),
            self.clock.now(),
            self.settings.pass_blobs,
            caused_by,
        );
        let expired = match expired {
            Ok(expired) => expired,
            Err(error) => {
                tracing::warn!(%error, folder = %workspace_id,
                    "a folder's restore points could not be expired; the next pass tries again");
                return None;
            }
        };
        if expired.emptied {
            // A folder no restore point needs keeps nothing, the host's
            // cache of it among the rest.
            self.workspaces.forget_scans(workspace_id);
        }
        drop(locks);
        if expired.event_id.is_some() {
            tracing::debug!(folder = %workspace_id, points = expired.restore_points,
                scans = expired.scans, blobs = expired.blobs, bytes = expired.bytes,
                more = expired.more, "expired what undo no longer keeps");
        }
        Some(expired)
    }

    /// A host's start, its step 12: one expiry pass over every folder the
    /// restore store holds anything of, each caused by `cause`,
    /// `recovery.started`, committed only where a pass changes something; then
    /// the restore store's orphans, after every scan the start made has
    /// committed and before the host serves, so none of its own is live, and
    /// the grace keeps any other's. Never stops the start: a pass or a removal
    /// that fails is logged, and the next start tries again. Returns how many
    /// passes changed something.
    pub(crate) fn expire_at_start(&self, cause: &DeferredCause) -> usize {
        let folders = match self
            .db
            .reader()
            .and_then(|reader| oath_store::restore::expiry::folders(&reader))
        {
            Ok(folders) => folders,
            Err(error) => {
                tracing::warn!(%error, "the folders the restore store holds could not be read");
                Vec::new()
            }
        };
        let mut changed = 0;
        for folder in folders {
            if self
                .pass(folder, &|| cause.id())
                .is_some_and(|expired| expired.event_id.is_some())
            {
                changed += 1;
            }
        }
        match self.store.remove_orphans(self.clock.now()) {
            Ok(orphans) => {
                if orphans.temporaries > 0 || orphans.rows > 0 || orphans.files > 0 {
                    tracing::info!(
                        temporaries = orphans.temporaries,
                        rows = orphans.rows,
                        files = orphans.files,
                        "removed the restore store's orphans"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(%error, "the restore store's orphans could not be removed");
            }
        }
        changed
    }
}
