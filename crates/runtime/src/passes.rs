//! The memory curator's passes, each beside whatever its session does next.
//!
//! What a turn proposes to remember is decided by a model after it, in calls that may take a minute each. Nobody waits for
//! them where the host lives on: a prompt that follows goes ahead of them, and what changes the past, an undo, an archive, a
//! close or a deletion, ends the pass and goes on. What a pass did not reach waits for the next. And a session that is let go
//! of, archived or closed, is let go of at once, and read for what to remember after.
//!
//! A command that runs by itself has nothing after its turn but its end, and waits for its pass as for any part of its work.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use oath_core::ids::SessionId;
use tokio::sync::watch;

use crate::Cancellation;
use crate::error::RuntimeResult;
use crate::memory::MemoryHost;

/// The passes under way, one of a session at a time.
#[derive(Debug, Default)]
pub(crate) struct Passes(Mutex<Each>);

#[derive(Debug, Default)]
struct Each {
    of: HashMap<SessionId, Pass>,
    /// The host stops, and none begins any more.
    over: bool,
}

#[derive(Debug)]
struct Pass {
    stop: Cancellation,
    /// A turn ended meanwhile: what it proposed is taken by another once this one is over.
    again: bool,
    /// Ends with it.
    ended: watch::Receiver<()>,
}

impl Passes {
    fn each(&self) -> MutexGuard<'_, Each> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have `memory`'s curator decide what `session_id` proposed, beside what it does next.
    pub(crate) fn begin(self: &Arc<Self>, session_id: SessionId, memory: &MemoryHost) {
        let memory = memory.clone();
        self.run(session_id, move |stop| {
            let memory = memory.clone();
            async move {
                let waits = Some(crate::curator::CURATOR_WAITS);
                (memory.curate_waiting(session_id, &stop, waits).await).map(|_| ())
            }
        });
    }

    /// Have `memory` read all of `session_id`, which was let go of, for what is worth remembering. One that is ended first
    /// is found again by whoever looks for sessions nobody works in
    /// ([`MemoryHost::idle_sessions`]).
    pub(crate) fn read_after(self: &Arc<Self>, session_id: SessionId, memory: &MemoryHost) {
        let memory = memory.clone();
        self.run(session_id, move |stop| {
            let memory = memory.clone();
            async move {
                let waits = Some(crate::curator::CURATOR_WAITS);
                memory.extract_waiting(session_id, &stop, waits).await?;
                memory.curate_waiting(session_id, &stop, waits).await?;
                if !stop.is_cancelled() {
                    memory.consolidate(session_id)?;
                }
                Ok(())
            }
        });
    }

    /// Run `pass` for `session_id`, and again where another was asked for meanwhile.
    fn run<F, Fut>(self: &Arc<Self>, session_id: SessionId, pass: F)
    where
        F: Fn(Cancellation) -> Fut + Send + 'static,
        Fut: Future<Output = RuntimeResult<()>> + Send,
    {
        let stop = Cancellation::new();
        let (ends, ended) = watch::channel(());
        {
            let mut each = self.each();
            if each.over {
                return;
            }
            if let Some(pass) = each.of.get_mut(&session_id) {
                // One that was told to stop is waited for by whoever told it, and takes up nothing more.
                pass.again = true;
                return;
            }
            let pass = Pass {
                stop: stop.clone(),
                again: false,
                ended,
            };
            each.of.insert(session_id, pass);
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let _ends = ends;
            loop {
                if let Err(error) = pass(stop.clone()).await {
                    tracing::warn!(%error, %session_id, "the model curator could not run");
                }
                let mut each = me.each();
                let again = (each.of.get_mut(&session_id))
                    .is_some_and(|pass| std::mem::take(&mut pass.again));
                if !again || stop.is_cancelled() {
                    each.of.remove(&session_id);
                    return;
                }
            }
        });
    }

    /// End `session_id`'s, and wait until it has: at once, since a call under way is let go of.
    pub(crate) async fn end(&self, session_id: SessionId) {
        let ended = self.each().of.get(&session_id).map(|pass| {
            pass.stop.cancel();
            pass.ended.clone()
        });
        if let Some(mut ended) = ended {
            while ended.changed().await.is_ok() {}
        }
    }

    /// End every one, the host stopping.
    pub(crate) async fn end_all(&self) {
        let each: Vec<SessionId> = {
            let mut each = self.each();
            each.over = true;
            each.of.keys().copied().collect()
        };
        for session_id in each {
            self.end(session_id).await;
        }
    }
}
