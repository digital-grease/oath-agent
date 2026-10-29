//! A session's history as its lineage: each ancestor up to the cut its
//! descendant was forked at, then the session's own events.
//!
//! A fork stores lineage rather than copying history: `Session` names its
//! `parent_session_id` and the `fork_cursor` it diverged at, and nothing of
//! the parent's ledger is written again. A reader of a session's history
//! resolves that relation into segments, a session and the position its part
//! of the history stops at, and reads each with an [`EventQuery`] bounded
//! above. A fork of a fork sees each ancestor up to its own cut, the nearest
//! cut binding every older ancestor too.
//!
//! The segments are disjoint and in committed order: an ancestor's part ends
//! at a cut its fork was created after, so every event of the fork comes
//! after every event of the ancestor's part. Reading them one after another
//! is therefore reading the history in `global_seq` order, and a position in
//! it is a position in the ledger, as a client's cursor is.
//!
//! Which readers read a session's history and which read only its own
//! records is each reader's decision, recorded where it reads: a fork's
//! context, its `history.*` tools, the artifacts its history references and a
//! client's replay read the lineage; its resumption, its turns' own calls,
//! its usage and mining read its own events.

use std::collections::HashSet;

use oath_core::event::{EventEnvelope, GlobalSeq};
use oath_core::ids::SessionId;
use rusqlite::Connection;

use crate::event::{EventQuery, EventStore};
use crate::repository::session as session_repo;
use crate::{StoreError, StoreResult};

/// One session's part of a history: its events up to `through`, or all of
/// them for the session whose history it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineageSegment {
    /// The session.
    pub session_id: SessionId,
    /// The last position of its part, `None` for the session itself.
    pub through: Option<GlobalSeq>,
}

/// A session's history, oldest ancestor first and the session itself last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    segments: Vec<LineageSegment>,
}

impl Lineage {
    /// The history of a session forked from nothing: its own events.
    #[must_use]
    pub fn own(session_id: SessionId) -> Self {
        Self {
            segments: vec![LineageSegment {
                session_id,
                through: None,
            }],
        }
    }

    /// Resolve `session_id`'s lineage by walking `parent_session_id` and
    /// `fork_cursor` from it.
    ///
    /// A session with no record resolves to itself alone, whose events, if
    /// any, are its history. A parent whose record is gone ends the walk: a
    /// session is never deleted while a fork of it exists, so its history went
    /// with it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CorruptRow`] for a lineage that returns to a
    /// session it has passed, which no fork can make.
    pub fn resolve(connection: &Connection, session_id: SessionId) -> StoreResult<Self> {
        let mut segments = vec![LineageSegment {
            session_id,
            through: None,
        }];
        let mut seen = HashSet::from([session_id]);
        let mut bound: Option<GlobalSeq> = None;
        let mut current = session_repo::get(connection, session_id)?;
        while let Some(session) = current {
            let (Some(parent), Some(cut)) = (session.parent_session_id, session.fork_cursor) else {
                break;
            };
            if !seen.insert(parent) {
                return Err(StoreError::corrupt(
                    "sessions",
                    "parent_session_id",
                    format!("session {session_id}'s lineage returns to {parent}"),
                ));
            }
            // The nearest cut binds every older ancestor: a fork of a fork
            // never sees what its parent never saw.
            let through = bound.map_or(cut.global_seq, |bound| bound.min(cut.global_seq));
            bound = Some(through);
            segments.push(LineageSegment {
                session_id: parent,
                through: Some(through),
            });
            current = session_repo::get(connection, parent)?;
        }
        segments.reverse();
        Ok(Self { segments })
    }

    /// Its segments, oldest ancestor first.
    #[must_use]
    pub fn segments(&self) -> &[LineageSegment] {
        &self.segments
    }

    /// The session whose history this is.
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.segments
            .last()
            .map(|segment| segment.session_id)
            .expect("a lineage holds at least its own session")
    }

    /// Whether the session has ancestors.
    #[must_use]
    pub fn is_forked(&self) -> bool {
        self.segments.len() > 1
    }

    /// Whether an event of `session_id` at `seq` is in this history.
    #[must_use]
    pub fn contains(&self, session_id: SessionId, seq: GlobalSeq) -> bool {
        self.segments.iter().any(|segment| {
            segment.session_id == session_id && segment.through.is_none_or(|through| seq <= through)
        })
    }

    /// Read the history after `after`, at most `limit` events, in committed
    /// order: each segment's events, bounded above where it stops.
    ///
    /// # Errors
    ///
    /// Returns the event store's error.
    pub fn read<E: EventStore + ?Sized>(
        &self,
        events: &E,
        after: Option<GlobalSeq>,
        limit: Option<u32>,
    ) -> StoreResult<Vec<EventEnvelope>> {
        let mut out = Vec::new();
        for segment in &self.segments {
            // A segment wholly at or before `after` holds nothing to read.
            if let (Some(after), Some(through)) = (after, segment.through)
                && through <= after
            {
                continue;
            }
            let remaining = match limit {
                Some(limit) => {
                    let left = u64::from(limit)
                        .saturating_sub(u64::try_from(out.len()).unwrap_or(u64::MAX));
                    if left == 0 {
                        break;
                    }
                    Some(u32::try_from(left).unwrap_or(u32::MAX))
                }
                None => None,
            };
            out.extend(events.read(&EventQuery {
                session_id: Some(segment.session_id),
                after_global_seq: after,
                through_global_seq: segment.through,
                limit: remaining,
                ..EventQuery::default()
            })?);
        }
        Ok(out)
    }
}
