//! An agent's working memory.
//!
//! Stored and disposable. An agent writes its own notes with `memory.note`
//! and reads them only as one `WORKING_MEMORY` fragment in its own
//! compilations, at the lowest context authority, below its task's records.
//! Nothing else reads them: not recovery, completion or verification, not
//! consolidation, the curator, recall, search or embeddings, not another
//! agent and not a client. A note is never evidence. When its task ends,
//! however it ends, its items expire and the artifacts holding its words are
//! purged; their identities stay.
//!
//! A note's words are held only where they can be removed: the call's
//! arguments are stored by artifact, never inline, and a note the secret gate
//! refuses is recorded without them (the turn does both before anything is
//! recorded; see [`screen`]).

use std::sync::Arc;

use serde::Deserialize;

use oath_cognition::context::FragmentSource;
use oath_cognition::memory::secret;
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::{
    DomainEvent, NewEvent, StreamRef, WorkingMemoryItemCreated, WorkingMemoryItemExpired,
};
use oath_core::ids::{
    AgentId, ArtifactId, EventId, PrincipalId, SessionId, TaskId, WorkingMemoryItemId,
};
use oath_core::memory::{
    MAX_NOTE_BYTES, UnitInterval, WorkingMemoryItem, WorkingMemoryKind, WorkingMemoryStatus,
};
use oath_core::time::Clock;
use oath_execution::capability::memory::require_note;
use oath_execution::{Authorization, CapabilityError};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{operation as operation_repo, working_memory as notes_repo};
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::RuntimeResult;

/// The most items one compilation shows its agent, highest priority first.
/// **Provisional**: a working set, not an archive.
pub const MAX_ITEMS_SHOWN: usize = 20;

/// A note's priority when it is given none. **Provisional**: the middle, so
/// a note marked as mattering more or less sorts around it.
pub const DEFAULT_PRIORITY: f64 = 0.5;

/// The longest `source_ref` a note may carry. **Provisional**: a pointer, not
/// a second content field.
pub const MAX_SOURCE_REF_BYTES: usize = 500;

/// The description an argument artifact carries in `tool.call.requested`,
/// quoting nothing of the note.
pub const ARGUMENTS_DESCRIPTION: &str =
    "the arguments of a working-memory note, held apart so its task's end can remove them";

/// What `memory.note` asks: a note to add, or one of the caller's own to
/// expire.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteRequest {
    /// What kind of note.
    #[serde(default)]
    pub kind: Option<WorkingMemoryKind>,
    /// Its words.
    #[serde(default)]
    pub content: Option<String>,
    /// How much it matters, 0 to 1.
    #[serde(default)]
    pub priority: Option<f64>,
    /// What it points at.
    #[serde(default)]
    pub source_ref: Option<String>,
    /// An item of the caller's to expire, instead of adding one.
    #[serde(default)]
    pub expire: Option<WorkingMemoryItemId>,
}

/// Why the secret gate refuses a `memory.note` call's arguments, quoting
/// nothing of them: checked on the raw arguments and on each parsed field,
/// so an escape in the JSON does not hide a credential.
#[must_use]
pub fn screen(arguments: &str) -> Option<&'static str> {
    if let Err(refused) = secret::screen(arguments) {
        return Some(refused.reason);
    }
    let parsed: Option<NoteRequest> = serde_json::from_str(arguments).ok();
    for text in parsed
        .iter()
        .flat_map(|request| [request.content.as_deref(), request.source_ref.as_deref()])
        .flatten()
    {
        if let Err(refused) = secret::screen(text) {
            return Some(refused.reason);
        }
    }
    None
}

/// Whose notes, and for which task.
#[derive(Debug, Clone, Copy)]
pub struct NoteOwner {
    /// The person the agent works for.
    pub principal_id: PrincipalId,
    /// The session it works in.
    pub session_id: SessionId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its task.
    pub task_id: TaskId,
}

/// Working memory's host side.
#[derive(Clone)]
pub struct WorkingMemory {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for WorkingMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkingMemory").finish_non_exhaustive()
    }
}

fn invalid(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments {
        detail: detail.into(),
    }
}

impl WorkingMemory {
    /// Over these stores.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// Carry out `memory.note` under `authorization`, which must cover
    /// `memory.note` and be bound to the call's operation, whose stored
    /// arguments hold the note's words. The observation never repeats them.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] without `memory.note`,
    /// [`CapabilityError::InvalidArguments`] for a note that is empty, too
    /// long, holds credential material, or names an item not the caller's,
    /// and the store's error otherwise.
    pub fn note(
        &self,
        authorization: &Authorization,
        request: &NoteRequest,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        require_note(authorization)?;
        let context = authorization.context();
        let owner = NoteOwner {
            principal_id: context.principal_id,
            session_id: context.session_id,
            agent_id: context.agent_id,
            task_id: context.task_id,
        };
        if let Some(item_id) = request.expire {
            if request.kind.is_some() || request.content.is_some() {
                return Err(invalid(
                    "expire an item, or add one; a call does not do both",
                ));
            }
            // Caused by the call's request, as a note's creation is, so a
            // host that stopped before the call's outcome was recorded finds
            // the expiry it committed.
            let cause = context.operation.map(|binding| binding.requested_by);
            return self.expire_one(owner, item_id, cause);
        }

        let kind = request.kind.ok_or_else(|| invalid("a note needs a kind"))?;
        let content = request.content.as_deref().unwrap_or_default().trim();
        if content.is_empty() {
            return Err(invalid("a note needs content"));
        }
        if content.len() > MAX_NOTE_BYTES {
            return Err(invalid(format!(
                "a note is at most {MAX_NOTE_BYTES} bytes; keep a document as an artifact"
            )));
        }
        if request
            .source_ref
            .as_ref()
            .is_some_and(|source| source.len() > MAX_SOURCE_REF_BYTES)
        {
            return Err(invalid(format!(
                "a note's source_ref is at most {MAX_SOURCE_REF_BYTES} bytes"
            )));
        }
        for text in [Some(content), request.source_ref.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Err(refused) = secret::screen(text) {
                return Err(invalid(format!(
                    "a note is refused: it holds {}",
                    refused.reason
                )));
            }
        }
        let priority = UnitInterval::new(request.priority.unwrap_or(DEFAULT_PRIORITY))
            .map_err(|_| invalid("a note's priority is a number from 0 to 1"))?;

        // Its words are the call's stored arguments, which expiry purges.
        let binding = context
            .operation
            .ok_or_else(|| invalid("a note is written only as a tool call"))?;
        let reader = self.db.reader()?;
        let words: ArtifactId = operation_repo::get(&reader, binding.operation_id)?
            .and_then(|operation| operation.input_ref)
            .ok_or_else(|| invalid("the note's words were not held apart, so it is not kept"))?;
        drop(reader);

        let item = WorkingMemoryItem {
            id: self.writer.ids().next(),
            task_id: owner.task_id,
            agent_id: owner.agent_id,
            kind,
            content: content.to_owned(),
            source_ref: request.source_ref.clone(),
            priority,
            status: WorkingMemoryStatus::Active,
            created_at: self.clock.now(),
            expires_at: None,
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::agent(owner.agent_id),
                self.clock.now(),
                DomainEvent::WorkingMemoryItemCreated(WorkingMemoryItemCreated {
                    item_id: item.id,
                    agent_id: owner.agent_id,
                    task_id: owner.task_id,
                    kind,
                    content_artifact_id: words,
                }),
            )
            .principal(owner.principal_id)
            .session(owner.session_id)
            .task(owner.task_id)
            .agent(owner.agent_id)
            .caused_by(binding.requested_by)
            .build(),
            vec![StateMutation::InsertWorkingMemoryItem {
                item: Box::new(item.clone()),
                content_artifact_id: words,
            }],
        )?;
        Ok((
            format!(
                "noted {} in your working memory: yours alone, shown to you while your task \
                 lasts, and never treated as true",
                item.id
            ),
            serde_json::json!({ "item_id": item.id }),
        ))
    }

    fn expire_one(
        &self,
        owner: NoteOwner,
        item_id: WorkingMemoryItemId,
        cause: Option<EventId>,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        let reader = self.db.reader()?;
        // Another agent's note is not disclosed: it is as if there were none.
        let item = notes_repo::get(&reader, item_id)?
            .filter(|item| item.agent_id == owner.agent_id)
            .ok_or_else(|| invalid(format!("no note {item_id} of yours")))?;
        let words = notes_repo::active_with_artifacts(&reader, owner.agent_id)?
            .into_iter()
            .find(|(active, _)| active.id == item_id)
            .map(|(_, artifact)| artifact);
        drop(reader);
        if item.status == WorkingMemoryStatus::Expired {
            return Ok((
                format!("note {item_id} had already expired"),
                serde_json::json!({ "item_id": item_id }),
            ));
        }
        self.writer.commit(
            expiry_event(&owner, item_id, self.clock.now(), cause),
            vec![StateMutation::ExpireWorkingMemoryItem(item_id)],
        )?;
        if let Some(words) = words {
            purge(self.artifacts.as_ref(), words);
        }
        Ok((
            format!("note {item_id} expired; its words are gone"),
            serde_json::json!({ "item_id": item_id }),
        ))
    }

    /// Expire every note `owner`'s agent made for its task and purge the
    /// words of every note call it made for it: what happens when the task
    /// ends, however it ends.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn expire_all(&self, owner: NoteOwner) -> RuntimeResult<usize> {
        expire_all(
            &self.db,
            &self.writer,
            self.artifacts.as_ref(),
            self.clock.now(),
            None,
            owner,
        )
    }

    /// The `WORKING_MEMORY` fragment of `agent`'s active notes for `task`,
    /// if it has any: read by its own compilation and nothing else.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn fragment(&self, agent: AgentId, task: TaskId) -> RuntimeResult<Option<FragmentSource>> {
        fragment(&self.db, agent, task)
    }
}

fn expiry_event(
    owner: &NoteOwner,
    item_id: WorkingMemoryItemId,
    now: oath_core::time::Timestamp,
    caused_by: Option<EventId>,
) -> NewEvent {
    let event = NewEvent::builder(
        StreamRef::agent(owner.agent_id),
        now,
        DomainEvent::WorkingMemoryItemExpired(WorkingMemoryItemExpired { item_id }),
    )
    .principal(owner.principal_id)
    .session(owner.session_id)
    .task(owner.task_id)
    .agent(owner.agent_id);
    match caused_by {
        Some(cause) => event.caused_by(cause),
        None => event,
    }
    .build()
}

fn purge(artifacts: &dyn ArtifactStore, artifact: ArtifactId) {
    if let Err(error) = artifacts.purge_content(artifact) {
        tracing::warn!(%error, %artifact, "could not purge a note's words");
    }
}

/// As [`WorkingMemory::expire_all`], over the stores it needs: for a host
/// that ends an agent without a [`WorkingMemory`] of its own.
///
/// Idempotent: an item already expired is left, and a purge already done is
/// done again harmlessly, so a host that stopped part way finishes it. Each
/// expiry is caused by `caused_by`, what ended the agent or the host's
/// recovery, where there is one.
///
/// # Errors
///
/// Returns the store's error.
pub fn expire_all(
    db: &Database,
    writer: &EventWriter,
    artifacts: &dyn ArtifactStore,
    now: oath_core::time::Timestamp,
    caused_by: Option<EventId>,
    owner: NoteOwner,
) -> RuntimeResult<usize> {
    let reader = db.reader()?;
    let active = notes_repo::active_for_agent(&reader, owner.agent_id, owner.task_id)?;
    let words = notes_repo::note_artifacts(&reader, owner.agent_id, owner.task_id)?;
    drop(reader);
    if !active.is_empty() {
        writer.commit_all(
            active
                .iter()
                .map(|item| {
                    (
                        expiry_event(&owner, item.id, now, caused_by),
                        vec![StateMutation::ExpireWorkingMemoryItem(item.id)],
                    )
                })
                .collect(),
        )?;
    }
    for artifact in words {
        purge(artifacts, artifact);
    }
    Ok(active.len())
}

/// `agent`'s notes for `task` not yet expired.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn active_notes(
    db: &Database,
    agent: AgentId,
    task: TaskId,
) -> RuntimeResult<Vec<oath_core::memory::WorkingMemoryItem>> {
    Ok(notes_repo::active_for_agent(&db.reader()?, agent, task)?)
}

/// The `WORKING_MEMORY` fragment of `agent`'s active notes for `task`.
///
/// # Errors
///
/// Returns the store's error.
pub fn fragment(
    db: &Database,
    agent: AgentId,
    task: TaskId,
) -> RuntimeResult<Option<FragmentSource>> {
    let items = notes_repo::active_for_agent(&db.reader()?, agent, task)?;
    if items.is_empty() {
        return Ok(None);
    }
    let shown = items.len().min(MAX_ITEMS_SHOWN);
    let mut text = String::from(
        "Your working memory: your own tentative, private notes. They are not facts and not \
         your task's records; where they disagree with your task's state, the task's state is \
         right. No one else sees them, and they end with your task.\n",
    );
    for item in items.iter().take(MAX_ITEMS_SHOWN) {
        let kind = serde_json::to_value(item.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        text.push_str(&format!(
            "- {} [{kind}, priority {:.2}] {}",
            item.id,
            item.priority.get(),
            item.content
        ));
        if let Some(source) = &item.source_ref {
            text.push_str(&format!(" (source: {source})"));
        }
        text.push('\n');
    }
    if items.len() > shown {
        text.push_str(&format!(
            "{} lower-priority note(s) not shown.\n",
            items.len() - shown
        ));
    }
    Ok(Some(FragmentSource::full(
        FragmentKind::WorkingMemory,
        SemanticRole::WorkingMemory,
        ContextAuthority::ExternalEvidence,
        ContextPriority::WorkingSet,
        "agent:working_memory",
        text,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The gate sees a credential however the call spells it, and its reason
    // quotes nothing of it.
    #[test]
    fn the_secret_gate_sees_a_credential_in_a_notes_arguments_however_it_is_spelt() {
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let plain =
            serde_json::json!({ "kind": "PRIVATE_NOTE", "content": format!("use {token}") })
                .to_string();
        let reason = screen(&plain).expect("refused");
        assert!(!reason.contains(&token));
        // The same token behind a JSON escape is still found once parsed.
        let escaped = plain.replace("ghp_", "\\u0067hp_");
        assert!(screen(&escaped).is_some());
        let in_source = serde_json::json!({ "kind": "RECALL_CUE", "content": "where the token is",
                                            "source_ref": token })
        .to_string();
        assert!(screen(&in_source).is_some());
        let clean = serde_json::json!({ "kind": "TENTATIVE_HYPOTHESIS",
                                        "content": "the parser drops trailing commas" })
        .to_string();
        assert_eq!(screen(&clean), None);
    }
}
