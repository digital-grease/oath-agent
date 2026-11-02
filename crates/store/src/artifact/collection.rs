//! The collection at a host's start of the artifacts nothing references.
//!
//! An artifact is stored before the record or the event that names it, so
//! a host killed between the two leaves one nothing names; nothing else
//! would ever remove it. At every start, after recovery has settled what
//! the dead host left and before the host serves, [`collect`] removes,
//! record and blob together, each artifact that:
//!
//! - nothing references, by the one walk ([`super::references`]);
//! - is not `PINNED`;
//! - was stored more than [`GRACE`] before the collection began.
//!
//! It examines at most [`BATCH`] artifacts a start, oldest first, from where
//! the last collection stopped: the position `artifact_collection` keeps,
//! the creation time and identity of the last artifact examined (migration
//! 0040). An artifact examined and kept, because something referenced it
//! then, is not examined again; [`foresee`] tells `oath doctor` of any
//! nothing references now.
//!
//! The records go in one transaction with `artifact.collected`, caused by
//! `recovery.started`, and the cursor's advance; a start that removes
//! nothing records its cursor alone, with no event. Each blob is unlinked
//! after the commit, under the writer and only when no available record
//! shares its storage key, so a host killed between the two leaves a blob no
//! record names, never a record without its blob. Last, [`collect`] removes
//! each blob no available record names whose file is older than the grace: what
//! such a kill leaves, and what a host killed after storing a blob and before
//! its record leaves (`artifact.blob_stored`).
//!
//! The evaluation store is never touched: it keeps copies of its own
//! (`eval.db`) rather than references into this one.
//!
//! # Every store path
//!
//! Each place the host stores an artifact, what names it, and when an
//! orphan can arise:
//!
//! - an execution's output and traceback: its operation's outcome; a host
//!   killed between storing them and the outcome's commit leaves them
//!   unnamed (`execution.output_stored`), and the collection removes them;
//! - a display's representations: attributed to the execution's start
//!   ([`super::references`]'s attribution), so referenced while the
//!   session lives, and removed only by its deletion
//!   (`kernel.display_stored`); those of a display whose record fails are
//!   removed at once, beside that attribution alone
//!   ([`super::ArtifactStore::delete_unrecorded`]);
//! - a display listing, every display line when they do not fit: its
//!   execution's outcome, as its output is, and unnamed, so removed, when a
//!   host is killed before that outcome commits (`execution.output_stored`);
//! - an executable skill's traceback, and a result too large to show: the
//!   invocation's outcome, the traceback on its failure;
//! - an MCP tool's result items and images, and a resource's items: the
//!   operation's outcome (`mcp.result_stored`);
//! - an MCP prompt's answer and its media: the person's message
//!   (`prompt.answer_stored`);
//! - a folder's kernel environment's lock: its record; a person's
//!   `oath python add` killed between the two leaves the lock alone
//!   (`kernel_environment.placed`);
//! - a patch's diff, an exec's output, a search's or a read's full result:
//!   the operation's outcome;
//! - a process's outputs: its record and `process.ended`;
//! - a remote agent's artifacts and message parts: its task's events and
//!   its result's record;
//! - an editor's attachment: the person's message;
//! - a model's answer, a structured output's schema and a rejected value:
//!   the invocation's record and its events;
//! - a context checkpoint's body, a kernel save, a runtime checkpoint's
//!   task state, a working-memory note, a memory's and a proposal's body,
//!   a recall's candidates, an agent result and a message: their records
//!   and events.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use oath_core::Timestamp;
use oath_core::event::{ArtifactCollected, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{ArtifactId, EventId};

use super::local_cas;
use crate::error::{StoreError, StoreResult};
use crate::event::{DeferredCause, EventWriter};
use crate::repository::{id_from_sql, timestamp_from_sql};

/// How long an artifact is kept after it was stored before the collection
/// may judge it.
///
/// **Provisional**, twenty-four hours: at a host's start, after recovery,
/// nothing of a dead host's is still being written; the grace covers a writer
/// that holds no host lock, a person's `oath python add` storing a lock before
/// its record, with a margin no command approaches, and an orphan is bytes that
/// can wait a day.
pub const GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// The most artifacts one start examines.
///
/// **Provisional**, a thousand, the catalog's batch: an orphan is rare, and a
/// command-line host starts with every command, so a start stays quick however
/// large the store; a store with more catches up a thousand at each start.
pub const BATCH: usize = 1_000;

/// Where the collection has examined to: the last artifact examined, by
/// its creation time and identity, the order it examines in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// When it was stored.
    pub at: Timestamp,
    /// Which artifact.
    pub id: ArtifactId,
}

/// What a collection did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collected {
    /// How many artifacts it examined.
    pub examined: u64,
    /// How many records it removed.
    pub removed: u64,
    /// Their content's size, as their records gave it.
    pub bytes: u64,
    /// Where it examined to, if it examined anything.
    pub through: Option<Position>,
    /// `artifact.collected`, if it removed anything.
    pub event_id: Option<EventId>,
    /// How many blobs it unlinked, its records' and those no record named.
    pub blobs_unlinked: u64,
}

/// What `oath doctor` foresees of the collection: the artifacts nothing
/// references, by what a start would do with them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Foreseen {
    /// Where the collection has examined to.
    pub cursor: Option<Position>,
    /// Past the grace and after the cursor: what starts would remove, at
    /// most [`BATCH`] each, oldest first.
    pub to_remove: Tally,
    /// Within the grace: expected, a host having stopped between storing an
    /// artifact and the record naming it, or a writer with no host lock
    /// still between the two.
    pub within_grace: Tally,
    /// At or before the cursor: examined by a start while something
    /// referenced them, and never examined again.
    pub passed_over: Tally,
}

/// How many artifacts, their bytes and the oldest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// How many.
    pub count: u64,
    /// Their content's size, as their records give it.
    pub bytes: u64,
    /// When the oldest was stored.
    pub oldest: Option<Timestamp>,
}

impl Tally {
    fn add(&mut self, row: &Row) -> StoreResult<()> {
        self.count += 1;
        self.bytes = self.bytes.saturating_add(row.size);
        if self.oldest.is_none() {
            self.oldest = Some(timestamp_from_sql("artifacts", "created_at", &row.at)?);
        }
        Ok(())
    }
}

/// Where the last collection examined to.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] for a position that cannot be read.
pub fn cursor(connection: &Connection) -> StoreResult<Option<Position>> {
    connection
        .query_row(
            "SELECT examined_through_at, examined_through_id FROM artifact_collection
             WHERE id = 1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .map(|(at, id)| {
            Ok(Position {
                at: timestamp_from_sql("artifact_collection", "examined_through_at", &at)?,
                id: id_from_sql("artifact_collection", "examined_through_id", &id)?,
            })
        })
        .transpose()
}

/// The time before which an artifact stored is past the grace, at `now`.
#[must_use]
pub fn grace_ends(now: Timestamp) -> Timestamp {
    let grace = i128::try_from(GRACE.as_nanos()).unwrap_or(i128::MAX);
    Timestamp::from_unix_nanos(now.unix_nanos().saturating_sub(grace))
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

/// One artifact as the collection reads it.
#[derive(Debug)]
struct Row {
    id: String,
    at: String,
    storage_key: String,
    size: u64,
    pinned: bool,
}

/// The artifacts after `after` and stored before `before`, oldest first,
/// at most `limit`.
fn window(
    connection: &Connection,
    after: Option<&Position>,
    before: Option<Timestamp>,
    limit: usize,
) -> StoreResult<Vec<Row>> {
    let mut statement = connection.prepare(
        "SELECT id, created_at, storage_key, size, retention_class = 'PINNED' FROM artifacts
         WHERE (?1 IS NULL OR created_at < ?1)
           AND (?2 IS NULL OR created_at > ?2 OR (created_at = ?2 AND id > ?3))
         ORDER BY created_at, id
         LIMIT ?4",
    )?;
    let rows = statement.query_map(
        params![
            before.map(|t| t.to_rfc3339()),
            after.map(|p| p.at.to_rfc3339()),
            after.map(|p| p.id.to_string()),
            i64::try_from(limit).unwrap_or(i64::MAX),
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, bool>(4)?,
            ))
        },
    )?;
    let mut out = Vec::new();
    for row in rows {
        let (id, at, storage_key, size, pinned) = row?;
        out.push(Row {
            id,
            at,
            storage_key,
            size: crate::repository::u64_from_sql("artifacts", "size", size)?,
            pinned,
        });
    }
    Ok(out)
}

/// Of `rows`, the identities of those neither pinned nor referenced.
fn unreferenced(connection: &Connection, rows: &[Row]) -> StoreResult<BTreeSet<String>> {
    let ids: BTreeSet<String> = rows
        .iter()
        .filter(|row| !row.pinned)
        .map(|row| row.id.clone())
        .collect();
    let referenced = super::walk::referenced_beside(connection, &ids, &[])?;
    Ok(ids.difference(&referenced).cloned().collect())
}

/// Collect, at `now`, as the module says: run by a host's recovery at
/// start, under the host lock and before the host serves, so nothing it
/// judges is being written by the host meanwhile. `cause` is
/// `recovery.started`, committed only if something is removed. `root` is
/// the artifact store's.
///
/// # Errors
///
/// Returns the store's error when it cannot read or commit. A keyed
/// reference the walk missed fails the commit: nothing is removed and the
/// cursor stays where it was.
pub fn collect(
    writer: &EventWriter,
    root: &Path,
    now: Timestamp,
    cause: &DeferredCause,
) -> StoreResult<Collected> {
    let db = writer.database();
    let before = grace_ends(now);
    let mut collected = Collected::default();

    // What would go, read first, so the cause is committed before the
    // removal it causes, and only when there is one.
    let (examining, chosen) = {
        let reader = db.reader()?;
        let after = cursor(&reader)?;
        let rows = window(&reader, after.as_ref(), Some(before), BATCH)?;
        (!rows.is_empty(), unreferenced(&reader, &rows)?)
    };
    // Nothing past the grace since the cursor: nothing to write, not even
    // the cursor, at most the blobs no record names to remove.
    if !examining {
        collected.blobs_unlinked = remove_orphaned_blobs(db, root, before)?;
        return Ok(collected);
    }
    let caused_by = if chosen.is_empty() { None } else { cause.id()? };

    let ((keys, examined, through), envelopes) = writer.commit_within(|tx| {
        // Judged again inside the write, so what is removed is what nothing
        // references at the commit; never more than was chosen above.
        let after = cursor(tx)?;
        let rows = window(tx, after.as_ref(), Some(before), BATCH)?;
        let going: BTreeSet<String> = unreferenced(tx, &rows)?
            .intersection(&chosen)
            .cloned()
            .collect();
        let mut keys = BTreeSet::new();
        let mut removed = 0_u64;
        let mut bytes = 0_u64;
        for row in rows.iter().filter(|row| going.contains(&row.id)) {
            // A keyed reference the walk missed refuses this, and the whole
            // collection with it: the foreign keys are the backstop.
            tx.execute("DELETE FROM artifacts WHERE id = ?1", [&row.id])?;
            keys.insert(row.storage_key.clone());
            removed += 1;
            bytes = bytes.saturating_add(row.size);
        }
        let through = rows
            .last()
            .map(|row| -> StoreResult<Position> {
                Ok(Position {
                    at: timestamp_from_sql("artifacts", "created_at", &row.at)?,
                    id: id_from_sql("artifacts", "id", &row.id)?,
                })
            })
            .transpose()?;
        if let Some(position) = &through {
            tx.execute(
                "INSERT INTO artifact_collection
                     (id, examined_through_at, examined_through_id, collected_at)
                 VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET
                     examined_through_at = excluded.examined_through_at,
                     examined_through_id = excluded.examined_through_id,
                     collected_at = excluded.collected_at",
                params![
                    position.at.to_rfc3339(),
                    position.id.to_string(),
                    now.to_rfc3339()
                ],
            )?;
        }
        let mut events = Vec::new();
        if removed > 0 {
            let cutoff = through.as_ref().map_or(before, |p| p.at);
            let mut event = NewEvent::builder(
                StreamRef::system(),
                now,
                DomainEvent::ArtifactCollected(ArtifactCollected {
                    count: removed,
                    bytes,
                    cutoff,
                }),
            );
            if let Some(cause) = caused_by {
                event = event.caused_by(cause);
            }
            events.push(event.build());
        }
        collected.removed = removed;
        collected.bytes = bytes;
        Ok((
            (keys, u64::try_from(rows.len()).unwrap_or(u64::MAX), through),
            events,
        ))
    })?;
    collected.examined = examined;
    collected.through = through;
    collected.event_id = envelopes.first().map(|e| e.id);

    // The records are gone and their blobs not yet unlinked: a host killed
    // here leaves blobs no record names, which a start past the grace
    // removes.
    oath_core::failpoint!("collection.committed");

    for key in &keys {
        if unlink_unshared(db, root, key)? {
            collected.blobs_unlinked += 1;
        }
    }
    collected.blobs_unlinked += remove_orphaned_blobs(db, root, before)?;
    Ok(collected)
}

/// Unlink the blob `key` names when no available record shares it, under
/// the writer, as `delete` unlinks: a `put` of the same content cannot
/// decide to reuse a blob about to go, and one that already did shares it,
/// which keeps it. Whether it was unlinked.
fn unlink_unshared(db: &crate::db::Database, root: &Path, key: &str) -> StoreResult<bool> {
    let mut connection = db.writer();
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut unlinked = false;
    if local_cas::available_sharers(&tx, key)? == 0 {
        let path = local_cas::blob_path(root, key);
        match std::fs::remove_file(&path) {
            Ok(()) => unlinked = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io(path.display(), error)),
        }
    }
    tx.commit()?;
    Ok(unlinked)
}

/// Remove each blob no available record names whose file was last written
/// before `before`, judged and unlinked under the writer. A blob whose time
/// cannot be read is kept. How many were removed.
fn remove_orphaned_blobs(
    db: &crate::db::Database,
    root: &Path,
    before: Timestamp,
) -> StoreResult<u64> {
    let named: BTreeSet<String> = {
        let reader = db.reader()?;
        let mut statement = reader
            .prepare("SELECT storage_key FROM artifacts WHERE content_state = 'AVAILABLE'")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<_, _>>()?
    };
    let mut removed = 0;
    for key in local_cas::stored_keys(&root.join("blobs"))? {
        if named.contains(&key) {
            continue;
        }
        let path = local_cas::blob_path(root, &key);
        let Some(written) = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| Timestamp::from_unix_nanos(since.as_nanos().try_into().ok()?).ok())
        else {
            continue;
        };
        if written >= before {
            continue;
        }
        if unlink_unshared(db, root, &key)? {
            removed += 1;
        }
    }
    Ok(removed)
}

/// What the collection would do at `now`, for `oath doctor`: every
/// artifact nothing references and not pinned, by where it stands. It reads and
/// changes nothing.
///
/// # Errors
///
/// Returns the store's error when the artifacts cannot be read; a walk that
/// fails says nothing is known to be unreferenced, and so is an error.
pub fn foresee(connection: &Connection, now: Timestamp) -> StoreResult<Foreseen> {
    let before = grace_ends(now);
    let mut foreseen = Foreseen {
        cursor: cursor(connection)?,
        ..Foreseen::default()
    };
    let cutoff: Option<(String, String)> = foreseen
        .cursor
        .as_ref()
        .map(|position| (position.at.to_rfc3339(), position.id.to_string()));
    let mut after: Option<Position> = None;
    loop {
        let rows = window(connection, after.as_ref(), None, BATCH)?;
        let Some(last) = rows.last() else {
            break;
        };
        after = Some(Position {
            at: timestamp_from_sql("artifacts", "created_at", &last.at)?,
            id: id_from_sql("artifacts", "id", &last.id)?,
        });
        let unreferenced = unreferenced(connection, &rows)?;
        for row in rows.iter().filter(|row| unreferenced.contains(&row.id)) {
            let at = timestamp_from_sql("artifacts", "created_at", &row.at)?;
            let examined = cutoff.as_ref().is_some_and(|(through_at, through_id)| {
                (row.at.as_str(), row.id.as_str()) <= (through_at.as_str(), through_id.as_str())
            });
            if at >= before {
                foreseen.within_grace.add(row)?;
            } else if examined {
                foreseen.passed_over.add(row)?;
            } else {
                foreseen.to_remove.add(row)?;
            }
        }
    }
    Ok(foreseen)
}
