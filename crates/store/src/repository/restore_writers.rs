//! Who could have made each change of a restore point's span: undo's form
//! of the writer judgment.
//!
//! Judged as [`super::instruction::writers_since`] judges an instruction
//! file's writers, in the folder and in every recorded folder that holds
//! it or that it holds, but **scoped to the restore point's own session**,
//! over its span, and for many paths at once, so the span's activity is
//! read once. `writers_since` judges the whole folder and a kernel for its
//! whole life, failing closed for a file a model will follow; undo fails
//! toward leaving someone else's work in place, so it narrows both: what
//! another session's agent, process or publish could have written is
//! `OTHER_SESSION`, a person's publish `PERSON_PUBLISH`, and the session's
//! kernel is `PROCESS` only while an execution of it ran in the span.
//!
//! **When both could have**: a path this session's agent and another session could both have changed
//! in the span is the session's (`FILE_TOOL`) only where a dispatch mark of this session's, in the
//! span, names the path as a target with an `after` digest that is the entry the span left, **and** no
//! dispatch mark of the other session's in the span names the path at all, whatever its digest; every
//! other case is `OTHER_SESSION`, left unless the person names it. So a long-lived process of the
//! session never makes a path another session patched its own.
//!
//! The order of the judgment, each first match winning: a restore's own
//! write (`RESTORE`), a person's publish (`PERSON_PUBLISH`), another
//! session under the rule above (`OTHER_SESSION`), the quarantine's mode
//! (`HOST`), then the session's own: its patch (`FILE_TOOL`), its publish
//! (`CHANGE_SET`) and its processes (`PROCESS`); `NONE` when nothing of the
//! host could have.
//!
//! **The session's patch alone**: a path is `FILE_TOOL` only where a dispatch mark of the session's
//! patch in the span records leaving exactly the entry the span left, the mark naming the path as its
//! target, or naming a file with no target, one with another hard link written in place, whose other
//! name this may be. A mark naming the path with another `after`, a mark of no files, and a patch
//! started and never marked are not enough: the span closes by a scan after the turn's end, so a
//! person who saves a file the agent just patched does so inside the span, and their content is not
//! the mark's. Such a path falls through to the session's publish, its processes, or `NONE`, and is
//! left and listed unless named. **Judgment**, each failing toward leaving a path as it is: a person's
//! publish in the span wins over the session's own mark, since a mark written after it would otherwise
//! put back, unnamed, the content the person published over; a session deleted in the span names every
//! path, since its marks went with it; and another session's kernel, and a writable process of no
//! session, are counted for their whole lives, as `writers_since` counts them, since only the
//! session's own kernel is narrowed.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension as _, params};

use oath_core::event::{GlobalSeq, OperationDispatched, ProtectedPathAttempt};
use oath_core::ids::{RestoreId, SessionId, WorkspaceId};
use oath_core::restore::{ChangeWriter, EntryState};
use oath_core::sandbox::{MountAccess, MountSource, SandboxSpec};

use super::instruction::{Overlaps, patch_may_have_written};
use crate::error::{StoreError, StoreResult};

/// The operation kinds that are an execution of a session's kernel: what
/// makes its kernel a writer of the folder while one runs.
pub const KERNEL_EXECUTIONS: &[&str] = &["python.execute"];

/// One restore point's span, as its writers are judged over it.
///
/// `after` is the last ledger position committed before the scan that took
/// the restore point began, and `until` the first committed after the scan
/// that closed it ended, or `None` for a span judged while it is open: so
/// whatever could have written between the two scans is inside them,
/// failing toward counting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// The restore point's own session.
    pub session_id: SessionId,
    /// The folder, by its root workspace.
    pub workspace_id: WorkspaceId,
    /// Before the span.
    pub after: GlobalSeq,
    /// After it, or `None` for now.
    pub until: Option<GlobalSeq>,
    /// For a restore's own span, the restore.
    pub restore: Option<RestoreId>,
}

/// One path a span changed: the path, relative to the folder, and the
/// entry the span left there, `None` for one it removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanChange<'a> {
    /// The path.
    pub path: &'a str,
    /// What the scan that closed the span recorded there.
    pub left: Option<&'a EntryState>,
}

/// A root agent's `patch` that could have written in the span.
#[derive(Debug)]
struct Patch {
    own: bool,
    folder: String,
    status: String,
    marked: bool,
    mark: Option<OperationDispatched>,
}

/// A publish into a folder that began, or ran, in the span.
#[derive(Debug)]
struct Publish {
    folder: String,
    by: Publisher,
    files: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publisher {
    /// The session's agent: a `tool.call.requested` of the session names
    /// its operation.
    Own,
    /// Another session's agent.
    Other,
    /// The person: no `tool.call.requested` names its operation.
    Person,
}

/// What of the host could have written the folder in the span, read once.
#[derive(Debug, Default)]
struct Activity {
    patches: Vec<Patch>,
    /// The folders a writable process of the session's ran in, its kernel
    /// while an execution of it ran among them.
    own_processes: BTreeSet<String>,
    /// The folders a writable process of anything else ran in.
    other_processes: BTreeSet<String>,
    publishes: Vec<Publish>,
    /// A session deleted in the span.
    deleted: bool,
    /// Each directory, by folder and path, whose mode the quarantine gave
    /// back in the span.
    host: BTreeSet<(String, String)>,
    /// For a restore's own span, the paths its journal names.
    restore_paths: BTreeSet<String>,
}

fn seq(value: GlobalSeq) -> i64 {
    i64::try_from(value.get()).unwrap_or(i64::MAX)
}

/// Who could have made each change of `span`, in the order `changes` names
/// them. `restored` is, for a restore's own span, the entry the restore wrote
/// at each path it wrote, `None` for a removal: a path its journal names and
/// left at that entry is `RESTORE`, and every other change while it ran is
/// judged as in any span, so a concurrent write is never booked to the restore.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read, and
/// [`StoreError::CorruptRow`] for a payload or a sandbox's spec that cannot
/// be decoded.
pub fn change_writers(
    connection: &Connection,
    span: &Span,
    changes: &[SpanChange<'_>],
    restored: &BTreeMap<String, Option<EntryState>>,
) -> StoreResult<Vec<ChangeWriter>> {
    let overlaps = Overlaps::of(connection, span.workspace_id)?;
    let activity = activity(connection, span)?;
    Ok(changes
        .iter()
        .map(|change| judge(&overlaps, &activity, change, restored))
        .collect())
}

fn judge(
    overlaps: &Overlaps,
    activity: &Activity,
    change: &SpanChange<'_>,
    restored: &BTreeMap<String, Option<EntryState>>,
) -> ChangeWriter {
    let path = change.path;
    if activity.restore_paths.contains(path)
        && restored
            .get(path)
            .is_some_and(|wrote| same_entry(wrote.as_ref(), change.left))
    {
        return ChangeWriter::Restore;
    }
    let reach = overlaps.reaching(path);
    let within = |folder: &str| {
        reach
            .iter()
            .find(|(id, _)| id == folder)
            .map(|(_, path)| path.as_str())
    };
    // The digest the span left, as a mark records one: `Some(None)` for a
    // path it removed, and `None` for an entry no mark could name.
    let left = match change.left {
        None => Some(None),
        Some(entry) => crate::restore::state::held(entry).map(|digest| Some(digest.to_string())),
    };
    // `own_exact`: a mark of the session's names the path as its target
    // with an `after` that is the entry the span left. `own_left`: that, or
    // a mark's file with no target, a file with another hard link written
    // in place, whose `after` is the entry left. Neither holds for a mark
    // whose `after` is not what the span left, a person's edit after the
    // agent's patch inside the span among them.
    let (mut own_left, mut own_exact, mut other_names) = (false, false, activity.deleted);
    for patch in &activity.patches {
        let here = within(&patch.folder);
        if !patch.own {
            other_names |= match here {
                Some(path) => {
                    patch_may_have_written(&patch.status, patch.marked, patch.mark.as_ref(), path)
                }
                // A write in place to a file with another hard link, its
                // mark naming no target, may be this file wherever its
                // other name is (`writers_since`'s rule).
                None => patch
                    .mark
                    .as_ref()
                    .is_some_and(|mark| mark.files.iter().any(|file| file.target.is_none())),
            };
            continue;
        }
        let (Some(mark), Some(left)) = (patch.mark.as_ref(), left.as_ref()) else {
            continue;
        };
        for file in mark.files.iter().filter(|file| file.after == *left) {
            match (&file.target, here) {
                (Some(_), Some(path)) if file.may_have_written(path) => {
                    own_exact = true;
                    own_left = true;
                }
                (None, _) => own_left = true,
                (Some(_), _) => {}
            }
        }
    }
    let covers = |folders: &BTreeSet<String>| reach.iter().any(|(id, _)| folders.contains(id));
    let published = |by: Publisher| {
        activity.publishes.iter().any(|publish| {
            publish.by == by
                && within(&publish.folder).is_some_and(|path| publish.files.contains(path))
        })
    };
    if published(Publisher::Person) {
        return ChangeWriter::PersonPublish;
    }
    let other = other_names || covers(&activity.other_processes) || published(Publisher::Other);
    if other {
        return if own_exact && !other_names {
            ChangeWriter::FileTool
        } else {
            ChangeWriter::OtherSession
        };
    }
    if reach.iter().any(|(id, path)| {
        activity
            .host
            .iter()
            .any(|(folder, dir)| folder == id && dir == path)
    }) {
        return ChangeWriter::Host;
    }
    if own_left {
        return ChangeWriter::FileTool;
    }
    if published(Publisher::Own) {
        return ChangeWriter::ChangeSet;
    }
    if covers(&activity.own_processes) {
        return ChangeWriter::Process;
    }
    ChangeWriter::None
}

/// Whether two entries are the same as a restore writes one: kind, mode,
/// size, content and link target, never a file's identity, which its write
/// gives it anew.
fn same_entry(wrote: Option<&EntryState>, left: Option<&EntryState>) -> bool {
    match (wrote, left) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.kind == b.kind
                && a.mode == b.mode
                && a.size == b.size
                && a.digest == b.digest
                && a.link_target == b.link_target
                && a.not_kept.is_none()
                && b.not_kept.is_none()
        }
        _ => false,
    }
}

/// Read once what of the host could have written in `span`.
fn activity(connection: &Connection, span: &Span) -> StoreResult<Activity> {
    let after = seq(span.after);
    let until = span.until.map_or(i64::MAX, seq);
    let session = span.session_id.to_string();
    let mut out = Activity::default();

    // Operations and processes that ended after the span began, or began
    // after it ended, each found once through the ledger's type index.
    let ended_after = ids(
        connection,
        "SELECT json_extract(payload, '$.operation_id') FROM events
         WHERE type IN ('operation.completed', 'operation.failed', 'operation.cancelled',
                        'operation.unknown')
           AND global_seq > ?1",
        after,
    )?;
    let started_late = ids(
        connection,
        "SELECT json_extract(payload, '$.operation_id') FROM events
         WHERE type = 'operation.started' AND global_seq > ?1",
        until,
    )?;
    let in_span = |id: &str, status: &str| {
        (matches!(status, "REQUESTED" | "AUTHORIZED" | "STARTED") || ended_after.contains(id))
            && !started_late.contains(id)
    };

    // Every root agent's `patch` started and not ended before the span,
    // and not started after it.
    let mut statement = connection.prepare(
        "SELECT o.id, s.id, e.workspace_id, o.status, o.dispatched_at IS NOT NULL,
                (SELECT m.payload FROM events m
                 WHERE m.stream_kind = 'OPERATION' AND m.stream_id = o.id
                   AND m.type = 'operation.dispatched'
                 ORDER BY m.stream_seq LIMIT 1)
         FROM operations o
         JOIN events e ON e.agent_id = o.agent_id AND e.type = 'tool.call.requested'
             AND json_extract(e.payload, '$.operation_id') = o.id
         JOIN sessions s ON s.id = e.session_id AND s.root_agent_id = e.agent_id
         WHERE o.kind = 'patch' AND o.started_at IS NOT NULL AND e.workspace_id IS NOT NULL",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let status: String = row.get(3)?;
        if !in_span(&id, &status) {
            continue;
        }
        let owner: String = row.get(1)?;
        let mark: Option<String> = row.get(5)?;
        out.patches.push(Patch {
            own: owner == session,
            folder: row.get(2)?,
            status,
            marked: row.get(4)?,
            mark: mark
                .map(|payload| {
                    serde_json::from_str::<OperationDispatched>(&payload)
                        .map_err(|e| StoreError::corrupt("events", "payload", e))
                })
                .transpose()?,
        });
    }
    drop(rows);
    drop(statement);

    // The session's kernel is a writer only while an execution of it runs
    // in the span.
    let mut executions = connection.prepare(&format!(
        "SELECT o.id, o.status FROM operations o
         WHERE o.kind IN ({}) AND o.started_at IS NOT NULL
           AND (o.task_id IN (SELECT id FROM tasks WHERE session_id = ?1)
                OR o.agent_id IN (SELECT id FROM agents WHERE session_id = ?1))",
        KERNEL_EXECUTIONS
            .iter()
            .map(|kind| format!("'{kind}'"))
            .collect::<Vec<_>>()
            .join(", ")
    ))?;
    let mut kernel_ran = false;
    let mut rows = executions.query([&session])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let status: String = row.get(1)?;
        kernel_ran |= in_span(&id, &status);
    }
    drop(rows);
    drop(executions);

    // Every process mounting a folder writable, alive at any time in the
    // span: not ended before it, nor started after it.
    let process_ended = ids(
        connection,
        "SELECT json_extract(payload, '$.process_id') FROM events
         WHERE type = 'process.ended' AND global_seq > ?1",
        after,
    )?;
    let process_late = ids(
        connection,
        "SELECT json_extract(payload, '$.process_id') FROM events
         WHERE type = 'process.started' AND global_seq > ?1",
        until,
    )?;
    let mut processes = connection.prepare(
        "SELECT p.id, s.workspace_id, s.spec, p.ended_at IS NULL,
                EXISTS (SELECT 1 FROM tasks t WHERE t.id = p.task_id AND t.session_id = ?1)
                    OR EXISTS (SELECT 1 FROM agents a
                               WHERE a.id = p.owner_agent_id AND a.session_id = ?1),
                (SELECT k.session_id FROM python_kernels k WHERE k.process_id = p.id LIMIT 1)
         FROM processes p JOIN sandboxes s ON s.id = p.sandbox_id
         WHERE s.workspace_id IS NOT NULL",
    )?;
    let mut rows = processes.query([&session])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let running: bool = row.get(3)?;
        if !(running || process_ended.contains(&id)) || process_late.contains(&id) {
            continue;
        }
        let spec: SandboxSpec = serde_json::from_str(&row.get::<_, String>(2)?)
            .map_err(|e| StoreError::corrupt("sandboxes", "spec", e))?;
        let writable = spec.mounts.iter().any(|mount| {
            mount.source == MountSource::Workspace && mount.access == MountAccess::ReadWrite
        });
        if !writable {
            continue;
        }
        let folder: String = row.get(1)?;
        let own: bool = row.get(4)?;
        let kernel_of: Option<String> = row.get(5)?;
        match kernel_of {
            Some(kernel) if kernel == session => {
                if kernel_ran {
                    out.own_processes.insert(folder);
                }
            }
            Some(_) => {
                out.other_processes.insert(folder);
            }
            None if own => {
                out.own_processes.insert(folder);
            }
            None => {
                out.other_processes.insert(folder);
            }
        }
    }
    drop(rows);
    drop(processes);

    // Every publish into a folder that began in the span, finished in it,
    // or is publishing still having begun before it ended.
    let mut journals: BTreeSet<String> = BTreeSet::new();
    let mut began = connection.prepare(
        "SELECT json_extract(payload, '$.journal_id') FROM events
         WHERE type IN ('changeset.publish.started', 'changeset.published',
                        'changeset.conflicted')
           AND global_seq > ?1 AND global_seq <= ?2",
    )?;
    let found = began.query_map(params![after, until], |row| row.get::<_, Option<String>>(0))?;
    for journal in found {
        journals.extend(journal?);
    }
    drop(began);
    let mut open = connection.prepare(
        "SELECT j.id FROM publish_journals j WHERE j.status = 'OPEN'
           AND NOT EXISTS (
               SELECT 1 FROM events e
               WHERE e.type = 'changeset.publish.started'
                 AND json_extract(e.payload, '$.journal_id') = j.id AND e.global_seq > ?1)",
    )?;
    let found = open.query_map([until], |row| row.get::<_, String>(0))?;
    for journal in found {
        journals.insert(journal?);
    }
    drop(open);
    for journal in journals {
        let Some((folder, changeset, operation)) = connection
            .query_row(
                "SELECT j.target_workspace_id, j.changeset_id, j.operation_id
                 FROM publish_journals j WHERE j.id = ?1",
                [&journal],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            continue;
        };
        let asked: Option<Option<String>> = connection
            .query_row(
                "SELECT session_id FROM events
                 WHERE type = 'tool.call.requested'
                   AND json_extract(payload, '$.operation_id') = ?1
                 LIMIT 1",
                [&operation],
                |row| row.get(0),
            )
            .optional()?;
        let by = match asked {
            None => Publisher::Person,
            Some(Some(asker)) if asker == session => Publisher::Own,
            Some(_) => Publisher::Other,
        };
        let mut files = connection
            .prepare("SELECT path FROM workspace_file_changes WHERE changeset_id = ?1")?;
        let files: BTreeSet<String> = files
            .query_map([&changeset], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        out.publishes.push(Publish { folder, by, files });
    }

    // A session deleted in the span: what its agents did went with it.
    out.deleted = connection
        .query_row(
            "SELECT 1 FROM events WHERE type = 'session.deleted'
               AND global_seq > ?1 AND global_seq <= ?2 LIMIT 1",
            params![after, until],
            |_| Ok(()),
        )
        .optional()?
        .is_some();

    // Each directory mode the quarantine gave back in the span (M17).
    let mut quarantine = connection.prepare(
        "SELECT payload FROM events WHERE type = 'workspace.protected_path.attempted'
           AND global_seq > ?1 AND global_seq <= ?2",
    )?;
    let found = quarantine.query_map(params![after, until], |row| row.get::<_, String>(0))?;
    for payload in found {
        let attempt: ProtectedPathAttempt = serde_json::from_str(&payload?)
            .map_err(|e| StoreError::corrupt("events", "payload", e))?;
        for dir in attempt.modes_restored {
            out.host.insert((attempt.workspace_id.to_string(), dir));
        }
    }
    drop(quarantine);

    if let Some(restore) = span.restore {
        out.restore_paths = super::restore::journal_paths(connection, restore)?
            .into_iter()
            .collect();
    }
    Ok(out)
}

/// The other sessions whose root turns ran in the folder, or in a recorded
/// folder that holds it or that it holds, at any time in `span`
/// (`RestorePoint.overlapped_session_ids[]`), in identity order: a turn that
/// was running when the span began, its last start or resumption at or before
/// `after` ending neither waiting nor completed by then, or one that started or
/// resumed within the span. A turn is a root turn here by the folder its events
/// name, a root folder's, since a child's turn works in a view of its own.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read.
pub fn overlapped_sessions(connection: &Connection, span: &Span) -> StoreResult<Vec<SessionId>> {
    let mut folders = super::instruction::overlapping_folders(connection, span.workspace_id)?;
    folders.push(span.workspace_id);
    let among = folders
        .iter()
        .map(|folder| format!("'{folder}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let after = seq(span.after);
    let until = span.until.map_or(i64::MAX, seq);
    let mut statement = connection.prepare(&format!(
        "SELECT DISTINCT e.session_id FROM events e
         WHERE e.type IN ('turn.started', 'turn.resumed')
           AND e.workspace_id IN ({among}) AND e.session_id IS NOT NULL AND e.session_id != ?1
           AND (
               (e.global_seq > ?2 AND e.global_seq <= ?3)
               OR (e.global_seq <= ?2 AND NOT EXISTS (
                   SELECT 1 FROM events f
                   WHERE f.stream_kind = e.stream_kind AND f.stream_id = e.stream_id
                     AND f.type IN ('turn.waiting', 'turn.completed')
                     AND f.global_seq > e.global_seq AND f.global_seq <= ?2))
           )
         ORDER BY e.session_id"
    ))?;
    let found = statement.query_map(params![span.session_id.to_string(), after, until], |row| {
        row.get::<_, String>(0)
    })?;
    let mut out = Vec::new();
    for session in found {
        let session = session?;
        out.push(
            session
                .parse()
                .map_err(|_| StoreError::corrupt("events", "session_id", session.clone()))?,
        );
    }
    Ok(out)
}

/// The identities one query of the ledger names, each once.
fn ids(connection: &Connection, sql: &str, at: i64) -> StoreResult<BTreeSet<String>> {
    let mut statement = connection.prepare(sql)?;
    let found = statement.query_map([at], |row| row.get::<_, Option<String>>(0))?;
    let mut out = BTreeSet::new();
    for id in found {
        out.extend(id?);
    }
    Ok(out)
}
