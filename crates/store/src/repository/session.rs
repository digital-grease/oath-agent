//! The session store.
//!
//! A frontend does not own session state. This table is the authoritative
//! answer to "which sessions exist and what are they doing", and it survives
//! every client that ever attached to it.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::checkpoint::LedgerCursor;
use oath_core::event::GlobalSeq;
use oath_core::ids::{
    AgentId, BudgetId, EventId, PrincipalId, SessionId, TaskId, TurnId, WorkerId, WorkspaceId,
};
use oath_core::session::{Session, SessionLifecycle, SessionStatus, Turn, TurnStatus};

use super::{
    VersionedTable, apply_versioned_update, classify_insert_error, column, enum_from_sql,
    enum_to_sql, id_from_sql, json_from_sql, json_to_sql, opt_id_from_sql, opt_text,
    opt_timestamp_from_sql, timestamp_from_sql, u64_from_sql, u64_to_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "sessions";
const ENTITY: &str = "session";

const COLUMNS: &str = "id, principal_id, root_agent_id, status, lifecycle, \
                       parent_session_id, fork_event_id, fork_global_seq, current_task_id, \
                       active_worker_id, created_at, updated_at, version, route_pin, \
                       archived_from, reasoning, speed, title";

/// Insert a new session.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the session is already recorded, and
/// [`crate::StoreError::Sqlite`] for any other failure.
pub(crate) fn insert(tx: &Transaction<'_>, session: &Session) -> StoreResult<()> {
    let result = tx.execute(
        "INSERT INTO sessions (id, principal_id, root_agent_id, status, lifecycle,
                               parent_session_id, fork_event_id, fork_global_seq,
                               current_task_id, active_worker_id, created_at, updated_at,
                               version, route_pin, archived_from, reasoning, speed, title)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                 ?18)",
        params![
            session.id.to_string(),
            session.principal_id.to_string(),
            session.root_agent_id.map(|id| id.to_string()),
            enum_to_sql(&session.status)?,
            enum_to_sql(&session.lifecycle)?,
            session.parent_session_id.map(|id| id.to_string()),
            session.fork_cursor.map(|c| c.event_id.to_string()),
            session
                .fork_cursor
                .map(|c| u64_to_sql(TABLE, "fork_global_seq", c.global_seq.get()))
                .transpose()?,
            session.current_task_id.map(|id| id.to_string()),
            session.active_worker_id.map(|id| id.to_string()),
            session.created_at.to_rfc3339(),
            session.updated_at.to_rfc3339(),
            u64_to_sql(TABLE, "version", session.version)?,
            session
                .route_pin
                .as_ref()
                .map(|pin| json_to_sql(TABLE, "route_pin", pin))
                .transpose()?,
            session
                .archived_from
                .as_ref()
                .map(enum_to_sql)
                .transpose()?,
            session
                .reasoning
                .as_ref()
                .map(|reasoning| json_to_sql(TABLE, "reasoning", reasoning))
                .transpose()?,
            session
                .speed
                .as_ref()
                .map(|speed| json_to_sql(TABLE, "speed", speed))
                .transpose()?,
            title_to_sql(session.title.as_ref())?,
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(ENTITY, session.id.to_string(), e)),
    }
}

/// Change a session's status, checking the caller's expected version.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] if another writer moved first, and
/// [`crate::StoreError::NotFound`] if the session does not exist.
pub(crate) fn set_status(
    tx: &Transaction<'_>,
    session_id: SessionId,
    status: SessionStatus,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = session_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: ENTITY,
            table: TABLE,
            key_column: "id",
        },
        &id,
        expected_version,
        "UPDATE sessions SET status = ?1, updated_at = ?2, version = version + 1
         WHERE id = ?3 AND version = ?4",
        params![
            enum_to_sql(&status)?,
            now.to_rfc3339(),
            &id,
            u64_to_sql(TABLE, "version", expected_version)?
        ],
    )
}

/// Point a session at its root agent, once the root has been admitted.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] or [`crate::StoreError::NotFound`] as above.
pub(crate) fn set_root_agent(
    tx: &Transaction<'_>,
    session_id: SessionId,
    root_agent_id: AgentId,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = session_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: ENTITY,
            table: TABLE,
            key_column: "id",
        },
        &id,
        expected_version,
        "UPDATE sessions SET root_agent_id = ?1, updated_at = ?2, version = version + 1
         WHERE id = ?3 AND version = ?4",
        params![
            root_agent_id.to_string(),
            now.to_rfc3339(),
            &id,
            u64_to_sql(TABLE, "version", expected_version)?
        ],
    )
}

/// Point a session at the task currently in focus.
///
/// Not a task-contract operation: which task a session is looking at says
/// nothing about what any task was assigned to do.
///
/// # Errors
///
/// Returns [`crate::StoreError::VersionConflict`] or [`crate::StoreError::NotFound`] as above.
pub(crate) fn set_current_task(
    tx: &Transaction<'_>,
    session_id: SessionId,
    task_id: Option<TaskId>,
    expected_version: u64,
    now: Timestamp,
) -> StoreResult<u64> {
    let id = session_id.to_string();
    apply_versioned_update(
        tx,
        VersionedTable {
            entity: ENTITY,
            table: TABLE,
            key_column: "id",
        },
        &id,
        expected_version,
        "UPDATE sessions SET current_task_id = ?1, updated_at = ?2, version = version + 1
         WHERE id = ?3 AND version = ?4",
        params![
            task_id.map(|id| id.to_string()),
            now.to_rfc3339(),
            &id,
            u64_to_sql(TABLE, "version", expected_version)?
        ],
    )
}

/// Set or clear a person's pin of a session's routing. Commits with
/// `session.route.pinned` or `session.route.unpinned`.
///
/// A person's act, taken whenever they take it, so it is not versioned
/// against the runtime's own updates of the session, which it does not
/// touch.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] for an unknown session.
pub(crate) fn set_route_pin(
    tx: &Transaction<'_>,
    session_id: SessionId,
    pin: Option<&oath_core::session::RoutePin>,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE sessions SET route_pin = ?1, updated_at = ?2 WHERE id = ?3",
        params![
            pin.map(|p| json_to_sql(TABLE, "route_pin", p))
                .transpose()?,
            now.to_rfc3339(),
            session_id.to_string(),
        ],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: ENTITY,
            id: session_id.to_string(),
        })
    }
}

/// Set or clear the reasoning level a person set for a session's turns. Commits
/// with `session.reasoning.set`.
///
/// A person's act, as a pin is ([`set_route_pin`]), so it is not
/// versioned against the runtime's own updates of the session.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] for an unknown session.
pub(crate) fn set_reasoning(
    tx: &Transaction<'_>,
    session_id: SessionId,
    reasoning: Option<&oath_core::session::SessionReasoning>,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE sessions SET reasoning = ?1, updated_at = ?2 WHERE id = ?3",
        params![
            reasoning
                .map(|r| json_to_sql(TABLE, "reasoning", r))
                .transpose()?,
            now.to_rfc3339(),
            session_id.to_string(),
        ],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: ENTITY,
            id: session_id.to_string(),
        })
    }
}

/// Set or clear the speed a person set for a session's calls. Commits
/// with `session.speed.set`.
///
/// A person's act, as a pin is ([`set_route_pin`]), so it is not
/// versioned against the runtime's own updates of the session.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] for an unknown session.
pub(crate) fn set_speed(
    tx: &Transaction<'_>,
    session_id: SessionId,
    speed: Option<&oath_core::session::SessionSpeed>,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE sessions SET speed = ?1, updated_at = ?2 WHERE id = ?3",
        params![
            speed.map(|r| json_to_sql(TABLE, "speed", r)).transpose()?,
            now.to_rfc3339(),
            session_id.to_string(),
        ],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: ENTITY,
            id: session_id.to_string(),
        })
    }
}

/// A session's title as its column holds it: none where nobody calls it anything.
fn title_to_sql(title: Option<&oath_core::session::SessionTitle>) -> StoreResult<Option<String>> {
    title
        .filter(|title| title.called().is_some())
        .map(|title| json_to_sql(TABLE, "title", title))
        .transpose()
}

/// Set what a session is called, by each who calls it something. Commits with
/// `session.title.set`.
///
/// Not versioned against the runtime's own updates of the session, as a pin is not
/// ([`set_route_pin`]).
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] for an unknown session.
pub(crate) fn set_title(
    tx: &Transaction<'_>,
    session_id: SessionId,
    title: &oath_core::session::SessionTitle,
    now: Timestamp,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE sessions SET title = ?1, updated_at = ?2 WHERE id = ?3",
        params![
            title_to_sql(Some(title))?,
            now.to_rfc3339(),
            session_id.to_string(),
        ],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            entity: ENTITY,
            id: session_id.to_string(),
        })
    }
}

/// Read one session.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(connection: &Connection, session_id: SessionId) -> StoreResult<Option<Session>> {
    let mut statement =
        connection.prepare(&format!("SELECT {COLUMNS} FROM sessions WHERE id = ?1"))?;
    let mut rows = statement.query([session_id.to_string()])?;
    rows.next()?.map(from_row).transpose()
}

/// List a principal's sessions, newest first.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_for_principal(
    connection: &Connection,
    principal_id: PrincipalId,
    limit: u32,
) -> StoreResult<Vec<Session>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM sessions WHERE principal_id = ?1
         ORDER BY created_at DESC, id DESC LIMIT ?2"
    ))?;
    let mut rows = statement.query(params![principal_id.to_string(), limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// List every session, newest first.
///
/// `session.list` takes an optional principal; this is the unfiltered form. There
/// is one local user until the multi-user service defers, so an unfiltered list
/// is a person asking "what is running", not a tenancy hole.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_recent(connection: &Connection, limit: u32) -> StoreResult<Vec<Session>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM sessions ORDER BY created_at DESC, id DESC LIMIT ?1"
    ))?;
    let mut rows = statement.query(params![limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// Every session that recorded an event after `after`, by its first such
/// event: what a daily mining pass reads.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored identity cannot be
/// decoded.
pub fn with_events_after(connection: &Connection, after: GlobalSeq) -> StoreResult<Vec<SessionId>> {
    let mut statement = connection.prepare(
        "SELECT session_id FROM events
         WHERE global_seq > ?1 AND session_id IS NOT NULL
         GROUP BY session_id ORDER BY MIN(global_seq)",
    )?;
    let mut rows = statement.query(params![u64_to_sql("events", "global_seq", after.get())?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(id_from_sql(
            "events",
            "session_id",
            &row.get::<_, String>(0)?,
        )?);
    }
    Ok(out)
}

/// Every session that recalled `memory`: what mining reads again when the
/// memory stops being current after the session went quiet.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored identity cannot be
/// decoded.
pub fn recalling(
    connection: &Connection,
    memory: oath_core::ids::MemoryId,
) -> StoreResult<Vec<SessionId>> {
    let mut statement = connection.prepare(
        "SELECT DISTINCT session_id FROM events
         WHERE type = 'memory.recalled' AND session_id IS NOT NULL
           AND instr(payload, ?1) > 0",
    )?;
    let mut rows = statement.query([memory.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(id_from_sql(
            "events",
            "session_id",
            &row.get::<_, String>(0)?,
        )?);
    }
    Ok(out)
}

/// The newest `limit` sessions, newest first: those whose root agent works
/// in the root `workspace_id` when it names one, a principal's alone when
/// `principal_id` names one, and only those that can still take a turn,
/// `CREATED`, `ACTIVE` or `PAUSED`, when `open_only`, chosen before the
/// limit applies. An `ARCHIVED` one only when `archived` asks for them too, and
/// never with `open_only`, since an archived session takes no turn.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_where(
    connection: &Connection,
    workspace_id: Option<WorkspaceId>,
    principal_id: Option<PrincipalId>,
    open_only: bool,
    archived: bool,
    limit: u32,
) -> StoreResult<Vec<Session>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM sessions
         WHERE (?1 IS NULL OR root_agent_id IN (SELECT id FROM agents WHERE workspace_id = ?1))
           AND (?2 IS NULL OR principal_id = ?2)
           AND (?3 = 0 OR status IN ('CREATED', 'ACTIVE', 'PAUSED'))
           AND (?4 = 1 OR status <> 'ARCHIVED')
         ORDER BY created_at DESC, id DESC LIMIT ?5"
    ))?;
    let mut rows = statement.query(params![
        workspace_id.map(|id| id.to_string()),
        principal_id.map(|id| id.to_string()),
        open_only,
        archived,
        limit
    ])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

/// A session as a person's listing names it: what every listed session has, its
/// identity, principal, status and times, and its whole record, or why that
/// could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSession {
    /// Its identity.
    pub id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// Its lifecycle state.
    pub status: SessionStatus,
    /// When it was created.
    pub created_at: Timestamp,
    /// When its record last changed.
    pub updated_at: Timestamp,
    /// Its last activity: the latest of its record's last change and its
    /// turns' starts and ends. A turn changes no session row, so a
    /// session's record alone says nothing of when it last worked.
    pub last_activity: Timestamp,
    /// Its whole record, or what in it could not be read.
    pub record: Result<Session, String>,
}

/// The newest `limit` sessions as [`list_where`] chooses them, each listed
/// even when its record cannot be read whole, so that one damaged record
/// does not hide the rest, with how many were left out because not even their
/// identity, principal, status or times could be read: those a listing cannot
/// name at all. With `after`, those that come after that one, which a list so
/// long that it is read in parts goes on from: by when each was created, which
/// nothing done meanwhile changes.
///
/// # Errors
///
/// Returns [`crate::StoreError::Sqlite`] if the query itself fails; a row
/// that cannot be decoded is never an error here.
pub fn list_tolerating(
    connection: &Connection,
    workspace_id: Option<WorkspaceId>,
    principal_id: Option<PrincipalId>,
    open_only: bool,
    archived: bool,
    after: Option<(Timestamp, SessionId)>,
    limit: u32,
) -> StoreResult<(Vec<ListedSession>, u64)> {
    // The latest of each turn's end, or its start while it runs: the
    // fixed-width timestamps order as text.
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS},
                (SELECT MAX(COALESCE(t.completed_at, t.started_at)) FROM turns t
                  WHERE t.session_id = sessions.id) AS last_turn
         FROM sessions
         WHERE (?1 IS NULL OR root_agent_id IN (SELECT id FROM agents WHERE workspace_id = ?1))
           AND (?2 IS NULL OR principal_id = ?2)
           AND (?3 = 0 OR status IN ('CREATED', 'ACTIVE', 'PAUSED'))
           AND (?4 = 1 OR status <> 'ARCHIVED')
           AND (?6 IS NULL OR created_at < ?6 OR (created_at = ?6 AND id < ?7))
         ORDER BY created_at DESC, id DESC LIMIT ?5"
    ))?;
    let mut rows = statement.query(params![
        workspace_id.map(|id| id.to_string()),
        principal_id.map(|id| id.to_string()),
        open_only,
        archived,
        limit,
        after.map(|(created, _)| created.to_rfc3339()),
        after.map(|(_, id)| id.to_string()),
    ])?;
    let mut out = Vec::new();
    let mut left_out = 0u64;
    while let Some(row) = rows.next()? {
        let head = (|| -> StoreResult<_> {
            Ok((
                id_from_sql::<SessionId>(TABLE, "id", &column::<String>(row, 0)?)?,
                id_from_sql::<PrincipalId>(TABLE, "principal_id", &column::<String>(row, 1)?)?,
                enum_from_sql::<SessionStatus>(TABLE, "status", &column::<String>(row, 3)?)?,
                timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
                timestamp_from_sql(TABLE, "updated_at", &column::<String>(row, 11)?)?,
            ))
        })();
        let Ok((id, principal_id, status, created_at, updated_at)) = head else {
            left_out += 1;
            continue;
        };
        // A turn's time that cannot be read leaves the record's own. By its name: it stands
        // after the record's columns, however many those are.
        let turned = row
            .get::<_, Option<String>>("last_turn")
            .ok()
            .flatten()
            .and_then(|raw| Timestamp::parse_rfc3339(&raw).ok());
        out.push(ListedSession {
            id,
            principal_id,
            status,
            created_at,
            updated_at,
            last_activity: turned.map_or(updated_at, |turned| turned.max(updated_at)),
            record: from_row(row).map_err(|error| error.to_string()),
        });
    }
    Ok((out, left_out))
}

/// The sessions descended from `session_id` by forking.
///
/// A fork stores lineage rather than copying history, so descendants are found by
/// walking this relation, never by looking for duplicated events.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_forks(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<Session>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM sessions WHERE parent_session_id = ?1 ORDER BY created_at"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<Session> {
    let status_raw: String = column(row, 3)?;
    Ok(Session {
        id: id_from_sql::<SessionId>(TABLE, "id", &column::<String>(row, 0)?)?,
        principal_id: id_from_sql::<PrincipalId>(
            TABLE,
            "principal_id",
            &column::<String>(row, 1)?,
        )?,
        root_agent_id: opt_id_from_sql::<AgentId>(TABLE, "root_agent_id", opt_text(row, 2)?)?,
        status: enum_from_sql(TABLE, "status", &status_raw)?,
        lifecycle: enum_from_sql::<SessionLifecycle>(
            TABLE,
            "lifecycle",
            &column::<String>(row, 4)?,
        )?,
        parent_session_id: opt_id_from_sql::<SessionId>(
            TABLE,
            "parent_session_id",
            opt_text(row, 5)?,
        )?,
        // Both halves of the cursor or neither; the table's CHECK makes a
        // half-set pair unwritable, so seeing one would mean it was dropped.
        fork_cursor: match (
            opt_id_from_sql::<EventId>(TABLE, "fork_event_id", opt_text(row, 6)?)?,
            column::<Option<i64>>(row, 7)?,
        ) {
            (Some(event_id), Some(seq)) => Some(LedgerCursor::new(
                event_id,
                GlobalSeq::new(u64_from_sql(TABLE, "fork_global_seq", seq)?),
            )),
            (None, None) => None,
            _ => {
                return Err(StoreError::corrupt(
                    TABLE,
                    "fork_cursor",
                    "exactly one half of the fork cursor is set",
                ));
            }
        },
        current_task_id: opt_id_from_sql::<TaskId>(TABLE, "current_task_id", opt_text(row, 8)?)?,
        active_worker_id: opt_id_from_sql::<WorkerId>(
            TABLE,
            "active_worker_id",
            opt_text(row, 9)?,
        )?,
        created_at: timestamp_from_sql(TABLE, "created_at", &column::<String>(row, 10)?)?,
        updated_at: timestamp_from_sql(TABLE, "updated_at", &column::<String>(row, 11)?)?,
        version: u64_from_sql(TABLE, "version", column::<i64>(row, 12)?)?,
        route_pin: opt_text(row, 13)?
            .map(|raw| json_from_sql(TABLE, "route_pin", &raw))
            .transpose()?,
        archived_from: opt_text(row, 14)?
            .map(|raw| enum_from_sql::<SessionStatus>(TABLE, "archived_from", &raw))
            .transpose()?,
        reasoning: opt_text(row, 15)?
            .map(|raw| json_from_sql(TABLE, "reasoning", &raw))
            .transpose()?,
        speed: opt_text(row, 16)?
            .map(|raw| json_from_sql(TABLE, "speed", &raw))
            .transpose()?,
        title: opt_text(row, 17)?
            .map(|raw| json_from_sql(TABLE, "title", &raw))
            .transpose()?,
    })
}

// --------------------------------------------------------------------------------
// Turns
// --------------------------------------------------------------------------------

const TURN_TABLE: &str = "turns";
const TURN_ENTITY: &str = "turn";

const TURN_COLUMNS: &str = "id, session_id, task_id, root_agent_id, status, trigger_event_id, \
                            started_at, completed_at, agent_id, intent, budget_id";

/// Insert a new turn.
///
/// # Errors
///
/// Returns [`crate::StoreError::AlreadyExists`] if the turn is already recorded.
pub(crate) fn insert_turn(tx: &Transaction<'_>, turn: &Turn) -> StoreResult<()> {
    // What its person took back is answered by none, however close the two came.
    refuse_taken_back(tx, turn.session_id, turn.trigger_event_id)?;
    let result = tx.execute(
        "INSERT INTO turns (id, session_id, task_id, root_agent_id, status, trigger_event_id,
                            started_at, completed_at, agent_id, intent, budget_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            turn.id.to_string(),
            turn.session_id.to_string(),
            turn.task_id.map(|id| id.to_string()),
            turn.root_agent_id.to_string(),
            enum_to_sql(&turn.status)?,
            turn.trigger_event_id.to_string(),
            turn.started_at.to_rfc3339(),
            turn.completed_at.map(|t| t.to_rfc3339()),
            turn.agent_id.map(|id| id.to_string()),
            turn.intent.as_ref().map(enum_to_sql).transpose()?,
            turn.budget_id.map(|id| id.to_string()),
        ],
    );
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(TURN_ENTITY, turn.id.to_string(), e)),
    }
}

/// Close a turn.
///
/// The `turns` table carries no `version` column — a turn is closed once, by the
/// loop that opened it — so this uses rows-affected rather than an optimistic
/// version check.
///
/// # Errors
///
/// Returns [`crate::StoreError::NotFound`] if the turn does not exist.
pub(crate) fn complete_turn(
    tx: &Transaction<'_>,
    turn_id: TurnId,
    status: TurnStatus,
    now: Timestamp,
) -> StoreResult<()> {
    // `WAITING` is not an ending: a turn stops to wait by [`wait_turn`], and
    // `turn.completed` never carries it.
    if status == TurnStatus::Waiting || status == TurnStatus::Running {
        return Err(StoreError::InvalidTransition {
            entity: TURN_ENTITY,
            id: turn_id.to_string(),
            actual: format!("asked to complete as {status:?}"),
            target: "COMPLETED, FAILED or CANCELLED",
        });
    }
    let changed = tx.execute(
        "UPDATE turns SET status = ?1, completed_at = ?2 WHERE id = ?3 AND status IN (?4, ?5)",
        params![
            enum_to_sql(&status)?,
            now.to_rfc3339(),
            turn_id.to_string(),
            enum_to_sql(&TurnStatus::Running)?,
            enum_to_sql(&TurnStatus::Waiting)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(turn_refused(
        tx,
        turn_id,
        "an ending, which only a live turn may reach",
    )?)
}

/// Count one more message said to a turn that runs or waits.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] for a turn that is over, and
/// [`StoreError::NotFound`] for none.
pub(crate) fn say_to_turn(tx: &Transaction<'_>, turn_id: TurnId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE turns SET unheard = unheard + 1 WHERE id = ?1 AND status IN (?2, ?3)",
        params![
            turn_id.to_string(),
            enum_to_sql(&TurnStatus::Running)?,
            enum_to_sql(&TurnStatus::Waiting)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(turn_refused(
        tx,
        turn_id,
        "spoken to, which only a live turn may be",
    )?)
}

/// Refuse where `message` was taken back.
fn refuse_taken_back(
    tx: &Transaction<'_>,
    session_id: SessionId,
    message: EventId,
) -> StoreResult<()> {
    let taken_back = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM events
                        WHERE session_id = ?1 AND type = 'turn.message.withdrawn'
                          AND json_extract(payload, '$.message') = ?2)",
        params![session_id.to_string(), message.to_string()],
        |row| row.get::<_, bool>(0),
    )?;
    if taken_back {
        return Err(StoreError::TakenBack(message));
    }
    Ok(())
}

/// The session `turn_id` is of.
fn session_of(tx: &Transaction<'_>, turn_id: TurnId) -> StoreResult<SessionId> {
    let session: Option<String> = tx
        .query_row(
            "SELECT session_id FROM turns WHERE id = ?1",
            [turn_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let session = session.ok_or_else(|| StoreError::NotFound {
        entity: TURN_ENTITY,
        id: turn_id.to_string(),
    })?;
    id_from_sql(TURN_ENTITY, "session_id", &session)
}

/// Count `messages` said to a turn as given to its model.
///
/// # Errors
///
/// Returns [`StoreError::TakenBack`] where one of them was taken back since they were read, and
/// nothing is counted.
pub(crate) fn hear_in_turn(
    tx: &Transaction<'_>,
    turn_id: TurnId,
    messages: &[EventId],
) -> StoreResult<()> {
    let session_id = session_of(tx, turn_id)?;
    for message in messages {
        refuse_taken_back(tx, session_id, *message)?;
    }
    let count = u32::try_from(messages.len()).unwrap_or(u32::MAX);
    let changed = tx.execute(
        "UPDATE turns SET unheard = unheard - ?1 WHERE id = ?2 AND unheard >= ?1",
        params![count, turn_id.to_string()],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(turn_refused(
        tx,
        turn_id,
        "given more than was said to it and not heard",
    )?)
}

/// Take back `message`, said to a turn: one its model was not given is counted no more.
pub(crate) fn take_back(
    tx: &Transaction<'_>,
    turn_id: TurnId,
    message: EventId,
) -> StoreResult<()> {
    let session_id = session_of(tx, turn_id)?;
    let heard = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM events
                        WHERE session_id = ?1 AND type = 'turn.message.heard'
                          AND EXISTS (SELECT 1 FROM json_each(payload, '$.messages')
                                      WHERE value = ?2))",
        params![session_id.to_string(), message.to_string()],
        |row| row.get::<_, bool>(0),
    )?;
    if !heard {
        tx.execute(
            "UPDATE turns SET unheard = unheard - 1 WHERE id = ?1 AND unheard > 0",
            [turn_id.to_string()],
        )?;
    }
    Ok(())
}

/// Refuse where a turn was said something its model has not been given.
pub(crate) fn require_heard(tx: &Transaction<'_>, turn_id: TurnId) -> StoreResult<()> {
    if unheard(tx, turn_id)? == 0 {
        Ok(())
    } else {
        Err(StoreError::Unheard(turn_id))
    }
}

/// How many messages said to a turn its model has not been given: none of a turn there is not.
///
/// # Errors
///
/// Returns [`StoreError`] where the store cannot be read.
pub fn unheard(connection: &Connection, turn_id: TurnId) -> StoreResult<u32> {
    Ok(connection
        .query_row(
            "SELECT unheard FROM turns WHERE id = ?1",
            params![turn_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

/// Stop a running turn to wait (`turn.waiting`). It keeps no `completed_at`: it
/// has not ended.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown turn and
/// [`StoreError::InvalidTransition`] unless it is `RUNNING`.
pub(crate) fn wait_turn(tx: &Transaction<'_>, turn_id: TurnId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE turns SET status = ?1 WHERE id = ?2 AND status = ?3",
        params![
            enum_to_sql(&TurnStatus::Waiting)?,
            turn_id.to_string(),
            enum_to_sql(&TurnStatus::Running)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(turn_refused(
        tx,
        turn_id,
        "WAITING, which only a RUNNING turn may reach",
    )?)
}

/// Return a waiting turn to `RUNNING` (`WAITING` is not terminal).
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown turn and
/// [`StoreError::InvalidTransition`] unless it is `WAITING`.
pub(crate) fn resume_turn(tx: &Transaction<'_>, turn_id: TurnId) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE turns SET status = ?1, completed_at = NULL WHERE id = ?2 AND status = ?3",
        params![
            enum_to_sql(&TurnStatus::Running)?,
            turn_id.to_string(),
            enum_to_sql(&TurnStatus::Waiting)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(turn_refused(
        tx,
        turn_id,
        "RUNNING, which only a WAITING turn may return to",
    )?)
}

/// The error for a turn transition that changed no row: absent, or not in a
/// state it may move from.
fn turn_refused(
    tx: &Transaction<'_>,
    turn_id: TurnId,
    target: &'static str,
) -> StoreResult<StoreError> {
    let actual: Option<String> = tx
        .query_row(
            "SELECT status FROM turns WHERE id = ?1",
            [turn_id.to_string()],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    Ok(match actual {
        None => StoreError::NotFound {
            entity: TURN_ENTITY,
            id: turn_id.to_string(),
        },
        Some(actual) => StoreError::InvalidTransition {
            entity: TURN_ENTITY,
            id: turn_id.to_string(),
            actual,
            target,
        },
    })
}

/// Every turn in `status`, oldest first. A host reads the `WAITING` ones
/// when it starts, to resume those it can.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_turns_with_status(
    connection: &Connection,
    status: TurnStatus,
) -> StoreResult<Vec<Turn>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {TURN_COLUMNS} FROM turns WHERE status = ?1 ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([enum_to_sql(&status)?])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(turn_from_row(row)?);
    }
    Ok(out)
}

/// Read one turn.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get_turn(connection: &Connection, turn_id: TurnId) -> StoreResult<Option<Turn>> {
    let mut statement =
        connection.prepare(&format!("SELECT {TURN_COLUMNS} FROM turns WHERE id = ?1"))?;
    let mut rows = statement.query([turn_id.to_string()])?;
    rows.next()?.map(turn_from_row).transpose()
}

/// List a session's turns in the order they started.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_turns(connection: &Connection, session_id: SessionId) -> StoreResult<Vec<Turn>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {TURN_COLUMNS} FROM turns WHERE session_id = ?1 ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(turn_from_row(row)?);
    }
    Ok(out)
}

fn turn_from_row(row: &rusqlite::Row<'_>) -> StoreResult<Turn> {
    Ok(Turn {
        agent_id: opt_id_from_sql::<AgentId>(TURN_TABLE, "agent_id", opt_text(row, 8)?)?,
        id: id_from_sql::<TurnId>(TURN_TABLE, "id", &column::<String>(row, 0)?)?,
        session_id: id_from_sql::<SessionId>(TURN_TABLE, "session_id", &column::<String>(row, 1)?)?,
        task_id: opt_id_from_sql::<TaskId>(TURN_TABLE, "task_id", opt_text(row, 2)?)?,
        root_agent_id: id_from_sql::<AgentId>(
            TURN_TABLE,
            "root_agent_id",
            &column::<String>(row, 3)?,
        )?,
        status: enum_from_sql(TURN_TABLE, "status", &column::<String>(row, 4)?)?,
        trigger_event_id: id_from_sql::<EventId>(
            TURN_TABLE,
            "trigger_event_id",
            &column::<String>(row, 5)?,
        )?,
        started_at: timestamp_from_sql(TURN_TABLE, "started_at", &column::<String>(row, 6)?)?,
        completed_at: opt_timestamp_from_sql(TURN_TABLE, "completed_at", opt_text(row, 7)?)?,
        intent: opt_text(row, 9)?
            .map(|raw| enum_from_sql(TURN_TABLE, "intent", &raw))
            .transpose()?,
        budget_id: opt_id_from_sql::<BudgetId>(TURN_TABLE, "budget_id", opt_text(row, 10)?)?,
    })
}

/// Close a session: `ACTIVE` to `COMPLETED`, refused while a turn of it runs
/// or waits. A closed session takes no further turns, since a turn begins only
/// in an active session.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown session and
/// [`StoreError::InvalidTransition`] for one not active, or with a turn in
/// flight.
pub(crate) fn close(
    tx: &Transaction<'_>,
    session_id: SessionId,
    now: Timestamp,
) -> StoreResult<()> {
    let id = session_id.to_string();
    let changed = tx.execute(
        "UPDATE sessions SET status = ?1, updated_at = ?2, version = version + 1
         WHERE id = ?3 AND status = ?4
           AND NOT EXISTS (SELECT 1 FROM turns
                           WHERE session_id = ?3 AND status IN (?5, ?6))",
        params![
            enum_to_sql(&SessionStatus::Completed)?,
            now.to_rfc3339(),
            &id,
            enum_to_sql(&SessionStatus::Active)?,
            enum_to_sql(&TurnStatus::Running)?,
            enum_to_sql(&TurnStatus::Waiting)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    let status: Option<String> = tx
        .query_row("SELECT status FROM sessions WHERE id = ?1", [&id], |row| {
            row.get(0)
        })
        .optional()?;
    match status {
        None => Err(StoreError::NotFound { entity: ENTITY, id }),
        Some(actual) => Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target: "COMPLETED by a close, which only an active session with no turn \
                     running or waiting takes",
        }),
    }
}

/// Pause a session: `ACTIVE` to `PAUSED`. Commits with `session.paused`. A turn
/// running or waiting is left as it is: what it has in flight finishes, and it
/// waits where it would start a model call.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown session and
/// [`StoreError::InvalidTransition`] for one not active.
pub(crate) fn pause(
    tx: &Transaction<'_>,
    session_id: SessionId,
    now: Timestamp,
) -> StoreResult<()> {
    move_status(
        tx,
        session_id,
        SessionStatus::Active,
        SessionStatus::Paused,
        now,
        "PAUSED, which only an active session takes",
    )
}

/// Resume a paused session: `PAUSED` to `ACTIVE`. Commits with
/// `session.resumed`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown session and
/// [`StoreError::InvalidTransition`] for one not paused.
pub(crate) fn resume(
    tx: &Transaction<'_>,
    session_id: SessionId,
    now: Timestamp,
) -> StoreResult<()> {
    move_status(
        tx,
        session_id,
        SessionStatus::Paused,
        SessionStatus::Active,
        now,
        "ACTIVE by a resume, which only a paused session takes",
    )
}

/// Archive a session that is `from`, keeping `from` as its `archived_from`.
/// Commits with `session.archived`. Refused unless the session is still `from`,
/// a status a session may be archived from, and no turn of it runs or waits, as
/// a close is.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown session and
/// [`StoreError::InvalidTransition`] otherwise.
pub(crate) fn archive(
    tx: &Transaction<'_>,
    session_id: SessionId,
    from: SessionStatus,
    now: Timestamp,
) -> StoreResult<()> {
    const TARGET: &str = "ARCHIVED, which a started session not already archived takes while no \
                          turn of it runs or waits";
    let id = session_id.to_string();
    if !from.may_be_archived() {
        return Err(StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual: enum_to_sql(&from)?,
            target: TARGET,
        });
    }
    let changed = tx.execute(
        "UPDATE sessions SET status = ?1, archived_from = ?2, updated_at = ?3,
                             version = version + 1
         WHERE id = ?4 AND status = ?2
           AND NOT EXISTS (SELECT 1 FROM turns
                           WHERE session_id = ?4 AND status IN (?5, ?6))",
        params![
            enum_to_sql(&SessionStatus::Archived)?,
            enum_to_sql(&from)?,
            now.to_rfc3339(),
            &id,
            enum_to_sql(&TurnStatus::Running)?,
            enum_to_sql(&TurnStatus::Waiting)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(session_refused(tx, session_id, TARGET)?)
}

/// Unarchive a session, restoring `restored`, the status it was archived
/// from, and clearing `archived_from` in the same write. Commits with
/// `session.unarchived`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown session and
/// [`StoreError::InvalidTransition`] for one not archived from `restored`.
pub(crate) fn unarchive(
    tx: &Transaction<'_>,
    session_id: SessionId,
    restored: SessionStatus,
    now: Timestamp,
) -> StoreResult<()> {
    let id = session_id.to_string();
    let changed = tx.execute(
        "UPDATE sessions SET status = ?1, archived_from = NULL, updated_at = ?2,
                             version = version + 1
         WHERE id = ?3 AND status = ?4 AND archived_from = ?1",
        params![
            enum_to_sql(&restored)?,
            now.to_rfc3339(),
            &id,
            enum_to_sql(&SessionStatus::Archived)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(session_refused(
        tx,
        session_id,
        "the status it was archived from, which only an archived session returns to",
    )?)
}

/// Move a session from `from` to `to`, refused unless it is `from`.
fn move_status(
    tx: &Transaction<'_>,
    session_id: SessionId,
    from: SessionStatus,
    to: SessionStatus,
    now: Timestamp,
    target: &'static str,
) -> StoreResult<()> {
    let changed = tx.execute(
        "UPDATE sessions SET status = ?1, updated_at = ?2, version = version + 1
         WHERE id = ?3 AND status = ?4",
        params![
            enum_to_sql(&to)?,
            now.to_rfc3339(),
            session_id.to_string(),
            enum_to_sql(&from)?,
        ],
    )?;
    if changed == 1 {
        return Ok(());
    }
    Err(session_refused(tx, session_id, target)?)
}

/// The error for a session transition that changed no row: absent, or not
/// in a state it may move from.
fn session_refused(
    tx: &Transaction<'_>,
    session_id: SessionId,
    target: &'static str,
) -> StoreResult<StoreError> {
    let id = session_id.to_string();
    let status: Option<String> = tx
        .query_row("SELECT status FROM sessions WHERE id = ?1", [&id], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(match status {
        None => StoreError::NotFound { entity: ENTITY, id },
        Some(actual) => StoreError::InvalidTransition {
            entity: ENTITY,
            id,
            actual,
            target,
        },
    })
}

/// The stretches `session_id` spent paused, in order: each `session.paused`
/// with the `session.resumed` that followed it, if one did. What a task's wall
/// time leaves out, read from the ledger rather than kept beside it.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] if a stored time cannot be
/// decoded.
pub fn paused_spans(
    connection: &Connection,
    session_id: SessionId,
) -> StoreResult<Vec<oath_core::session::PausedSpan>> {
    let mut statement = connection.prepare(
        "SELECT type, recorded_at FROM events
         WHERE session_id = ?1 AND type IN ('session.paused', 'session.resumed')
         ORDER BY global_seq",
    )?;
    let mut rows = statement.query([session_id.to_string()])?;
    let mut spans: Vec<oath_core::session::PausedSpan> = Vec::new();
    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        let at = timestamp_from_sql("events", "recorded_at", &row.get::<_, String>(1)?)?;
        match (kind.as_str(), spans.last_mut()) {
            ("session.paused", Some((_, None))) => {}
            ("session.paused", _) => spans.push((at, None)),
            ("session.resumed", Some((_, resumed @ None))) => *resumed = Some(at),
            _ => {}
        }
    }
    Ok(spans)
}
