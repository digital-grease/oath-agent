//! A runtime plugin's runs.
//!
//! A run is recorded as it starts, `STARTING`, and changed as it agrees its
//! interfaces, falls ill, recovers and stops, each change with the event
//! that says so. A stopped run changes no more, and a plugin has at most one
//! run that has not stopped.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use oath_core::ids::{ExtensionId, PluginInstanceId, ProcessId};
use oath_core::plugin::{PluginInstance, PluginInstanceStatus};

use super::{
    classify_insert_error, column, enum_from_sql, enum_to_sql, id_from_sql, json_from_sql,
    json_to_sql, opt_id_from_sql, opt_text, opt_timestamp_from_sql, timestamp_from_sql,
};
use crate::error::{StoreError, StoreResult};

const TABLE: &str = "plugin_instances";
const COLUMNS: &str =
    "id, extension_id, identity, interfaces, status, process_id, started_at, ended_at, failure";

/// Record a run, or what changed of one. Commits with
/// `extension.plugin.started`, `extension.plugin.health_changed` or
/// `extension.plugin.stopped`.
///
/// # Errors
///
/// Returns [`StoreError::InvalidTransition`] for a change to a stopped run
/// or one that names another plugin, [`StoreError::AlreadyExists`] for a
/// second live run of one plugin, and [`StoreError::MissingReference`] for
/// an unknown plugin or process.
pub(crate) fn record(tx: &Transaction<'_>, instance: &PluginInstance) -> StoreResult<()> {
    let id = instance.id.to_string();
    let changed = tx
        .execute(
            &format!(
                "INSERT INTO {TABLE} ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                    interfaces = excluded.interfaces, status = excluded.status,
                    process_id = excluded.process_id, ended_at = excluded.ended_at,
                    failure = excluded.failure
                 WHERE {TABLE}.status <> 'STOPPED'
                   AND {TABLE}.extension_id = excluded.extension_id"
            ),
            params![
                &id,
                instance.extension_id.to_string(),
                json_to_sql(TABLE, "identity", &instance.identity)?,
                json_to_sql(TABLE, "interfaces", &instance.interfaces)?,
                enum_to_sql(&instance.status)?,
                instance.process_id.map(|p| p.to_string()),
                instance.started_at.to_rfc3339(),
                instance.ended_at.map(|at| at.to_rfc3339()),
                instance.failure,
            ],
        )
        .map_err(|e| classify_insert_error("plugin instance", id.clone(), e))?;
    if changed == 1 {
        return Ok(());
    }
    Err(StoreError::InvalidTransition {
        entity: "plugin instance",
        id,
        actual: "stopped, or another plugin's".into(),
        target: "a change to a live run of the same plugin",
    })
}

/// A run.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn get(
    connection: &Connection,
    instance_id: PluginInstanceId,
) -> StoreResult<Option<PluginInstance>> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM {TABLE} WHERE id = ?1"),
            [instance_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// A plugin's run that has not stopped, if it has one.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn live_for(
    connection: &Connection,
    extension_id: ExtensionId,
) -> StoreResult<Option<PluginInstance>> {
    connection
        .query_row(
            &format!(
                "SELECT {COLUMNS} FROM {TABLE} WHERE extension_id = ?1 AND status <> 'STOPPED'"
            ),
            [extension_id.to_string()],
            |row| Ok(from_row(row)),
        )
        .optional()?
        .transpose()
}

/// Every run that has not stopped, oldest first: what a host that stopped
/// left, for the next to end.
///
/// # Errors
///
/// Returns [`StoreError::CorruptRow`] if a stored value cannot be decoded.
pub fn list_live(connection: &Connection) -> StoreResult<Vec<PluginInstance>> {
    let mut statement = connection.prepare(&format!(
        "SELECT {COLUMNS} FROM {TABLE} WHERE status <> 'STOPPED' ORDER BY started_at, id"
    ))?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(from_row(row)?);
    }
    Ok(out)
}

fn from_row(row: &rusqlite::Row<'_>) -> StoreResult<PluginInstance> {
    Ok(PluginInstance {
        id: id_from_sql::<PluginInstanceId>(TABLE, "id", &column::<String>(row, 0)?)?,
        extension_id: id_from_sql::<ExtensionId>(
            TABLE,
            "extension_id",
            &column::<String>(row, 1)?,
        )?,
        identity: json_from_sql(TABLE, "identity", &column::<String>(row, 2)?)?,
        interfaces: json_from_sql(TABLE, "interfaces", &column::<String>(row, 3)?)?,
        status: enum_from_sql::<PluginInstanceStatus>(TABLE, "status", &column::<String>(row, 4)?)?,
        process_id: opt_id_from_sql::<ProcessId>(TABLE, "process_id", opt_text(row, 5)?)?,
        started_at: timestamp_from_sql(TABLE, "started_at", &column::<String>(row, 6)?)?,
        ended_at: opt_timestamp_from_sql(TABLE, "ended_at", opt_text(row, 7)?)?,
        failure: opt_text(row, 8)?,
    })
}
