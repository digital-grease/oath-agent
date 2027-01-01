//! Current-state repositories.
//!
//! Even though everything lives in one SQLite file, the logical stores stay
//! distinct. Each submodule owns exactly one entity's table and nothing else
//! knows its column layout.
//!
//! These tables are the *materialized current state*. They answer "what is true
//! now"; the ledger in [`crate::event`] answers "how did it get here". Writes to
//! both commit together, which is why the write half of every repository takes a
//! `&Transaction` owned by [`crate::EventWriter`] rather than a connection of
//! its own.
//!
//! Every write function is `pub(crate)` and every read function is `pub`. That
//! is the enforcement, not the convention: `rusqlite::Transaction` appears in
//! these signatures, so a `pub` write function would let a downstream crate open
//! its own connection to the same file and mutate canonical state with no event
//! behind it — exactly the thing exists to prevent.

pub mod agent;
pub mod agent_message;
pub mod approval;
pub mod browser;
pub mod budget;
pub mod catalog;
pub mod changeset;
pub mod constraint;
pub mod context;
pub mod credential;
pub mod editor_server;
pub mod extension;
pub mod grant;
pub mod inference;
pub mod instruction;
pub mod kernel;
pub mod kernel_environment;
pub mod memory;
pub mod operation;
pub mod person_question;
pub mod plugin;
pub mod policy;
pub mod principal;
pub mod process;
pub mod program_task;
pub mod projection;
pub mod remote_task;
pub mod restore;
pub mod restore_writers;
pub mod runtime_checkpoint;
pub mod sandbox;
pub mod session;
pub mod session_deletion;
pub mod setting_proposal;
pub mod taint;
pub mod task;
pub mod trust;
pub mod working_memory;
pub mod workspace;

use rusqlite::types::FromSql;
use rusqlite::{OptionalExtension, Params, Transaction};
use serde::Serialize;
use serde::de::DeserializeOwned;

use oath_core::Timestamp;

use crate::error::{StoreError, StoreResult};

/// Render a string-shaped enum for storage.
///
/// The stored label is whatever the type's `Serialize` produces, so the wire
/// form, the JSON export form, and the database form cannot drift apart.
pub(crate) fn enum_to_sql<T: Serialize>(value: &T) -> StoreResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        Ok(other) => Err(StoreError::corrupt(
            "<enum>",
            "value",
            format!("expected a string-shaped enum, got {other}"),
        )),
        Err(e) => Err(StoreError::corrupt("<enum>", "value", e)),
    }
}

/// Parse a string-shaped enum read back from storage.
pub(crate) fn enum_from_sql<T: DeserializeOwned>(
    table: &'static str,
    column: &'static str,
    raw: &str,
) -> StoreResult<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|e| StoreError::corrupt(table, column, format!("{raw:?}: {e}")))
}

/// Render a structured value for a JSON column.
pub(crate) fn json_to_sql<T: Serialize>(
    table: &'static str,
    column: &'static str,
    value: &T,
) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::corrupt(table, column, e))
}

/// Parse a JSON column.
pub(crate) fn json_from_sql<T: DeserializeOwned>(
    table: &'static str,
    column: &'static str,
    raw: &str,
) -> StoreResult<T> {
    serde_json::from_str(raw).map_err(|e| StoreError::corrupt(table, column, e))
}

/// Parse a typed identifier read back from storage.
pub(crate) fn id_from_sql<T: std::str::FromStr>(
    table: &'static str,
    column: &'static str,
    raw: &str,
) -> StoreResult<T>
where
    T::Err: std::fmt::Display,
{
    raw.parse()
        .map_err(|e| StoreError::corrupt(table, column, format!("{raw:?}: {e}")))
}

/// Parse a timestamp read back from storage.
pub(crate) fn timestamp_from_sql(
    table: &'static str,
    column: &'static str,
    raw: &str,
) -> StoreResult<Timestamp> {
    Timestamp::parse_rfc3339(raw).map_err(|e| StoreError::corrupt(table, column, e))
}

/// Parse an optional timestamp read back from storage.
pub(crate) fn opt_timestamp_from_sql(
    table: &'static str,
    column: &'static str,
    raw: Option<String>,
) -> StoreResult<Option<Timestamp>> {
    raw.map(|r| timestamp_from_sql(table, column, &r))
        .transpose()
}

/// Parse an optional typed identifier read back from storage.
pub(crate) fn opt_id_from_sql<T: std::str::FromStr>(
    table: &'static str,
    column: &'static str,
    raw: Option<String>,
) -> StoreResult<Option<T>>
where
    T::Err: std::fmt::Display,
{
    raw.map(|r| id_from_sql(table, column, &r)).transpose()
}

/// Convert a `u64` for a SQLite `INTEGER` column.
///
/// SQLite integers are signed 64-bit. Sizes, budgets, and versions never
/// legitimately exceed `i64::MAX`, so a value that does indicates a bug rather
/// than a workload, and is refused instead of silently wrapping.
pub(crate) fn u64_to_sql(
    table: &'static str,
    column: &'static str,
    value: u64,
) -> StoreResult<i64> {
    i64::try_from(value)
        .map_err(|_| StoreError::corrupt(table, column, format!("{value} exceeds i64::MAX")))
}

/// Convert an `INTEGER` column back to `u64`.
pub(crate) fn u64_from_sql(
    table: &'static str,
    column: &'static str,
    value: i64,
) -> StoreResult<u64> {
    u64::try_from(value)
        .map_err(|_| StoreError::corrupt(table, column, format!("{value} is negative")))
}

/// Apply a versioned update, turning a lost race into a typed conflict.
///
/// Optimistic concurrency is the mechanism that stops a stale writer from
/// clobbering a newer state. A caller that loses must retry the whole
/// event-plus-state commit, not just the state half, because the two are one
/// transaction. How to find and name one optimistically versioned table.
///
/// The three travel together — a table's name, its key column, and what to call
/// its rows in an error — so they are one value rather than three parallel
/// arguments that a call site could scramble.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VersionedTable {
    /// What to call one of its rows in an error message.
    pub entity: &'static str,
    /// The table's name.
    pub table: &'static str,
    /// The column its rows are keyed by.
    ///
    /// Not always `id`: `task_state` is keyed `task_id`.
    pub key_column: &'static str,
}

pub(crate) fn apply_versioned_update(
    tx: &Transaction<'_>,
    target: VersionedTable,
    id: &str,
    expected_version: u64,
    sql: &str,
    params: impl Params,
) -> StoreResult<u64> {
    let changed = tx.execute(sql, params)?;
    if changed == 1 {
        return Ok(expected_version + 1);
    }

    let VersionedTable {
        entity,
        table,
        key_column,
    } = target;

    // The key column is part of the target description because not every
    // versioned table is keyed `id`. Hardcoding it made this lookup fail with
    // "no such column", and absorbing that failure reported every genuine
    // conflict as `NotFound` — the one distinction a retrying caller depends on,
    // since "someone moved first, re-read and retry" and "this row does not
    // exist, stop" call for opposite responses.
    //
    // The failure is propagated rather than absorbed: if this query cannot run,
    // that is a bug in the target description, not a missing row.
    let actual: Option<i64> = tx
        .query_row(
            &format!("SELECT version FROM {table} WHERE {key_column} = ?1"),
            [id],
            |row| row.get(0),
        )
        .optional()?;
    match actual {
        None => Err(StoreError::NotFound {
            entity,
            id: id.to_owned(),
        }),
        Some(actual) => Err(StoreError::VersionConflict {
            entity,
            id: id.to_owned(),
            expected: expected_version,
            actual: u64_from_sql(table, "version", actual)?,
        }),
    }
}

/// Read one optional column as a `String`.
pub(crate) fn opt_text(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    row.get::<_, Option<String>>(index)
}

/// Turn an insert failure into the error that actually describes it.
///
/// SQLite reports a duplicate key and a missing foreign key with the same
/// primary code, `SQLITE_CONSTRAINT`. Only the *extended* code says which
/// happened, so matching on the primary code alone reports a missing parent row
/// as "already exists" — a claim that sends a caller looking for a row nothing
/// ever wrote.
pub(crate) fn classify_insert_error(
    entity: &'static str,
    id: String,
    error: rusqlite::Error,
) -> StoreError {
    let rusqlite::Error::SqliteFailure(failure, _) = &error else {
        return StoreError::Sqlite(error);
    };
    if failure.code != rusqlite::ErrorCode::ConstraintViolation {
        return StoreError::Sqlite(error);
    }
    match failure.extended_code {
        rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
        | rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        | rusqlite::ffi::SQLITE_CONSTRAINT_ROWID => StoreError::AlreadyExists { entity, id },
        rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY => StoreError::MissingReference { entity, id },
        // A NOT NULL or CHECK violation is a bug in the writer, not a race, so
        // it surfaces as the raw failure rather than being dressed up.
        _ => StoreError::Sqlite(error),
    }
}

/// Read a column, mapping SQLite's own errors into store errors.
pub(crate) fn column<T: FromSql>(row: &rusqlite::Row<'_>, index: usize) -> StoreResult<T> {
    row.get(index).map_err(StoreError::from)
}
