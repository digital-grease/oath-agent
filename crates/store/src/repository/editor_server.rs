//! What a person let a server their editor passed do.
//!
//! Owns `editor_servers`: a server they enabled in a folder, by its digest there, and what it may
//! reach. Written with `extension.enabled`. It is by it that the same server, offered in a later session of
//! the folder, takes part unasked. What they stop is the server as they know it, by its name: every row of
//! that name in the folder goes with their `extension.disabled`, so that no older one of it runs unasked.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::extension::EditorServerReach;
use oath_core::ids::PrincipalId;

use super::{classify_insert_error, column, id_from_sql, json_from_sql, json_to_sql};
use crate::error::StoreResult;

const TABLE: &str = "editor_servers";

/// A server a person enabled in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledServer {
    /// The folder its session works in.
    pub folder: String,
    /// Its name, as its editor has it.
    pub name: String,
    /// What it is, as its digest there.
    pub digest: ContentDigest,
    /// What they let it do.
    pub reach: EditorServerReach,
    /// What the folder that is its home is called, for a local one.
    pub home: Option<String>,
    /// Who.
    pub enabled_by: PrincipalId,
}

/// Record that a server is enabled, in place of what was said of it before.
///
/// # Errors
///
/// Returns [`crate::StoreError::MissingReference`] for a principal that is not stored.
pub(crate) fn enable(
    tx: &Transaction<'_>,
    server: &EnabledServer,
    now: Timestamp,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO editor_servers (folder, digest, name, reach, home, enabled_by, enabled_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (folder, digest) DO UPDATE SET
             reach = excluded.reach, home = excluded.home, enabled_by = excluded.enabled_by,
             enabled_at = excluded.enabled_at",
        params![
            server.folder,
            server.digest.to_string(),
            server.name,
            json_to_sql(TABLE, "reach", &server.reach)?,
            server.home,
            server.enabled_by.to_string(),
            now.to_rfc3339(),
        ],
    )
    .map(|_| ())
    .map_err(|e| classify_insert_error("editor's server", server.digest.to_string(), e))
}

/// Forget that the server called `name` is enabled in `folder`, as it was ever enabled there. One that is
/// not is as it was.
///
/// # Errors
///
/// The store's.
pub(crate) fn forget(tx: &Transaction<'_>, folder: &str, name: &str) -> StoreResult<()> {
    tx.execute(
        "DELETE FROM editor_servers WHERE folder = ?1 AND name = ?2",
        params![folder, name],
    )?;
    Ok(())
}

/// Every server a person enabled, by folder and name, the last first of two of one name.
///
/// # Errors
///
/// As [`enabled`].
pub fn all(connection: &Connection) -> StoreResult<Vec<EnabledServer>> {
    let mut statement = connection.prepare(
        "SELECT folder, name, digest, reach, enabled_by, home FROM editor_servers
         ORDER BY folder, name, enabled_at DESC, digest",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let digest = column::<String>(row, 2)?;
        out.push(EnabledServer {
            folder: column(row, 0)?,
            name: column(row, 1)?,
            digest: (digest.parse())
                .map_err(|_| crate::StoreError::corrupt(TABLE, "digest", digest))?,
            reach: json_from_sql(TABLE, "reach", &column::<String>(row, 3)?)?,
            enabled_by: id_from_sql(TABLE, "enabled_by", &column::<String>(row, 4)?)?,
            home: column(row, 5)?,
        });
    }
    Ok(out)
}

/// What a person let the server of `digest` do in `folder`; `None` for one they did not enable there.
///
/// # Errors
///
/// Returns [`crate::StoreError::CorruptRow`] for a stored value that cannot be decoded.
pub fn enabled(
    connection: &Connection,
    folder: &str,
    digest: &ContentDigest,
) -> StoreResult<Option<EnabledServer>> {
    connection
        .query_row(
            "SELECT reach, enabled_by, name, home FROM editor_servers WHERE folder = ?1 AND digest = ?2",
            params![folder, digest.to_string()],
            |row| {
                Ok((
                    column::<String>(row, 0),
                    column::<String>(row, 1),
                    column::<String>(row, 2),
                    column::<Option<String>>(row, 3),
                ))
            },
        )
        .optional()?
        .map(|(reach, by, name, home)| {
            Ok(EnabledServer {
                folder: folder.to_owned(),
                name: name?,
                home: home?,
                digest: digest.clone(),
                reach: json_from_sql(TABLE, "reach", &reach?)?,
                enabled_by: id_from_sql(TABLE, "enabled_by", &by?)?,
            })
        })
        .transpose()
}
