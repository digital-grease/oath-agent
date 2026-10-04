//! Schema migrations.
//!
//! Migrations are versioned, forward-only for normal releases, and tested
//! against representative old databases. Derived projections can be dropped and
//! rebuilt; canonical events and memories require conservative migration.
//!
//! Keep this separate from *event* schema versioning: the database schema may
//! gain columns, indexes, and tables without changing any historical event
//! payload's schema version.

use rusqlite::Connection;

use crate::error::{StoreError, StoreResult};

/// One forward-only schema migration.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Monotonic version. Applied in ascending order.
    pub version: i64,
    /// A short name, recorded so an operator can see what ran.
    pub name: &'static str,
    /// The statements to run, applied inside one transaction.
    pub sql: &'static str,
}

/// Every migration this build knows, in ascending version order.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: include_str!("migrations/0001_initial_schema.sql"),
    },
    Migration {
        version: 2,
        name: "structured_output_contract",
        sql: include_str!("migrations/0002_structured_output_contract.sql"),
    },
    Migration {
        version: 3,
        name: "capability_policy_approval_trust",
        sql: include_str!("migrations/0003_capability_policy_approval_trust.sql"),
    },
    Migration {
        version: 4,
        name: "policy_rule_approved_by",
        sql: include_str!("migrations/0004_policy_rule_approved_by.sql"),
    },
    Migration {
        version: 5,
        name: "task_constraints",
        sql: include_str!("migrations/0005_task_constraints.sql"),
    },
    Migration {
        version: 6,
        name: "manifest_candidate_coverage",
        sql: include_str!("migrations/0006_manifest_candidate_coverage.sql"),
    },
    Migration {
        version: 7,
        name: "artifact_content_state_and_invocation_lineage",
        sql: include_str!("migrations/0007_artifact_content_state_and_invocation_lineage.sql"),
    },
    Migration {
        version: 8,
        name: "sandboxes_and_processes",
        sql: include_str!("migrations/0008_sandboxes_and_processes.sql"),
    },
    Migration {
        version: 9,
        name: "policy_settings_and_deliverables",
        sql: include_str!("migrations/0009_policy_settings_and_deliverables.sql"),
    },
    Migration {
        version: 10,
        name: "workspaces_changesets_and_file_rules",
        sql: include_str!("migrations/0010_workspaces_changesets_and_file_rules.sql"),
    },
    Migration {
        version: 11,
        name: "publish_backup_modes",
        sql: include_str!("migrations/0011_publish_backup_modes.sql"),
    },
    Migration {
        version: 12,
        name: "approval_expiry",
        sql: include_str!("migrations/0012_approval_expiry.sql"),
    },
    Migration {
        version: 13,
        name: "python_kernels_and_snapshots",
        sql: include_str!("migrations/0013_python_kernels_and_snapshots.sql"),
    },
];

/// The schema version this build expects after migrating.
#[must_use]
pub fn target_version() -> i64 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

/// Apply every pending migration.
///
/// Each migration runs in its own transaction together with the bookkeeping row
/// that records it, so a crash mid-migration leaves the database at the last
/// fully applied version rather than half-way through one.
///
/// # Errors
///
/// Returns [`StoreError::Migration`] when a migration fails, when the database
/// is ahead of this build, or when a previously applied migration's checksum no
/// longer matches the one compiled in.
pub fn apply_all(connection: &Connection) -> StoreResult<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER PRIMARY KEY,
             name       TEXT    NOT NULL,
             checksum   TEXT    NOT NULL,
             applied_at TEXT    NOT NULL
         ) STRICT;",
    )?;

    let applied = applied_migrations(connection)?;

    if let Some((version, _, _)) = applied.last()
        && *version > target_version()
    {
        return Err(StoreError::Migration {
            version: *version,
            name: "<unknown>".to_owned(),
            message: format!(
                "the database is at schema version {version} but this build only knows up to {}; \
                 downgrading is not supported",
                target_version()
            ),
        });
    }

    for migration in MIGRATIONS {
        let checksum = checksum(migration.sql);
        if let Some((_, name, recorded)) = applied
            .iter()
            .find(|(version, _, _)| *version == migration.version)
        {
            if recorded != &checksum {
                return Err(StoreError::Migration {
                    version: migration.version,
                    name: name.clone(),
                    message: "the applied migration does not match the one compiled into this \
                              build; the database was migrated by a different build"
                        .to_owned(),
                });
            }
            continue;
        }

        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(migration.sql)
            .map_err(|e| StoreError::Migration {
                version: migration.version,
                name: migration.name.to_owned(),
                message: e.to_string(),
            })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            rusqlite::params![migration.version, migration.name, checksum],
        )?;
        tx.commit()?;
        tracing::info!(
            version = migration.version,
            name = migration.name,
            "applied schema migration"
        );
    }

    Ok(())
}

/// The schema version the database is currently at, or `0` if none applied.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] if the query fails.
pub fn current_version(connection: &Connection) -> StoreResult<i64> {
    let exists: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let version: Option<i64> =
        connection.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })?;
    Ok(version.unwrap_or(0))
}

fn applied_migrations(connection: &Connection) -> StoreResult<Vec<(i64, String, String)>> {
    let mut statement = connection
        .prepare("SELECT version, name, checksum FROM schema_migrations ORDER BY version")?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn checksum(sql: &str) -> String {
    blake3::hash(sql.as_bytes()).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .unwrap();
        connection
    }

    #[test]
    fn migrations_are_ordered_and_uniquely_versioned() {
        let mut previous = 0;
        for migration in MIGRATIONS {
            assert!(
                migration.version > previous,
                "migration versions must ascend without gaps in ordering"
            );
            previous = migration.version;
        }
    }

    #[test]
    fn applying_twice_is_a_no_op() {
        let connection = connection();
        apply_all(&connection).unwrap();
        let version = current_version(&connection).unwrap();
        apply_all(&connection).unwrap();
        assert_eq!(current_version(&connection).unwrap(), version);
        assert_eq!(version, target_version());
    }

    #[test]
    fn an_unmigrated_database_reports_version_zero() {
        assert_eq!(current_version(&connection()).unwrap(), 0);
    }

    #[test]
    fn a_database_at_an_earlier_version_upgrades_in_place() {
        // The upgrade path a shipped database actually takes. `0002` exists as
        // its own file rather than as an edit to `0001` because migration 1 has
        // shipped and its checksum is recorded wherever it ran;
        // `a_tampered_migration_is_refused` is what proves changing it in place
        // would be refused rather than silently applied. This test proves the
        // other half, that adding a migration upgrades such a database instead
        // of breaking it: build one that has only ever seen migration 1, put a
        // row in it, and run the rest over the top.
        let connection = connection();
        let first = MIGRATIONS[0];
        connection
            .execute_batch(
                "CREATE TABLE schema_migrations (
                     version    INTEGER PRIMARY KEY,
                     name       TEXT    NOT NULL,
                     checksum   TEXT    NOT NULL,
                     applied_at TEXT    NOT NULL
                 ) STRICT;",
            )
            .unwrap();
        connection.execute_batch(first.sql).unwrap();
        connection
            .execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (?1, ?2, ?3, '2026-01-01T00:00:00Z')",
                rusqlite::params![first.version, first.name, checksum(first.sql)],
            )
            .unwrap();
        assert_eq!(current_version(&connection).unwrap(), 1);

        // A row written under the old schema, so the upgrade is not merely
        // checked against an empty database.
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');",
            )
            .expect("a row under v1");

        apply_all(&connection).expect("the database upgrades rather than being refused");
        assert_eq!(current_version(&connection).unwrap(), target_version());

        // The column `0002` adds is queryable afterwards.
        connection
            .prepare("SELECT structured_output_mechanism FROM inference_invocations")
            .expect("the new column exists");
        // And the column `0004` adds.
        connection
            .prepare("SELECT approved_by FROM policy_rules")
            .expect("the approval column exists");
        // And so are the tables `0003` adds.
        for table in [
            "capability_grants",
            "policy_rules",
            "approval_requests",
            "workspace_trust",
            "task_constraints",
        ] {
            connection
                .prepare(&format!("SELECT count(*) FROM {table}"))
                .unwrap_or_else(|e| panic!("{table} exists after upgrading: {e}"));
        }

        let survived: String = connection
            .query_row("SELECT display_name FROM principals", [], |row| row.get(0))
            .expect("the row written under v1 is still there");
        assert_eq!(
            survived, "local",
            "upgrading does not disturb existing rows"
        );
    }

    #[test]
    fn a_tampered_migration_is_refused() {
        let connection = connection();
        apply_all(&connection).unwrap();
        connection
            .execute(
                "UPDATE schema_migrations SET checksum = 'nope' WHERE version = 1",
                [],
            )
            .unwrap();
        let err = apply_all(&connection).unwrap_err();
        assert!(matches!(err, StoreError::Migration { version: 1, .. }));
    }

    #[test]
    fn a_database_from_a_newer_build_is_refused() {
        let connection = connection();
        apply_all(&connection).unwrap();
        connection
            .execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (9999, 'from_the_future', 'x', '2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        let err = apply_all(&connection).unwrap_err();
        assert!(matches!(err, StoreError::Migration { version: 9999, .. }));
    }
}
