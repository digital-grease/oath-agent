//! Schema migrations.
//!
//! Migrations are versioned, forward-only for normal releases, and tested
//! against representative old databases. Derived projections can be dropped and
//! rebuilt; canonical events and memories require conservative migration.
//!
//! Keep this separate from *event* schema versioning: the database schema may
//! gain columns, indexes, and tables without changing any historical event
//! payload's schema version.

use rusqlite::{Connection, OptionalExtension as _};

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
    /// Whether it rebuilds a table other tables reference.
    ///
    /// SQLite changes a column's constraints only by rebuilding its table,
    /// and a referenced table can be rebuilt only with foreign-key enforcement
    /// off, which cannot be switched inside a transaction. Such a migration
    /// runs with enforcement off, is checked with `PRAGMA foreign_key_check`
    /// before it commits, and enforcement is switched back on whatever
    /// happens: SQLite's own procedure for a table rebuild.
    pub rebuilds_tables: bool,
}

/// Every migration this build knows, in ascending version order.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: include_str!("migrations/0001_initial_schema.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 2,
        name: "structured_output_contract",
        sql: include_str!("migrations/0002_structured_output_contract.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 3,
        name: "capability_policy_approval_trust",
        sql: include_str!("migrations/0003_capability_policy_approval_trust.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 4,
        name: "policy_rule_approved_by",
        sql: include_str!("migrations/0004_policy_rule_approved_by.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 5,
        name: "task_constraints",
        sql: include_str!("migrations/0005_task_constraints.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 6,
        name: "manifest_candidate_coverage",
        sql: include_str!("migrations/0006_manifest_candidate_coverage.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 7,
        name: "artifact_content_state_and_invocation_lineage",
        sql: include_str!("migrations/0007_artifact_content_state_and_invocation_lineage.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 8,
        name: "sandboxes_and_processes",
        sql: include_str!("migrations/0008_sandboxes_and_processes.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 9,
        name: "policy_settings_and_deliverables",
        sql: include_str!("migrations/0009_policy_settings_and_deliverables.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 10,
        name: "workspaces_changesets_and_file_rules",
        sql: include_str!("migrations/0010_workspaces_changesets_and_file_rules.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 11,
        name: "publish_backup_modes",
        sql: include_str!("migrations/0011_publish_backup_modes.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 12,
        name: "approval_expiry",
        sql: include_str!("migrations/0012_approval_expiry.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 13,
        name: "python_kernels_and_snapshots",
        sql: include_str!("migrations/0013_python_kernels_and_snapshots.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 14,
        name: "memory_and_host_workloads",
        sql: include_str!("migrations/0014_memory_and_host_workloads.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 15,
        name: "context_checkpoints",
        sql: include_str!("migrations/0015_context_checkpoints.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 16,
        name: "child_agents",
        sql: include_str!("migrations/0016_child_agents.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 17,
        name: "orchestration",
        sql: include_str!("migrations/0017_orchestration.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 18,
        name: "agent_message_bounds",
        sql: include_str!("migrations/0018_agent_message_bounds.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 19,
        name: "extensions",
        sql: include_str!("migrations/0019_extensions.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 20,
        name: "integration_names",
        sql: include_str!("migrations/0020_integration_names.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 21,
        name: "routing",
        sql: include_str!("migrations/0021_routing.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 22,
        name: "provider_model",
        sql: include_str!("migrations/0022_provider_model.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 23,
        name: "operation_recovery",
        sql: include_str!("migrations/0023_operation_recovery.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 24,
        name: "restart_links",
        sql: include_str!("migrations/0024_restart_links.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 25,
        name: "held_grants",
        sql: include_str!("migrations/0025_held_grants.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 26,
        name: "runtime_plugins",
        sql: include_str!("migrations/0026_runtime_plugins.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 27,
        name: "plugin_processes",
        sql: include_str!("migrations/0027_plugin_processes.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 28,
        name: "approval_resolved_via",
        sql: include_str!("migrations/0028_approval_resolved_via.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 29,
        name: "remote_agents",
        sql: include_str!("migrations/0029_remote_agents.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 30,
        name: "remote_tasks",
        sql: include_str!("migrations/0030_remote_tasks.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 31,
        name: "profile_instructions",
        sql: include_str!("migrations/0031_profile_instructions.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 32,
        name: "chatgpt_plans",
        sql: include_str!("migrations/0032_chatgpt_plans.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 33,
        name: "session_lifecycle",
        sql: include_str!("migrations/0033_session_lifecycle.sql"),
        rebuilds_tables: false,
    },
    // Numbered 0034 because it was built before `sandbox_completion`, which
    // had planned to take that number and was renumbered before either was
    // released.
    Migration {
        version: 34,
        name: "python_sdk_and_kernel",
        sql: include_str!("migrations/0034_python_sdk_and_kernel.sql"),
        rebuilds_tables: true,
    },
    // Planned as 0034, and renumbered once `python_sdk_and_kernel` took it.
    Migration {
        version: 35,
        name: "sandbox_completion",
        sql: include_str!("migrations/0035_sandbox_completion.sql"),
        rebuilds_tables: false,
    },
    // The form a stand-in's credential takes in a request, the egress
    // gateway's second half. Its own number rather than an amendment of 0035,
    // whose checksum a development store that applied it has recorded.
    Migration {
        version: 36,
        name: "stand_in_injection",
        sql: include_str!("migrations/0036_stand_in_injection.sql"),
        rebuilds_tables: false,
    },
    // Packages a person adds for a folder's kernels.
    Migration {
        version: 37,
        name: "kernel_environments",
        sql: include_str!("migrations/0037_kernel_environments.sql"),
        rebuilds_tables: false,
    },
    // Extensions and MCP's records: resources and prompts, a task's taint,
    // instruction files and the `OAUTH_SESSION` source, `credential_bindings`
    // rebuilt for its checks.
    Migration {
        version: 38,
        name: "extensions_and_mcp",
        sql: include_str!("migrations/0038_extensions_and_mcp.sql"),
        rebuilds_tables: true,
    },
    // Private-data taint: the taint a question was asked for, and a task's
    // taint naming no operation for a prompt a person invoked. Its
    // own number rather than an amendment of 0038, whose checksum a development
    // store that applied it has recorded.
    Migration {
        version: 39,
        name: "private_data_taint",
        sql: include_str!("migrations/0039_private_data_taint.sql"),
        rebuilds_tables: true,
    },
    // Each task's contract terms given their origins, a demand's locality,
    // and the collection's cursor and window.
    Migration {
        version: 40,
        name: "owners_review",
        sql: include_str!("migrations/0040_owners_review.sql"),
        rebuilds_tables: false,
    },
    // Security and correctness hardening's records: an MCP tool's definition
    // digest and the one accepted, and an instruction file's content as read
    // and as accepted.
    Migration {
        version: 41,
        name: "hardening",
        sql: include_str!("migrations/0041_hardening.sql"),
        rebuilds_tables: false,
    },
    // Tool definitions: the definition a person accepted a tool at, kept so a
    // changed one is shown beside it. Its own number rather than an amendment
    // of 0041, whose checksum a development store that applied it has recorded.
    Migration {
        version: 42,
        name: "tool_acceptance",
        sql: include_str!("migrations/0042_tool_acceptance.sql"),
        rebuilds_tables: false,
    },
    // A project's local server's program: each file its digest covers, kept so
    // a launch refused for a change names which.
    Migration {
        version: 43,
        name: "project_programs",
        sql: include_str!("migrations/0043_project_programs.sql"),
        rebuilds_tables: false,
    },
    // Undo's records: a folder's scans, its restore points, the restore store's
    // blobs and what holds them, and a person's restore with its points and
    // paths, every table new and nothing writing them yet.
    Migration {
        version: 44,
        name: "restore_points",
        sql: include_str!("migrations/0044_restore_points.sql"),
        rebuilds_tables: false,
    }, // Usage readiness's records: a kernel's two
    // new end reasons, `NOT_FOUND` among an invocation's error classes, and
    // the protected key file among a binding's sources, three tables
    // rebuilt with every row kept.
    Migration {
        version: 45,
        name: "usage_readiness",
        sql: include_str!("migrations/0045_usage_readiness.sql"),
        rebuilds_tables: true,
    }, // A turn's reasoning level: the level a person set for a session, and
    // the level a person preferred beside the one a route decision asked
    // for, two columns added.
    Migration {
        version: 46,
        name: "reasoning",
        sql: include_str!("migrations/0046_reasoning.sql"),
        rebuilds_tables: false,
    }, // How much of its turn's reasoning state an invocation carried, and
    // how much of that its provider set aside, two columns added.
    Migration {
        version: 47,
        name: "reasoning_carried",
        sql: include_str!("migrations/0047_reasoning_carried.sql"),
        rebuilds_tables: false,
    }, // A root turn's own allocation: `budgets` rebuilt to admit a turn's,
    // with its no-progress bound, and a turn's intent and budget, two
    // columns added.
    Migration {
        version: 48,
        name: "turn_allocations",
        sql: include_str!("migrations/0048_turn_allocations.sql"),
        rebuilds_tables: true,
    }, // What the host found of a verifier's checks, a table of its own
    Migration {
        version: 49,
        name: "verification_evidence",
        sql: include_str!("migrations/0049_verification_evidence.sql"),
        rebuilds_tables: false,
    }, // What an invocation was admitted to spend, and what it was billed
    Migration {
        version: 50,
        name: "invocation_billing",
        sql: include_str!("migrations/0050_invocation_billing.sql"),
        rebuilds_tables: false,
    }, // A cloud identity's sources: `credential_bindings` rebuilt for its
    // checks.
    Migration {
        version: 51,
        name: "cloud_identity",
        sql: include_str!("migrations/0051_cloud_identity.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 52,
        name: "program_agents",
        sql: include_str!("migrations/0052_program_agents.sql"),
        rebuilds_tables: true,
    }, // A call that failed because its account cannot pay:
    // `inference_invocations` rebuilt for its check.
    Migration {
        version: 53,
        name: "billing_failures",
        sql: include_str!("migrations/0053_billing_failures.sql"),
        rebuilds_tables: true,
    },
    // A call that goes on with another's answer, which its provider cut off.
    Migration {
        version: 54,
        name: "continued_answers",
        sql: include_str!("migrations/0054_continued_answers.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 55,
        name: "google_deployments",
        sql: include_str!("migrations/0055_google_deployments.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 56,
        name: "speed",
        sql: include_str!("migrations/0056_speed.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 57,
        name: "ways_in",
        sql: include_str!("migrations/0057_ways_in.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 58,
        name: "said_to_a_turn",
        sql: include_str!("migrations/0058_said_to_a_turn.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 59,
        name: "browsers",
        sql: include_str!("migrations/0059_browsers.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 60,
        name: "signed_in_sites",
        sql: include_str!("migrations/0060_signed_in_sites.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 61,
        name: "shown_by_yes",
        sql: include_str!("migrations/0061_shown_by_yes.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 62,
        name: "setting_proposals",
        sql: include_str!("migrations/0062_setting_proposals.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 63,
        name: "editor_servers",
        sql: include_str!("migrations/0063_editor_servers.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 64,
        name: "asked_changes",
        sql: include_str!("migrations/0064_asked_changes.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 65,
        name: "session_titles",
        sql: include_str!("migrations/0065_session_titles.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 66,
        name: "stopped_by_person",
        sql: include_str!("migrations/0066_stopped_by_person.sql"),
        rebuilds_tables: false,
    },
];

/// Every migration of the evaluation store, `eval.db`, in ascending version
/// order.
///
/// Numbered on their own: the evaluation store is another database, not
/// another part of this one, and neither's version says anything about the
/// other's.
pub const EVAL_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "evaluation_store",
        sql: include_str!("migrations/eval/0001_evaluation_store.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 2,
        name: "labs_and_rubric_scores",
        sql: include_str!("migrations/eval/0002_labs_and_rubric_scores.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 3,
        name: "experiments",
        sql: include_str!("migrations/eval/0003_experiments.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 4,
        name: "routing_regret",
        sql: include_str!("migrations/eval/0004_routing_regret.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 5,
        name: "benchmarks",
        sql: include_str!("migrations/eval/0005_benchmarks.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 6,
        name: "profile_surface",
        sql: include_str!("migrations/eval/0006_profile_surface.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 7,
        name: "harness_policy",
        sql: include_str!("migrations/eval/0007_harness_policy.sql"),
        rebuilds_tables: true,
    },
    Migration {
        version: 8,
        name: "mining",
        sql: include_str!("migrations/eval/0008_mining.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 9,
        name: "proposals",
        sql: include_str!("migrations/eval/0009_proposals.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 10,
        name: "forgetting_a_session",
        sql: include_str!("migrations/eval/0010_forgetting_a_session.sql"),
        rebuilds_tables: false,
    },
    Migration {
        version: 11,
        name: "restore_point_benchmark",
        sql: include_str!("migrations/eval/0011_restore_point_benchmark.sql"),
        rebuilds_tables: true,
    }, // Three benchmarks of long sessions
    Migration {
        version: 12,
        name: "usage_readiness",
        sql: include_str!("migrations/eval/0012_usage_readiness.sql"),
        rebuilds_tables: true,
    },
];

/// Which database a file is: the operational store or the evaluation store.
///
/// Each has its own migrations and its own version. Opening one as the other
/// fails, since each refuses a version it does not know and a table it
/// expects is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Schema {
    /// `state.db`: the ledger and current state.
    #[default]
    Operational,
    /// `eval.db`: evaluation records, never operational history.
    Evaluation,
}

impl Schema {
    /// This schema's migrations.
    #[must_use]
    pub const fn migrations(self) -> &'static [Migration] {
        match self {
            Self::Operational => MIGRATIONS,
            Self::Evaluation => EVAL_MIGRATIONS,
        }
    }

    /// The version this build migrates this schema to.
    #[must_use]
    pub fn target_version(self) -> i64 {
        self.migrations().last().map_or(0, |m| m.version)
    }
}

/// The operational schema version this build expects after migrating.
#[must_use]
pub fn target_version() -> i64 {
    Schema::Operational.target_version()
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
    apply_schema(connection, Schema::Operational)
}

/// Apply every pending migration of `schema`, as [`apply_all`] does the
/// operational one's, copying nothing first: for a store a test or a tool
/// makes, never one a host opens, which [`crate::Database::open`] copies
/// before it migrates.
///
/// # Errors
///
/// As [`apply_all`].
pub fn apply_schema(connection: &Connection, schema: Schema) -> StoreResult<()> {
    apply(connection, schema, schema.migrations(), None).map(drop)
}

/// Apply `schema`'s migrations up to and including version `last`, and
/// refuse a store past it, as a build that knew no later migration would:
/// how a test makes a store as an older build left it, and opens a copy as
/// an older build would.
///
/// # Errors
///
/// As [`apply_all`], a store past `last` refused as ahead of the build.
pub fn apply_schema_through(connection: &Connection, schema: Schema, last: i64) -> StoreResult<()> {
    let migrations = schema.migrations();
    let known = migrations.partition_point(|m| m.version <= last);
    apply(connection, schema, &migrations[..known], None).map(drop)
}

/// What opening a store found to migrate, and the copy taken first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migrated {
    /// The schema the store was at.
    pub from: i64,
    /// The schema it is at now.
    pub to: i64,
    /// The copy taken before the first migration: `None` for a store that
    /// held nothing, or one another host migrated meanwhile.
    pub copy: Option<crate::backup::MigrationCopy>,
}

/// [`apply_schema`], the store copied first when it holds anything and has
/// a migration to apply, and refused, migrating nothing, when no whole copy can
/// be taken. `None` when nothing was pending.
///
/// # Errors
///
/// As [`apply_all`], and [`StoreError::MigrationNotCopied`].
pub fn apply_schema_copying_first(
    connection: &Connection,
    schema: Schema,
    store: &std::path::Path,
    copy: &crate::backup::CopyFirst<'_>,
) -> StoreResult<Option<Migrated>> {
    apply(connection, schema, schema.migrations(), Some((store, copy)))
}

/// Apply `migrations`, the build's list or the start of it, to a store of
/// `schema`, its recorded ones checked first, then the store copied where
/// `copy` says, then each pending one in its own transaction.
fn apply(
    connection: &Connection,
    schema: Schema,
    migrations: &[Migration],
    copy: Option<(&std::path::Path, &crate::backup::CopyFirst<'_>)>,
) -> StoreResult<Option<Migrated>> {
    let target = migrations.last().map_or(0, |m| m.version);
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER PRIMARY KEY,
             name       TEXT    NOT NULL,
             checksum   TEXT    NOT NULL,
             applied_at TEXT    NOT NULL
         ) STRICT;",
    )?;

    let applied = applied_migrations(connection)?;

    let from = applied.last().map_or(0, |(version, _, _)| *version);
    if from > target {
        return Err(StoreError::Migration {
            version: from,
            name: "<unknown>".to_owned(),
            message: format!(
                "the database is at schema version {from} but this build only knows up to \
                 {target}; downgrading is not supported"
            ),
        });
    }

    // Every recorded migration checked before anything is copied or
    // applied: a store another build migrated is refused as it is found.
    let mut pending = Vec::new();
    for migration in migrations {
        let checksum = checksum(migration.sql);
        match applied
            .iter()
            .find(|(version, _, _)| *version == migration.version)
        {
            Some((_, name, recorded)) => {
                matches_recorded(schema, migration, &checksum, name, recorded)?;
            }
            None => pending.push((migration, checksum)),
        }
    }
    if pending.is_empty() {
        return Ok(None);
    }

    // The copy before the first migration: a store that holds anything is
    // migrated only once a whole copy of it is kept.
    let mut copied = None;
    if let Some((store, copy)) = copy
        && crate::backup::holds_anything(connection)?
    {
        copied = crate::backup::copy_before_migration(connection, store, copy, from, target)?;
        if let Some(copied) = &copied {
            tracing::info!(store = %store.display(), from, to = target,
                copy = %copied.path.display(), "the store is copied before its migrations");
        }
        oath_core::failpoint!("store.migration_copied");
    }

    for (migration, checksum) in pending {
        if migration.rebuilds_tables {
            connection.pragma_update(None, "foreign_keys", "OFF")?;
        }
        let applied = apply_pending(connection, schema, migration, &checksum);
        if migration.rebuilds_tables {
            connection.pragma_update(None, "foreign_keys", "ON")?;
        }
        if applied? {
            tracing::info!(
                version = migration.version,
                name = migration.name,
                "applied schema migration"
            );
            // Committed, the next not begun: a host killed here leaves the
            // store at this migration's boundary.
            oath_core::failpoint!("store.migration_applied", at = migration.name);
        }
    }

    let to = current_version(connection)?;
    match &copied {
        Some(copy) => tracing::info!(
            "the store moved from schema {from} to {to}; a copy at {} is at {}",
            copy.from,
            copy.path.display()
        ),
        None => tracing::info!("the store moved from schema {from} to {to}"),
    }
    Ok(Some(Migrated {
        from,
        to,
        copy: copied,
    }))
}

/// Refuse a recorded migration that is not `migration` as this build
/// compiled it: another schema's, or the same version changed since.
fn matches_recorded(
    schema: Schema,
    migration: &Migration,
    checksum: &str,
    name: &str,
    recorded: &str,
) -> StoreResult<()> {
    if name != migration.name {
        return Err(StoreError::Migration {
            version: migration.version,
            name: name.to_owned(),
            message: format!(
                "the database holds another schema's migrations, not the {schema:?} store's"
            ),
        });
    }
    if recorded != checksum {
        return Err(StoreError::Migration {
            version: migration.version,
            name: name.to_owned(),
            message: "the applied migration does not match the one compiled into this build; \
                      the database was migrated by a different build"
                .to_owned(),
        });
    }
    Ok(())
}

/// Apply one migration of `schema` and its bookkeeping row in one
/// transaction, checking every reference first when it rebuilt tables with
/// enforcement off; `false` when another connection applied it first.
///
/// The transaction is `IMMEDIATE`: it takes the store's write lock before
/// it reads whether the migration is recorded, so a second host migrating
/// the same store at once, a command beside a daemon making its evaluation
/// store, waits for the first under its busy timeout and then finds the
/// migration recorded, rather than reading the store before the first
/// commits and failing on the bookkeeping row's key
/// (finding). A deferred transaction would not wait: SQLite refuses its upgrade
/// to a writer at once rather than risk a deadlock.
fn apply_pending(
    connection: &Connection,
    schema: Schema,
    migration: &Migration,
    checksum: &str,
) -> StoreResult<bool> {
    let failed = |message: String| StoreError::Migration {
        version: migration.version,
        name: migration.name.to_owned(),
        message,
    };
    let tx =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    let recorded: Option<(String, String)> = tx
        .query_row(
            "SELECT name, checksum FROM schema_migrations WHERE version = ?1",
            [migration.version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((name, recorded)) = recorded {
        matches_recorded(schema, migration, checksum, &name, &recorded)?;
        return Ok(false);
    }
    tx.execute_batch(migration.sql)
        .map_err(|e| failed(e.to_string()))?;
    if migration.rebuilds_tables {
        let broken: i64 =
            tx.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })?;
        if broken > 0 {
            return Err(failed(format!(
                "the rebuild left {broken} reference(s) unresolved"
            )));
        }
    }
    tx.execute(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at)
         VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        rusqlite::params![migration.version, migration.name, checksum],
    )?;
    tx.commit()?;
    Ok(true)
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

    /// Apply one operational migration, as the loop does.
    fn apply_one(
        connection: &Connection,
        migration: &Migration,
        checksum: &str,
    ) -> StoreResult<()> {
        apply_pending(connection, Schema::Operational, migration, checksum).map(drop)
    }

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

    // (finding): two hosts migrating one fresh store at once, a command beside
    // a daemon making its evaluation store, both succeed, the second waiting
    // for the first and finding each migration recorded, and each migration is
    // recorded once. Many fresh stores of both schemas, so the two meet within
    // one migration as often as between two.
    #[test]
    fn two_connections_migrating_one_fresh_store_at_once_both_succeed_applying_each_once() {
        let dir = tempfile::tempdir().unwrap();
        for round in 0..24 {
            let schema = if round % 2 == 0 {
                Schema::Evaluation
            } else {
                Schema::Operational
            };
            let path = dir.path().join(format!("store-{round}.db"));
            let open = || {
                let connection = Connection::open(&path).unwrap();
                connection
                    .busy_timeout(std::time::Duration::from_secs(30))
                    .unwrap();
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
                connection
            };
            // The file made, in write-ahead mode as every store is, before
            // the two race.
            let first = open();
            let _: String = first
                .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
                .unwrap();
            let second = open();
            let barrier = std::sync::Barrier::new(2);
            let results: Vec<StoreResult<()>> = std::thread::scope(|scope| {
                let racing = [first, second].map(|connection| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        apply_schema(&connection, schema)
                    })
                });
                racing.map(|t| t.join().unwrap()).into_iter().collect()
            });
            for result in &results {
                assert!(result.is_ok(), "{schema:?}, round {round}: {result:?}");
            }
            let check = open();
            let versions: Vec<i64> = check
                .prepare("SELECT version FROM schema_migrations ORDER BY version")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let expected: Vec<i64> = schema.migrations().iter().map(|m| m.version).collect();
            assert_eq!(versions, expected, "each recorded once, in order");
        }
    }

    // A migration another host recorded while this one waited for the store is
    // skipped only when it is this build's; one a different build recorded is
    // refused, as at the start.
    #[test]
    fn a_migration_recorded_meanwhile_by_another_build_is_refused_not_skipped() {
        let connection = connection();
        connection
            .execute_batch(
                "CREATE TABLE schema_migrations (
                     version INTEGER PRIMARY KEY, name TEXT NOT NULL,
                     checksum TEXT NOT NULL, applied_at TEXT NOT NULL) STRICT;",
            )
            .unwrap();
        let first = &MIGRATIONS[0];
        connection
            .execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (?1, ?2, 'another build', 't')",
                rusqlite::params![first.version, first.name],
            )
            .unwrap();
        let refused = apply_one(&connection, first, &checksum(first.sql)).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("migrated by a different build"),
            "{refused}"
        );
        connection
            .execute(
                "UPDATE schema_migrations SET checksum = ?1",
                [checksum(first.sql)],
            )
            .unwrap();
        assert!(
            !apply_pending(
                &connection,
                Schema::Operational,
                first,
                &checksum(first.sql)
            )
            .unwrap(),
            "this build's, recorded meanwhile: skipped"
        );
    }

    #[test]
    fn rebuilding_referenced_tables_keeps_every_row_and_reference() {
        // 0014 rebuilds `context_demands` and `context_manifests`, which
        // invocations reference, with enforcement off. A database at 13 holding
        // the whole chain upgrades with every row and reference kept, and
        // enforcement is back on afterwards.
        let connection = connection();
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                     version INTEGER PRIMARY KEY, name TEXT NOT NULL,
                     checksum TEXT NOT NULL, applied_at TEXT NOT NULL) STRICT;",
            )
            .unwrap();
        for migration in MIGRATIONS.iter().filter(|m| m.version <= 13) {
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, status, created_at)
                     VALUES ('principal_1', 'LOCAL_USER', 'ACTIVE', 't');
                 INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                     VALUES ('session_1', 'principal_1', 'ACTIVE', 't', 't');
                 INSERT INTO context_demands (id, session_id, turn_id, agent_id, task_id,
                     estimated_mandatory_tokens, estimated_desired_tokens,
                     expected_output_tokens, structured_output_required,
                     mandatory_semantic_roles, modality_requirements,
                     tool_requirements, created_at)
                     VALUES ('demand_1', 'session_1', 'turn_1', 'agent_1', NULL,
                     1, 2, 3, 0, '[]', '[]', '[]', 't');
                 INSERT INTO route_decisions (id, inference_intent_id,
                     selected_model_id, selected_deployment_id, candidate_scores,
                     exclusions, reasoning_effort, policy_version, created_at)
                     VALUES ('route_1', 'intent_1', 'model_1', 'deployment_1',
                     '[]', '[]', 'OFF', 'v1', 't');
                 INSERT INTO context_manifests (id, session_id, turn_id, agent_id,
                     context_demand_id, route_decision_id,
                     model_constraints_fingerprint, context_limit, input_budget,
                     output_reserve, selected_fragments, excluded_candidates,
                     created_at, excluded_candidates_coverage)
                     VALUES ('manifest_1', 'session_1', 'turn_1', 'agent_1',
                     'demand_1', 'route_1', 'f', 10, 5, 5, '[]', '[]', 't', 'COMPLETE');
                 INSERT INTO inference_invocations (id, route_decision_id,
                     context_manifest_id, status, started_at, usage)
                     VALUES ('invocation_1', 'route_1', 'manifest_1', 'COMPLETED', 't', '{}');",
            )
            .unwrap();

        apply_all(&connection).unwrap();
        assert_eq!(current_version(&connection).unwrap(), target_version());

        let kept: (String, String, String) = connection
            .query_row(
                "SELECT m.turn_id, m.excluded_candidates_coverage, i.context_manifest_id
                 FROM inference_invocations i JOIN context_manifests m
                   ON m.id = i.context_manifest_id",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            kept,
            (
                "turn_1".to_owned(),
                "COMPLETE".to_owned(),
                "manifest_1".to_owned()
            )
        );
        let enforced: i64 = connection
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(enforced, 1, "enforcement is back on");
        assert!(
            connection
                .execute(
                    "INSERT INTO inference_invocations (id, route_decision_id,
                         context_manifest_id, status, started_at, usage)
                     VALUES ('invocation_2', 'route_1', 'manifest_gone', 'COMPLETED', 't', '{}')",
                    [],
                )
                .is_err(),
            "the rebuilt table is referenced as the old one was"
        );

        // A host workload's demand names neither a turn nor an agent; nothing
        // names one without the other.
        let demand = |id: &str, turn: Option<&str>, agent: Option<&str>| {
            connection.execute(
                "INSERT INTO context_demands (id, session_id, turn_id, agent_id,
                     estimated_mandatory_tokens, estimated_desired_tokens,
                     expected_output_tokens, structured_output_required,
                     mandatory_semantic_roles, modality_requirements,
                     tool_requirements, created_at)
                 VALUES (?1, 'session_1', ?2, ?3, 1, 2, 3, 0, '[]', '[]', '[]', 't')",
                rusqlite::params![id, turn, agent],
            )
        };
        assert!(demand("demand_host", None, None).is_ok());
        assert!(demand("demand_half", Some("turn_2"), None).is_err());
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
    fn an_operation_started_before_the_dispatch_mark_reads_as_dispatched() {
        // An operation journaled before 0023 that is STARTED and unsettled may
        // have reached its effect, so the upgrade marks it dispatched by a
        // value on its row. Left without one, recovery would read it as never
        // sent and cancel an effect that may have happened.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 23) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        assert_eq!(current_version(&connection).unwrap(), 22);
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                 INSERT INTO operations (id, kind, principal_id, status, recovery_strategy,
                                         requested_at, started_at, finished_at)
                 VALUES
                 ('in_flight', 'exec', 'principal_1', 'STARTED', 'NON_IDEMPOTENT_AMBIGUOUS',
                  '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', NULL),
                 ('done', 'exec', 'principal_1', 'COMPLETED', 'NON_IDEMPOTENT_AMBIGUOUS',
                  '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z'),
                 ('asked', 'exec', 'principal_1', 'REQUESTED', 'NON_IDEMPOTENT_AMBIGUOUS',
                  '2026-01-01T00:00:00Z', NULL, NULL);",
            )
            .unwrap();

        apply_all(&connection).unwrap();

        let dispatched = |id: &str| -> Option<String> {
            connection
                .query_row(
                    "SELECT dispatched_at FROM operations WHERE id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            dispatched("in_flight").as_deref(),
            Some("2026-01-01T00:00:01Z"),
            "a STARTED operation reads as dispatched, at its start"
        );
        assert_eq!(dispatched("done"), None, "a settled one is left as it was");
        assert_eq!(
            dispatched("asked"),
            None,
            "one never started was never sent"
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

    #[test]
    fn a_plan_binding_is_read_from_an_account_alone_and_a_usage_limit_is_recorded() {
        // 0032 rebuilds two tables, keeping what they held; a subscription is
        // read from its account and from nothing else, an account is read for a
        // subscription alone, and an attempt may fail with `USAGE_LIMIT`.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 32) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                 INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES ('binding_key', 'key', 'API_KEY', 'deployment:gpt', 'principal_1',
                     '[{\"kind\":\"ENVIRONMENT\",\"variable\":\"OPENAI_API_KEY\"}]', 'ACTIVE');",
            )
            .unwrap();

        apply_all(&connection).unwrap();

        let kept: String = connection
            .query_row(
                "SELECT credential_type FROM credential_bindings WHERE id = 'binding_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, "API_KEY", "upgrading keeps the bindings it held");
        let insert = |id: &str, kind: &str, storage: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES (?1, ?1, ?2, 'deployment:gpt-plan', 'principal_1', ?3, 'ACTIVE')",
                [id, kind, storage],
            )
        };
        let account = r#"[{"kind":"ACCOUNT","account":"chatgpt"}]"#;
        let keyring = r#"[{"kind":"KEYRING","service":"oath","account":"gpt"}]"#;
        insert("plan", "SUBSCRIPTION", account).unwrap();
        assert!(insert("plan-key", "SUBSCRIPTION", keyring).is_err());
        assert!(insert("key-account", "API_KEY", account).is_err());
        let both =
            r#"[{"kind":"ACCOUNT","account":"chatgpt"},{"kind":"ENVIRONMENT","variable":"X"}]"#;
        assert!(insert("plan-both", "SUBSCRIPTION", both).is_err());

        // The class check alone: the rows it would name are not this test's.
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .unwrap();
        let failed = |id: &str, class: &str| {
            connection.execute(
                "INSERT INTO inference_invocations (id, route_decision_id, context_manifest_id,
                     status, started_at, usage, error_class)
                 VALUES (?1, 'route', 'manifest', 'FAILED', '2026-01-01T00:00:00Z', '{}', ?2)",
                [id, class],
            )
        };
        failed("limited", "USAGE_LIMIT").unwrap();
        assert!(failed("other", "NOT_A_CLASS").is_err());
    }

    #[test]
    fn a_session_archived_keeps_what_it_was_and_an_older_store_upgrades_unarchived() {
        // 0033 adds `archived_from`, present exactly while a session is
        // `ARCHIVED` and one of the statuses a session may be archived from,
        // without rebuilding a table; a session written before reads as never
        // archived.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 33) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                 INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                 VALUES ('session_old', 'principal_1', 'COMPLETED', '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z');",
            )
            .unwrap();

        apply_all(&connection).unwrap();

        let kept: Option<String> = connection
            .query_row(
                "SELECT archived_from FROM sessions WHERE id = 'session_old'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, None, "a session written before was never archived");
        let insert = |id: &str, status: &str, from: Option<&str>| {
            connection.execute(
                "INSERT INTO sessions (id, principal_id, status, created_at, updated_at,
                                       archived_from)
                 VALUES (?1, 'principal_1', ?2, '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z', ?3)",
                rusqlite::params![id, status, from],
            )
        };
        insert("archived", "ARCHIVED", Some("COMPLETED")).unwrap();
        assert!(
            insert("lost", "ARCHIVED", None).is_err(),
            "an archive that forgot what it was could not be unarchived"
        );
        assert!(insert("stray", "ACTIVE", Some("COMPLETED")).is_err());
        assert!(insert("unstarted", "ARCHIVED", Some("CREATED")).is_err());
        assert!(insert("twice", "ARCHIVED", Some("ARCHIVED")).is_err());
    }

    #[test]
    fn a_kernel_may_end_requested_and_an_older_store_keeps_its_kernels() {
        // 0034 rebuilds `python_kernels` to admit `REQUESTED`, keeping every
        // row and the rule that a session runs one kernel at a time, and adds
        // `kernel_namespace_discards`, one discard per session and save.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 34) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        // What a kernel names, whole, since the rebuild checks every
        // reference before it commits.
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_a', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('session_b', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, objective, created_at)
                   VALUES ('task_1', 'session_a', 'x', '2026-01-01T00:00:00Z');
                   INSERT INTO sandboxes (id, backend, workspace_id, task_id, spec_digest, spec,
                                          status, created_at)
                   VALUES ('sandbox_1', 'BUBBLEWRAP', 'workspace_1', 'task_1', 'blake3:00', '{}',
                           'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO processes (id, owner_agent_id, task_id, workspace_id, sandbox_id,
                                          command, lifecycle_class, status, started_at)
                   VALUES ('process_1', 'agent_1', 'task_1', 'workspace_1', 'sandbox_1', '{}',
                           'ATTACHED', 'RUNNING', '2026-01-01T00:00:00Z');"#,
            )
            .unwrap();
        let kernel = |id: &str, session: &str, status: &str, reason: Option<&str>| {
            connection.execute(
                "INSERT INTO python_kernels (id, session_id, agent_id, workspace_id, process_id,
                     runtime_id, runtime_version, package_fingerprint, protocol_version,
                     status, started_at, ended_at, end_reason)
                 VALUES (?1, ?2, 'agent_1', 'workspace_1', 'process_1', 'blake3:00', '3.13.7',
                         'blake3:11', '1.0', ?3, '2026-01-01T00:00:00Z',
                         CASE WHEN ?4 IS NULL THEN NULL ELSE '2026-01-01T00:00:01Z' END, ?4)",
                rusqlite::params![id, session, status, reason],
            )
        };
        kernel("old", "session_a", "ENDED", Some("SHUTDOWN")).unwrap();
        assert!(
            kernel("early", "session_a", "ENDED", Some("REQUESTED")).is_err(),
            "before 0034 no kernel ends REQUESTED"
        );

        apply_all(&connection).unwrap();

        let kept: String = connection
            .query_row(
                "SELECT end_reason FROM python_kernels WHERE id = 'old'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, "SHUTDOWN", "the rebuild keeps every row");
        kernel("asked", "session_a", "ENDED", Some("REQUESTED")).unwrap();
        assert!(kernel("unknown", "session_a", "ENDED", Some("BORED")).is_err());
        kernel("one", "session_b", "RUNNING", None).unwrap();
        assert!(
            kernel("two", "session_b", "RUNNING", None).is_err(),
            "a session still runs at most one kernel"
        );
        connection
            .execute_batch(
                "INSERT INTO artifacts (id, kind, mime_type, size, digest, compression,
                                        sensitivity, storage_backend, storage_key,
                                        retention_class, created_at)
                 VALUES ('artifact_1', 'BLOB', 'application/json', 2, 'blake3:22', 'none',
                         'NORMAL', 'local', 'k', 'DURABLE', '2026-01-01T00:00:00Z');
                 INSERT INTO kernel_snapshots (id, kernel_id, session_id, artifact_id,
                                               runtime_version, package_fingerprint, created_at)
                 VALUES ('ksnapshot_1', 'old', 'session_a', 'artifact_1', '3.13.7', 'blake3:11',
                         '2026-01-01T00:00:01Z'),
                        ('ksnapshot_2', 'old', 'session_a', 'artifact_1', '3.13.7', 'blake3:11',
                         '2026-01-01T00:00:02Z');",
            )
            .unwrap();
        let discard = |snapshot: &str| {
            connection.execute(
                "INSERT INTO kernel_namespace_discards
                     (session_id, snapshot_id, discarded_by, discarded_at)
                 VALUES ('session_a', ?1, 'principal_1', '2026-01-01T00:00:03Z')",
                [snapshot],
            )
        };
        discard("ksnapshot_1").unwrap();
        assert!(
            discard("ksnapshot_1").is_err(),
            "a save is set aside once: a second discard sets aside nothing new"
        );
        discard("ksnapshot_2").unwrap();
        assert!(discard("ksnapshot_none").is_err(), "a discard names a save");
    }

    #[test]
    fn a_limit_a_filter_and_a_process_binding_are_recorded_and_an_older_store_keeps_its_rows() {
        // 0035 adds a process's limit reached and applied filter, and a
        // binding's destinations and reveal, every existing row taking the
        // value that says nothing happened, and each column's rule held.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 35) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_a', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, objective, created_at)
                   VALUES ('task_1', 'session_a', 'x', '2026-01-01T00:00:00Z');
                   INSERT INTO sandboxes (id, backend, workspace_id, task_id, spec_digest, spec,
                                          status, created_at)
                   VALUES ('sandbox_1', 'BUBBLEWRAP', 'workspace_1', 'task_1', 'blake3:00', '{}',
                           'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO processes (id, owner_agent_id, task_id, workspace_id, sandbox_id,
                                          command, lifecycle_class, status, started_at)
                   VALUES ('process_old', 'agent_1', 'task_1', 'workspace_1', 'sandbox_1', '{}',
                           'ATTACHED', 'RUNNING', '2026-01-01T00:00:00Z');
                   INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status)
                   VALUES ('binding_old', 'github', 'API_KEY', 'github', 'principal_1',
                           '[{"kind":"ENVIRONMENT","variable":"GITHUB_TOKEN"}]', 'ACTIVE');"#,
            )
            .unwrap();

        apply_all(&connection).unwrap();

        let (limit, filter): (Option<String>, Option<String>) = connection
            .query_row(
                "SELECT limit_reached, applied_syscall_filter_name FROM processes
                 WHERE id = 'process_old'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            (limit, filter),
            (None, None),
            "no process reached or applied anything"
        );
        let (destinations, reveal): (String, i64) = connection
            .query_row(
                "SELECT destinations, reveal FROM credential_bindings WHERE id = 'binding_old'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((destinations.as_str(), reveal), ("[]", 0));

        // A process's limit, on its ending alone, and `MEMORY` on `FAILED`.
        let process = |id: &str, status: &str, limit: Option<&str>| {
            connection.execute(
                "INSERT INTO processes (id, owner_agent_id, task_id, workspace_id, sandbox_id,
                     command, lifecycle_class, status, started_at, ended_at, limit_reached)
                 VALUES (?1, 'agent_1', 'task_1', 'workspace_1', 'sandbox_1', '{}', 'ATTACHED',
                         ?2, '2026-01-01T00:00:00Z',
                         CASE WHEN ?2 = 'RUNNING' THEN NULL ELSE '2026-01-01T00:00:01Z' END, ?3)",
                rusqlite::params![id, status, limit],
            )
        };
        process("oom", "FAILED", Some("MEMORY")).unwrap();
        process("forkbomb", "EXITED", Some("TASKS")).unwrap();
        assert!(process("running", "RUNNING", Some("TASKS")).is_err());
        assert!(process("exited-oom", "EXITED", Some("MEMORY")).is_err());
        assert!(process("disk", "FAILED", Some("DISK")).is_err());

        // An applied filter, its name and version together.
        let filtered = |id: &str, name: Option<&str>, version: Option<i64>| {
            connection.execute(
                "INSERT INTO processes (id, owner_agent_id, task_id, workspace_id, sandbox_id,
                     command, lifecycle_class, status, started_at,
                     applied_syscall_filter_name, applied_syscall_filter_version)
                 VALUES (?1, 'agent_1', 'task_1', 'workspace_1', 'sandbox_1', '{}', 'ATTACHED',
                         'RUNNING', '2026-01-01T00:00:00Z', ?2, ?3)",
                rusqlite::params![id, name, version],
            )
        };
        filtered("filtered", Some("DEFAULT"), Some(1)).unwrap();
        assert!(filtered("nameless", None, Some(1)).is_err());
        assert!(filtered("versionless", Some("DEFAULT"), None).is_err());
        assert!(filtered("zero", Some("DEFAULT"), Some(0)).is_err());
        filtered("browser", Some("BROWSER"), Some(1)).unwrap();
        assert!(filtered("permissive", Some("PERMISSIVE"), Some(1)).is_err());

        // A binding for processes: destinations or reveal, exactly one, an
        // API key; no other binding declares either.
        let binding = |id: &str, kind: &str, target: &str, destinations: &str, reveal: i64| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status, destinations,
                     reveal)
                 VALUES (?1, ?1, ?2, ?3, 'principal_1',
                         '[{\"kind\":\"ENVIRONMENT\",\"variable\":\"X\"}]', 'ACTIVE', ?4, ?5)",
                rusqlite::params![id, kind, target, destinations, reveal],
            )
        };
        let one = r#"[{"kind":"HOST","host":"api.github.com","port":443}]"#;
        binding("stand-in", "API_KEY", "process:stand-in", one, 0).unwrap();
        binding("revealed", "API_KEY", "process:revealed", "[]", 1).unwrap();
        assert!(binding("neither", "API_KEY", "process:neither", "[]", 0).is_err());
        assert!(binding("both", "API_KEY", "process:both", one, 1).is_err());
        assert!(binding("oauth", "OAUTH", "process:oauth", "[]", 1).is_err());
        assert!(binding("integration", "API_KEY", "github", one, 0).is_err());
        assert!(binding("deployment", "API_KEY", "deployment:sonnet", "[]", 1).is_err());
        assert!(binding("object", "API_KEY", "process:object", "{}", 0).is_err());
        let nine = format!(
            "[{}]",
            [r#"{"kind":"HOST","host":"a.example.com","port":443}"#; 9].join(",")
        );
        assert!(binding("nine", "API_KEY", "process:nine", &nine, 0).is_err());
    }

    #[test]
    fn migration_0036_adds_a_stand_ins_form_absent_on_every_binding_before() {
        // 0036 adds the form a stand-in's credential takes in a request, absent
        // on every binding recorded before, a process's with destinations
        // included, and named by a binding for processes with destinations
        // alone.
        let connection = connection();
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
        for migration in MIGRATIONS.iter().take_while(|m| m.version < 36) {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
        }
        let one = r#"[{"kind":"HOST","host":"api.github.com","port":443}]"#;
        connection
            .execute_batch(&format!(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status, destinations)
                   VALUES ('binding_old', 'old', 'API_KEY', 'process:old', 'principal_1',
                           '[{{"kind":"ENVIRONMENT","variable":"X"}}]', 'ACTIVE', '{one}');"#
            ))
            .unwrap();

        apply_all(&connection).unwrap();

        let injection: Option<String> = connection
            .query_row(
                "SELECT injection FROM credential_bindings WHERE id = 'binding_old'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(injection, None, "no binding recorded before has a form");

        let binding = |id: &str, target: &str, destinations: &str, reveal: i64, form: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status, destinations,
                     reveal, injection)
                 VALUES (?1, ?1, 'API_KEY', ?2, 'principal_1',
                         '[{\"kind\":\"ENVIRONMENT\",\"variable\":\"X\"}]', 'ACTIVE', ?3, ?4,
                         ?5)",
                rusqlite::params![id, target, destinations, reveal, form],
            )
        };
        binding("bearer", "process:bearer", one, 0, r#"{"kind":"BEARER"}"#).unwrap();
        binding(
            "basic",
            "process:basic",
            one,
            0,
            r#"{"kind":"BASIC","username":"ci"}"#,
        )
        .unwrap();
        binding(
            "header",
            "process:header",
            one,
            0,
            r#"{"kind":"HEADER","name":"X-Api-Key"}"#,
        )
        .unwrap();
        assert!(
            binding(
                "revealed",
                "process:revealed",
                "[]",
                1,
                r#"{"kind":"BEARER"}"#
            )
            .is_err()
        );
        assert!(binding("integration", "github", "[]", 0, r#"{"kind":"BEARER"}"#).is_err());
        assert!(binding("cookie", "process:cookie", one, 0, r#"{"kind":"COOKIE"}"#).is_err());
        assert!(binding("text", "process:text", one, 0, "BEARER").is_err());
        assert!(binding("list", "process:list", one, 0, r#"["BEARER"]"#).is_err());
    }

    #[test]
    fn migration_0037_holds_one_current_environment_per_folder_with_its_lock() {
        // 0037 records a folder's kernel environment, one current per folder, a
        // lock and a digest present together and exactly when there are
        // requirements.
        let connection = connection();
        apply_all(&connection).unwrap();
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                 INSERT INTO workspaces (id, backend, host_path, mode, status, created_at)
                 VALUES ('workspace_1', 'HOST_DIRECTORY', '/home/user/p', 'LIVE_RW', 'READY',
                         '2026-01-01T00:00:00Z');
                 INSERT INTO artifacts (id, kind, mime_type, size, digest, compression,
                                        sensitivity, storage_backend, storage_key,
                                        retention_class, created_at)
                 VALUES ('artifact_1', 'BLOB', 'text/plain', 2, 'blake3:22', 'none',
                         'NORMAL', 'local', 'k', 'DURABLE', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        let environment = |id: &str,
                           requirements: &str,
                           lock: Option<&str>,
                           digest: Option<&str>,
                           replaced: Option<&str>| {
            connection.execute(
                "INSERT INTO kernel_environments (id, workspace_id, requirements,
                     lock_artifact_id, digest, runtime_version, replaces, recorded_by,
                     recorded_at, replaced_at)
                 VALUES (?1, 'workspace_1', ?2, ?3, ?4, '3.13.15', NULL, 'principal_1',
                         '2026-01-01T00:00:01Z', ?5)",
                rusqlite::params![id, requirements, lock, digest, replaced],
            )
        };
        environment(
            "kenv_1",
            r#"["numpy"]"#,
            Some("artifact_1"),
            Some("blake3:33"),
            Some("2026-01-01T00:00:02Z"),
        )
        .unwrap();
        environment(
            "kenv_2",
            r#"["numpy","six"]"#,
            Some("artifact_1"),
            Some("blake3:44"),
            None,
        )
        .unwrap();
        assert!(
            environment(
                "kenv_3",
                r#"["six"]"#,
                Some("artifact_1"),
                Some("blake3:55"),
                None
            )
            .is_err(),
            "one current environment per folder"
        );
        assert!(environment("kenv_4", r#"["six"]"#, None, Some("blake3:55"), Some("x")).is_err());
        assert!(environment("kenv_5", r#"["six"]"#, None, None, Some("x")).is_err());
        assert!(
            environment(
                "kenv_6",
                "[]",
                Some("artifact_1"),
                Some("blake3:55"),
                Some("x")
            )
            .is_err()
        );
        assert!(environment("kenv_7", "{}", None, None, Some("x")).is_err());
        environment("kenv_8", "[]", None, None, Some("2026-01-01T00:00:03Z")).unwrap();
        assert!(
            environment(
                "kenv_9",
                r#"["six"]"#,
                Some("artifact_9"),
                Some("blake3:55"),
                Some("x")
            )
            .is_err()
        );
    }

    #[test]
    fn migration_0038_keeps_every_binding_and_constrains_resources_taints_and_instructions() {
        // 0038 rebuilds `credential_bindings`, keeping every row, so an OAUTH
        // binding is read from its own integration's session alone and a
        // session for an OAUTH binding alone; and adds an MCP server's
        // resources and prompts, never a remote agent's, a task's taint once
        // per task and kind and never from itself, and a folder's instruction
        // files, a root's and never a view's, an acceptance timed and a person
        // named only for accepted content.
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(38, 0);
        let one = r#"[{"kind":"HOST","host":"api.github.com","port":443}]"#;
        connection
            .execute_batch(&format!(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status)
                   VALUES ('key', 'key', 'API_KEY', 'github', 'principal_1',
                           '[{{"kind":"KEYRING","service":"oath","account":"gh"}}]', 'ACTIVE'),
                          ('plan', 'plan', 'SUBSCRIPTION', 'deployment:gpt', 'principal_1',
                           '[{{"kind":"ACCOUNT","account":"chatgpt"}}]', 'ACTIVE');
                   INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status,
                       destinations, injection)
                   VALUES ('stand-in', 'stand-in', 'API_KEY', 'process:stand-in', 'principal_1',
                           '[{{"kind":"ENVIRONMENT","variable":"X"}}]', 'ACTIVE', '{one}',
                           '{{"kind":"BEARER"}}');"#
            ))
            .unwrap();
        let before: Vec<String> = {
            let mut statement = connection
                .prepare("SELECT * FROM credential_bindings ORDER BY id")
                .unwrap();
            let columns = statement.column_count();
            statement
                .query_map([], |row| {
                    Ok((0..columns)
                        .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        apply(39, 38);
        let after: Vec<String> = {
            let mut statement = connection
                .prepare("SELECT * FROM credential_bindings ORDER BY id")
                .unwrap();
            let columns = statement.column_count();
            statement
                .query_map([], |row| {
                    Ok((0..columns)
                        .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(before, after, "every binding kept, column for column");

        // OAUTH and its session, each the other's alone.
        let binding = |id: &str, kind: &str, target: &str, sources: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES (?1, ?1, ?2, ?3, 'principal_1', ?4, 'ACTIVE')",
                rusqlite::params![id, kind, target, sources],
            )
        };
        let session = |integration: &str| {
            format!(r#"[{{"kind":"OAUTH_SESSION","integration":"{integration}"}}]"#)
        };
        binding("gh-oauth", "OAUTH", "github", &session("github")).unwrap();
        assert!(binding("other", "OAUTH", "github", &session("gitlab")).is_err());
        assert!(
            binding(
                "keyed",
                "OAUTH",
                "github",
                r#"[{"kind":"ENVIRONMENT","variable":"GH"}]"#
            )
            .is_err()
        );
        assert!(
            binding(
                "two",
                "OAUTH",
                "github",
                r#"[{"kind":"OAUTH_SESSION","integration":"github"},{"kind":"ENVIRONMENT","variable":"GH"}]"#
            )
            .is_err()
        );
        assert!(binding("as-key", "API_KEY", "github", &session("github")).is_err());
        assert!(
            binding(
                "second",
                "API_KEY",
                "github",
                r#"[{"kind":"ENVIRONMENT","variable":"GH"},{"kind":"OAUTH_SESSION","integration":"github"}]"#
            )
            .is_err()
        );

        // Resources and prompts: an MCP server's, never a remote agent's.
        connection
            .execute_batch(
                r#"INSERT INTO extensions (id, class, publisher, name, version, digest, source,
                       location, status, created_at, updated_at)
                   VALUES ('ext_mcp', 'EXTERNAL_INTEGRATION', 'acme', 'github', '1', 'blake3:11',
                           'USER', '/u/github', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('ext_a2a', 'EXTERNAL_INTEGRATION', 'acme', 'helper', '1', 'blake3:22',
                           'USER', '/u/helper', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integrations (extension_id, name, protocol, config)
                   VALUES ('ext_mcp', 'github', 'MCP', '{}'), ('ext_a2a', 'helper', 'A2A', '{}');"#,
            )
            .unwrap();
        let resource = |extension: &str, uri: &str, template: i64, version: i64| {
            connection.execute(
                "INSERT INTO integration_resources (extension_id, uri, template, name,
                     catalog_version)
                 VALUES (?1, ?2, ?3, 'readme', ?4)",
                rusqlite::params![extension, uri, template, version],
            )
        };
        resource("ext_mcp", "file:///README.md", 0, 1).unwrap();
        resource("ext_mcp", "file:///README.md", 1, 1).unwrap();
        assert!(
            resource("ext_mcp", "file:///README.md", 0, 1).is_err(),
            "once"
        );
        assert!(resource("ext_a2a", "file:///README.md", 0, 1).is_err());
        assert!(resource("ext_mcp", "", 0, 1).is_err());
        assert!(resource("ext_mcp", &"u".repeat(2_049), 0, 1).is_err());
        assert!(resource("ext_mcp", "file:///b", 0, 0).is_err());
        let prompt = |extension: &str, name: &str, arguments: &str| {
            connection.execute(
                "INSERT INTO integration_prompts (extension_id, name, arguments, catalog_version)
                 VALUES (?1, ?2, ?3, 1)",
                rusqlite::params![extension, name, arguments],
            )
        };
        prompt("ext_mcp", "triage", r#"[{"name":"issue","required":true}]"#).unwrap();
        assert!(prompt("ext_a2a", "triage", "[]").is_err());
        assert!(prompt("ext_mcp", "other", "{}").is_err());

        // A taint, once per task and kind, never from its own task.
        connection
            .execute_batch(
                "INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                 VALUES ('session_1', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z');
                 INSERT INTO tasks (id, session_id, objective, success_criteria,
                                    initial_constraints, contract_version, created_at)
                 VALUES ('task_1', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z'),
                        ('task_2', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z');
                 INSERT INTO operations (id, kind, principal_id, status, recovery_strategy,
                                         requested_at)
                 VALUES ('operation_1', 'mcp', 'principal_1', 'REQUESTED',
                         'NON_IDEMPOTENT_AMBIGUOUS', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        let taint = |task: &str, kind: &str, from: Option<&str>| {
            connection.execute(
                "INSERT INTO task_taints (task_id, kind, integration_id, operation_id,
                     from_task_id, tainted_at)
                 VALUES (?1, ?2, 'ext_mcp', 'operation_1', ?3, '2026-01-01T00:00:01Z')",
                rusqlite::params![task, kind, from],
            )
        };
        taint("task_1", "PRIVATE_DATA", None).unwrap();
        taint("task_2", "PRIVATE_DATA", Some("task_1")).unwrap();
        assert!(
            taint("task_1", "PRIVATE_DATA", None).is_err(),
            "once per kind"
        );
        assert!(
            taint("task_2", "PUBLIC_DATA", None).is_err(),
            "closed kinds"
        );
        connection
            .execute("DELETE FROM task_taints WHERE task_id = 'task_2'", [])
            .unwrap();
        assert!(taint("task_2", "PRIVATE_DATA", Some("task_2")).is_err());

        // Instruction files: a folder's, an acceptance timed.
        connection
            .execute_batch(
                "INSERT INTO artifacts (id, kind, mime_type, size, digest, compression,
                                        sensitivity, storage_backend, storage_key,
                                        retention_class, created_at)
                 VALUES ('artifact_1', 'BLOB', 'text/plain', 2, 'blake3:22', 'none',
                         'NORMAL', 'local', 'k', 'DURABLE', '2026-01-01T00:00:00Z');
                 INSERT INTO workspaces (id, backend, host_path, mode, status, created_at)
                 VALUES ('root_1', 'HOST_DIRECTORY', '/home/user/p', 'LIVE_RW', 'READY',
                         '2026-01-01T00:00:00Z');
                 INSERT INTO workspaces (id, backend, base_manifest_artifact_id,
                                         parent_workspace_id, mode, status, created_at)
                 VALUES ('view_1', 'COPY', 'artifact_1', 'root_1', 'SNAPSHOT_RO', 'READY',
                         '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        let file =
            |workspace: &str, path: &str, accepted: i64, by: Option<&str>, at: Option<&str>| {
                connection.execute(
                    "INSERT INTO instruction_files (workspace_id, path, digest, accepted,
                     accepted_by, accepted_at, read_at)
                 VALUES (?1, ?2, 'blake3:33', ?3, ?4, ?5, '2026-01-01T00:00:01Z')",
                    rusqlite::params![workspace, path, accepted, by, at],
                )
            };
        let at = Some("2026-01-01T00:00:02Z");
        file("root_1", "AGENTS.md", 1, None, at).unwrap();
        file("root_1", "docs/AGENTS.md", 1, Some("principal_1"), at).unwrap();
        file("root_1", "src/AGENTS.md", 0, None, None).unwrap();
        assert!(
            file("root_1", "AGENTS.md", 1, None, at).is_err(),
            "once a path"
        );
        assert!(
            file("view_1", "AGENTS.md", 1, None, at).is_err(),
            "a view's"
        );
        assert!(file("root_1", "a/AGENTS.md", 1, None, None).is_err());
        assert!(file("root_1", "b/AGENTS.md", 0, None, at).is_err());
        assert!(file("root_1", "c/AGENTS.md", 0, Some("principal_1"), None).is_err());
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
    }

    #[test]
    fn migration_0039_keeps_every_taint_lets_a_prompt_name_no_read_and_holds_a_questions_taint() {
        // 0039 rebuilds `task_taints`, keeping every row column for
        // column, so a taint may name no operation, as a prompt its person
        // invoked names none; and a question records the taint it was asked
        // for, which is answered once, for its task, or no.
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(39, 0);
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_1', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, objective, success_criteria,
                                      initial_constraints, contract_version, created_at)
                   VALUES ('task_1', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z'),
                          ('task_2', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z');
                   INSERT INTO operations (id, kind, principal_id, status, recovery_strategy,
                                           requested_at)
                   VALUES ('operation_1', 'mcp', 'principal_1', 'REQUESTED',
                           'NON_IDEMPOTENT_AMBIGUOUS', '2026-01-01T00:00:00Z');
                   INSERT INTO extensions (id, class, publisher, name, version, digest, source,
                       location, status, created_at, updated_at)
                   VALUES ('ext_mcp', 'EXTERNAL_INTEGRATION', 'acme', 'notes', '1', 'blake3:11',
                           'USER', '/u/notes', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integrations (extension_id, name, protocol, config)
                   VALUES ('ext_mcp', 'notes', 'MCP', '{}');
                   INSERT INTO task_taints (task_id, kind, integration_id, operation_id,
                                            from_task_id, tainted_at)
                   VALUES ('task_1', 'PRIVATE_DATA', 'ext_mcp', 'operation_1', NULL,
                           '2026-01-01T00:00:01Z'),
                          ('task_2', 'PRIVATE_DATA', 'ext_mcp', 'operation_1', 'task_1',
                           '2026-01-01T00:00:02Z');
                   INSERT INTO agent_profiles (id, name, version, role, epistemic_role,
                       inference_requirements, capability_ceiling, status, created_at)
                   VALUES ('profile_1', 'root', 1, 'r', 'IMPLEMENTER', '{}', '{}', 'ACTIVE',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO agents (id, profile_id, principal_id, session_id, task_id,
                       root_agent_id, depth, status, created_at)
                   VALUES ('agent_1', 'profile_1', 'principal_1', 'session_1', 'task_1',
                           'agent_1', 0, 'RUNNING', '2026-01-01T00:00:00Z');"#,
            )
            .unwrap();
        let rows = |connection: &Connection| -> Vec<Vec<Option<String>>> {
            let mut statement = connection
                .prepare(
                    "SELECT task_id, kind, integration_id, operation_id, from_task_id, tainted_at
                     FROM task_taints ORDER BY task_id",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    (0..6)
                        .map(|i| row.get::<_, Option<String>>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let before = rows(&connection);
        apply(40, 39);
        assert_eq!(
            rows(&connection),
            before,
            "every taint kept column for column"
        );

        // A prompt's taint names no read; the kind stays closed, and once
        // per task and kind.
        connection
            .execute_batch(
                "INSERT INTO tasks (id, session_id, objective, success_criteria,
                                    initial_constraints, contract_version, created_at)
                 VALUES ('task_3', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z');
                 INSERT INTO task_taints (task_id, kind, integration_id, operation_id,
                                          from_task_id, tainted_at)
                 VALUES ('task_3', 'PRIVATE_DATA', 'ext_mcp', NULL, NULL,
                         '2026-01-01T00:00:03Z');",
            )
            .unwrap();
        assert!(
            connection
                .execute(
                    "INSERT INTO task_taints (task_id, kind, integration_id, tainted_at)
                     VALUES ('task_3', 'PRIVATE_DATA', 'ext_mcp', '2026-01-01T00:00:04Z')",
                    [],
                )
                .is_err(),
            "once per task and kind"
        );
        assert!(
            connection
                .execute(
                    "INSERT INTO task_taints (task_id, kind, integration_id, tainted_at)
                     VALUES ('task_3', 'PUBLIC_DATA', 'ext_mcp', '2026-01-01T00:00:04Z')",
                    [],
                )
                .is_err(),
            "closed kinds"
        );

        // A question's taint: closed, and answered once, for its task or no.
        let question = |id: &str, taint: Option<&str>| {
            connection.execute(
                "INSERT INTO approval_requests (id, principal_id, requesting_agent_id, task_id,
                     capability, resource_scope, reason, risk, status, created_at, taint)
                 VALUES (?1, 'principal_1', 'agent_1', 'task_1', 'integration.mcp.write',
                         '{\"kind\":\"NOTHING\"}', 'write', 'UNKNOWN', 'PENDING',
                         '2026-01-01T00:00:05Z', ?2)",
                rusqlite::params![id, taint],
            )
        };
        question("approval_1", Some("PRIVATE_DATA")).unwrap();
        question("approval_2", None).unwrap();
        assert!(question("approval_3", Some("PUBLIC_DATA")).is_err());
        let answer = |id: &str, resolution: &str| {
            connection.execute(
                "UPDATE approval_requests SET status = 'RESOLVED', resolution = ?2,
                     resolved_at = '2026-01-01T00:00:06Z' WHERE id = ?1",
                rusqlite::params![id, resolution],
            )
        };
        for wide in ["ALLOWED_SESSION", "ALLOWED_POLICY"] {
            assert!(answer("approval_1", wide).is_err(), "{wide}");
        }
        answer("approval_1", "ALLOWED_TASK").unwrap();
        answer("approval_2", "ALLOWED_POLICY").unwrap();
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
    }

    #[test]
    fn migration_0040_gives_each_stored_term_its_origin_by_its_source_and_keeps_every_other_shape()
    {
        // A root's terms are its person's; a child's, a fork's, a fork of a
        // fork's and a restart's are matched by their words against their
        // chain's first root's terms and its recorded constraints, an ambiguous
        // term taking the lowest standing and an unmatched one no origin, the
        // order kept. A demand gains its locality, `0` before; the collection's
        // cursor is one row; and the collection's window has its index.
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(40, 0);
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_1', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('session_2', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('session_3', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, parent_task_id, forked_from_task_id,
                                      continues_task_id, objective, success_criteria,
                                      initial_constraints, contract_version, created_at)
                   VALUES
                     -- A root: its person's terms, one of which a policy also refused.
                     ('task_root', 'session_1', NULL, NULL, NULL, 'o', '[]',
                      '["stay in src","no force pushes"]', 1, '2026-01-01T00:00:00Z'),
                     -- A child: its parent's terms, the words of a person's and a
                     -- policy's refusal, and a parent model's words.
                     ('task_child', 'session_1', 'task_root', NULL, NULL, 'o', '[]',
                      '["stay in src","no force pushes","do not touch deploy/","network to prod refused","the parent model said so"]',
                      1, '2026-01-01T00:00:01Z'),
                     -- A grandchild, its chain two deep.
                     ('task_grandchild', 'session_1', 'task_child', NULL, NULL, 'o', '[]',
                      '["do not touch deploy/","stay in src"]', 1, '2026-01-01T00:00:02Z'),
                     -- A restart of the child.
                     ('task_restart', 'session_1', 'task_root', NULL, 'task_child', 'o', '[]',
                      '["stay in src","keep the changelog","the parent model said so"]', 1,
                      '2026-01-01T00:00:03Z'),
                     -- A fork of the root, and a fork of the fork, each carrying the
                     -- refusals binding its parent at the cut.
                     ('task_fork', 'session_2', NULL, 'task_root', NULL, 'o', '[]',
                      '["stay in src","do not touch deploy/"]', 1, '2026-01-01T00:00:04Z'),
                     ('task_fork_fork', 'session_3', NULL, 'task_fork', NULL, 'o', '[]',
                      '["stay in src","leave the README","network to prod refused"]', 1,
                      '2026-01-01T00:00:05Z'),
                     -- A child with no terms at all.
                     ('task_bare', 'session_1', 'task_root', NULL, NULL, 'o', '[]', '[]', 1,
                      '2026-01-01T00:00:06Z');
                   INSERT INTO task_constraints (id, task_id, kind, content, source_event_id,
                                                 authority, status, created_at)
                   VALUES ('constraint_1', 'task_root', 'PROHIBITION', 'do not touch deploy/',
                           'event_1', 'USER_EXPLICIT', 'ACTIVE', '2026-01-01T00:00:00Z'),
                          ('constraint_2', 'task_root', 'PROHIBITION', 'network to prod refused',
                           'event_2', 'TOOL_DIRECT_OBSERVATION', 'ACTIVE',
                           '2026-01-01T00:00:00Z'),
                          ('constraint_3', 'task_root', 'PROHIBITION', 'no force pushes',
                           'event_3', 'TOOL_DIRECT_OBSERVATION', 'ACTIVE',
                           '2026-01-01T00:00:00Z'),
                          ('constraint_4', 'task_fork', 'PROHIBITION', 'leave the README',
                           'event_4', 'USER_EXPLICIT', 'ACTIVE', '2026-01-01T00:00:04Z'),
                          -- The lost child's own refusal, which only its restart
                          -- descends from.
                          ('constraint_5', 'task_child', 'PROHIBITION', 'keep the changelog',
                           'event_5', 'USER_EXPLICIT', 'ACTIVE', '2026-01-01T00:00:02Z');
                   INSERT INTO context_demands (id, session_id, turn_id, agent_id, task_id,
                       estimated_mandatory_tokens, estimated_desired_tokens,
                       expected_output_tokens, minimum_output_capacity,
                       structured_output_required, stable_prefix_fingerprint,
                       cache_affinity_hint, mandatory_semantic_roles, modality_requirements,
                       tool_requirements, created_at)
                   VALUES ('demand_1', 'session_1', NULL, NULL, NULL, 1, 2, 3, NULL, 0, NULL,
                           NULL, '[]', '["TEXT"]', '[]', '2026-01-01T00:00:00Z');"#,
            )
            .unwrap();
        let other_columns = |connection: &Connection| -> Vec<Vec<Option<String>>> {
            let mut statement = connection
                .prepare(
                    "SELECT id, session_id, parent_task_id, forked_from_task_id,
                            continues_task_id, objective, success_criteria, contract_version,
                            created_at
                     FROM tasks ORDER BY id",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    (0..9)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .map(|value| {
                            value.map(|value| match value {
                                rusqlite::types::Value::Null => None,
                                rusqlite::types::Value::Integer(i) => Some(i.to_string()),
                                rusqlite::types::Value::Text(t) => Some(t),
                                other => Some(format!("{other:?}")),
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let before = other_columns(&connection);
        apply(41, 40);
        assert_eq!(
            other_columns(&connection),
            before,
            "every other column of every task kept"
        );

        let terms = |task: &str| -> String {
            connection
                .query_row(
                    "SELECT initial_constraints FROM tasks WHERE id = ?1",
                    [task],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            terms("task_root"),
            r#"[{"text":"stay in src","origin":"PERSON"},{"text":"no force pushes","origin":"PERSON"}]"#,
            "a root's terms are its person's, whatever else shares their words"
        );
        assert_eq!(
            terms("task_child"),
            concat!(
                r#"[{"text":"stay in src","origin":"PERSON"},"#,
                r#"{"text":"no force pushes","origin":"POLICY_REFUSAL"},"#,
                r#"{"text":"do not touch deploy/","origin":"PERSON_REFUSAL"},"#,
                r#"{"text":"network to prod refused","origin":"POLICY_REFUSAL"},"#,
                r#"{"text":"the parent model said so"}]"#,
            ),
            "a child's terms by their source, an ambiguous one the lowest standing, \
             in their order"
        );
        assert_eq!(
            terms("task_grandchild"),
            r#"[{"text":"do not touch deploy/","origin":"PERSON_REFUSAL"},{"text":"stay in src","origin":"PERSON"}]"#
        );
        assert_eq!(
            terms("task_restart"),
            concat!(
                r#"[{"text":"stay in src","origin":"PERSON"},"#,
                r#"{"text":"keep the changelog","origin":"PERSON_REFUSAL"},"#,
                r#"{"text":"the parent model said so"}]"#,
            ),
            "a restart reads through the task it continues"
        );
        assert_eq!(
            terms("task_fork"),
            r#"[{"text":"stay in src","origin":"PERSON"},{"text":"do not touch deploy/","origin":"PERSON_REFUSAL"}]"#
        );
        assert_eq!(
            terms("task_fork_fork"),
            concat!(
                r#"[{"text":"stay in src","origin":"PERSON"},"#,
                r#"{"text":"leave the README","origin":"PERSON_REFUSAL"},"#,
                r#"{"text":"network to prod refused","origin":"POLICY_REFUSAL"}]"#,
            ),
            "a fork of a fork reads through both cuts"
        );
        assert_eq!(terms("task_bare"), "[]");
        // Each reads back as the domain's terms.
        let read: Vec<oath_core::task::ContractConstraint> =
            serde_json::from_str(&terms("task_child")).unwrap();
        assert_eq!(read.len(), 5);
        assert!(read[0].is_persons() && !read[1].is_persons() && read[2].is_persons());
        assert_eq!(read[4].origin, None);

        // A demand's locality: `0` before, and a flag.
        let local: i64 = connection
            .query_row(
                "SELECT local_deployment_required FROM context_demands WHERE id = 'demand_1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(local, 0);
        assert!(
            connection
                .execute(
                    "UPDATE context_demands SET local_deployment_required = 2",
                    []
                )
                .is_err()
        );

        // The collection's cursor: one row at most.
        let cursor = |id: i64, artifact: &str| {
            connection.execute(
                "INSERT INTO artifact_collection (id, examined_through_at, examined_through_id,
                     collected_at)
                 VALUES (?1, '2026-01-01T00:00:00Z', ?2, '2026-01-02T00:00:00Z')",
                rusqlite::params![id, artifact],
            )
        };
        assert!(cursor(2, "artifact_1").is_err(), "one row");
        assert!(cursor(1, "").is_err(), "a position names an artifact");
        cursor(1, "artifact_1").unwrap();
        assert!(cursor(1, "artifact_2").is_err());

        // The window's index.
        let indexed: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'artifacts_created_idx'
                   AND tbl_name = 'artifacts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexed, 1);
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
    }

    #[test]
    fn migration_0041_adds_a_tools_digests_and_a_files_content_null_and_keeps_every_row() {
        // An MCP tool gains its definition's digest and the digest accepted,
        // and an instruction file its content as read and as accepted, each
        // `NULL` on every row found, which a first listing after the upgrade
        // reads as a first listing; every other column of every row is kept; a
        // digest is never empty, and a file's content names an artifact that
        // exists.
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(41, 0);
        connection
            .execute_batch(
                r#"INSERT INTO extensions (id, class, publisher, name, version, digest, source,
                       location, status, created_at, updated_at)
                   VALUES ('ext_mcp', 'EXTERNAL_INTEGRATION', 'acme', 'github', '1', 'blake3:11',
                           'USER', '/u/github', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integrations (extension_id, name, protocol, config)
                   VALUES ('ext_mcp', 'github', 'MCP', '{}');
                   INSERT INTO integration_tools (extension_id, remote_name, local_name,
                       description, input_schema, classification, catalog_version, available)
                   VALUES ('ext_mcp', 'create_issue', 'mcp.github.create_issue', 'Create one.',
                           '{"type":"object"}', 'WRITE', 1, 1);
                   INSERT INTO artifacts (id, kind, mime_type, size, digest, compression,
                                          sensitivity, storage_backend, storage_key,
                                          retention_class, created_at)
                   VALUES ('artifact_1', 'BLOB', 'text/plain', 2, 'blake3:22', 'none',
                           'NORMAL', 'local', 'k', 'DURABLE', '2026-01-01T00:00:00Z');
                   INSERT INTO workspaces (id, backend, host_path, mode, status, created_at)
                   VALUES ('root_1', 'HOST_DIRECTORY', '/home/user/p', 'LIVE_RW', 'READY',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO instruction_files (workspace_id, path, digest, accepted,
                       accepted_by, accepted_at, read_at)
                   VALUES ('root_1', 'AGENTS.md', 'blake3:33', 1, NULL, '2026-01-01T00:00:02Z',
                           '2026-01-01T00:00:01Z');"#,
            )
            .unwrap();
        let rows = |connection: &Connection, table: &str, columns: &str| -> Vec<Vec<String>> {
            let mut statement = connection
                .prepare(&format!("SELECT {columns} FROM {table}"))
                .unwrap();
            let count = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..count)
                        .map(|i| {
                            row.get::<_, rusqlite::types::Value>(i)
                                .map(|value| format!("{value:?}"))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let tools_before = rows(&connection, "integration_tools", "*");
        let files_before = rows(&connection, "instruction_files", "*");
        apply(42, 41);

        let tool_columns = "extension_id, remote_name, local_name, description, input_schema, \
                            annotations, classification, catalog_version, available";
        let file_columns =
            "workspace_id, path, digest, accepted, accepted_by, accepted_at, read_at";
        assert_eq!(
            rows(&connection, "integration_tools", tool_columns),
            tools_before,
            "every other column of every tool kept"
        );
        assert_eq!(
            rows(&connection, "instruction_files", file_columns),
            files_before,
            "every other column of every file kept"
        );
        let nulls: (Option<String>, Option<String>) = connection
            .query_row(
                "SELECT definition_digest, accepted_digest FROM integration_tools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(nulls, (None, None), "a tool found is read as never listed");
        let nulls: (Option<String>, Option<String>) = connection
            .query_row(
                "SELECT read_artifact_id, accepted_artifact_id FROM instruction_files",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(nulls, (None, None), "nothing of a file was kept before");

        // A digest is never empty.
        for column in ["definition_digest", "accepted_digest"] {
            assert!(
                connection
                    .execute(&format!("UPDATE integration_tools SET {column} = ''"), [])
                    .is_err(),
                "{column}"
            );
            connection
                .execute(
                    &format!("UPDATE integration_tools SET {column} = 'blake3:44'"),
                    [],
                )
                .unwrap();
        }
        // A file's content names an artifact that exists, and is declared a
        // reference to `artifacts`, which the reference walk reads.
        for column in ["read_artifact_id", "accepted_artifact_id"] {
            assert!(
                connection
                    .execute(
                        &format!("UPDATE instruction_files SET {column} = 'artifact_none'"),
                        [],
                    )
                    .is_err(),
                "{column}"
            );
            connection
                .execute(
                    &format!("UPDATE instruction_files SET {column} = 'artifact_1'"),
                    [],
                )
                .unwrap();
            let keyed: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM pragma_foreign_key_list('instruction_files')
                     WHERE \"table\" = 'artifacts' AND \"from\" = ?1",
                    [column],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(keyed, 1, "{column}");
        }
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
    }

    #[test]
    fn migration_0042_keeps_every_tool_and_gives_it_no_accepted_definition() {
        // The definition a person accepted a tool at is kept beside the one
        // listed, `NULL` on every row found, which the first listing after the
        // upgrade writes with its accepted digest; every other column of every
        // tool is kept, and an accepted schema is JSON.
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(42, 0);
        connection
            .execute_batch(
                r#"INSERT INTO extensions (id, class, publisher, name, version, digest, source,
                       location, status, created_at, updated_at)
                   VALUES ('ext_mcp', 'EXTERNAL_INTEGRATION', 'acme', 'github', '1', 'blake3:11',
                           'USER', '/u/github', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integrations (extension_id, name, protocol, config)
                   VALUES ('ext_mcp', 'github', 'MCP', '{}');
                   INSERT INTO integration_tools (extension_id, remote_name, local_name,
                       description, input_schema, classification, catalog_version, available,
                       definition_digest, accepted_digest)
                   VALUES ('ext_mcp', 'create_issue', 'mcp.github.create_issue', 'Create one.',
                           '{"type":"object"}', 'WRITE', 1, 1, 'blake3:44', 'blake3:44');"#,
            )
            .unwrap();
        let rows = |columns: &str| -> Vec<Vec<String>> {
            let mut statement = connection
                .prepare(&format!("SELECT {columns} FROM integration_tools"))
                .unwrap();
            let count = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..count)
                        .map(|i| {
                            row.get::<_, rusqlite::types::Value>(i)
                                .map(|value| format!("{value:?}"))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let before = rows("*");
        apply(43, 42);
        assert_eq!(
            rows(
                "extension_id, remote_name, local_name, description, input_schema, annotations, \
                 classification, catalog_version, available, definition_digest, accepted_digest"
            ),
            before,
            "every other column of every tool kept"
        );
        let nulls: (Option<String>, Option<String>) = connection
            .query_row(
                "SELECT accepted_description, accepted_input_schema FROM integration_tools",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(nulls, (None, None), "nothing accepted was kept before");
        assert!(
            connection
                .execute(
                    "UPDATE integration_tools SET accepted_input_schema = 'not json'",
                    [],
                )
                .is_err()
        );
        connection
            .execute(
                "UPDATE integration_tools SET accepted_description = 'Create one.', \
                 accepted_input_schema = '{\"type\":\"object\"}'",
                [],
            )
            .unwrap();
    }

    /// Every table of `connection` but SQLite's own, with its columns in
    /// order and every row, each value as SQLite holds it.
    fn every_row(connection: &Connection) -> Vec<(String, Vec<String>, Vec<Vec<String>>)> {
        let mut tables: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                 ORDER BY name",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        // The full-text index's shadow tables are its own, rebuilt from
        // `memories`, and are planted through nothing.
        tables.retain(|t| t != "schema_migrations" && !t.starts_with("memory_fts"));
        tables
            .into_iter()
            .map(|table| {
                let mut statement = connection
                    .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
                    .or_else(|_| connection.prepare(&format!("SELECT * FROM \"{table}\"")))
                    .unwrap();
                let columns: Vec<String> = statement.column_names().map(str::to_owned).collect();
                let count = columns.len();
                let rows = statement
                    .query_map([], |row| {
                        (0..count)
                            .map(|i| {
                                row.get::<_, rusqlite::types::Value>(i)
                                    .map(|value| format!("{value:?}"))
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                (table, columns, rows)
            })
            .collect()
    }

    /// A row in every table, every column holding a value of its type, with
    /// foreign keys and checks off: a store with something everywhere, which a
    /// migration must keep column for column.
    fn plant_everywhere(connection: &Connection) {
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .unwrap();
        connection
            .pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        let tables: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                   AND name NOT LIKE 'memory_fts%' AND name <> 'schema_migrations'",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in tables {
            let columns: Vec<(String, String)> = connection
                .prepare(&format!(
                    "SELECT name, type FROM pragma_table_info('{table}')"
                ))
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let names: Vec<String> = columns.iter().map(|(n, _)| format!("\"{n}\"")).collect();
            let values: Vec<rusqlite::types::Value> = columns
                .iter()
                .map(|(name, kind)| match kind.as_str() {
                    "INTEGER" => rusqlite::types::Value::Integer(1),
                    "REAL" => rusqlite::types::Value::Real(1.5),
                    "BLOB" => rusqlite::types::Value::Blob(vec![0, 1]),
                    _ => rusqlite::types::Value::Text(format!("{table}.{name}")),
                })
                .collect();
            let marks: Vec<String> = (1..=values.len()).map(|i| format!("?{i}")).collect();
            connection
                .execute(
                    &format!(
                        "INSERT INTO \"{table}\" ({}) VALUES ({})",
                        names.join(", "),
                        marks.join(", ")
                    ),
                    rusqlite::params_from_iter(values),
                )
                .unwrap_or_else(|e| panic!("{table}: {e}"));
        }
        connection
            .pragma_update(None, "ignore_check_constraints", "OFF")
            .unwrap();
    }

    // Migration 0047 adds an invocation's two counts of the reasoning it
    // carried, NULL on every row before, none of which recorded it, and keeps
    // every other table's every column and row; no table is rebuilt and no row
    // rewritten.
    #[test]
    fn migration_0047_adds_an_invocations_carried_counts_null_on_every_row_before() {
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(47, 0);
        plant_everywhere(&connection);
        // SQLite holds every row to its table's checks when a column with a
        // check is added, as a real row always meets them; the planted one,
        // written with checks off, is made to meet the table's one.
        connection
            .execute("UPDATE inference_invocations SET error_class = NULL", [])
            .unwrap();
        let before = every_row(&connection);
        let migration = MIGRATIONS.iter().find(|m| m.version == 47).unwrap();
        assert!(!migration.rebuilds_tables, "no table is rebuilt");
        apply(48, 47);
        let after = every_row(&connection);
        assert_eq!(after.len(), before.len(), "no table is added");
        for ((table, columns, rows), (_, columns_before, rows_before)) in after.iter().zip(&before)
        {
            assert!(!rows.is_empty(), "{table} was planted");
            if table != "inference_invocations" {
                assert_eq!(columns, columns_before, "{table} kept every column");
                assert_eq!(rows, rows_before, "{table} kept every row");
                continue;
            }
            assert_eq!(&columns[..columns_before.len()], &columns_before[..]);
            assert_eq!(
                &columns[columns_before.len()..],
                ["reasoning_items_carried", "reasoning_items_withheld"]
            );
            for (row, row_before) in rows.iter().zip(rows_before) {
                assert_eq!(&row[..row_before.len()], &row_before[..], "kept as it was");
                assert_eq!(
                    &row[row_before.len()..],
                    ["Null", "Null"],
                    "recorded nothing"
                );
            }
        }
    }

    // Migration 0048 rebuilds `budgets`, keeping every row, its new no-progress
    // bound NULL on each, and adds a turn's intent and budget, NULL on every
    // turn before; every other table keeps every column and row. Afterwards a
    // turn's own budget may be recorded, and a turn names it only with its
    // intent.
    #[test]
    fn migration_0048_keeps_every_budget_and_turn_and_admits_a_turns_allocation() {
        let connection = store_before(Schema::Operational, 48);
        // A session's root budget and a child's carved from it, of every
        // dimension, and a turn: each reference whole, since a rebuild checks
        // every reference before it commits. The parents' own columns are not
        // this test's, so their checks are set aside.
        connection
            .pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_a', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO budgets (id, owner_kind, owner_id, parent_budget_id,
                                        max_cost_micros, max_input_tokens, max_output_tokens,
                                        max_calls, max_tool_calls, max_wall_time_ms,
                                        max_children, max_concurrency, max_external_calls,
                                        created_at)
                   VALUES ('budget_root', 'AGENT', 'agent_root', NULL, NULL, NULL, NULL,
                           NULL, NULL, NULL, 6, 3, NULL, '2026-01-01T00:00:00Z'),
                          ('budget_child', 'AGENT', 'agent_child', 'budget_root', 1, 2, 3, 4,
                           5, 6, 0, 0, 7, '2026-01-01T00:00:01Z'),
                          ('budget_remote', 'TASK', 'task_remote', NULL, NULL, NULL, NULL,
                           NULL, NULL, 600000, NULL, NULL, NULL, '2026-01-01T00:00:02Z');
                   INSERT INTO turns (id, session_id, task_id, root_agent_id, status,
                                      trigger_event_id, started_at, completed_at, agent_id)
                   VALUES ('turn_1', 'session_a', NULL, 'agent_root', 'COMPLETED', 'event_1',
                           '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z', 'agent_root');"#,
            )
            .unwrap();
        connection
            .pragma_update(None, "ignore_check_constraints", "OFF")
            .unwrap();
        let before = every_row(&connection);
        let migration = MIGRATIONS.iter().find(|m| m.version == 48).unwrap();
        assert!(
            migration.rebuilds_tables,
            "0048 rebuilds a referenced table"
        );
        migrate_between(&connection, Schema::Operational, 48, 49);
        let after = every_row(&connection);
        assert_eq!(after.len(), before.len(), "no table is added");
        for ((table, columns, rows), (_, columns_before, rows_before)) in after.iter().zip(&before)
        {
            assert_eq!(rows.len(), rows_before.len(), "{table} kept every row");
            let added: &[&str] = match table.as_str() {
                "budgets" => &["max_no_progress_iterations"],
                "turns" => &["intent", "budget_id"],
                _ => &[],
            };
            assert_eq!(
                &columns[..columns_before.len()],
                &columns_before[..],
                "{table} kept every column"
            );
            assert_eq!(
                &columns[columns_before.len()..],
                added,
                "{table}'s new columns"
            );
            for (row, row_before) in rows.iter().zip(rows_before) {
                assert_eq!(
                    &row[..row_before.len()],
                    &row_before[..],
                    "{table}: kept as it was"
                );
                assert!(
                    row[row_before.len()..].iter().all(|v| v == "Null"),
                    "{table}: recorded nothing"
                );
            }
        }
        // A turn's own budget, with its bound, is admitted now; a bound on
        // any other budget, a turn naming a budget without its intent, and an
        // intent outside the list are not.
        connection
            .execute(
                "INSERT INTO budgets (id, owner_kind, owner_id, max_calls, created_at,
                                      max_no_progress_iterations)
                 VALUES ('budget_turn', 'TURN', 'turn_a', 16, '2026-11-28T00:00:00Z', 8)",
                [],
            )
            .unwrap();
        assert!(
            connection
                .execute(
                    "INSERT INTO budgets (id, owner_kind, owner_id, created_at,
                                          max_no_progress_iterations)
                     VALUES ('budget_agent', 'AGENT', 'agent_a', '2026-11-28T00:00:00Z', 8)",
                    [],
                )
                .is_err(),
            "only a turn's budget holds a no-progress bound"
        );
        assert!(
            connection
                .execute("UPDATE turns SET budget_id = 'budget_turn'", [])
                .is_err(),
            "a turn names its budget only with its intent"
        );
        assert!(
            connection
                .execute(
                    "UPDATE turns SET intent = 'WATCHED', budget_id = 'budget_turn'",
                    []
                )
                .is_err(),
            "an intent outside the closed list"
        );
        connection
            .execute(
                "UPDATE turns SET intent = 'UNATTENDED', budget_id = 'budget_turn'",
                [],
            )
            .unwrap();
    }

    // Migration 0049 adds the evidence table, empty, and keeps every other
    // table's every column and row; no table is rebuilt, so every verdict
    // before it is kept with no evidence, never upgraded. A row names a check
    // once.
    #[test]
    fn migration_0049_adds_the_evidence_table_and_keeps_every_verdict() {
        let connection = store_before(Schema::Operational, 49);
        plant_everywhere(&connection);
        let before = every_row(&connection);
        let migration = MIGRATIONS.iter().find(|m| m.version == 49).unwrap();
        assert!(!migration.rebuilds_tables, "no table is rebuilt");
        migrate_between(&connection, Schema::Operational, 49, 50);
        let after = every_row(&connection);
        assert_eq!(after.len(), before.len() + 1, "one table is added");
        let mut kept = before.iter();
        for (table, columns, rows) in &after {
            if table == "changeset_verification_evidence" {
                assert!(rows.is_empty(), "no verdict before it has evidence");
                continue;
            }
            let (before_table, columns_before, rows_before) = kept.next().unwrap();
            assert_eq!(table, before_table);
            assert_eq!(columns, columns_before, "{table} kept every column");
            assert_eq!(rows, rows_before, "{table} kept every row as it was");
        }
        assert!(
            before
                .iter()
                .any(|(table, _, rows)| table == "changeset_verifications" && !rows.is_empty()),
            "a verdict was planted"
        );
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .unwrap();
        let row = "INSERT INTO changeset_verification_evidence
                       (verification_id, check_index, operation_id, process_id, exit_code)
                   VALUES ('verification_1', 0, 'operation_1', 'process_1', 0)";
        connection.execute(row, []).unwrap();
        assert!(
            connection.execute(row, []).is_err(),
            "a verdict's check has one record"
        );
        assert!(
            connection
                .execute(
                    "INSERT INTO changeset_verification_evidence
                         (verification_id, check_index, operation_id, process_id, exit_code)
                     VALUES ('verification_1', -1, 'operation_1', 'process_1', 0)",
                    [],
                )
                .is_err(),
            "a check's position counts from 0"
        );
    }

    // Migration 0050 adds what an invocation was admitted and what it was
    // billed, NULL on every row before it, and keeps every other column and
    // row; no table is rebuilt. Its checks hold the admission's counts
    // together, a cost only with them, and an `AT_MOST` billing only with an
    // admission to say what it was billed at most.
    #[test]
    fn migration_0050_adds_an_invocations_admission_and_billing_null_on_every_row_before() {
        let connection = store_before(Schema::Operational, 50);
        plant_everywhere(&connection);
        // SQLite holds every row to its table's checks when a column with a
        // check is added, as a real row always meets them; the planted one,
        // written with checks off, is made to meet the table's.
        connection
            .execute("UPDATE inference_invocations SET error_class = NULL", [])
            .unwrap();
        let before = every_row(&connection);
        let migration = MIGRATIONS.iter().find(|m| m.version == 50).unwrap();
        assert!(!migration.rebuilds_tables, "no table is rebuilt");
        migrate_between(&connection, Schema::Operational, 50, 51);
        let after = every_row(&connection);
        assert_eq!(after.len(), before.len(), "no table is added");
        for ((table, columns, rows), (_, columns_before, rows_before)) in after.iter().zip(&before)
        {
            assert!(!rows.is_empty(), "{table} was planted");
            if table != "inference_invocations" {
                assert_eq!(columns, columns_before, "{table} kept every column");
                assert_eq!(rows, rows_before, "{table} kept every row");
                continue;
            }
            assert_eq!(&columns[..columns_before.len()], &columns_before[..]);
            assert_eq!(
                &columns[columns_before.len()..],
                [
                    "admitted_input_tokens",
                    "admitted_output_tokens",
                    "admitted_cost_micros",
                    "billing"
                ]
            );
            for (row, row_before) in rows.iter().zip(rows_before) {
                assert_eq!(&row[..row_before.len()], &row_before[..], "kept as it was");
                assert_eq!(
                    &row[row_before.len()..],
                    ["Null", "Null", "Null", "Null"],
                    "recorded nothing"
                );
            }
        }
        let set = |columns: &str, values: &str| {
            connection.execute(
                &format!("UPDATE inference_invocations SET ({columns}) = ({values})"),
                [],
            )
        };
        let all = "admitted_input_tokens, admitted_output_tokens, admitted_cost_micros, billing";
        assert!(set(all, "1000, 500, 9000, 'AT_MOST'").is_ok());
        assert!(set(all, "1000, 500, NULL, 'AT_MOST'").is_ok(), "unpriced");
        assert!(set(all, "NULL, NULL, NULL, 'REPORTED'").is_ok());
        assert!(set(all, "NULL, NULL, NULL, 'NOT_SENT'").is_ok());
        assert!(
            set(all, "NULL, NULL, NULL, 'AT_MOST'").is_err(),
            "at most what was never recorded"
        );
        assert!(set(all, "1000, NULL, NULL, NULL").is_err(), "a count alone");
        assert!(set(all, "NULL, NULL, 9000, NULL").is_err(), "a cost alone");
        assert!(set(all, "-1, 500, NULL, NULL").is_err(), "a negative count");
        assert!(
            set(all, "1000, 500, NULL, 'LOST'").is_err(),
            "no such billing"
        );
    }

    // 0057 rebuilds `credential_bindings` again, keeping every row, and admits a cloud
    // identity's three further sources, each a deployment's and a cloud identity's alone.
    #[test]
    fn migration_0057_keeps_every_binding_and_admits_the_further_ways_in() {
        let connection = store_before(Schema::Operational, 57);
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        let binding = |name: &str, kind: &str, target: &str, source: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES (?1, ?1, ?2, ?3, 'principal_1', ?4, 'ACTIVE')",
                rusqlite::params![name, kind, target, format!("[{source}]")],
            )
        };
        const ACCESS: &str = r#"{"kind":"ACCESS_COMMAND","command":["ant"]}"#;
        const NEW: [&str; 3] = [
            r#"{"kind":"OPENAI_FEDERATION","identity_provider":"i","service_account":"s","identity":{"kind":"FILE","path":"/t"}}"#,
            r#"{"kind":"GOOGLE_CREDENTIALS","from":{"kind":"MACHINE"}}"#,
            r#"{"kind":"AWS_COMMAND","command":["aws"]}"#,
        ];
        binding("printed", "CLOUD_IDENTITY", "deployment:a", ACCESS).unwrap();
        for source in NEW {
            assert!(binding("early", "CLOUD_IDENTITY", "deployment:a", source).is_err());
        }
        let before = every_row(&connection);
        migrate_between(&connection, Schema::Operational, 57, 58);
        assert_eq!(
            every_row(&connection),
            before,
            "every table, column and row kept"
        );
        for (n, source) in NEW.iter().enumerate() {
            binding(
                &format!("new-{n}"),
                "CLOUD_IDENTITY",
                "deployment:a",
                source,
            )
            .unwrap();
            for (kind, target) in [
                ("CLOUD_IDENTITY", "github"),
                ("CLOUD_IDENTITY", "process:x"),
                ("API_KEY", "deployment:a"),
            ] {
                assert!(
                    binding("wrong", kind, target, source).is_err(),
                    "{kind} {target}"
                );
            }
        }
    }

    // 0051 rebuilds `credential_bindings`, keeping its every column and row, a
    // binding of each kind among them; afterwards a cloud identity may be a
    // deployment's, read from one federation or one access command, and nothing
    // else new is admitted: neither source for another kind of binding, nor
    // another source for a cloud identity.
    #[test]
    fn migration_0051_keeps_every_binding_and_admits_a_cloud_identitys_sources() {
        let connection = store_before(Schema::Operational, 51);
        connection
            .execute_batch(
                "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                 VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        let binding = |name: &str, kind: &str, target: &str, sources: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES (?1, ?1, ?2, ?3, 'principal_1', ?4, 'ACTIVE')",
                rusqlite::params![name, kind, target, sources],
            )
        };
        const KEYRING: &str = r#"{"kind":"KEYRING","service":"oath","account":"anthropic"}"#;
        const FILE: &str = r#"{"kind":"PROTECTED_FILE"}"#;
        const VARIABLE: &str = r#"{"kind":"ENVIRONMENT","variable":"ANTHROPIC_API_KEY"}"#;
        const ACCOUNT: &str = r#"{"kind":"ACCOUNT","account":"me"}"#;
        const SESSION: &str = r#"{"kind":"OAUTH_SESSION","integration":"github"}"#;
        const FEDERATION: &str = r#"{"kind":"ANTHROPIC_FEDERATION","organization":"o","rule":"fdrl_1","identity":{"kind":"FILE","path":"/t"}}"#;
        const ACCESS: &str = r#"{"kind":"ACCESS_COMMAND","command":["ant"]}"#;
        let list = |sources: &[&str]| format!("[{}]", sources.join(","));
        let sonnet = "deployment:sonnet";
        for (name, kind, target, sources) in [
            (
                "key",
                "API_KEY",
                "deployment:a",
                list(&[KEYRING, FILE, VARIABLE]),
            ),
            ("variable", "API_KEY", "github", list(&[VARIABLE])),
            (
                "plan",
                "SUBSCRIPTION",
                "deployment:openai",
                list(&[ACCOUNT]),
            ),
            ("signed-in", "OAUTH", "github", list(&[SESSION])),
        ] {
            binding(name, kind, target, &sources).unwrap();
        }
        connection
            .execute(
                r#"INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status, destinations,
                       injection)
                   VALUES ('stand-in', 'stand-in', 'API_KEY', 'process:stand-in', 'principal_1',
                           '[{"kind":"ENVIRONMENT","variable":"TOKEN"}]', 'REVOKED',
                           '[{"kind":"HOST","host":"api.example.com","port":443}]',
                           '{"kind":"BEARER"}')"#,
                [],
            )
            .unwrap();
        let before = every_row(&connection);
        migrate_between(&connection, Schema::Operational, 51, 52);
        assert!(
            MIGRATIONS
                .iter()
                .any(|m| m.version == 51 && m.rebuilds_tables),
            "0051 rebuilds a referenced table"
        );
        assert_eq!(
            every_row(&connection),
            before,
            "every table, column and row kept"
        );
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
        for (name, source) in [("federated", FEDERATION), ("printed", ACCESS)] {
            binding(name, "CLOUD_IDENTITY", sonnet, &list(&[source])).unwrap();
        }
        for (kind, target, sources) in [
            ("CLOUD_IDENTITY", "github", list(&[FEDERATION])),
            ("CLOUD_IDENTITY", "process:x", list(&[ACCESS])),
            ("CLOUD_IDENTITY", sonnet, "[]".to_owned()),
            ("CLOUD_IDENTITY", sonnet, list(&[KEYRING])),
            ("CLOUD_IDENTITY", sonnet, list(&[KEYRING, FILE])),
            (
                "CLOUD_IDENTITY",
                sonnet,
                r#"[{"command":["x"]}]"#.to_owned(),
            ),
            ("CLOUD_IDENTITY", sonnet, list(&[FEDERATION, VARIABLE])),
            ("CLOUD_IDENTITY", sonnet, list(&[FEDERATION, ACCESS])),
            ("API_KEY", sonnet, list(&[ACCESS])),
            ("API_KEY", sonnet, list(&[KEYRING, FEDERATION])),
            ("API_KEY", sonnet, list(&[KEYRING, FILE, ACCESS])),
            ("NONE", sonnet, list(&[FEDERATION])),
            ("SUBSCRIPTION", "deployment:openai", list(&[ACCESS])),
            ("OAUTH", "github", list(&[FEDERATION])),
        ] {
            assert!(
                binding("refused", kind, target, &sources).is_err(),
                "{kind} {target} {sources}"
            );
        }
    }

    // 0052 rebuilds `integrations` and `agent_results`, keeping their every
    // column and row, an MCP server with its tools, a project's server's
    // program, a remote agent with its card and a result of each kind among
    // them, and the rows that name them; afterwards a program agent is
    // admitted with nothing of a server's or a remote agent's, and the
    // triggers it dropped stand again.
    #[test]
    fn migration_0052_keeps_every_integration_and_result_and_admits_a_program() {
        let connection = store_before(Schema::Operational, 52);
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO artifacts (id, kind, mime_type, size, digest, compression,
                                          sensitivity, storage_backend, storage_key,
                                          retention_class, created_at)
                   VALUES ('artifact_1', 'BLOB', 'application/json', 2, 'blake3:aa', 'none',
                           'NORMAL', 'local', 'k', 'DURABLE', '2026-01-01T00:00:00Z');
                   INSERT INTO extensions (id, class, publisher, name, version, digest, source,
                       location, status, created_at, updated_at)
                   VALUES ('ext_mcp', 'EXTERNAL_INTEGRATION', 'acme', 'github', '1', 'blake3:11',
                           'USER', '/u/github', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('ext_a2a', 'EXTERNAL_INTEGRATION', 'acme', 'helper', '1', 'blake3:22',
                           'USER', '/u/helper', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('ext_program', 'EXTERNAL_INTEGRATION', 'acme', 'worker', '1',
                           'blake3:33', 'USER', '/u/worker', 'AVAILABLE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integrations (extension_id, name, protocol, config, catalog_version,
                       protocol_version, server_description, program)
                   VALUES ('ext_mcp', 'github', 'MCP', '{}', 3, '2025-06-18', 'issues',
                           '[{"path":"a.py","digest":"blake3:44"}]');
                   INSERT INTO integrations (extension_id, name, protocol, config, catalog_version,
                       protocol_version, card_artifact_id, card_digest, card_name,
                       card_agent_version, card_description, card_endpoint, card_tenant,
                       card_streaming, card_fetched_at)
                   VALUES ('ext_a2a', 'helper', 'A2A', '{}', 1, '1.0', 'artifact_1', 'blake3:aa',
                           'Helper', '2', 'helps', 'https://a.example/', 't', 1,
                           '2026-01-01T00:00:00Z');
                   INSERT INTO integration_resources (extension_id, uri, template, name,
                       catalog_version)
                   VALUES ('ext_mcp', 'file:///a', 0, 'a', 3);
                   INSERT INTO integration_prompts (extension_id, name, catalog_version)
                   VALUES ('ext_mcp', 'triage', 3);
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_1', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, objective, success_criteria,
                                      initial_constraints, contract_version, created_at)
                   VALUES ('task_1', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z'),
                          ('task_2', 'session_1', 'o', '[]', '[]', 1, '2026-01-01T00:00:00Z');
                   INSERT INTO operations (id, kind, principal_id, status, recovery_strategy,
                                           requested_at)
                   VALUES ('operation_1', 'a2a', 'principal_1', 'REQUESTED',
                           'NON_IDEMPOTENT_AMBIGUOUS', '2026-01-01T00:00:00Z');"#,
            )
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO agent_profiles (id, name, version, role, epistemic_role,
                     inference_requirements, capability_ceiling, status, created_at)
                 VALUES ('profile_1', 'root', 1, 'r', 'IMPLEMENTER', '{}', '{}', 'ACTIVE',
                         '2026-01-01T00:00:00Z');
                 INSERT INTO agents (id, profile_id, principal_id, session_id, task_id,
                     root_agent_id, depth, status, created_at)
                 VALUES ('agent_1', 'profile_1', 'principal_1', 'session_1', 'task_1',
                         'agent_1', 0, 'RUNNING', '2026-01-01T00:00:00Z');
                 INSERT INTO remote_tasks (id, integration_id, task_id, operation_id,
                     requested_by_agent_id, session_id, created_at, updated_at)
                 VALUES ('remote_1', 'ext_a2a', 'task_2', 'operation_1', 'agent_1', 'session_1',
                         '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                 INSERT INTO agent_results (id, agent_id, remote_task_id, task_id, status,
                     authority, summary, changesets, usage, artifact_id, created_at)
                 VALUES ('result_1', 'agent_1', NULL, 'task_1', 'COMPLETED', 'SUBAGENT_INFERENCE',
                         'done', '[\"changeset_1\"]', '{}', 'artifact_1', '2026-01-01T00:00:00Z'),
                        ('result_2', NULL, 'remote_1', 'task_2', 'FAILED',
                         'EXTERNAL_AGENT_ASSERTION', 'no', '[]', '{}', 'artifact_1',
                         '2026-01-01T00:00:00Z');
                 INSERT INTO agent_result_findings (id, result_id, ordinal, claim, epistemic_type,
                     evidence_refs, unresolved_evidence)
                 VALUES ('finding_1', 'result_1', 0, 'c', 'OBSERVATION', '[]', 0);",
            )
            .unwrap();
        let before = every_row(&connection);
        migrate_between(&connection, Schema::Operational, 52, 53);
        let after = every_row(&connection);
        for (table, columns, rows) in &before {
            let (_, now_columns, now_rows) = after
                .iter()
                .find(|(name, ..)| name == table)
                .unwrap_or_else(|| panic!("{table} is gone"));
            let kept: Vec<usize> = columns
                .iter()
                .map(|c| {
                    now_columns
                        .iter()
                        .position(|n| n == c)
                        .unwrap_or_else(|| panic!("{table}.{c} is gone"))
                })
                .collect();
            let now: Vec<Vec<String>> = now_rows
                .iter()
                .map(|row| kept.iter().map(|at| row[*at].clone()).collect())
                .collect();
            assert_eq!(&now, rows, "{table} keeps its every column and row");
        }
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);

        connection
            .execute(
                "INSERT INTO integrations (extension_id, name, protocol, config)
                 VALUES ('ext_program', 'worker', 'PROGRAM', '{}')",
                [],
            )
            .unwrap();
        for sql in [
            "INSERT INTO integration_resources (extension_id, uri, template, name,
                 catalog_version) VALUES ('ext_a2a', 'file:///a', 0, 'a', 1)",
            "INSERT INTO integration_prompts (extension_id, name, catalog_version)
             VALUES ('ext_program', 'a', 1)",
            "UPDATE extensions SET status = 'ENABLED' WHERE id = 'ext_a2a'",
            "UPDATE extensions SET status = 'ENABLED' WHERE id = 'ext_program'",
            "UPDATE integrations SET protocol = 'OTHER' WHERE extension_id = 'ext_program'",
        ] {
            assert!(connection.execute(sql, []).is_err(), "{sql}");
        }
        connection
            .execute(
                "UPDATE extensions SET status = 'ENABLED', enabled_digest = digest
                 WHERE id = 'ext_program'",
                [],
            )
            .unwrap();
    }

    // 0053 rebuilds `inference_invocations`, keeping its every column and row, one
    // of each error class with what it carried, was admitted and was billed among
    // them; afterwards a call may fail `BILLING`, and nothing else new is admitted.
    #[test]
    fn migration_0053_keeps_every_invocation_and_admits_an_account_that_cannot_pay() {
        let connection = store_before(Schema::Operational, 53);
        connection
            .pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_a', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO route_decisions (id, inference_intent_id, selected_model_id,
                       selected_deployment_id, candidate_scores, exclusions, reasoning_effort,
                       policy_version, created_at)
                   VALUES ('route_1', 'intent_1', 'model_1', 'deployment_1', '[]', '[]', 'OFF',
                           'v1', '2026-01-01T00:00:00Z');
                   INSERT INTO context_demands (id, session_id, estimated_mandatory_tokens,
                       estimated_desired_tokens, expected_output_tokens,
                       structured_output_required, mandatory_semantic_roles,
                       modality_requirements, tool_requirements, created_at,
                       local_deployment_required)
                   VALUES ('demand_1', 'session_a', 1, 1, 1, 0, '[]', '[]', '[]',
                           '2026-01-01T00:00:00Z', 0);
                   INSERT INTO context_manifests (id, session_id, context_demand_id,
                       route_decision_id, model_constraints_fingerprint, context_limit,
                       input_budget, output_reserve, selected_fragments, excluded_candidates,
                       created_at, excluded_candidates_coverage)
                   VALUES ('manifest_1', 'session_a', 'demand_1', 'route_1', 'f', 1000, 900, 100,
                           '[]', '[]', '2026-01-01T00:00:00Z', 'COMPLETE');"#,
            )
            .unwrap();
        connection
            .pragma_update(None, "ignore_check_constraints", "OFF")
            .unwrap();
        let invocation = |id: &str, class: Option<&str>, retries: Option<&str>| {
            connection.execute(
                "INSERT INTO inference_invocations (id, route_decision_id, context_manifest_id,
                     status, started_at, completed_at, usage, finish_reason,
                     provider_request_id, provider_response_id, attempt_index,
                     retry_of_invocation_id, retry_reason, error_class,
                     reasoning_items_carried, reasoning_items_withheld, admitted_input_tokens,
                     admitted_output_tokens, admitted_cost_micros, billing)
                 VALUES (?1, 'route_1', 'manifest_1',
                         CASE WHEN ?2 IS NULL THEN 'COMPLETED' ELSE 'FAILED' END,
                         '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', '{\"input_tokens\":1}',
                         'STOP', 'req', 'resp', 2, ?3, ?2, ?2, 3, 1, 10, 20, 30, 'AT_MOST')",
                rusqlite::params![id, class, retries],
            )
        };
        invocation("ok", None, None).unwrap();
        for class in [
            "RATE_LIMIT",
            "USAGE_LIMIT",
            "OVERLOADED",
            "AUTHENTICATION",
            "AUTHORIZATION",
            "CONTEXT_OVERFLOW",
            "UNSUPPORTED_PARAMETER",
            "INVALID_REQUEST",
            "NOT_FOUND",
            "INVALID_TOOL_SCHEMA",
            "PROVIDER_INTERNAL",
            "NETWORK",
            "TIMEOUT",
            "CANCELLED",
            "SAFETY_REFUSAL",
            "CONTENT_POLICY",
            "UNKNOWN",
        ] {
            invocation(class, Some(class), Some("ok")).unwrap();
        }
        assert!(invocation("early", Some("BILLING"), None).is_err());
        let before = every_row(&connection);
        migrate_between(&connection, Schema::Operational, 53, 54);
        assert_eq!(
            every_row(&connection),
            before,
            "every table's every column and row"
        );
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
        invocation("unpaid", Some("BILLING"), Some("ok")).unwrap();
        assert!(invocation("other", Some("NOT_A_CLASS"), None).is_err());
    }

    // Migration 0044 adds its eight tables and keeps every other table's every
    // column and row as it was; no table is rebuilt and no row rewritten.
    #[test]
    fn migration_0044_adds_the_restore_tables_and_keeps_every_other_column() {
        let connection = connection();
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
        let apply = |below: i64, from: i64| {
            for migration in MIGRATIONS
                .iter()
                .filter(|m| m.version >= from && m.version < below)
            {
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "OFF")
                        .unwrap();
                }
                apply_one(&connection, migration, &checksum(migration.sql)).unwrap();
                if migration.rebuilds_tables {
                    connection
                        .pragma_update(None, "foreign_keys", "ON")
                        .unwrap();
                }
            }
        };
        apply(44, 0);
        plant_everywhere(&connection);
        let before = every_row(&connection);
        let migration = MIGRATIONS.iter().find(|m| m.version == 44).unwrap();
        assert!(!migration.rebuilds_tables, "no table is rebuilt");
        apply(45, 44);
        let after = every_row(&connection);
        let added: Vec<&str> = after
            .iter()
            .filter(|(table, _, _)| !before.iter().any(|(t, _, _)| t == table))
            .map(|(table, _, _)| table.as_str())
            .collect();
        assert_eq!(
            added,
            [
                "restore_blobs",
                "restore_contents",
                "restore_journal_paths",
                "restore_journal_points",
                "restore_journals",
                "restore_point_contents",
                "restore_points",
                "workspace_scans",
            ]
        );
        for (table, columns, rows) in &after {
            match before.iter().find(|(t, _, _)| t == table) {
                Some((_, columns_before, rows_before)) => {
                    assert_eq!(columns, columns_before, "{table} kept every column");
                    assert_eq!(rows, rows_before, "{table} kept every row");
                    assert!(!rows.is_empty(), "{table} was planted");
                }
                None => assert!(rows.is_empty(), "{table} is new and empty"),
            }
        }
        // The plan is declared a reference to `artifacts`, which the one
        // reference walk reads, and the restore records' sessions to
        // `sessions`, so a deletion that left one fails at its commit.
        let keyed = |table: &str, column: &str, to: &str| -> i64 {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM pragma_foreign_key_list(?1)
                     WHERE \"table\" = ?2 AND \"from\" = ?3",
                    [table, to, column],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            keyed("restore_journals", "plan_artifact_id", "artifacts"),
            1
        );
        assert_eq!(keyed("restore_points", "session_id", "sessions"), 1);
        assert_eq!(keyed("restore_journals", "session_id", "sessions"), 1);
        assert_eq!(keyed("restore_journals", "fork_session_id", "sessions"), 0);
    }

    /// A store at `below` minus one: every migration before `below`
    /// applied, each rebuild with enforcement off as `apply_schema` runs it.
    fn store_before(schema: Schema, below: i64) -> Connection {
        let connection = connection();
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
        migrate_between(&connection, schema, 0, below);
        connection
    }

    /// Apply `schema`'s migrations from `from` up to, not including, `below`.
    fn migrate_between(connection: &Connection, schema: Schema, from: i64, below: i64) {
        for migration in schema
            .migrations()
            .iter()
            .filter(|m| m.version >= from && m.version < below)
        {
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "OFF")
                    .unwrap();
            }
            let applied = apply_one(connection, migration, &checksum(migration.sql));
            if migration.rebuilds_tables {
                connection
                    .pragma_update(None, "foreign_keys", "ON")
                    .unwrap();
            }
            applied.unwrap();
        }
    }

    // 0045 rebuilds `python_kernels`, `inference_invocations` and
    // `credential_bindings`, keeping every table's every column and row, a
    // kernel of each end reason, an invocation of each error class and a
    // binding of each kind among them; afterwards a kernel may end `IDLE` or
    // `EVICTED`, an invocation fail `NOT_FOUND`, and an API key's binding read
    // a keyring entry, its protected file and an environment variable, and
    // nothing else new is admitted.
    #[test]
    fn migration_0045_keeps_every_row_and_admits_usage_readinesss_values() {
        let connection = store_before(Schema::Operational, 45);
        // What the rebuilt tables name, each reference whole, since a
        // rebuild checks every reference before it commits. The parents'
        // own columns are not this test's, so their checks are set aside.
        connection
            .pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        connection
            .execute_batch(
                r#"INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
                   VALUES ('principal_1', 'USER', 'local', NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO sessions (id, principal_id, status, created_at, updated_at)
                   VALUES ('session_a', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z'),
                          ('session_b', 'principal_1', 'ACTIVE', '2026-01-01T00:00:00Z',
                           '2026-01-01T00:00:00Z');
                   INSERT INTO tasks (id, session_id, objective, created_at)
                   VALUES ('task_1', 'session_a', 'x', '2026-01-01T00:00:00Z');
                   INSERT INTO sandboxes (id, backend, workspace_id, task_id, spec_digest, spec,
                                          status, created_at)
                   VALUES ('sandbox_1', 'BUBBLEWRAP', 'workspace_1', 'task_1', 'blake3:00', '{}',
                           'ACTIVE', '2026-01-01T00:00:00Z');
                   INSERT INTO processes (id, owner_agent_id, task_id, workspace_id, sandbox_id,
                                          command, lifecycle_class, status, started_at)
                   VALUES ('process_1', 'agent_1', 'task_1', 'workspace_1', 'sandbox_1', '{}',
                           'ATTACHED', 'RUNNING', '2026-01-01T00:00:00Z');
                   INSERT INTO route_decisions (id, inference_intent_id, selected_model_id,
                       selected_deployment_id, candidate_scores, exclusions, reasoning_effort,
                       policy_version, created_at)
                   VALUES ('route_1', 'intent_1', 'model_1', 'deployment_1', '[]', '[]', 'OFF',
                           'v1', '2026-01-01T00:00:00Z');
                   INSERT INTO context_demands (id, session_id, estimated_mandatory_tokens,
                       estimated_desired_tokens, expected_output_tokens,
                       structured_output_required, mandatory_semantic_roles,
                       modality_requirements, tool_requirements, created_at,
                       local_deployment_required)
                   VALUES ('demand_1', 'session_a', 1, 1, 1, 0, '[]', '[]', '[]',
                           '2026-01-01T00:00:00Z', 0);
                   INSERT INTO context_manifests (id, session_id, context_demand_id,
                       route_decision_id, model_constraints_fingerprint, context_limit,
                       input_budget, output_reserve, selected_fragments, excluded_candidates,
                       created_at, excluded_candidates_coverage)
                   VALUES ('manifest_1', 'session_a', 'demand_1', 'route_1', 'f', 1000, 900, 100,
                           '[]', '[]', '2026-01-01T00:00:00Z', 'COMPLETE');"#,
            )
            .unwrap();
        connection
            .pragma_update(None, "ignore_check_constraints", "OFF")
            .unwrap();
        let kernel = |id: &str, session: &str, status: &str, reason: Option<&str>| {
            connection.execute(
                "INSERT INTO python_kernels (id, session_id, agent_id, workspace_id, process_id,
                     runtime_id, runtime_version, package_fingerprint, protocol_version,
                     status, started_at, ended_at, end_reason)
                 VALUES (?1, ?2, 'agent_1', 'workspace_1', 'process_1', 'blake3:00', '3.13.7',
                         'blake3:11', '1.0', ?3, '2026-01-01T00:00:00Z',
                         CASE WHEN ?4 IS NULL THEN NULL ELSE '2026-01-01T00:00:01Z' END, ?4)",
                rusqlite::params![id, session, status, reason],
            )
        };
        let invocation = |id: &str, status: &str, class: Option<&str>, retries: Option<&str>| {
            connection.execute(
                "INSERT INTO inference_invocations (id, route_decision_id, context_manifest_id,
                     status, started_at, usage, attempt_index, retry_of_invocation_id,
                     retry_reason, error_class)
                 VALUES (?1, 'route_1', 'manifest_1', ?2, '2026-01-01T00:00:00Z', '{}', 1, ?3,
                         ?4, ?4)",
                rusqlite::params![id, status, retries, class],
            )
        };
        let binding = |name: &str, kind: &str, target: &str, sources: &str| {
            connection.execute(
                "INSERT INTO credential_bindings (id, name, credential_type,
                     provider_or_integration, principal_id, storage_ref, status)
                 VALUES (?1, ?1, ?2, ?3, 'principal_1', ?4, 'ACTIVE')",
                rusqlite::params![name, kind, target, sources],
            )
        };
        const KEYRING: &str = r#"{"kind":"KEYRING","service":"oath","account":"anthropic"}"#;
        const ENVIRONMENT: &str = r#"{"kind":"ENVIRONMENT","variable":"ANTHROPIC_API_KEY"}"#;
        const FILE: &str = r#"{"kind":"PROTECTED_FILE"}"#;
        let list = |sources: &[&str]| format!("[{}]", sources.join(","));

        // A row of every kind before: each old end reason and error class,
        // a retry naming the call it retried, and each kind of binding.
        for (i, reason) in [
            "SHUTDOWN",
            "RESTARTED",
            "UNRESPONSIVE",
            "CRASHED",
            "HOST_LOST",
            "REQUESTED",
        ]
        .into_iter()
        .enumerate()
        {
            kernel(&format!("kernel_{i}"), "session_a", "ENDED", Some(reason)).unwrap();
        }
        kernel("kernel_live", "session_b", "RUNNING", None).unwrap();
        let classes = [
            "RATE_LIMIT",
            "USAGE_LIMIT",
            "OVERLOADED",
            "AUTHENTICATION",
            "AUTHORIZATION",
            "CONTEXT_OVERFLOW",
            "UNSUPPORTED_PARAMETER",
            "INVALID_REQUEST",
            "INVALID_TOOL_SCHEMA",
            "PROVIDER_INTERNAL",
            "NETWORK",
            "TIMEOUT",
            "CANCELLED",
            "SAFETY_REFUSAL",
            "CONTENT_POLICY",
            "UNKNOWN",
        ];
        invocation("invocation_ok", "COMPLETED", None, None).unwrap();
        for (i, class) in classes.into_iter().enumerate() {
            invocation(
                &format!("invocation_{i}"),
                "FAILED",
                Some(class),
                Some("invocation_ok"),
            )
            .unwrap();
        }
        binding(
            "both",
            "API_KEY",
            "deployment:anthropic",
            &list(&[KEYRING, ENVIRONMENT]),
        )
        .unwrap();
        binding("keyring", "API_KEY", "deployment:a", &list(&[KEYRING])).unwrap();
        binding("variable", "API_KEY", "github", &list(&[ENVIRONMENT])).unwrap();
        binding(
            "plan",
            "SUBSCRIPTION",
            "deployment:openai",
            r#"[{"kind":"ACCOUNT","account":"me"}]"#,
        )
        .unwrap();
        binding(
            "signed-in",
            "OAUTH",
            "github",
            r#"[{"kind":"OAUTH_SESSION","integration":"github"}]"#,
        )
        .unwrap();
        connection
            .execute(
                r#"INSERT INTO credential_bindings (id, name, credential_type,
                       provider_or_integration, principal_id, storage_ref, status, destinations,
                       injection)
                   VALUES ('stand-in', 'stand-in', 'API_KEY', 'process:stand-in', 'principal_1',
                           '[{"kind":"ENVIRONMENT","variable":"TOKEN"}]', 'ACTIVE',
                           '[{"kind":"HOST","host":"api.example.com","port":443}]',
                           '{"kind":"BEARER"}')"#,
                [],
            )
            .unwrap();
        // Before 0045 none of the new values is admitted.
        assert!(kernel("early_idle", "session_a", "ENDED", Some("IDLE")).is_err());
        assert!(kernel("early_evicted", "session_a", "ENDED", Some("EVICTED")).is_err());
        assert!(invocation("early_missing", "FAILED", Some("NOT_FOUND"), None).is_err());
        assert!(
            binding(
                "early_file",
                "API_KEY",
                "deployment:b",
                &list(&[KEYRING, FILE, ENVIRONMENT])
            )
            .is_err()
        );
        let before = every_row(&connection);

        migrate_between(&connection, Schema::Operational, 45, 46);
        assert!(
            MIGRATIONS
                .iter()
                .any(|m| m.version == 45 && m.rebuilds_tables),
            "0045 rebuilds referenced tables"
        );
        let after = every_row(&connection);
        assert_eq!(
            after.iter().map(|(t, c, _)| (t, c)).collect::<Vec<_>>(),
            before.iter().map(|(t, c, _)| (t, c)).collect::<Vec<_>>(),
            "no table added or dropped, and every column kept in its place"
        );
        for ((table, _, rows), (_, _, rows_before)) in after.iter().zip(&before) {
            assert_eq!(rows, rows_before, "{table} kept every row");
        }
        let broken: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(broken, 0);
        for index in [
            "python_kernels_running_idx",
            "python_kernels_session_idx",
            "inference_invocations_route_idx",
        ] {
            let found: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, 1, "{index} is made again");
        }
        let keyed = |table: &str, column: &str, to: &str| -> i64 {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM pragma_foreign_key_list(?1)
                     WHERE \"table\" = ?2 AND \"from\" = ?3",
                    [table, to, column],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(keyed("python_kernels", "session_id", "sessions"), 1);
        assert_eq!(keyed("python_kernels", "process_id", "processes"), 1);
        assert_eq!(
            keyed(
                "python_kernels",
                "restored_from_snapshot_id",
                "kernel_snapshots"
            ),
            1
        );
        assert_eq!(
            keyed(
                "inference_invocations",
                "retry_of_invocation_id",
                "inference_invocations"
            ),
            1
        );
        assert_eq!(
            keyed(
                "inference_invocations",
                "route_decision_id",
                "route_decisions"
            ),
            1
        );
        assert_eq!(
            keyed("credential_bindings", "principal_id", "principals"),
            1
        );
        // The tables that name the rebuilt ones still name them.
        assert_eq!(keyed("kernel_snapshots", "kernel_id", "python_kernels"), 1);

        // The new values, admitted.
        kernel("idle", "session_a", "ENDED", Some("IDLE")).unwrap();
        kernel("evicted", "session_a", "ENDED", Some("EVICTED")).unwrap();
        assert!(kernel("bored", "session_a", "ENDED", Some("BORED")).is_err());
        assert!(kernel("unended", "session_a", "RUNNING", Some("IDLE")).is_err());
        assert!(
            kernel("second", "session_b", "RUNNING", None).is_err(),
            "a session still runs at most one kernel"
        );
        invocation("missing", "FAILED", Some("NOT_FOUND"), None).unwrap();
        assert!(
            invocation("missing_ok", "COMPLETED", Some("NOT_FOUND"), None).is_err(),
            "a class is a failure's"
        );
        assert!(invocation("gone", "FAILED", Some("GONE"), None).is_err());
        binding("filed", "API_KEY", "deployment:c", &list(&[KEYRING, FILE])).unwrap();
        binding(
            "all-three",
            "API_KEY",
            "deployment:d",
            &list(&[KEYRING, FILE, ENVIRONMENT]),
        )
        .unwrap();

        // And nothing else: a protected file only as a keyring entry's next
        // source, before at most one variable, never a subscription's or an
        // OAuth binding's; a third source only behind a protected file.
        for (name, kind, target, sources) in [
            (
                "file-first",
                "API_KEY",
                "deployment:e",
                list(&[FILE, KEYRING]),
            ),
            ("file-alone", "API_KEY", "deployment:e", list(&[FILE])),
            (
                "file-after-variable",
                "API_KEY",
                "deployment:e",
                list(&[ENVIRONMENT, FILE]),
            ),
            (
                "file-third",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, ENVIRONMENT, FILE]),
            ),
            (
                "keyring-third",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, FILE, KEYRING]),
            ),
            (
                "file-twice",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, FILE, FILE]),
            ),
            (
                "three-unfiled",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, ENVIRONMENT, ENVIRONMENT]),
            ),
            (
                "four",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, FILE, ENVIRONMENT, ENVIRONMENT]),
            ),
            (
                "plan-file",
                "SUBSCRIPTION",
                "deployment:openai",
                list(&[r#"{"kind":"ACCOUNT","account":"me"}"#, FILE]),
            ),
            (
                "oauth-file",
                "OAUTH",
                "github",
                list(&[r#"{"kind":"OAUTH_SESSION","integration":"github"}"#, FILE]),
            ),
            (
                "oauth-keyring-file",
                "OAUTH",
                "github",
                list(&[KEYRING, FILE]),
            ),
            (
                "account-third",
                "API_KEY",
                "deployment:e",
                list(&[KEYRING, FILE, r#"{"kind":"ACCOUNT","account":"me"}"#]),
            ),
            (
                "session-third",
                "API_KEY",
                "deployment:e",
                list(&[
                    KEYRING,
                    FILE,
                    r#"{"kind":"OAUTH_SESSION","integration":"github"}"#,
                ]),
            ),
        ] {
            assert!(
                binding(name, kind, target, &sources).is_err(),
                "{name}: {sources} is refused"
            );
        }
    }

    // Eval 0012 rebuilds `benchmark_results` to admit the three benchmarks of
    // long sessions, keeping every result and its dimensions, its index and its
    // immutability.
    #[test]
    fn eval_0012_keeps_every_result_and_admits_the_long_session_benchmarks() {
        let connection = store_before(Schema::Evaluation, 12);
        let result = |id: &str, benchmark: &str| {
            connection.execute(
                "INSERT INTO benchmark_results (result_id, benchmark, size, commit_id,
                     build_profile, durability, fixture_version, environment_digest,
                     recorded_at)
                 VALUES (?1, ?2, 'SMOKE', 'abc', 'DEBUG', 'FULL', 1, 'blake3:00',
                         '2026-01-01T00:00:00Z')",
                rusqlite::params![id, benchmark],
            )
        };
        let old = [
            "EVENT_COMMIT",
            "EVENT_FANOUT",
            "CONTEXT_COMPILATION",
            "RETRIEVAL",
            "ARTIFACT_PUT_READ",
            "DAEMON_COLD_START",
            "SESSION_ATTACH",
            "PYTHON_HOST_CALL",
            "SANDBOX_EXEC",
            "RESTORE_POINT",
        ];
        for (i, benchmark) in old.into_iter().enumerate() {
            result(&format!("benchmark-result_{i}"), benchmark).unwrap();
            connection
                .execute(
                    "INSERT INTO benchmark_dimensions (result_id, dimension, unit, samples,
                         p50, p95, p99)
                     VALUES (?1, 'latency', 'NANOSECONDS', 3, 1, 2, 3)",
                    [format!("benchmark-result_{i}")],
                )
                .unwrap();
        }
        let new = ["LOOP_ITERATION", "WRITER_HOLD", "PROMPT_CACHE"];
        for benchmark in new {
            assert!(result("benchmark-result_early", benchmark).is_err());
        }
        let before = every_row(&connection);
        migrate_between(&connection, Schema::Evaluation, 12, 13);
        assert_eq!(
            every_row(&connection),
            before,
            "every result and dimension kept"
        );
        for (i, benchmark) in new.into_iter().enumerate() {
            result(&format!("benchmark-result_new_{i}"), benchmark).unwrap();
        }
        assert!(result("benchmark-result_unknown", "COFFEE").is_err());
        assert!(
            connection
                .execute(
                    "UPDATE benchmark_results SET size = 'FULL'
                     WHERE result_id = 'benchmark-result_0'",
                    [],
                )
                .is_err(),
            "a result stays immutable"
        );
        let index: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'benchmark_results_lookup_idx'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
    }
}
