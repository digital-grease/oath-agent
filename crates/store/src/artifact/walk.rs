//! What references an artifact: the one walk.
//!
//! Every place in the store that can name an artifact is read here and
//! nowhere else, so the catalog's refusal to forget a referenced record,
//! a session's deletion and the collection at a host's start all judge by
//! one list:
//!
//! - every event's references, `event_artifact_refs`, the union of what
//!   each event declared and what its payload names
//!   ([`crate::EventWriter::commit`]);
//! - every column the schema declares `REFERENCES artifacts(id)`
//!   ([`KEYED`]);
//! - every column that names one without a key ([`UNKEYED`]): an
//!   operation's input and output, an invocation's output schema, and a
//!   runtime checkpoint's kernel save;
//! - every stored list naming artifacts ([`LISTED`]): a task's active
//!   artifacts and the artifacts its context was offered, a result's
//!   artifacts and its evidence, a finding's evidence, a message's
//!   references, an episode's artifacts and a profile's instructions;
//! - a memory's `ARTIFACT` evidence;
//! - an artifact's attribution to the event that made it, its
//!   `created_by_event_id`: a display's representations are attributed to
//!   their execution's start, so its session's history holds them though
//!   no event names them.
//!
//! What is not read is said in [`NAMES_NO_ARTIFACT`] and [`MENTIONS`],
//! each with why; two
//! schema tests fail when a column referencing `artifacts` or a stored list
//! that could name one is added without the walk or that list knowing it
//! (`crates/store/tests/artifact_collection.rs`). An artifact's own content
//! is not read: a context checkpoint's body and a kernel save name
//! artifacts inside them, each of which an event of the same session names.
//!
//! The walk is conservative. A stored list that cannot be read as JSON
//! fails the walk, and every caller then keeps what it was judging: an
//! artifact whose reference cannot be determined is kept.

use std::collections::BTreeSet;

use rusqlite::Connection;

use oath_core::ids::ArtifactId;

use crate::error::{StoreError, StoreResult};

/// A place an artifact may be named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A column holding one artifact's identity, declared a reference to
    /// `artifacts` or not.
    Column {
        /// Its table.
        table: &'static str,
        /// Its column.
        column: &'static str,
    },
    /// A JSON array of artifact identities, the whole column or the member
    /// `path` names in it.
    List {
        /// Its table.
        table: &'static str,
        /// Its column.
        column: &'static str,
        /// Where in the column the array is: `$` for the whole of it.
        path: &'static str,
    },
    /// A JSON array of tagged references, objects whose `kind` member says
    /// `ARTIFACT` and whose `id` member is the artifact's identity.
    Tagged {
        /// Its table.
        table: &'static str,
        /// Its column.
        column: &'static str,
        /// The member saying what a reference is.
        kind: &'static str,
        /// The member holding its identity.
        id: &'static str,
    },
    /// A memory's evidence of kind `ARTIFACT`.
    MemoryEvidence,
    /// An artifact attributed to the event that made it, by its record's
    /// `created_by_event_id`.
    Attribution,
}

impl Place {
    /// The table and column it reads.
    #[must_use]
    pub const fn column(self) -> (&'static str, &'static str) {
        match self {
            Self::Column { table, column }
            | Self::List { table, column, .. }
            | Self::Tagged { table, column, .. } => (table, column),
            Self::MemoryEvidence => ("memory_evidence", "evidence_id"),
            Self::Attribution => ("artifacts", "created_by_event_id"),
        }
    }

    /// The query selecting, of the identities bound to `?1` as a JSON array,
    /// each this place names.
    fn sql(self) -> String {
        const AMONG: &str = "IN (SELECT value FROM json_each(?1))";
        match self {
            Self::Column { table, column } => {
                format!("SELECT {column} FROM {table} WHERE {column} {AMONG}")
            }
            Self::List {
                table,
                column,
                path,
            } => format!(
                "SELECT j.value FROM {table} AS t, json_each(t.{column}, '{path}') AS j
                 WHERE j.value {AMONG}"
            ),
            // The member is read by its path in the column, so an element
            // that is not an object yields nothing rather than failing.
            Self::Tagged {
                table,
                column,
                kind,
                id,
            } => format!(
                "SELECT json_extract(t.{column}, j.fullkey || '.{id}')
                 FROM {table} AS t, json_each(t.{column}) AS j
                 WHERE json_extract(t.{column}, j.fullkey || '.{kind}') = 'ARTIFACT'
                   AND json_extract(t.{column}, j.fullkey || '.{id}') {AMONG}"
            ),
            Self::MemoryEvidence => format!(
                "SELECT evidence_id FROM memory_evidence
                 WHERE evidence_kind = 'ARTIFACT' AND evidence_id {AMONG}"
            ),
            Self::Attribution => format!(
                "SELECT id FROM artifacts WHERE created_by_event_id IS NOT NULL AND id {AMONG}"
            ),
        }
    }
}

/// Every column the schema declares `REFERENCES artifacts(id)`, an event's
/// references among them. Foreign keys enforced at a removal's commit are
/// the backstop: a keyed reference the walk missed fails the commit.
pub const KEYED: &[(&str, &str)] = &[
    ("agent_results", "artifact_id"),
    // The difference a person was shown as they were asked about a change (migration 0064).
    ("approval_requests", "change_artifact_id"),
    // A verdict's evidence, its command's output (migration 0049), which a
    // publish on it verifies.
    ("changeset_verification_evidence", "stderr_artifact_id"),
    ("changeset_verification_evidence", "stdout_artifact_id"),
    ("context_checkpoints", "body_artifact_id"),
    ("event_artifact_refs", "artifact_id"),
    // An instruction file's content as accepted and as read (migration
    // 0041).
    ("instruction_files", "accepted_artifact_id"),
    ("instruction_files", "read_artifact_id"),
    ("integrations", "card_artifact_id"),
    ("kernel_environments", "lock_artifact_id"),
    ("kernel_snapshots", "artifact_id"),
    ("processes", "stderr_artifact_id"),
    ("processes", "stdout_artifact_id"),
    ("publish_journal_backups", "backup_artifact_id"),
    // A restore's plan, stored whole as an artifact its journal and its
    // `workspace.restore.started` name (migration 0044).
    ("restore_journals", "plan_artifact_id"),
    ("runtime_checkpoints", "task_state_artifact"),
    ("setting_proposals", "change_ref"),
    ("setting_proposals", "undo_ref"),
    ("setting_proposals", "begun_ref"),
    ("task_state", "deliverable_ref"),
    ("working_memory", "content_artifact_id"),
    ("workspace_changeset_tests", "artifact_id"),
    ("workspace_changesets", "diff_artifact_id"),
    ("workspace_file_changes", "content_artifact_id"),
    ("workspaces", "base_manifest_artifact_id"),
];

/// Every column naming one artifact without a key: nothing but the walk
/// keeps a removal from leaving one of these pointing at nothing.
pub const UNKEYED: &[(&str, &str)] = &[
    ("inference_invocations", "output_schema_artifact_ref"),
    ("operations", "input_ref"),
    ("operations", "output_ref"),
    ("runtime_checkpoints", "kernel_snapshot_artifact"),
];

/// Every stored list naming artifacts, as [`Place::List`] or
/// [`Place::Tagged`] reads it.
pub const LISTED: &[Place] = &[
    Place::List {
        table: "agent_profiles",
        column: "instruction_refs",
        path: "$",
    },
    Place::List {
        table: "agent_results",
        column: "artifacts",
        path: "$",
    },
    Place::Tagged {
        table: "agent_results",
        column: "evidence",
        kind: "evidence_kind",
        id: "evidence_id",
    },
    Place::Tagged {
        table: "agent_result_findings",
        column: "evidence_refs",
        kind: "evidence_kind",
        id: "evidence_id",
    },
    Place::Tagged {
        table: "agent_messages",
        column: "refs",
        kind: "kind",
        id: "id",
    },
    Place::List {
        table: "episode_details",
        column: "artifact_ids",
        path: "$",
    },
    Place::List {
        table: "task_state",
        column: "active_artifacts",
        path: "$",
    },
    // `ContextSpec.artifacts`: what a delegation offered a child's context.
    Place::List {
        table: "tasks",
        column: "context_spec",
        path: "$.artifacts",
    },
];

/// The places a list-like or reference-like column of the schema holds no
/// artifact, each with why: what the schema tests accept as known not to
/// reference one.
pub const NAMES_NO_ARTIFACT: &[(&str, &str, &str)] = &[
    ("agent_results", "changesets", "change set identities"),
    ("agent_results", "memory_proposals", "proposal identities"),
    ("agent_results", "unresolved", "words"),
    (
        "approval_requests",
        "asked_change",
        "a file and what becomes of it; its difference is in a column of its own",
    ),
    (
        "approval_requests",
        "resource_scope",
        "a capability's scope",
    ),
    ("capability_claims", "value", "a claim's value"),
    ("editor_servers", "reach", "what a person let a server do"),
    (
        "capability_grants",
        "resource_scope",
        "a capability's scope",
    ),
    ("context_demands", "stable_prefix_fingerprint", "a digest"),
    (
        "context_manifests",
        "excluded_candidates_coverage",
        "how much of the exclusions was kept",
    ),
    ("credential_bindings", "destinations", "addresses"),
    (
        "credential_bindings",
        "injection",
        "how a credential is sent",
    ),
    ("credential_bindings", "policy_tags", "tags"),
    ("credential_bindings", "storage_ref", "a keyring entry"),
    ("deployments", "policy_tags", "tags"),
    ("deployments", "pricing", "prices"),
    ("deployments", "workloads", "workload kinds"),
    (
        "episode_details",
        "decision_memory_ids",
        "memory identities",
    ),
    ("extensions", "installed_identity", "an extension's digest"),
    (
        "inference_invocations",
        "provider_state_ref",
        "a provider's opaque handle and its route",
    ),
    ("integration_prompts", "arguments", "a prompt's arguments"),
    ("integration_resources", "media_type", "a media type"),
    (
        "integration_tools",
        "accepted_input_schema",
        "a tool's schema, as accepted",
    ),
    ("integration_tools", "annotations", "a tool's annotations"),
    ("integration_tools", "input_schema", "a tool's schema"),
    ("integrations", "config", "an integration's configuration"),
    (
        "integrations",
        "program",
        "a project server's program, paths and digests",
    ),
    (
        "kernel_environments",
        "requirements",
        "package requirements",
    ),
    (
        "memory_evidence",
        "evidence_kind",
        "the kind of the evidence",
    ),
    ("models", "benchmark_scores", "scores"),
    ("models", "modalities", "modalities"),
    ("person_questions", "choices", "words"),
    ("plugin_instances", "identity", "a plugin's identity"),
    ("plugin_instances", "interfaces", "interface names"),
    ("policy_rules", "resource_match", "a rule's match"),
    ("setting_proposals", "keys", "settings' keys"),
    ("processes", "command", "argv"),
    (
        "program_tasks",
        "limits",
        "what a program's task may use, in numbers",
    ),
    (
        "program_tasks",
        "report",
        "what a program said of its own run, counts and a name",
    ),
    // Migration 0044: a restore point's counts, the directories it left out and
    // the sessions that overlapped it, a scan's counts, and a journal's staging
    // directories, its paths in the folder; the restore
    // store's content is named by digest in its own rows, never by an artifact.
    ("restore_journals", "staging", "staging directories' paths"),
    ("restore_points", "changes", "counts by kind and by writer"),
    ("restore_points", "left_out", "directories and their sizes"),
    (
        "restore_points",
        "overlapped_session_ids",
        "session identities",
    ),
    (
        "runtime_checkpoints",
        "workspace_snapshot_ref",
        "a workspace identity",
    ),
    ("sandboxes", "spec", "a sandbox's specification"),
    ("sessions", "speed", "a person's speed"),
    ("sessions", "route_pin", "a person's pin"),
    ("sessions", "title", "a line of words by each who named it"),
    (
        "sessions",
        "reasoning",
        "a person's reasoning level, who set it and when",
    ),
    ("skill_activations", "reference", "a skill's reference file"),
    (
        "task_state",
        "active_constraint_ids",
        "constraint identities",
    ),
    ("task_state", "active_files", "paths"),
    ("task_state", "active_symbols", "symbols"),
    ("task_state", "blocked", "words"),
    ("task_state", "completed", "words"),
    ("task_state", "current", "words"),
    ("task_state", "source_events", "event identities"),
    ("task_state", "unresolved", "words"),
    ("tasks", "capability_request", "capabilities and scopes"),
    ("tasks", "initial_constraints", "words"),
    ("tasks", "success_criteria", "words"),
    ("workspace_changesets", "base_ref", "a revision"),
    ("workspace_scans", "not_kept", "counts by reason"),
    ("workspace_changesets", "excluded_paths", "paths"),
    ("workspaces", "base_ref", "a revision"),
];

/// The places that may hold an artifact's identity without referencing
/// it, each with why: a label, a position or another's words, each artifact
/// it mentions named, while it matters, by a place the walk reads.
pub const MENTIONS: &[(&str, &str, &str)] = &[
    (
        "artifact_collection",
        "examined_through_id",
        "the collection's position, which may be an artifact it removed",
    ),
    (
        "context_manifests",
        "selected_fragments",
        "what was compiled, each fragment's source an opaque label, as `mcp-prompt:` or \
         `editor:` and an artifact's identity, which its person's message names",
    ),
    (
        "context_manifests",
        "excluded_candidates",
        "as selected_fragments",
    ),
    (
        "operations",
        "error",
        "a failure's words, which may name what it stored, an executable skill's traceback, \
         that the failure's event declares",
    ),
    (
        "working_memory",
        "source_ref",
        "the model's own words for what a note points at, never a reference the host holds",
    ),
];

/// Every place the walk reads, in the order it reads them.
#[must_use]
pub fn places() -> Vec<Place> {
    KEYED
        .iter()
        .chain(UNKEYED)
        .map(|&(table, column)| Place::Column { table, column })
        .chain(LISTED.iter().copied())
        .chain([Place::MemoryEvidence, Place::Attribution])
        .collect()
}

/// Of `artifacts`, each something references: the one walk.
///
/// # Errors
///
/// Returns [`StoreError::Sqlite`] when a place cannot be read, a stored
/// list that is not JSON among them; the caller then keeps every artifact it
/// was judging.
pub fn references(
    connection: &Connection,
    artifacts: &[ArtifactId],
) -> StoreResult<BTreeSet<ArtifactId>> {
    let ids: BTreeSet<String> = artifacts.iter().map(ToString::to_string).collect();
    referenced_beside(connection, &ids, &[])?
        .iter()
        .map(|raw| {
            raw.parse::<ArtifactId>()
                .map_err(|e| StoreError::corrupt("artifacts", "id", e))
        })
        .collect()
}

/// Of `ids`, each a place other than those in `beside` names: the walk as
/// a session's deletion asks it, beside a memory's evidence, which goes
/// with the session it came.
pub(crate) fn referenced_beside(
    connection: &Connection,
    ids: &BTreeSet<String>,
    beside: &[Place],
) -> StoreResult<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    if ids.is_empty() {
        return Ok(found);
    }
    let bound =
        serde_json::to_string(ids).map_err(|e| StoreError::corrupt("artifacts", "id", e))?;
    for place in places().into_iter().filter(|p| !beside.contains(p)) {
        let mut statement = connection.prepare(&place.sql())?;
        let mut rows = statement.query([&bound])?;
        while let Some(row) = rows.next()? {
            if let Some(id) = row.get::<_, Option<String>>(0)? {
                found.insert(id);
            }
        }
    }
    Ok(found)
}

/// Whether anything references `artifact_id`.
///
/// # Errors
///
/// As [`references`].
pub fn is_referenced(connection: &Connection, artifact_id: ArtifactId) -> StoreResult<bool> {
    Ok(!references(connection, &[artifact_id])?.is_empty())
}
