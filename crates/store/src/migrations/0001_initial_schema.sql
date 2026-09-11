-- Initial schema.
--
-- Scope follows ("Initial Implementation"): events, sessions, turns, tasks,
-- agents, operations, artifacts, context manifests, route/inference records,
-- projection offsets. Capability, workspace, and memory tables arrive with the
-- milestones that implement them; defining them now would be guessing at columns
-- whose semantics are not settled.
--
-- Conventions:
--   * identifiers are stored in their canonical textual form (`<prefix>_<uuid>`),
--     which keeps the database inspectable at a small size cost;
--   * timestamps are RFC 3339 UTC text, fixed-width and therefore sortable;
--   * mutable current-state rows carry `version` for optimistic concurrency;
--   * STRICT tables so a type error is a write failure, not a surprise on read.

-- Free-form metadata about the database itself.
CREATE TABLE schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

INSERT INTO schema_meta (key, value) VALUES ('created_by', 'oath-store');

-- ------------------------------------------------------------------------------
-- Principals
-- ------------------------------------------------------------------------------

CREATE TABLE principals (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    display_name TEXT,
    tenant_scope TEXT,
    status       TEXT NOT NULL,
    created_at   TEXT NOT NULL
) STRICT;

-- ------------------------------------------------------------------------------
-- Sessions and turns
-- ------------------------------------------------------------------------------

-- `root_agent_id` is nullable and deliberately not a foreign key: an agent row
-- references its session, so a hard constraint in both directions would make
-- either row impossible to insert first.
CREATE TABLE sessions (
    id                TEXT PRIMARY KEY,
    principal_id      TEXT NOT NULL REFERENCES principals(id),
    root_agent_id     TEXT,
    status            TEXT NOT NULL,
    -- Host-owned unless explicitly opted out (session doc).
    lifecycle         TEXT NOT NULL DEFAULT 'HOST_OWNED',
    parent_session_id TEXT REFERENCES sessions(id),
    -- A LedgerCursor (02): both halves or neither. A per-stream sequence cannot
    -- express a session-wide historical cut.
    fork_event_id     TEXT,
    fork_global_seq   INTEGER,
    current_task_id   TEXT,
    active_worker_id  TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    version           INTEGER NOT NULL DEFAULT 1,

    CHECK ((fork_event_id IS NULL) = (fork_global_seq IS NULL))
) STRICT;

CREATE INDEX sessions_principal_idx ON sessions(principal_id, created_at);
CREATE INDEX sessions_parent_idx ON sessions(parent_session_id);

CREATE TABLE turns (
    id               TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    task_id          TEXT,
    root_agent_id    TEXT NOT NULL,
    status           TEXT NOT NULL,
    trigger_event_id TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    completed_at     TEXT
) STRICT;

CREATE INDEX turns_session_idx ON turns(session_id, started_at);

-- ------------------------------------------------------------------------------
-- Tasks
-- ------------------------------------------------------------------------------

-- `tasks` is the durable responsibility *contract* (02): what was assigned and
-- what counts as done. It carries no lifecycle status — `contract_version`
-- advances only on a contract amendment, never on progress.
CREATE TABLE tasks (
    id                  TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL REFERENCES sessions(id),
    parent_task_id      TEXT REFERENCES tasks(id),
    assigned_agent_id   TEXT,
    objective           TEXT NOT NULL,
    deliverable         TEXT,
    -- Short string lists with no independent identity or query need.
    success_criteria    TEXT NOT NULL DEFAULT '[]',
    initial_constraints TEXT NOT NULL DEFAULT '[]',
    budget_id           TEXT,
    result_schema       TEXT,
    contract_version    INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL,
    amended_at          TEXT
) STRICT;

-- `task_state` is mutable execution progress, one row per task (02). Its
-- `version` is optimistic concurrency for progress and is independent of
-- `tasks.contract_version`: advancing one must never advance the other, which is
-- what makes "did the agent move the goalposts?" answerable from the record.
CREATE TABLE task_state (
    task_id               TEXT PRIMARY KEY REFERENCES tasks(id),
    version               INTEGER NOT NULL DEFAULT 1,
    status                TEXT NOT NULL,
    current_plan_task_id  TEXT,
    current_plan_version  INTEGER,
    active_constraint_ids TEXT NOT NULL DEFAULT '[]',
    completed             TEXT NOT NULL DEFAULT '[]',
    current               TEXT NOT NULL DEFAULT '[]',
    blocked               TEXT NOT NULL DEFAULT '[]',
    active_files          TEXT NOT NULL DEFAULT '[]',
    active_symbols        TEXT NOT NULL DEFAULT '[]',
    active_artifacts      TEXT NOT NULL DEFAULT '[]',
    unresolved            TEXT NOT NULL DEFAULT '[]',
    updated_at            TEXT NOT NULL,
    source_events         TEXT NOT NULL DEFAULT '[]',

    -- A plan reference is (task_id, version) or neither.
    CHECK ((current_plan_task_id IS NULL) = (current_plan_version IS NULL))
) STRICT;

CREATE INDEX task_state_status_idx ON task_state(status, updated_at);

CREATE INDEX tasks_session_idx ON tasks(session_id, created_at);
CREATE INDEX tasks_parent_idx ON tasks(parent_task_id);

-- ------------------------------------------------------------------------------
-- Agents
-- ------------------------------------------------------------------------------

CREATE TABLE agent_profiles (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    version      INTEGER NOT NULL,
    role         TEXT NOT NULL,
    epistemic_role TEXT NOT NULL,
    -- Requirements and ceiling are versioned optional structures whose fields
    -- are not individually queried; JSON keeps them together and lets the shape
    -- evolve with the milestones that consume them.
    inference_requirements TEXT NOT NULL,
    capability_ceiling     TEXT NOT NULL,
    status       TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (name, version)
) STRICT;

CREATE TABLE agents (
    id                 TEXT PRIMARY KEY,
    profile_id         TEXT NOT NULL REFERENCES agent_profiles(id),
    principal_id       TEXT NOT NULL REFERENCES principals(id),
    session_id         TEXT NOT NULL REFERENCES sessions(id),
    task_id            TEXT NOT NULL REFERENCES tasks(id),
    root_agent_id      TEXT NOT NULL,
    parent_agent_id    TEXT REFERENCES agents(id),
    depth              INTEGER NOT NULL,
    status             TEXT NOT NULL,
    effective_grant_id TEXT,
    budget_id          TEXT,
    workspace_id       TEXT,
    created_at         TEXT NOT NULL,
    completed_at       TEXT
) STRICT;

CREATE INDEX agents_session_idx ON agents(session_id, created_at);
CREATE INDEX agents_task_idx ON agents(task_id);
CREATE INDEX agents_lineage_idx ON agents(root_agent_id, depth);

-- ------------------------------------------------------------------------------
-- Artifacts
-- ------------------------------------------------------------------------------

-- Artifact bytes live outside SQLite. This table holds identity, digest, size,
-- mime, storage key, sensitivity, retention, and the creating event.
--
-- `storage_key` is not unique: content-addressed deduplication means several
-- artifacts with distinct public ids may share one blob (artifact store).
CREATE TABLE artifacts (
    id                  TEXT PRIMARY KEY,
    kind                TEXT NOT NULL,
    mime_type           TEXT NOT NULL,
    size                INTEGER NOT NULL,
    digest              TEXT NOT NULL,
    compression         TEXT NOT NULL,
    sensitivity         TEXT NOT NULL,
    storage_backend     TEXT NOT NULL,
    storage_key         TEXT NOT NULL,
    -- Typed encryption metadata as JSON, never key material.
    encryption          TEXT,
    retention_class     TEXT NOT NULL,
    created_by_event_id TEXT,
    created_at          TEXT NOT NULL
) STRICT;

CREATE INDEX artifacts_storage_key_idx ON artifacts(storage_key);
CREATE INDEX artifacts_digest_idx ON artifacts(digest);
CREATE INDEX artifacts_retention_idx ON artifacts(retention_class, created_at);

-- ------------------------------------------------------------------------------
-- Events
-- ------------------------------------------------------------------------------

-- The immutable causal ledger. `global_seq` is the committed storage order
-- assigned by the single authoritative writer; it is an INTEGER PRIMARY KEY so
-- it aliases rowid and stays dense and cheap to scan.
--
-- There are deliberately no foreign keys from this table to sessions, tasks, or
-- agents: an event is a historical fact and must remain readable even after an
-- explicit user purge removes the entity it mentions (warns against cascading
-- deletes that erase audit history).
CREATE TABLE events (
    global_seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    id             TEXT    NOT NULL UNIQUE,
    stream_kind    TEXT    NOT NULL,
    stream_id      TEXT    NOT NULL,
    stream_seq     INTEGER NOT NULL,
    type           TEXT    NOT NULL,
    schema_version INTEGER NOT NULL,
    occurred_at    TEXT    NOT NULL,
    recorded_at    TEXT    NOT NULL,
    principal_id   TEXT,
    session_id     TEXT,
    turn_id        TEXT,
    task_id        TEXT,
    agent_id       TEXT,
    workspace_id   TEXT,
    causation_id   TEXT,
    correlation_id TEXT,
    payload        TEXT    NOT NULL,
    sensitivity    TEXT    NOT NULL,

    -- A stream's positions are dense and unique: this is what makes
    -- `expected_stream_seq` a real optimistic-concurrency check rather than a
    -- hopeful one, enforced by the database instead of by the writer alone.
    UNIQUE (stream_kind, stream_id, stream_seq)
) STRICT;

CREATE INDEX events_session_idx ON events(session_id, global_seq);
CREATE INDEX events_task_idx ON events(task_id, global_seq);
CREATE INDEX events_agent_idx ON events(agent_id, global_seq);
CREATE INDEX events_type_idx ON events(type, global_seq);
CREATE INDEX events_causation_idx ON events(causation_id);
CREATE INDEX events_correlation_idx ON events(correlation_id, global_seq);

-- Typed references from events to artifacts, carrying the role the artifact
-- plays (artifact store). The foreign key to `artifacts` is deliberate: it
-- means an artifact still referenced by an event cannot be collected, which is
-- exactly the garbage collection rule in artifact store. There is no ON DELETE
-- CASCADE, so an explicit purge must remove references knowingly rather than
-- silently shredding audit history.
CREATE TABLE event_artifact_refs (
    event_global_seq INTEGER NOT NULL REFERENCES events(global_seq),
    artifact_id      TEXT    NOT NULL REFERENCES artifacts(id),
    role             TEXT    NOT NULL,
    PRIMARY KEY (event_global_seq, artifact_id, role)
) STRICT;

CREATE INDEX event_artifact_refs_artifact_idx ON event_artifact_refs(artifact_id);

-- ------------------------------------------------------------------------------
-- Operations
-- ------------------------------------------------------------------------------

CREATE TABLE operations (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL,
    principal_id      TEXT NOT NULL REFERENCES principals(id),
    agent_id          TEXT,
    task_id           TEXT,
    status            TEXT NOT NULL,
    idempotency_key   TEXT,
    recovery_strategy TEXT NOT NULL,
    input_ref         TEXT,
    output_ref        TEXT,
    requested_at      TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT,
    error             TEXT
) STRICT;

CREATE INDEX operations_status_idx ON operations(status, requested_at);
CREATE INDEX operations_task_idx ON operations(task_id);
-- Recovery scans for operations left unsettled by a crash.
CREATE INDEX operations_unsettled_idx ON operations(status)
    WHERE status IN ('REQUESTED', 'AUTHORIZED', 'STARTED', 'UNKNOWN');

-- ------------------------------------------------------------------------------
-- Inference: context demands, manifests, routes, invocations
-- ------------------------------------------------------------------------------

CREATE TABLE context_demands (
    id                          TEXT PRIMARY KEY,
    session_id                  TEXT NOT NULL REFERENCES sessions(id),
    turn_id                     TEXT NOT NULL,
    agent_id                    TEXT NOT NULL,
    task_id                     TEXT,
    estimated_mandatory_tokens  INTEGER NOT NULL,
    estimated_desired_tokens    INTEGER NOT NULL,
    expected_output_tokens      INTEGER NOT NULL,
    minimum_output_capacity     INTEGER,
    structured_output_required  INTEGER NOT NULL,
    stable_prefix_fingerprint   TEXT,
    cache_affinity_hint         TEXT,
    -- Requirement lists are read as a unit by the router and never queried
    -- field-by-field.
    mandatory_semantic_roles    TEXT NOT NULL,
    modality_requirements       TEXT NOT NULL,
    tool_requirements           TEXT NOT NULL,
    created_at                  TEXT NOT NULL
) STRICT;

CREATE INDEX context_demands_turn_idx ON context_demands(turn_id);

CREATE TABLE route_decisions (
    id                            TEXT PRIMARY KEY,
    inference_intent_id           TEXT NOT NULL,
    selected_model_id             TEXT NOT NULL,
    selected_deployment_id        TEXT NOT NULL,
    selected_credential_binding_id TEXT,
    -- Candidate scores and exclusions are an audit record read whole; they are
    -- never joined against. Two columns rather than one list of
    -- optionally-scored candidates, because 52 eliminates before anything is
    -- scored: a candidate is scored or excluded, never both.
    candidate_scores              TEXT NOT NULL,
    exclusions                    TEXT NOT NULL,
    reasoning_effort              TEXT NOT NULL,
    -- The stability lease of 52. Unset until routing gains stickiness; present
    -- now because an audited decision cannot acquire the reference afterwards
    -- (02).
    route_lease_id                TEXT,
    policy_version                TEXT NOT NULL,
    created_at                    TEXT NOT NULL
) STRICT;

CREATE INDEX route_decisions_model_idx ON route_decisions(selected_model_id, created_at);

-- `route_decision_id` is NOT NULL: final compilation to happen after routing,
-- so a manifest without a route is not representable.
CREATE TABLE context_manifests (
    id                            TEXT PRIMARY KEY,
    session_id                    TEXT NOT NULL REFERENCES sessions(id),
    turn_id                       TEXT NOT NULL,
    agent_id                      TEXT NOT NULL,
    task_id                       TEXT,
    context_demand_id             TEXT NOT NULL REFERENCES context_demands(id),
    route_decision_id             TEXT NOT NULL REFERENCES route_decisions(id),
    model_constraints_fingerprint TEXT NOT NULL,
    context_limit                 INTEGER NOT NULL,
    input_budget                  INTEGER NOT NULL,
    output_reserve                INTEGER NOT NULL,
    selected_fragments            TEXT NOT NULL,
    excluded_candidates           TEXT NOT NULL,
    created_at                    TEXT NOT NULL
) STRICT;

CREATE INDEX context_manifests_turn_idx ON context_manifests(turn_id);

CREATE TABLE inference_invocations (
    id                  TEXT PRIMARY KEY,
    route_decision_id   TEXT NOT NULL REFERENCES route_decisions(id),
    context_manifest_id TEXT NOT NULL REFERENCES context_manifests(id),
    status              TEXT NOT NULL,
    started_at          TEXT NOT NULL,
    completed_at        TEXT,
    usage               TEXT NOT NULL,
    finish_reason       TEXT,
    -- The provider's own request/response identifiers, for support and
    -- diagnostics only. Nullable, and never read to reconstruct state.
    provider_request_id  TEXT,
    provider_response_id TEXT,
    -- Provider continuation state is cached optimization only. It is nullable,
    -- discardable, and never read to reconstruct session state.
    provider_state_ref  TEXT
) STRICT;

CREATE INDEX inference_invocations_route_idx ON inference_invocations(route_decision_id);

-- ------------------------------------------------------------------------------
-- Checkpoints
-- ------------------------------------------------------------------------------

-- Accelerates resume; never authoritative over later events. The LedgerCursor
-- is stored as its two halves so the pair can be verified on load.
CREATE TABLE runtime_checkpoints (
    id                       TEXT PRIMARY KEY,
    session_id               TEXT NOT NULL REFERENCES sessions(id),
    at_event_id              TEXT NOT NULL,
    at_global_seq            INTEGER NOT NULL,
    task_state_version       INTEGER,
    context_checkpoint_id    TEXT,
    workspace_snapshot_ref   TEXT,
    memory_watermark         INTEGER,
    child_registry_watermark INTEGER,
    kernel_snapshot_artifact TEXT,
    created_at               TEXT NOT NULL
) STRICT;

CREATE INDEX runtime_checkpoints_session_idx
    ON runtime_checkpoints(session_id, at_global_seq);

-- ------------------------------------------------------------------------------
-- Projections
-- ------------------------------------------------------------------------------

-- Derived projections track a watermark and are safe to drop and rebuild.
-- Nothing canonical is stored here.
CREATE TABLE projection_offsets (
    projector       TEXT PRIMARY KEY,
    last_global_seq INTEGER NOT NULL,
    updated_at      TEXT NOT NULL
) STRICT;
