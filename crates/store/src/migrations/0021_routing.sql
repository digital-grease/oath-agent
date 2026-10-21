-- Multi-provider routing: the models and deployments configuration declares,
-- their capability claims, the leases that hold a route, a session's pin, and
-- what an invocation and a route decision now record.
--
-- Settled s of 2026-10-20. Each row commits with the event that records it.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades. A model's modalities and scores and a
-- deployment's prices, tags and workloads are JSON, low-frequency catalog
-- metadata. Health has no table: it is a host's observation, and only its
-- changes of state are events.

-- ------------------------------------------------------------------------------
-- A model. Its configured name is its identity across starts, so an id is minted
-- when a name is first recorded and found by name after. Claims are rows of
-- their own, below.
-- ------------------------------------------------------------------------------

CREATE TABLE models (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    family                  TEXT NOT NULL CHECK (length(family) > 0),
    version                 TEXT NOT NULL CHECK (length(version) > 0),
    provider_agnostic_name  TEXT,
    modalities              TEXT NOT NULL CHECK (
                                json_valid(modalities) AND json_type(modalities) = 'array'),
    context_limit           INTEGER NOT NULL CHECK (context_limit > 0),
    output_limit            INTEGER NOT NULL CHECK (output_limit > 0),
    benchmark_scores        TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(benchmark_scores)
                                AND json_type(benchmark_scores) = 'array'),
    -- Open, so not constrained to today's four.
    lifecycle_status        TEXT NOT NULL CHECK (length(lifecycle_status) > 0),
    config_digest           TEXT
) STRICT;

-- ------------------------------------------------------------------------------
-- A deployment. One binding, or none; pools wait. A deployment no longer
-- declared is kept, `UNAVAILABLE`, so a route decision that chose it stays
-- explicable.
-- ------------------------------------------------------------------------------

CREATE TABLE deployments (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    model_id                TEXT NOT NULL REFERENCES models(id),
    provider                TEXT NOT NULL CHECK (provider IN
                                ('ANTHROPIC', 'OPENAI', 'OPENAI_COMPATIBLE', 'SCRIPTED')),
    endpoint                TEXT NOT NULL CHECK (length(endpoint) > 0),
    region                  TEXT,
    credential_binding_id   TEXT REFERENCES credential_bindings(id),
    credential_pool_id      TEXT,
    service_tier            TEXT,
    context_override        INTEGER CHECK (context_override IS NULL OR context_override > 0),
    slots                   INTEGER CHECK (slots IS NULL OR slots > 0),
    local_network           INTEGER NOT NULL CHECK (local_network IN (0, 1)),
    pricing                 TEXT CHECK (pricing IS NULL OR json_valid(pricing)),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    workloads               TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(workloads) AND json_type(workloads) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'UNAVAILABLE')),
    config_digest           TEXT
) STRICT;

CREATE INDEX deployments_model_idx ON deployments(model_id);

-- ------------------------------------------------------------------------------
-- A capability claim, a model's or a deployment's. One per subject, capability
-- and source: a later probe replaces an earlier one's finding, and a declaration
-- never displaces a verification.
-- ------------------------------------------------------------------------------

CREATE TABLE capability_claims (
    subject_kind            TEXT NOT NULL CHECK (subject_kind IN ('MODEL', 'DEPLOYMENT')),
    subject_id              TEXT NOT NULL CHECK (length(subject_id) > 0),
    capability              TEXT NOT NULL CHECK (length(capability) > 0),
    value                   TEXT NOT NULL CHECK (json_valid(value)),
    source                  TEXT NOT NULL CHECK (source IN ('DECLARED', 'DISCOVERED', 'VERIFIED')),
    observed_at             TEXT NOT NULL,
    test_version            TEXT,
    PRIMARY KEY (subject_kind, subject_id, capability, source),
    -- Only a contract suite's pass names a suite version.
    CHECK ((source = 'VERIFIED') = (test_version IS NOT NULL))
) STRICT;

-- ------------------------------------------------------------------------------
-- A route lease: an agent's for its task, or for a turn with none, and the
-- curator's, which names no agent, for a pass. Ended and its reason are set
-- together.
-- ------------------------------------------------------------------------------

CREATE TABLE route_leases (
    id                      TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL REFERENCES sessions(id),
    agent_id                TEXT,
    task_id                 TEXT,
    workload_class          TEXT NOT NULL CHECK (length(workload_class) > 0),
    model_id                TEXT NOT NULL REFERENCES models(id),
    deployment_id           TEXT NOT NULL REFERENCES deployments(id),
    started_at              TEXT NOT NULL,
    ended_at                TEXT,
    end_reason              TEXT CHECK (end_reason IS NULL OR end_reason IN
                                ('ROUTE_FAILED', 'REQUIREMENTS_CHANGED', 'HEALTH', 'PIN',
                                 'BETTER_ROUTE', 'TASK_ENDED', 'HOST_RESTART')),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL)),
    -- A task belongs to an agent.
    CHECK (task_id IS NULL OR agent_id IS NOT NULL)
) STRICT;

CREATE INDEX route_leases_open_idx ON route_leases(session_id, agent_id) WHERE ended_at IS NULL;

-- ------------------------------------------------------------------------------
-- A person's pin of a session's routing, what a failed attempt ended, and the
-- fallback step a decision was made at. Every earlier row has none.
-- ------------------------------------------------------------------------------

ALTER TABLE sessions ADD COLUMN route_pin TEXT CHECK (route_pin IS NULL OR json_valid(route_pin));

ALTER TABLE inference_invocations ADD COLUMN error_class TEXT CHECK (
    error_class IS NULL OR (status = 'FAILED' AND error_class IN
        ('RATE_LIMIT', 'OVERLOADED', 'AUTHENTICATION', 'AUTHORIZATION', 'CONTEXT_OVERFLOW',
         'UNSUPPORTED_PARAMETER', 'INVALID_REQUEST', 'INVALID_TOOL_SCHEMA',
         'PROVIDER_INTERNAL', 'NETWORK', 'TIMEOUT', 'CANCELLED', 'SAFETY_REFUSAL',
         'CONTENT_POLICY', 'UNKNOWN')));

ALTER TABLE route_decisions ADD COLUMN fallback_step TEXT CHECK (fallback_step IS NULL OR
    fallback_step IN ('SAME_ROUTE', 'SAME_MODEL_DEPLOYMENT', 'SAME_MODEL_PROVIDER',
                      'COMPATIBLE_MODEL', 'DEGRADED_MODEL'));
