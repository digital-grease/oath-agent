-- Usage readiness, the records.
--
-- Three tables are rebuilt to change their checks, by SQLite's own
-- procedure, with foreign key enforcement off and checked before the
-- migration commits, keeping every row:
--
--   * `python_kernels`, its end reasons admitting `IDLE` and `EVICTED`, a
--     kernel ended for idleness and one ended for the host's bound on live
--     kernels, as 0034 rebuilt it for `REQUESTED`;
--   * `inference_invocations`, its error classes admitting `NOT_FOUND`, a
--     model or an endpoint the provider says does not exist, as 0032 rebuilt it
--     for `USAGE_LIMIT`;
--   * `credential_bindings`, its sources admitting `PROTECTED_FILE`, the
--     protected file a key is kept in where no keyring can be reached, as 0038
--     rebuilt it for `OAUTH_SESSION`. 0038 has no list of source kinds: it
--     bounds a binding that is no subscription to two sources, which a keyring,
--     a protected file and an environment variable would exceed. A protected
--     file is a keyring entry's next source alone, before at most one
--     environment variable, so a third source is admitted only behind one; and
--     it is never a subscription's or an OAuth binding's, whose one source is
--     their own. No row it keeps names one: nothing wrote the kind before this
--     migration.
--
-- Numbered 0045, the next 0044. No event payload's schema version moves: the
-- new members are additive.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Kernels: `IDLE` and `EVICTED` join the end reasons
-- ------------------------------------------------------------------------------

CREATE TABLE python_kernels_m23 (
    id                         TEXT PRIMARY KEY,
    session_id                 TEXT NOT NULL REFERENCES sessions(id),
    agent_id                   TEXT NOT NULL,
    workspace_id               TEXT NOT NULL,
    -- The ATTACHED process it runs.
    process_id                 TEXT NOT NULL REFERENCES processes(id),
    runtime_id                 TEXT NOT NULL CHECK (runtime_id <> ''),
    runtime_version            TEXT NOT NULL CHECK (runtime_version <> ''),
    package_fingerprint        TEXT NOT NULL CHECK (package_fingerprint <> ''),
    protocol_version           TEXT NOT NULL CHECK (protocol_version <> ''),
    -- A snapshot an earlier kernel of the session saved, or the one a fork
    -- started.
    restored_from_snapshot_id  TEXT REFERENCES kernel_snapshots(id),
    status                     TEXT NOT NULL CHECK (status IN ('RUNNING', 'ENDED')),
    started_at                 TEXT NOT NULL,
    ended_at                   TEXT,
    end_reason                 TEXT
        CHECK (end_reason IS NULL OR end_reason IN
               ('SHUTDOWN', 'RESTARTED', 'UNRESPONSIVE', 'CRASHED', 'HOST_LOST',
                'REQUESTED', 'IDLE', 'EVICTED')),
    -- An end and its reason are set together, and only on an ended kernel.
    CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
    CHECK ((status = 'ENDED') = (end_reason IS NOT NULL))
) STRICT;

INSERT INTO python_kernels_m23
    (id, session_id, agent_id, workspace_id, process_id, runtime_id, runtime_version,
     package_fingerprint, protocol_version, restored_from_snapshot_id, status, started_at,
     ended_at, end_reason)
SELECT id, session_id, agent_id, workspace_id, process_id, runtime_id, runtime_version,
       package_fingerprint, protocol_version, restored_from_snapshot_id, status, started_at,
       ended_at, end_reason
FROM python_kernels;

DROP TABLE python_kernels;
ALTER TABLE python_kernels_m23 RENAME TO python_kernels;

-- At most one running kernel per session.
CREATE UNIQUE INDEX python_kernels_running_idx
    ON python_kernels(session_id) WHERE status = 'RUNNING';
CREATE INDEX python_kernels_session_idx ON python_kernels(session_id);

-- ------------------------------------------------------------------------------
-- Invocations: `NOT_FOUND` joins the error classes
-- ------------------------------------------------------------------------------

CREATE TABLE inference_invocations_m23 (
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
    provider_state_ref  TEXT,
    structured_output_mechanism TEXT,
    output_schema_artifact_ref  TEXT,
    output_schema_digest        TEXT,
    attempt_index          INTEGER NOT NULL DEFAULT 1,
    retry_of_invocation_id TEXT REFERENCES inference_invocations(id),
    retry_reason           TEXT,
    error_class            TEXT CHECK (
        error_class IS NULL OR (status = 'FAILED' AND error_class IN
            ('RATE_LIMIT', 'USAGE_LIMIT', 'OVERLOADED', 'AUTHENTICATION', 'AUTHORIZATION',
             'CONTEXT_OVERFLOW', 'UNSUPPORTED_PARAMETER', 'INVALID_REQUEST', 'NOT_FOUND',
             'INVALID_TOOL_SCHEMA', 'PROVIDER_INTERNAL', 'NETWORK', 'TIMEOUT', 'CANCELLED',
             'SAFETY_REFUSAL', 'CONTENT_POLICY', 'UNKNOWN')))
) STRICT;

INSERT INTO inference_invocations_m23
    (id, route_decision_id, context_manifest_id, status, started_at, completed_at, usage,
     finish_reason, provider_request_id, provider_response_id, provider_state_ref,
     structured_output_mechanism, output_schema_artifact_ref, output_schema_digest,
     attempt_index, retry_of_invocation_id, retry_reason, error_class)
SELECT id, route_decision_id, context_manifest_id, status, started_at, completed_at, usage,
       finish_reason, provider_request_id, provider_response_id, provider_state_ref,
       structured_output_mechanism, output_schema_artifact_ref, output_schema_digest,
       attempt_index, retry_of_invocation_id, retry_reason, error_class
FROM inference_invocations;

DROP TABLE inference_invocations;
ALTER TABLE inference_invocations_m23 RENAME TO inference_invocations;

CREATE INDEX inference_invocations_route_idx ON inference_invocations(route_decision_id);

-- ------------------------------------------------------------------------------
-- Credential bindings: `PROTECTED_FILE` joins the sources
-- ------------------------------------------------------------------------------

CREATE TABLE credential_bindings_m23 (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    credential_type         TEXT NOT NULL CHECK (credential_type IN
                                ('API_KEY', 'OAUTH', 'SUBSCRIPTION', 'CLOUD_IDENTITY', 'NONE')),
    provider_or_integration TEXT NOT NULL,
    principal_id            TEXT NOT NULL REFERENCES principals(id),
    storage_ref             TEXT NOT NULL CHECK (
                                json_valid(storage_ref) AND json_type(storage_ref) = 'array'),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    -- A process's binding's destinations and whether it is revealed (0035).
    destinations            TEXT NOT NULL DEFAULT '[]' CHECK (
        json_valid(destinations) AND json_type(destinations) = 'array'
        AND json_array_length(destinations) <= 8
        AND (destinations = '[]' OR substr(provider_or_integration, 1, 8) = 'process:')),
    reveal                  INTEGER NOT NULL DEFAULT 0 CHECK (
        reveal IN (0, 1)
        AND (CASE
                 WHEN substr(provider_or_integration, 1, 8) = 'process:'
                 THEN credential_type = 'API_KEY' AND ((destinations <> '[]') <> (reveal = 1))
                 ELSE reveal = 0
             END)),
    -- The form a stand-in's credential takes in a request (0036).
    injection               TEXT CHECK (
        injection IS NULL
        OR (substr(provider_or_integration, 1, 8) = 'process:'
            AND destinations <> '[]'
            AND json_valid(injection)
            AND json_type(injection) = 'object'
            AND json_extract(injection, '$.kind') IN ('BEARER', 'BASIC', 'HEADER'))),
    -- A subscription is read from its account alone, and an account is read
    -- for a subscription alone. Any other binding has at most two sources,
    -- a keyring entry and an environment variable, or three when its second
    -- is a protected file, so each place is checked (a CHECK may not read
    -- the array with a subquery).
    CHECK (credential_type <> 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'ACCOUNT')),
    CHECK (credential_type = 'SUBSCRIPTION' OR (
        (json_array_length(storage_ref) <= 2
         OR (json_array_length(storage_ref) = 3
             AND json_extract(storage_ref, '$[1].kind') = 'PROTECTED_FILE'))
        AND coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'ACCOUNT'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'ACCOUNT')),
    -- An OAuth binding is read from its own integration's session alone, and
    -- a session is read for an OAuth binding alone.
    CHECK (credential_type <> 'OAUTH' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'OAUTH_SESSION'
        AND json_extract(storage_ref, '$[0].integration') = provider_or_integration)),
    CHECK (credential_type = 'OAUTH' OR (
        coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'OAUTH_SESSION'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'OAUTH_SESSION')),
    -- A protected file is a keyring entry's next source alone, before at
    -- most one environment variable. Never a subscription's or an OAuth
    -- binding's, whose one source the checks above hold, and a third source is
    -- an environment variable, so it is no account and no session either.
    CHECK (coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'PROTECTED_FILE'),
    CHECK (coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'PROTECTED_FILE'
           OR json_extract(storage_ref, '$[0].kind') = 'KEYRING'),
    CHECK (json_array_length(storage_ref) < 3
           OR json_extract(storage_ref, '$[2].kind') = 'ENVIRONMENT')
) STRICT;

INSERT INTO credential_bindings_m23
    (id, name, credential_type, provider_or_integration, principal_id, storage_ref,
     policy_tags, status, destinations, reveal, injection)
SELECT id, name, credential_type, provider_or_integration, principal_id, storage_ref,
       policy_tags, status, destinations, reveal, injection
FROM credential_bindings;

DROP TABLE credential_bindings;
ALTER TABLE credential_bindings_m23 RENAME TO credential_bindings;
