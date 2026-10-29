-- A ChatGPT plan.
--
-- A binding may be a `SUBSCRIPTION`, its material a signed-in account the
-- host keeps, read from an `ACCOUNT` source and from nothing else; and an
-- attempt may fail with `USAGE_LIMIT`, a plan's limit reached, which is
-- neither a rate limit nor a credential refused. Both tables are rebuilt by
-- SQLite's own procedure, with foreign key enforcement off and checked
-- before the migration commits, since their checks change.

CREATE TABLE credential_bindings_m15 (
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
    -- A subscription is read from its account alone, and an account is read
    -- for a subscription alone. Any other binding has at most its two
    -- sources, a keyring entry and an environment variable, so each place is
    -- checked (a CHECK may not read the array with a subquery).
    CHECK (credential_type <> 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'ACCOUNT')),
    CHECK (credential_type = 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) <= 2
        AND coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'ACCOUNT'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'ACCOUNT'))
) STRICT;

INSERT INTO credential_bindings_m15
    (id, name, credential_type, provider_or_integration, principal_id, storage_ref,
     policy_tags, status)
SELECT id, name, credential_type, provider_or_integration, principal_id, storage_ref,
       policy_tags, status
FROM credential_bindings;

DROP TABLE credential_bindings;
ALTER TABLE credential_bindings_m15 RENAME TO credential_bindings;

CREATE TABLE inference_invocations_m15 (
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
             'CONTEXT_OVERFLOW', 'UNSUPPORTED_PARAMETER', 'INVALID_REQUEST',
             'INVALID_TOOL_SCHEMA', 'PROVIDER_INTERNAL', 'NETWORK', 'TIMEOUT', 'CANCELLED',
             'SAFETY_REFUSAL', 'CONTENT_POLICY', 'UNKNOWN')))
) STRICT;

INSERT INTO inference_invocations_m15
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
ALTER TABLE inference_invocations_m15 RENAME TO inference_invocations;

CREATE INDEX inference_invocations_route_idx ON inference_invocations(route_decision_id);
