-- A call that failed because its account cannot pay.
--
-- One table is rebuilt to change a check, by SQLite's own procedure, with
-- foreign key enforcement off and checked before the migration commits,
-- keeping every row:
--
--   * `inference_invocations`, its error classes admitting `BILLING`: an
--     account out of credit, or at a limit on what it may spend. Until now one
--     was recorded `AUTHORIZATION` or, where its provider answered it as a
--     passing rate, `RATE_LIMIT`; what is recorded so stays so.
--
-- Its columns are 0045's with 0047's and 0050's, their checks unchanged.
--
-- Numbered 0053, the next after 0052. No event payload's schema version moves:
-- the new class is a new value of an existing list, and the new events are
-- additive.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

CREATE TABLE inference_invocations_billing (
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
             'BILLING', 'CONTEXT_OVERFLOW', 'UNSUPPORTED_PARAMETER', 'INVALID_REQUEST',
             'NOT_FOUND', 'INVALID_TOOL_SCHEMA', 'PROVIDER_INTERNAL', 'NETWORK', 'TIMEOUT',
             'CANCELLED', 'SAFETY_REFUSAL', 'CONTENT_POLICY', 'UNKNOWN'))),
    reasoning_items_carried INTEGER CHECK (
        reasoning_items_carried IS NULL OR reasoning_items_carried >= 1),
    reasoning_items_withheld INTEGER CHECK (
        (reasoning_items_withheld IS NULL) = (reasoning_items_carried IS NULL)
        AND (reasoning_items_withheld IS NULL
             OR (reasoning_items_withheld >= 0
                 AND reasoning_items_withheld <= reasoning_items_carried))),
    admitted_input_tokens INTEGER CHECK (
        admitted_input_tokens IS NULL OR admitted_input_tokens >= 0),
    admitted_output_tokens INTEGER CHECK (
        (admitted_output_tokens IS NULL) = (admitted_input_tokens IS NULL)
        AND (admitted_output_tokens IS NULL OR admitted_output_tokens >= 0)),
    admitted_cost_micros INTEGER CHECK (
        admitted_cost_micros IS NULL
        OR (admitted_input_tokens IS NOT NULL AND admitted_cost_micros >= 0)),
    billing TEXT CHECK (
        billing IS NULL
        OR billing IN ('REPORTED', 'NOT_SENT')
        OR (billing = 'AT_MOST' AND admitted_input_tokens IS NOT NULL))
) STRICT;

INSERT INTO inference_invocations_billing
    (id, route_decision_id, context_manifest_id, status, started_at, completed_at, usage,
     finish_reason, provider_request_id, provider_response_id, provider_state_ref,
     structured_output_mechanism, output_schema_artifact_ref, output_schema_digest,
     attempt_index, retry_of_invocation_id, retry_reason, error_class,
     reasoning_items_carried, reasoning_items_withheld, admitted_input_tokens,
     admitted_output_tokens, admitted_cost_micros, billing)
SELECT id, route_decision_id, context_manifest_id, status, started_at, completed_at, usage,
       finish_reason, provider_request_id, provider_response_id, provider_state_ref,
       structured_output_mechanism, output_schema_artifact_ref, output_schema_digest,
       attempt_index, retry_of_invocation_id, retry_reason, error_class,
       reasoning_items_carried, reasoning_items_withheld, admitted_input_tokens,
       admitted_output_tokens, admitted_cost_micros, billing
FROM inference_invocations;

DROP TABLE inference_invocations;
ALTER TABLE inference_invocations_billing RENAME TO inference_invocations;

CREATE INDEX inference_invocations_route_idx ON inference_invocations(route_decision_id);
