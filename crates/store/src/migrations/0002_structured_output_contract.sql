-- Structured-output provenance and the contract a value was validated against.
--
-- A separate migration rather than an edit to 0001. Migration 1 has shipped and
-- its checksum is recorded in every database that ran it, so changing it in
-- place would fail every one of them at startup rather than upgrading it. The
-- checksum guard exists for exactly this mistake.
--
-- Three nullable columns, added together because they are absent together: an
-- invocation that requested no schema has none of them, which is the ordinary
-- case. `ALTER TABLE ... ADD COLUMN` on a nullable column rewrites no rows.

-- How a structured value was produced: PROVIDER_CONSTRAINED or FALLBACK_PARSED.
-- Absent when the invocation produced no structured output at all, including
-- when a schema was requested and the result failed validation, because a value
-- that failed is not a structured output and never became one.
ALTER TABLE inference_invocations ADD COLUMN structured_output_mechanism TEXT;

-- The exact schema the value was validated against, held in the artifact store.
-- Not inline: a schema is bounded-but-large content that out of records. Not a
-- foreign key to `artifacts`, for the same reason `provider_state_ref` is not
-- one: artifact retention is its own lifecycle, and a retention sweep must not
-- be blocked by, or cascade into, an invocation's history.
ALTER TABLE inference_invocations ADD COLUMN output_schema_artifact_ref TEXT;

-- The digest of that schema, for identity and integrity. Kept beside the
-- reference rather than instead of it: a digest establishes that two schemas are
-- the same schema and cannot be validated against, and re-validating an old
-- invocation is the reason to store either.
ALTER TABLE inference_invocations ADD COLUMN output_schema_digest TEXT;
