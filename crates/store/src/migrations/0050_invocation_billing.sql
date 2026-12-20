-- What an invocation was admitted to spend, and what it was billed.
--
--   * `inference_invocations.admitted_input_tokens`,
--     `admitted_output_tokens` and `admitted_cost_micros`: the most it was
--     admitted to spend, decided before it was made: the input tokens the
--     host estimated it sends, the most output it was allowed, and both at
--     the dearest of its deployment's prices where the deployment has any.
--     Written as it starts.
--   * `inference_invocations.billing`: what is known of what it was billed,
--     written as it ends: `REPORTED`, its usage what the provider billed;
--     `NOT_SENT`, its request never left the host; `AT_MOST`, billed perhaps
--     more than its usage says, up to what it was admitted, which an
--     `AT_MOST` row therefore always holds.
--
-- NULL on every row written before this migration, which recorded neither,
-- and `billing` NULL while an invocation runs.
--
-- Numbered 0050, the next after 0049. Four columns are added; no table is
-- rebuilt and no row rewritten. No event payload's schema version moves:
-- `inference.invocation.started`'s `admitted` and
-- `inference.invocation.completed`'s `billing` are optional members.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

ALTER TABLE inference_invocations ADD COLUMN admitted_input_tokens INTEGER CHECK (
    admitted_input_tokens IS NULL OR admitted_input_tokens >= 0);

ALTER TABLE inference_invocations ADD COLUMN admitted_output_tokens INTEGER CHECK (
    (admitted_output_tokens IS NULL) = (admitted_input_tokens IS NULL)
    AND (admitted_output_tokens IS NULL OR admitted_output_tokens >= 0));

ALTER TABLE inference_invocations ADD COLUMN admitted_cost_micros INTEGER CHECK (
    admitted_cost_micros IS NULL
    OR (admitted_input_tokens IS NOT NULL AND admitted_cost_micros >= 0));

ALTER TABLE inference_invocations ADD COLUMN billing TEXT CHECK (
    billing IS NULL
    OR billing IN ('REPORTED', 'NOT_SENT')
    OR (billing = 'AT_MOST' AND admitted_input_tokens IS NOT NULL));
