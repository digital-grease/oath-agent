-- How much of its turn's reasoning state an invocation carried.
--
--   * `inference_invocations.reasoning_items_carried`: how many of the
--     turn's earlier answers' reasoning items the invocation's request
--     sent, at least one.
--   * `inference_invocations.reasoning_items_withheld`: how many of those
--     its provider set aside rather than used, never more than were sent.
--
-- NULL together where the invocation carried none, ended without an answer
-- to say, or was written before this migration, none of which recorded it.
-- Counts alone: nothing of the reasoning is stored.
--
-- Numbered 0047, the next after 0046. Two columns are added; no table is
-- rebuilt and no row rewritten. No event payload's schema version moves:
-- `inference.invocation.completed`'s `reasoning_carried` is an optional member.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

ALTER TABLE inference_invocations ADD COLUMN reasoning_items_carried INTEGER CHECK (
    reasoning_items_carried IS NULL OR reasoning_items_carried >= 1);

ALTER TABLE inference_invocations ADD COLUMN reasoning_items_withheld INTEGER CHECK (
    (reasoning_items_withheld IS NULL) = (reasoning_items_carried IS NULL)
    AND (reasoning_items_withheld IS NULL
         OR (reasoning_items_withheld >= 0
             AND reasoning_items_withheld <= reasoning_items_carried)));
