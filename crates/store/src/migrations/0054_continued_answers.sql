-- A model call that goes on with another's answer.
--
-- A provider that cuts an answer off at its output limit may go on with it when
-- asked, in a call of its own that is charged of its own: the two answers are
-- one, which the later call gives whole. This says which call that is, so that
-- a call answered `LENGTH` and the one after it are not read as two answers.
--
-- Nullable, and null for every call before this one and for every call that
-- answers for itself. No row is rewritten and no table rebuilt.
--
-- Numbered 0054, the next after 0053. No event payload's schema version moves:
-- the new fields are additive.
--
-- Conventions are 0001's: canonical textual identifiers, no cascades.

ALTER TABLE inference_invocations
    ADD COLUMN continues_invocation_id TEXT REFERENCES inference_invocations(id);
