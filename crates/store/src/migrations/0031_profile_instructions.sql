-- A profile's instructions.
--
-- A profile version may carry instructions, the `instruction_refs` deferred:
-- each an artifact of its text, compiled as the profile's own fragment and
-- never authority. Kept as JSON, read whole and never queried field by field,
-- as a profile's requirements and ceiling are. A version recorded before has
-- none.

ALTER TABLE agent_profiles ADD COLUMN instruction_refs TEXT NOT NULL DEFAULT '[]';
