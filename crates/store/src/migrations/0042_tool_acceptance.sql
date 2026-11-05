-- Tool definitions: the definition a person accepted an MCP tool at, as it was
-- stored for a model then.
--
-- Migration 0041 gave `integration_tools` the digest of a tool's definition
-- as its server last listed it and the digest accepted. A person deciding
-- on a tool held back because its server changed it is shown the old and
-- the new side by side, and a digest says only that they differ: so the
-- definition accepted is kept beside the one listed, its description as cut and
-- its input schema as bounded, which is what a model was offered. Its own
-- number rather than an amendment of 0041, whose checksum a development store
-- that applied it has recorded.
--
-- Both columns are `NULL` for every row found here, as `accepted_digest`
-- is: the first listing after 0041 accepts each tool as it stands and
-- writes them with it. A row whose `accepted_digest` is set has both set,
-- since a listing and an acceptance write the three together.
--
-- Conventions are 0001's: STRICT tables, no cascades. `ALTER TABLE ... ADD
-- COLUMN` on a nullable column rewrites no rows.

ALTER TABLE integration_tools ADD COLUMN accepted_description TEXT;
ALTER TABLE integration_tools ADD COLUMN accepted_input_schema TEXT
    CHECK (accepted_input_schema IS NULL OR json_valid(accepted_input_schema));
