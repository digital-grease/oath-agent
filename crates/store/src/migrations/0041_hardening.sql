-- Security and correctness hardening: its records.
--
-- Two changes, each adding nullable columns, none rebuilding a table or
-- rewriting a row:
--
-- 1. An MCP tool's definition and the definition a person accepted
--    (`integration_tools`). `definition_digest` is the digest of the tool's
--    definition as its server last listed it, its remote name, its description
--    and its input schema as sent; `accepted_digest` the digest a person
--    accepted it at, or the first listing an integration ever records accepted
--    as it stands. A tool whose digest is not its accepted one is held back.
--    Both are `NULL` for every row found here, which the first listing after
--    this migration reads as a first listing and accepts as it stands (a
--    judgment: a tool changed between the last listing before the upgrade and
--    the first after is accepted unseen, a window no real server is likely to
--    fall in). Algorithm-tagged text, as every digest the store keeps.
-- 2. An instruction file's content as last read and as last accepted
--    (`instruction_files`): `read_artifact_id`, the content as read when the
--    file is held back, and `accepted_artifact_id`, the content last accepted,
--    copied from the first by an acceptance, so a person is shown what they
--    accept and its difference from what they accepted before. Each declares
--    `REFERENCES artifacts(id)`, so reference walk reads it and a collection
--    never removes what it names. `NULL` for every row found here: nothing was
--    kept before.
--
-- Neither table is a session's: a session's deletion is unchanged.
--
-- As built in the milestone's, nothing writes any of the four: writes the
-- digests and the ninth the content.
--
-- Conventions are 0001's: canonical textual identifiers, STRICT tables, no
-- cascades. `ALTER TABLE ... ADD COLUMN` on a nullable column rewrites no rows.

-- ------------------------------------------------------------------------------
-- 1. A tool's definition and the definition accepted
--    ------------------------------------------------------------------------------

ALTER TABLE integration_tools ADD COLUMN definition_digest TEXT
    CHECK (definition_digest IS NULL OR length(definition_digest) > 0);
ALTER TABLE integration_tools ADD COLUMN accepted_digest TEXT
    CHECK (accepted_digest IS NULL OR length(accepted_digest) > 0);

-- ------------------------------------------------------------------------------
-- 2. An instruction file's content, read and accepted
--    ------------------------------------------------------------------------------

ALTER TABLE instruction_files ADD COLUMN read_artifact_id TEXT REFERENCES artifacts(id);
ALTER TABLE instruction_files ADD COLUMN accepted_artifact_id TEXT REFERENCES artifacts(id);
