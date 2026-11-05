-- A project's local server's program.
--
-- A project's integration's digest covers, beside its configuration file,
-- the file its `command[0]` resolves to in the project, each argument
-- naming a file of its `directory`, and each file its `pin` globs name. The
-- digest says only that one of them changed; a launch refused for a change
-- names which, so each file and its digest at the last discovery is kept
-- beside the configuration: `program`, a JSON array of `{path, digest}`,
-- each path relative to the project's root. `NULL` for every row found
-- here, and for any integration but a project's with a program of its own:
-- nothing was kept before, and a launch refused for a change of a program
-- kept before this migration says its program changed without naming a
-- file. Its own number rather than an amendment of 0041, whose checksum a
-- development store that applied it has recorded.
--
-- Conventions are 0001's: STRICT tables, no cascades. `ALTER TABLE ... ADD
-- COLUMN` on a nullable column rewrites no rows.

ALTER TABLE integrations ADD COLUMN program TEXT
    CHECK (program IS NULL OR json_valid(program));
