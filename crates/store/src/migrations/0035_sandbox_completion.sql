-- Sandbox completion, its records.
--
-- Only what the new records need durably, and no table. What is new in a
-- sandbox's spec, the cgroup's limits, the gateway and its destinations,
-- the secret references and the new mount sources, lives in the spec's
-- JSON beside its digest (0008), read back through the typed domain value,
-- every new field optional and left out when absent, so a spec stored
-- before reads back byte for byte with its own digest. The `Network` and
-- `Credential` resource scopes live in a grant's and a rule's
-- `resource_scope` JSON (0003), and the `PROCESS` subject was always a
-- `subject_kind` the store accepts. The four new events are rows of the
-- ledger; a quarantined path is named by its event and needs no table.
--
-- Two tables gain columns, each by `ADD COLUMN`, every existing row taking
-- the value that says nothing happened:
--
--   * `processes` gains `limit_reached`, the cgroup limit a process
--     reached, and the syscall filter its launch applied, by name and
--     version, both or neither. Absent on every process launched so far,
--     which is true: none had a cgroup, and no filter was delivered (that a
--     record never overstates);
--   * `credential_bindings` gains `destinations`, where a `process:<name>`
--     binding's stand-in may be swapped, and `reveal`, whether it was
--     declared for revealing. A binding for processes declares exactly one
--     of the two, and no other binding declares either. No `process:`
--     binding existed before this migration, so every row passes.
--
-- Numbered 0035, "0034": was built first and took 0034. Both are unreleased.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Processes
-- ------------------------------------------------------------------------------

-- `MEMORY` is recorded on a `FAILED` ending, `TASKS` on any ending, and
-- nothing on a process still running.
ALTER TABLE processes ADD COLUMN limit_reached TEXT CHECK (
    limit_reached IS NULL
    OR (ended_at IS NOT NULL
        AND (limit_reached = 'TASKS'
             OR (limit_reached = 'MEMORY' AND status = 'FAILED'))));

-- The filter applied, by its closed name and its version.
ALTER TABLE processes ADD COLUMN applied_syscall_filter_name TEXT CHECK (
    applied_syscall_filter_name IS NULL OR applied_syscall_filter_name IN ('DEFAULT'));
ALTER TABLE processes ADD COLUMN applied_syscall_filter_version INTEGER CHECK (
    (applied_syscall_filter_version IS NULL) = (applied_syscall_filter_name IS NULL)
    AND (applied_syscall_filter_version IS NULL OR applied_syscall_filter_version >= 1));

-- ------------------------------------------------------------------------------
-- Credential bindings
-- ------------------------------------------------------------------------------

-- A JSON array of `NetworkDestination`, read back through the typed value;
-- empty for every binding but a process's that declares destinations, and
-- at most eight (provisional).
ALTER TABLE credential_bindings ADD COLUMN destinations TEXT NOT NULL DEFAULT '[]' CHECK (
    json_valid(destinations) AND json_type(destinations) = 'array'
    AND json_array_length(destinations) <= 8
    AND (destinations = '[]' OR substr(provider_or_integration, 1, 8) = 'process:'));

-- A binding for processes declares destinations or `reveal`, exactly one,
-- and is an `API_KEY`; no other binding declares `reveal`.
ALTER TABLE credential_bindings ADD COLUMN reveal INTEGER NOT NULL DEFAULT 0 CHECK (
    reveal IN (0, 1)
    AND (CASE
             WHEN substr(provider_or_integration, 1, 8) = 'process:'
             THEN credential_type = 'API_KEY' AND ((destinations <> '[]') <> (reveal = 1))
             ELSE reveal = 0
         END));
