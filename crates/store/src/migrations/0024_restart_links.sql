-- A lost child's restart (items 11 and 12).
--
-- A parent restarts a lost child as a new task that continues the lost one,
-- run by a new instance that names the instance it restarts. Both are absent
-- on everything written before. `restart_of` is unique: a lost instance has
-- at most one restart, so two restarts of one instance cannot each count one
-- against the limit on a chain.

ALTER TABLE tasks ADD COLUMN continues_task_id TEXT REFERENCES tasks(id);
ALTER TABLE agents ADD COLUMN restart_of TEXT REFERENCES agents(id);
CREATE UNIQUE INDEX agents_restart_of_idx ON agents(restart_of)
    WHERE restart_of IS NOT NULL;
