-- Runtime task constraints.
--
-- Has named the table since the storage schema was drafted; nothing wrote a constraint
-- explicit denials. `task_state.active_constraint_ids` already holds references to rows
-- here, as JSON, and resolving them after a restart needs the rows.
--
-- A constraint is history as well as state. Deactivating one moves its
-- `status`; the row stays, because a constraint that is no longer binding is deactivated
-- "and the record remains".
--
-- `source_event_id` is deliberately not a foreign key to `events`. The ledger
-- owes nothing to current-state tables (`schema_invariants`), and an explicit
-- purge of events must not be blocked by, or cascade into, the constraints that cite them.
CREATE TABLE task_constraints (
    id               TEXT PRIMARY KEY,
    task_id          TEXT NOT NULL REFERENCES tasks(id),
    kind             TEXT NOT NULL,
    content          TEXT NOT NULL CHECK (length(trim(content)) > 0),
    source_event_id  TEXT NOT NULL,
    authority        TEXT NOT NULL,
    status           TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT
) STRICT;

CREATE INDEX task_constraints_task_idx ON task_constraints(task_id, status, created_at);
