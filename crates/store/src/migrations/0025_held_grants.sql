-- An answer given once is held for its call.
--
-- A one-use grant names the operation that may spend it: an approval's, the
-- call its question was raised for. It is spent when that operation is
-- dispatched, and is invalid once that operation is settled unsent; one held
-- for none is held by the first request that uses it, by an update
-- conditional on this column being null. Absent on every other lifetime and
-- on every grant stored before.
--
-- No foreign key: a person's publish holds its answer for the operation it
-- records in the commit after, so the operation may not exist yet when the
-- hold commits. A grant held for an operation that never was answers
-- nothing, since no request is made for it, and the sweep ends it.

ALTER TABLE capability_grants ADD COLUMN held_for_operation_id TEXT;
CREATE INDEX capability_grants_held_idx ON capability_grants(held_for_operation_id)
    WHERE held_for_operation_id IS NOT NULL;
