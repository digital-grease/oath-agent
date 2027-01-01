-- What a call would change of a file, kept with the question its person is asked about it.
--
--   * `approval_requests.asked_change`: the file, what becomes of it and what it was then, as JSON. It is
--     what the person was shown and what the call is held to once they allow it.
--   * `approval_requests.change_artifact_id`: the difference, kept as an artifact; absent where there is
--     none to show, and where the file holds what looks like a secret.
--
-- Numbered 0064, the next after 0063. Two columns are added; no table is rebuilt and no row rewritten.

ALTER TABLE approval_requests ADD COLUMN asked_change TEXT
    CHECK (asked_change IS NULL
        OR (json_valid(asked_change) AND json_type(asked_change) = 'object'));

ALTER TABLE approval_requests ADD COLUMN change_artifact_id TEXT REFERENCES artifacts(id);
