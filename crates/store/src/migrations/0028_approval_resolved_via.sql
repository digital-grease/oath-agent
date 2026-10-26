-- The client that answered an approval.
--
-- The name the client gave when it connected, recorded with the answer: where
-- an answer came from, which authorizes nothing. NULL on every request not
-- yet answered, on every answer given before this column existed, and on an
-- answer no client gave. Set only with a resolution, and bounded as the host
-- bounds the name it accepts.

ALTER TABLE approval_requests ADD COLUMN resolved_via TEXT
    CHECK (resolved_via IS NULL
        OR (status = 'RESOLVED' AND length(resolved_via) BETWEEN 1 AND 128));
