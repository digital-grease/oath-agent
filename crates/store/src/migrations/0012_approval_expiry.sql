-- When an approval request stops being answerable.
--
-- NULL on a request raised before this column existed, which never expires.
--
-- Conventions are 0001's: RFC 3339 UTC text.

ALTER TABLE approval_requests ADD COLUMN expires_at TEXT;

-- The expiry sweep reads pending requests by when they lapse.
CREATE INDEX approval_requests_expiry_idx
    ON approval_requests (expires_at)
    WHERE status = 'PENDING' AND expires_at IS NOT NULL;
