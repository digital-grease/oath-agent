-- Production trace mining. Each daily pass of the queries, what each query
-- found in a session, the drafts made from findings that recurred, and the
-- person's decision on each draft. Every row is metadata: identities, kinds,
-- counts and times. Nothing here holds a session's content, and every row is
-- written once.

CREATE TABLE mining_runs (
    mining_run_id  TEXT    PRIMARY KEY CHECK (mining_run_id LIKE 'mining-run\_%' ESCAPE '\'),
    started_at     TEXT    NOT NULL,
    completed_at   TEXT    NOT NULL,
    watermark      INTEGER NOT NULL CHECK (watermark >= 0),
    sessions       INTEGER NOT NULL CHECK (sessions >= 0),
    findings       INTEGER NOT NULL CHECK (findings >= 0)
) STRICT;

CREATE INDEX mining_runs_completed_idx ON mining_runs(completed_at);

CREATE TABLE mining_findings (
    finding_id     TEXT    PRIMARY KEY CHECK (finding_id LIKE 'mining-finding\_%' ESCAPE '\'),
    mining_run_id  TEXT    NOT NULL REFERENCES mining_runs(mining_run_id),
    query          TEXT    NOT NULL CHECK (query IN
                       ('REPEATED_FILE_READ', 'REPEATED_TOOL_ERRORS',
                        'RECALLED_THEN_CONTRADICTED', 'TOOL_OUTPUT_DOMINATES_CONTEXT',
                        'UNUSED_CHILD_RESULTS', 'ROUTE_CHANGES', 'REPEATED_DENIAL',
                        'SIBLING_SAME_SEARCH', 'SIBLING_SAME_FILES', 'SIBLING_SAME_HYPOTHESIS',
                        'CHILD_RESULT_UNUSED')),
    session_id     TEXT    NOT NULL,
    count          INTEGER NOT NULL CHECK (count >= threshold),
    threshold      INTEGER NOT NULL CHECK (threshold >= 1),
    day            TEXT    NOT NULL CHECK (length(day) = 10),
    event_ids      TEXT    NOT NULL CHECK (json_valid(event_ids) AND json_type(event_ids) = 'array'),
    recorded_at    TEXT    NOT NULL
) STRICT;

CREATE INDEX mining_findings_query_idx ON mining_findings(query, day);

CREATE TABLE case_drafts (
    draft_id       TEXT    PRIMARY KEY CHECK (draft_id LIKE 'case-draft\_%' ESCAPE '\'),
    query          TEXT    NOT NULL CHECK (query IN
                       ('REPEATED_FILE_READ', 'REPEATED_TOOL_ERRORS',
                        'RECALLED_THEN_CONTRADICTED', 'TOOL_OUTPUT_DOMINATES_CONTEXT',
                        'UNUSED_CHILD_RESULTS', 'ROUTE_CHANGES', 'REPEATED_DENIAL',
                        'SIBLING_SAME_SEARCH', 'SIBLING_SAME_FILES', 'SIBLING_SAME_HYPOTHESIS',
                        'CHILD_RESULT_UNUSED')),
    finding_ids    TEXT    NOT NULL CHECK (json_valid(finding_ids) AND json_type(finding_ids) = 'array'),
    author         TEXT    NOT NULL CHECK (author IN ('EVAL_AGENT', 'SKELETON')),
    spent_micros   INTEGER NOT NULL CHECK (spent_micros >= 0),
    created_at     TEXT    NOT NULL
) STRICT;

CREATE INDEX case_drafts_query_idx ON case_drafts(query, created_at);

CREATE TABLE draft_decisions (
    draft_id       TEXT    PRIMARY KEY REFERENCES case_drafts(draft_id),
    decision       TEXT    NOT NULL CHECK (decision IN ('ACCEPTED', 'REJECTED')),
    case_id        TEXT,
    case_version   INTEGER CHECK (case_version >= 1),
    decided_by     TEXT    NOT NULL,
    decided_at     TEXT    NOT NULL,
    CHECK ((decision = 'ACCEPTED') = (case_id IS NOT NULL AND case_version IS NOT NULL))
) STRICT;

CREATE TRIGGER mining_runs_no_update BEFORE UPDATE ON mining_runs
BEGIN
    SELECT RAISE(ABORT, 'a mining run is immutable');
END;
CREATE TRIGGER mining_findings_no_update BEFORE UPDATE ON mining_findings
BEGIN
    SELECT RAISE(ABORT, 'a finding is immutable');
END;
CREATE TRIGGER case_drafts_no_update BEFORE UPDATE ON case_drafts
BEGIN
    SELECT RAISE(ABORT, 'a draft is immutable');
END;
CREATE TRIGGER draft_decisions_no_update BEFORE UPDATE ON draft_decisions
BEGIN
    SELECT RAISE(ABORT, 'a decision is made once');
END;
CREATE TRIGGER draft_decisions_no_delete BEFORE DELETE ON draft_decisions
BEGIN
    SELECT RAISE(ABORT, 'a decision is made once');
END;
