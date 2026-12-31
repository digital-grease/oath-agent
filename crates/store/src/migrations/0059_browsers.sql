-- Browsers the host runs for an agent.
--
--   * `processes.applied_syscall_filter_name` may be `BROWSER`, the filter that leaves a browser
--     the namespaces it confines each of its pages in. The column's check named `DEFAULT` alone,
--     and SQLite changes no check, so the pair is written again beside the old one and the old
--     one dropped. What each process ran under is as it was.
--
--   * `browser_runs`: each run of one, which pages it was for, its process, and why it ended.
--   * `page_checks`: what the host found of the checks an agent made of a page it serves.
--
-- Numbered 0059, the next 0058. No table is rebuilt.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

ALTER TABLE processes RENAME COLUMN applied_syscall_filter_version TO filter_version_before;
ALTER TABLE processes RENAME COLUMN applied_syscall_filter_name TO filter_name_before;

ALTER TABLE processes ADD COLUMN applied_syscall_filter_name TEXT CHECK (
    applied_syscall_filter_name IS NULL
    OR applied_syscall_filter_name IN ('DEFAULT', 'BROWSER'));
ALTER TABLE processes ADD COLUMN applied_syscall_filter_version INTEGER CHECK (
    (applied_syscall_filter_version IS NULL) = (applied_syscall_filter_name IS NULL)
    AND (applied_syscall_filter_version IS NULL OR applied_syscall_filter_version >= 1));

UPDATE processes
   SET applied_syscall_filter_name = filter_name_before,
       applied_syscall_filter_version = filter_version_before
 WHERE filter_name_before IS NOT NULL;

ALTER TABLE processes DROP COLUMN filter_version_before;
ALTER TABLE processes DROP COLUMN filter_name_before;

-- ------------------------------------------------------------------------------
-- Browsers
-- ------------------------------------------------------------------------------

-- One run of a browser for an agent. Its pages are recorded nowhere: they are gone with it.
CREATE TABLE browser_runs (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES sessions(id),
    agent_id    TEXT NOT NULL,
    task_id     TEXT NOT NULL REFERENCES tasks(id),
    pages       TEXT NOT NULL CHECK (pages IN ('OWN', 'WEB', 'NEAR', 'SIGNED_IN')),
    -- The site its person signed in to for it, of those pages alone.
    site        TEXT CHECK ((site IS NOT NULL) = (pages = 'SIGNED_IN') AND site <> ''),
    process_id  TEXT NOT NULL REFERENCES processes(id),
    started_at  TEXT NOT NULL,
    ended_at    TEXT,
    end_reason  TEXT CHECK (end_reason IS NULL OR end_reason IN
        ('FINISHED', 'IDLE', 'EVICTED', 'CRASHED', 'REQUESTED', 'SHUTDOWN', 'HOST_LOST')),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL))
) STRICT;

CREATE INDEX browser_runs_session_idx ON browser_runs(session_id);
CREATE INDEX browser_runs_running_idx ON browser_runs(started_at) WHERE ended_at IS NULL;

-- What the host found of the checks a list of steps made of each page its agent serves: whether
-- every one of them held. A verdict rests on them as on a command that ended well.
CREATE TABLE page_checks (
    operation_id  TEXT NOT NULL REFERENCES operations(id),
    page          TEXT NOT NULL CHECK (page <> ''),
    browser_id    TEXT NOT NULL REFERENCES browser_runs(id),
    held          INTEGER NOT NULL CHECK (held IN (0, 1)),
    checked_at    TEXT NOT NULL,
    PRIMARY KEY (operation_id, page)
) STRICT;

CREATE INDEX page_checks_browser_idx ON page_checks(browser_id);
