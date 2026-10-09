-- Child agents: budgets, results, working memory, and the contract fields a
-- delegation fills.
--
-- Settled s of 2026-10-08. Each row commits with the event that records it.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- The contract fields a delegation fills. Typed values read and written whole
-- with the contract; a root task's are empty and live.
-- ------------------------------------------------------------------------------

ALTER TABLE tasks ADD COLUMN context_spec TEXT NOT NULL DEFAULT '{}';
ALTER TABLE tasks ADD COLUMN capability_request TEXT NOT NULL DEFAULT '[]';
ALTER TABLE tasks ADD COLUMN workspace_spec TEXT NOT NULL DEFAULT '{"mode":"LIVE_RW"}';

-- ------------------------------------------------------------------------------
-- The agent whose loop a turn is. Null only on turns written before.
-- ------------------------------------------------------------------------------

ALTER TABLE turns ADD COLUMN agent_id TEXT;

-- ------------------------------------------------------------------------------
-- An agent's authority is the set of grants whose subject it is: the single
-- grant identity is removed. No index or key names it.
-- ------------------------------------------------------------------------------

ALTER TABLE agents DROP COLUMN effective_grant_id;

-- ------------------------------------------------------------------------------
-- Every agent's budget. Limits only: spend is read from the ledger, so a crash
-- leaves nothing stale. One column per dimension, null where a dimension is not
-- constrained at this level.
-- ------------------------------------------------------------------------------

CREATE TABLE budgets (
    id                  TEXT PRIMARY KEY,
    owner_kind          TEXT NOT NULL CHECK (owner_kind IN ('SESSION', 'TASK', 'AGENT')),
    owner_id            TEXT NOT NULL,
    parent_budget_id    TEXT REFERENCES budgets(id),
    max_cost_micros     INTEGER CHECK (max_cost_micros >= 0),
    max_input_tokens    INTEGER CHECK (max_input_tokens >= 0),
    max_output_tokens   INTEGER CHECK (max_output_tokens >= 0),
    max_calls           INTEGER CHECK (max_calls >= 0),
    max_tool_calls      INTEGER CHECK (max_tool_calls >= 0),
    max_wall_time_ms    INTEGER CHECK (max_wall_time_ms >= 0),
    max_children        INTEGER CHECK (max_children >= 0),
    max_concurrency     INTEGER CHECK (max_concurrency >= 0),
    max_external_calls  INTEGER CHECK (max_external_calls >= 0),
    created_at          TEXT NOT NULL
) STRICT;

CREATE INDEX budgets_owner_idx ON budgets(owner_kind, owner_id);
CREATE INDEX budgets_parent_idx ON budgets(parent_budget_id);

-- ------------------------------------------------------------------------------
-- What a child handed back, one per child, with the whole value also stored as
-- the artifact the row names.
-- ------------------------------------------------------------------------------

CREATE TABLE agent_results (
    id                  TEXT PRIMARY KEY,
    agent_id            TEXT NOT NULL UNIQUE REFERENCES agents(id),
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    status              TEXT NOT NULL CHECK (status IN ('COMPLETED', 'FAILED', 'CANCELLED', 'LOST')),
    summary             TEXT NOT NULL,
    evidence            TEXT NOT NULL DEFAULT '[]',
    artifacts           TEXT NOT NULL DEFAULT '[]',
    changesets          TEXT NOT NULL DEFAULT '[]',
    unresolved          TEXT NOT NULL DEFAULT '[]',
    memory_proposals    TEXT NOT NULL DEFAULT '[]',
    usage               TEXT NOT NULL,
    artifact_id         TEXT NOT NULL REFERENCES artifacts(id),
    created_at          TEXT NOT NULL
) STRICT;

CREATE INDEX agent_results_task_idx ON agent_results(task_id);

CREATE TABLE agent_result_findings (
    id                  TEXT PRIMARY KEY,
    result_id           TEXT NOT NULL REFERENCES agent_results(id),
    ordinal             INTEGER NOT NULL CHECK (ordinal >= 0),
    claim               TEXT NOT NULL,
    epistemic_type      TEXT NOT NULL CHECK (epistemic_type IN
                            ('OBSERVATION', 'INFERENCE', 'HYPOTHESIS')),
    severity            TEXT,
    evidence_refs       TEXT NOT NULL DEFAULT '[]',
    unresolved_evidence INTEGER NOT NULL DEFAULT 0 CHECK (unresolved_evidence >= 0),
    scope               TEXT,
    UNIQUE (result_id, ordinal)
) STRICT;

-- ------------------------------------------------------------------------------
-- An agent's working memory: stored and disposable. Its words are also in the
-- artifact its note call stored; expiry empties `content` and purges that
-- artifact.
-- ------------------------------------------------------------------------------

CREATE TABLE working_memory (
    id                  TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL REFERENCES tasks(id),
    agent_id            TEXT NOT NULL REFERENCES agents(id),
    kind                TEXT NOT NULL CHECK (kind IN
                            ('TENTATIVE_HYPOTHESIS', 'PRIVATE_NOTE', 'RECALL_CUE',
                             'ATTENTION_FILE', 'ATTENTION_SYMBOL', 'PRIVATE_TODO',
                             'TENTATIVE_BLOCKER', 'TASK_STATE_REF')),
    content             TEXT NOT NULL,
    source_ref          TEXT,
    priority            REAL NOT NULL CHECK (priority >= 0 AND priority <= 1),
    status              TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED')),
    content_artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    created_at          TEXT NOT NULL,
    expires_at          TEXT,
    -- An expired item keeps its identity and nothing of its words.
    CHECK (status = 'ACTIVE' OR content = '')
) STRICT;

CREATE INDEX working_memory_agent_idx ON working_memory(agent_id, task_id, status);
