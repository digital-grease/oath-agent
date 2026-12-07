-- A root turn's own allocation.
--
--   * `budgets` is rebuilt, by SQLite's procedure, with foreign key
--     enforcement off and checked before the migration commits, keeping
--     every row: its owner kinds admit `TURN`, the budget a root turn was
--     admitted with, and it gains `max_no_progress_iterations`, bound, for such
--     a budget. NULL on every row before, none of which recorded one.
--   * `turns` gains `intent`, whether a person watches the turn, and
--     `budget_id`, its allocation, set together for a root turn admitted
--     from this migration on and NULL on every turn before and on every
--     child's: a turn without an allocation runs within its host's limits
--     now, as every turn did.
--
-- Numbered 0048, the next after 0047. No event payload's schema version
-- moves: `turn.started`'s `intent` and `budget_id` are optional members.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- Budgets: `TURN` joins the owner kinds
-- ------------------------------------------------------------------------------

CREATE TABLE budgets_rebuilt (
    id                          TEXT PRIMARY KEY,
    owner_kind                  TEXT NOT NULL
        CHECK (owner_kind IN ('SESSION', 'TASK', 'AGENT', 'TURN')),
    owner_id                    TEXT NOT NULL,
    parent_budget_id            TEXT REFERENCES budgets(id),
    max_cost_micros             INTEGER CHECK (max_cost_micros >= 0),
    max_input_tokens            INTEGER CHECK (max_input_tokens >= 0),
    max_output_tokens           INTEGER CHECK (max_output_tokens >= 0),
    max_calls                   INTEGER CHECK (max_calls >= 0),
    max_tool_calls              INTEGER CHECK (max_tool_calls >= 0),
    max_wall_time_ms            INTEGER CHECK (max_wall_time_ms >= 0),
    max_children                INTEGER CHECK (max_children >= 0),
    max_concurrency             INTEGER CHECK (max_concurrency >= 0),
    max_external_calls          INTEGER CHECK (max_external_calls >= 0),
    created_at                  TEXT NOT NULL,
    -- Bound, a root turn's alone.
    max_no_progress_iterations  INTEGER
        CHECK (max_no_progress_iterations IS NULL OR max_no_progress_iterations >= 1),
    CHECK (max_no_progress_iterations IS NULL OR owner_kind = 'TURN')
) STRICT;

INSERT INTO budgets_rebuilt
    (id, owner_kind, owner_id, parent_budget_id, max_cost_micros, max_input_tokens,
     max_output_tokens, max_calls, max_tool_calls, max_wall_time_ms, max_children,
     max_concurrency, max_external_calls, created_at)
SELECT id, owner_kind, owner_id, parent_budget_id, max_cost_micros, max_input_tokens,
       max_output_tokens, max_calls, max_tool_calls, max_wall_time_ms, max_children,
       max_concurrency, max_external_calls, created_at
FROM budgets;

DROP TABLE budgets;
ALTER TABLE budgets_rebuilt RENAME TO budgets;

CREATE INDEX budgets_owner_idx ON budgets(owner_kind, owner_id);
CREATE INDEX budgets_parent_idx ON budgets(parent_budget_id);

-- ------------------------------------------------------------------------------
-- Turns: a root turn's intent and its allocation, set together
-- ------------------------------------------------------------------------------

ALTER TABLE turns ADD COLUMN intent TEXT CHECK (
    intent IS NULL OR intent IN ('INTERACTIVE', 'UNATTENDED'));

ALTER TABLE turns ADD COLUMN budget_id TEXT REFERENCES budgets(id) CHECK (
    (budget_id IS NULL) = (intent IS NULL));
