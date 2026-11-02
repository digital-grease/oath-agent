-- Its records.
--
-- Four changes, none rebuilding a table:
--
-- 1. Each stored task's contract terms gain their origin. A term was a bare
--    string; it becomes an object, `text` and `origin` when it can be told
--    (`ContractConstraint`). A root task, one with no parent, no fork and no
--    restart, holds the terms its person gave when it was created: `PERSON` for
--    each. Any other task's terms are copies the host made, at a child's
--    admission, a fork's cut or a restart, of its chain's terms and of its
--    chain's recorded constraints' words, the chain being every task it
--    descends from through its parent, the task it was forked from and the task
--    it continues. Each is matched by its words: `PERSON` for a term of the
--    chain's first root, `PERSON_REFUSAL` for the content of a `USER_EXPLICIT`
--    constraint of a task in the chain, which only a person's answer no
--    records, `POLICY_REFUSAL` for any other recorded constraint's content, and
--    no origin otherwise. Where a term matches more than one, the lowest
--    standing wins, failing closed: a policy's refusal stands at the task's
--    state and a person's term or refusal above a trusted project's
--    instructions, so `POLICY_REFUSAL` is taken before either; between the
--    person's two, which stand alike, the term given at creation is taken
--    before the refusal. The array's order is kept. A term with no origin
--    stands where every term stood before.
-- 2. A context demand says whether its route must be local
--    (`local_deployment_required`): `0` for every demand before.
-- 3. `artifact_collection`, the one row recording how far a host's start
--    has examined the artifacts for the collection of what nothing
--    references: operational, like other cursors, and rebuildable, since
--    dropped, the next start examines every artifact again and removes nothing
--    more. Its position is the creation time and identity of the last artifact
--    examined, so a batch that ends among artifacts stored at the same instant
--    resumes after the last one examined rather than skipping its peers.
-- 4. An index on `artifacts(created_at, id)`, the collection's window in
--    that order.
--
-- A session's deletion is unchanged: it removes its tasks, whose terms go
-- with them, and neither new table nor column names a session.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

-- ------------------------------------------------------------------------------
-- 1. A contract term's origin
--    ------------------------------------------------------------------------------

-- Each task and every task it descends from, itself included.
CREATE TEMP TABLE m20_chain AS
WITH RECURSIVE
    link(id, next) AS (
        SELECT id, parent_task_id FROM tasks WHERE parent_task_id IS NOT NULL
        UNION ALL
        SELECT id, forked_from_task_id FROM tasks WHERE forked_from_task_id IS NOT NULL
        UNION ALL
        SELECT id, continues_task_id FROM tasks WHERE continues_task_id IS NOT NULL
    ),
    chain(task_id, ancestor_id) AS (
        SELECT id, id FROM tasks
        UNION
        SELECT chain.task_id, link.next
        FROM chain JOIN link ON link.id = chain.ancestor_id
    )
SELECT task_id, ancestor_id FROM chain;

-- Each stored term, by its place in its task's array, with its origin.
CREATE TEMP TABLE m20_terms AS
SELECT
    t.id AS task_id,
    term.key AS position,
    term.type AS type,
    term.value AS value,
    CASE
        WHEN term.type <> 'text' THEN NULL
        WHEN t.parent_task_id IS NULL
             AND t.forked_from_task_id IS NULL
             AND t.continues_task_id IS NULL THEN 'PERSON'
        WHEN EXISTS (
            SELECT 1 FROM m20_chain c
            JOIN task_constraints k ON k.task_id = c.ancestor_id
            WHERE c.task_id = t.id
              AND k.authority <> 'USER_EXPLICIT'
              AND k.content = term.value
        ) THEN 'POLICY_REFUSAL'
        WHEN EXISTS (
            SELECT 1 FROM m20_chain c
            JOIN tasks root ON root.id = c.ancestor_id
            JOIN json_each(root.initial_constraints) given
            WHERE c.task_id = t.id
              AND root.parent_task_id IS NULL
              AND root.forked_from_task_id IS NULL
              AND root.continues_task_id IS NULL
              AND given.type = 'text'
              AND given.value = term.value
        ) THEN 'PERSON'
        WHEN EXISTS (
            SELECT 1 FROM m20_chain c
            JOIN task_constraints k ON k.task_id = c.ancestor_id
            WHERE c.task_id = t.id
              AND k.authority = 'USER_EXPLICIT'
              AND k.content = term.value
        ) THEN 'PERSON_REFUSAL'
    END AS origin
FROM tasks t, json_each(t.initial_constraints) term;

-- A bare string becomes an object; anything already an object, which no
-- store before this one holds, is kept as it is.
UPDATE tasks SET initial_constraints = (
    SELECT json_group_array(
        json(
            CASE
                WHEN m.type <> 'text' THEN m.value
                WHEN m.origin IS NULL THEN json_object('text', m.value)
                ELSE json_object('text', m.value, 'origin', m.origin)
            END
        ) ORDER BY m.position
    )
    FROM m20_terms m
    WHERE m.task_id = tasks.id
)
WHERE json_array_length(initial_constraints) > 0;

DROP TABLE m20_terms;
DROP TABLE m20_chain;

-- ------------------------------------------------------------------------------
-- 2. A demand's locality
--    ------------------------------------------------------------------------------

ALTER TABLE context_demands ADD COLUMN local_deployment_required INTEGER NOT NULL DEFAULT 0
    CHECK (local_deployment_required IN (0, 1));

-- ------------------------------------------------------------------------------
-- 3. The collection's cursor
--    ------------------------------------------------------------------------------

CREATE TABLE artifact_collection (
    -- One row, or none before the first collection that examined anything.
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    -- When the last artifact examined was stored, and its identity: the
    -- next start examines only what is after it in that order. Not a
    -- reference, since the artifact may be the one removed.
    examined_through_at  TEXT NOT NULL,
    examined_through_id  TEXT NOT NULL CHECK (length(examined_through_id) > 0),
    -- When a collection last advanced it.
    collected_at         TEXT NOT NULL
) STRICT;

-- ------------------------------------------------------------------------------
-- 4. The collection's window
--    ------------------------------------------------------------------------------

CREATE INDEX artifacts_created_idx ON artifacts(created_at, id);
