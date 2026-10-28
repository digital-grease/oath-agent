-- Proposals and their fate. A proposal is recorded once, with the experiment
-- that tried it when the host accepted it for trial; one set aside, refused by
-- the host or rejected by the person, keeps its reason, so the next proposer
-- can tell a disproven hypothesis from a broken one. A promotion is the
-- `promotions` row of its experiment. Nothing here is ever changed or removed.

CREATE TABLE proposals (
    proposal_id    TEXT    PRIMARY KEY CHECK (proposal_id LIKE 'proposal\_%' ESCAPE '\'),
    surface        TEXT    NOT NULL CHECK (surface IN
                       ('PROFILE', 'MEMORY_RANKING', 'RECALL_REQUESTS', 'CONTEXT_BUDGET',
                        'TOOL_PRESENTATION')),
    author         TEXT    NOT NULL CHECK (author IN ('PROPOSER', 'PERSON')),
    experiment_id  TEXT    UNIQUE REFERENCES experiments(experiment_id),
    spent_micros   INTEGER NOT NULL CHECK (spent_micros >= 0),
    created_at     TEXT    NOT NULL
) STRICT;

CREATE INDEX proposals_surface_idx ON proposals(surface, created_at);

CREATE TABLE proposal_decisions (
    proposal_id    TEXT    PRIMARY KEY REFERENCES proposals(proposal_id),
    decision       TEXT    NOT NULL CHECK (decision IN ('REFUSED', 'REJECTED')),
    reason         TEXT    NOT NULL CHECK (length(CAST(reason AS BLOB)) BETWEEN 1 AND 1024),
    decided_by     TEXT    NOT NULL,
    decided_at     TEXT    NOT NULL
) STRICT;

-- What evaluation's models cost, one row for each run that used one: a
-- draft, a proposal, or a proposer's run that proposed nothing, which the
-- person's monthly evaluation budget sums; and a live judge's judging of an
-- experiment's runs, which that experiment's ceiling counts across its phases.
CREATE TABLE evaluation_spending (
    seq            INTEGER PRIMARY KEY,
    purpose        TEXT    NOT NULL CHECK (purpose IN ('DRAFT', 'PROPOSAL', 'JUDGING')),
    subject        TEXT    NOT NULL CHECK (length(CAST(subject AS BLOB)) BETWEEN 1 AND 128),
    spent_micros   INTEGER NOT NULL CHECK (spent_micros >= 0),
    spent_at       TEXT    NOT NULL
) STRICT;

CREATE INDEX evaluation_spending_at_idx ON evaluation_spending(spent_at);

CREATE TRIGGER evaluation_spending_no_update BEFORE UPDATE ON evaluation_spending
BEGIN
    SELECT RAISE(ABORT, 'spending is append-only');
END;
CREATE TRIGGER evaluation_spending_no_delete BEFORE DELETE ON evaluation_spending
BEGIN
    SELECT RAISE(ABORT, 'spending is append-only');
END;

CREATE TRIGGER proposals_no_update BEFORE UPDATE ON proposals
BEGIN
    SELECT RAISE(ABORT, 'a proposal is immutable');
END;
CREATE TRIGGER proposals_no_delete BEFORE DELETE ON proposals
BEGIN
    SELECT RAISE(ABORT, 'a proposal stays in the history');
END;
CREATE TRIGGER proposal_decisions_no_update BEFORE UPDATE ON proposal_decisions
BEGIN
    SELECT RAISE(ABORT, 'a decision is made once');
END;
CREATE TRIGGER proposal_decisions_no_delete BEFORE DELETE ON proposal_decisions
BEGIN
    SELECT RAISE(ABORT, 'a proposal stays in the history');
END;
