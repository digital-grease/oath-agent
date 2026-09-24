-- Capability grants, policy rules, approval requests, and workspace trust.
--
-- 0001 deferred these because their columns were not settled. The
-- pre-Milestone-3 reconciliation settled them, in three rounds, before this file
-- was written, so what follows is transcription rather than design:
-- is where each choice below was made or recorded as provisional.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables. Three more, particular to authority:
--
--   * a sum-typed domain field whose variants each carry one identifier is
--     stored as a `*_kind` column and a `*_id` column, not as JSON. JSON away
--     from identity, relationships and authority, and these are all three. The
--     domain still has one typed field (`subject`, `scope`); two columns are how
--     storage normalizes it, which leaves to this document's discretion;
--   * a resource scope, and a rule's resource matcher, are stored as JSON. Both
--     are provisional (reconciliation) and open, and a column layout would be a
--     guess at shapes that do not exist yet. Every read decodes the JSON through
--     the typed domain value and refuses what does not decode, so a malformed
--     scope is a corrupt row rather than a broad one;
--   * a grant's quantitative constraints are columns, because they are
--     authority and each has one scalar shape.
--
-- No cascades anywhere. A revoked grant, a resolved approval, and a withdrawn
-- trust are all history that the audit questions exist to answer.

-- ------------------------------------------------------------------------------
-- Capability grants
-- ------------------------------------------------------------------------------

CREATE TABLE capability_grants (
    id                     TEXT PRIMARY KEY,
    principal_id           TEXT NOT NULL REFERENCES principals(id),
    -- `GrantSubject`. Not a foreign key: a subject is an agent or a process, and
    -- one column cannot reference two tables.
    subject_kind           TEXT NOT NULL,
    subject_id             TEXT NOT NULL,
    capability             TEXT NOT NULL,
    resource_scope         TEXT NOT NULL CHECK (json_valid(resource_scope)),
    -- `GrantConstraints`, one column per bound. NULL is "unbounded at this
    -- level", which is what the domain's `None` means.
    max_bytes              INTEGER CHECK (max_bytes >= 0),
    max_operations         INTEGER CHECK (max_operations >= 0),
    read_only              INTEGER NOT NULL CHECK (read_only IN (0, 1)),
    rate_limit_per_minute  INTEGER CHECK (rate_limit_per_minute >= 0),
    -- `GrantIssuer`: the rule, approval, or parent grant that authorized it.
    issuer_kind            TEXT NOT NULL,
    issuer_id              TEXT NOT NULL,
    -- Required (answered 2026-09-20). Fixed here, before any row exists, so the
    -- column never needs a backfill decision.
    reason                 TEXT NOT NULL,
    parent_grant_id        TEXT REFERENCES capability_grants(id),
    lifetime               TEXT NOT NULL,
    delegation_allowed     INTEGER NOT NULL CHECK (delegation_allowed IN (0, 1)),
    delegation_max_depth   INTEGER NOT NULL CHECK (delegation_max_depth >= 0),
    created_at             TEXT NOT NULL,
    expires_at             TEXT,
    consumed_at            TEXT,
    status                 TEXT NOT NULL,
    -- A spent grant says when it was spent, and only a spent one does. One-use
    -- consumption is atomic, and a row claiming one without the other would be a
    -- consumption nobody can date or a date nobody consumed.
    CHECK ((status = 'CONSUMED') = (consumed_at IS NOT NULL)),
    -- A time lease with no end is not a lease. Refused rather than read as
    -- "leased forever", which is the immortal grant out.
    CHECK (lifetime <> 'TIME_LEASE' OR expires_at IS NOT NULL),
    -- A delegated grant's issuer IS its parent. The two fields say one fact
    -- twice, so storage refuses a row where they disagree.
    CHECK (issuer_kind <> 'DELEGATION' OR parent_grant_id = issuer_id)
) STRICT;

-- What does this subject hold now? The broker's question on every check.
CREATE INDEX capability_grants_subject_idx
    ON capability_grants(subject_kind, subject_id, status);
-- Which grants were derived from this one? Revocation propagates down it
-- (invariant 6).
CREATE INDEX capability_grants_parent_idx ON capability_grants(parent_grant_id);
-- Which grants are still live? Startup revalidation.
CREATE INDEX capability_grants_active_idx ON capability_grants(status)
    WHERE status = 'ACTIVE';

-- ------------------------------------------------------------------------------
-- Policy rules
-- ------------------------------------------------------------------------------

CREATE TABLE policy_rules (
    id                     TEXT PRIMARY KEY,
    -- `PolicyScope`. GLOBAL names no instance; every other scope names one, and
    -- storage holds the two to that.
    scope_kind             TEXT NOT NULL,
    scope_id               TEXT,
    effect                 TEXT NOT NULL,
    -- `PolicyMatcher`: the capability as a column, so rules can be found by what
    -- they speak about, and the provisional resource matcher as JSON.
    capability             TEXT NOT NULL,
    resource_match         TEXT NOT NULL CHECK (json_valid(resource_match)),
    max_bytes              INTEGER CHECK (max_bytes >= 0),
    max_operations         INTEGER CHECK (max_operations >= 0),
    read_only              INTEGER NOT NULL CHECK (read_only IN (0, 1)),
    rate_limit_per_minute  INTEGER CHECK (rate_limit_per_minute >= 0),
    -- `PolicyLayer`, the closed ordered vocabulary.
    source                 TEXT NOT NULL,
    priority               INTEGER NOT NULL,
    -- Origin trust, recorded at load. NOT NULL with no default: a rule whose
    -- origin nobody recorded must not quietly become trusted, and a default of
    -- untrusted would hide the same omission the other way.
    trusted                INTEGER NOT NULL CHECK (trusted IN (0, 1)),
    created_at             TEXT NOT NULL,
    CHECK ((scope_kind = 'GLOBAL') = (scope_id IS NULL))
) STRICT;

CREATE INDEX policy_rules_capability_idx ON policy_rules(capability);

-- ------------------------------------------------------------------------------
-- Approval requests
-- ------------------------------------------------------------------------------

CREATE TABLE approval_requests (
    id                     TEXT PRIMARY KEY,
    principal_id           TEXT NOT NULL REFERENCES principals(id),
    requesting_agent_id    TEXT NOT NULL REFERENCES agents(id),
    task_id                TEXT NOT NULL REFERENCES tasks(id),
    operation_id           TEXT REFERENCES operations(id),
    capability             TEXT NOT NULL,
    resource_scope         TEXT NOT NULL CHECK (json_valid(resource_scope)),
    reason                 TEXT NOT NULL,
    risk                   TEXT NOT NULL,
    status                 TEXT NOT NULL,
    created_at             TEXT NOT NULL,
    resolved_at            TEXT,
    resolution             TEXT,
    -- `resolution?` and `resolved_at?` are set together, and only when `status`
    -- is RESOLVED. An expired or cancelled request carries no resolution and
    -- never acquires one; that is what keeps "nobody answered" distinct from
    -- "somebody said no".
    CHECK ((resolution IS NULL) = (resolved_at IS NULL)),
    CHECK ((status = 'RESOLVED') = (resolution IS NOT NULL))
) STRICT;

-- What is waiting for a person?
CREATE INDEX approval_requests_pending_idx ON approval_requests(created_at)
    WHERE status = 'PENDING';
CREATE INDEX approval_requests_task_idx ON approval_requests(task_id, created_at);

-- ------------------------------------------------------------------------------
-- Workspace trust
-- ------------------------------------------------------------------------------

-- Keyed by the repository subject, not by `workspace_id`: trust is granted to a
-- repository and a workspace is a per-session view of one.
CREATE TABLE workspace_trust (
    id                     TEXT PRIMARY KEY,
    -- `WorkspaceTrustSubject`: REPOSITORY_PATH, REPOSITORY_IDENTITY, or
    -- REPOSITORY_REVISION, and the value it is spelled after.
    subject_kind           TEXT NOT NULL,
    subject_value          TEXT NOT NULL CHECK (length(trim(subject_value)) > 0),
    granted_by             TEXT NOT NULL REFERENCES principals(id),
    granted_at             TEXT NOT NULL,
    revoked_at             TEXT
) STRICT;

-- At most one record in force per subject. A revoked record keeps its row, so
-- the uniqueness is over unrevoked rows only, which is what lets a repository
-- be trusted again after trust was withdrawn without erasing that it once was.
CREATE UNIQUE INDEX workspace_trust_subject_idx
    ON workspace_trust(subject_kind, subject_value)
    WHERE revoked_at IS NULL;
