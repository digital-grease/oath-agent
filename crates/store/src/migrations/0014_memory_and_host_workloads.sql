-- Native memory, and inference a host workload makes.
--
-- On 2026-10-04, settled. Every canonical row here is written by an event in
-- the same commit; the full-text and vector indexes are derived and
-- rebuildable.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.
--
-- This migration rebuilds `context_demands` and `context_manifests`, which
-- other tables reference, so it runs with foreign-key enforcement off and is
-- checked before it commits.

-- ------------------------------------------------------------------------------
-- A host workload's demand and manifest name no turn and no agent. Every other's
-- names both.
-- ------------------------------------------------------------------------------

CREATE TABLE context_demands_rebuilt (
    id                          TEXT PRIMARY KEY,
    session_id                  TEXT NOT NULL REFERENCES sessions(id),
    turn_id                     TEXT,
    agent_id                    TEXT,
    task_id                     TEXT,
    estimated_mandatory_tokens  INTEGER NOT NULL,
    estimated_desired_tokens    INTEGER NOT NULL,
    expected_output_tokens      INTEGER NOT NULL,
    minimum_output_capacity     INTEGER,
    structured_output_required  INTEGER NOT NULL,
    stable_prefix_fingerprint   TEXT,
    cache_affinity_hint         TEXT,
    mandatory_semantic_roles    TEXT NOT NULL,
    modality_requirements       TEXT NOT NULL,
    tool_requirements           TEXT NOT NULL,
    created_at                  TEXT NOT NULL,
    -- An agent's turn names both; a host workload neither.
    CHECK ((turn_id IS NULL) = (agent_id IS NULL))
) STRICT;

INSERT INTO context_demands_rebuilt
    SELECT id, session_id, turn_id, agent_id, task_id,
           estimated_mandatory_tokens, estimated_desired_tokens,
           expected_output_tokens, minimum_output_capacity,
           structured_output_required, stable_prefix_fingerprint,
           cache_affinity_hint, mandatory_semantic_roles,
           modality_requirements, tool_requirements, created_at
    FROM context_demands;

DROP TABLE context_demands;
ALTER TABLE context_demands_rebuilt RENAME TO context_demands;
CREATE INDEX context_demands_turn_idx ON context_demands(turn_id);

CREATE TABLE context_manifests_rebuilt (
    id                            TEXT PRIMARY KEY,
    session_id                    TEXT NOT NULL REFERENCES sessions(id),
    turn_id                       TEXT,
    agent_id                      TEXT,
    task_id                       TEXT,
    context_demand_id             TEXT NOT NULL REFERENCES context_demands(id),
    route_decision_id             TEXT NOT NULL REFERENCES route_decisions(id),
    model_constraints_fingerprint TEXT NOT NULL,
    context_limit                 INTEGER NOT NULL,
    input_budget                  INTEGER NOT NULL,
    output_reserve                INTEGER NOT NULL,
    selected_fragments            TEXT NOT NULL,
    excluded_candidates           TEXT NOT NULL,
    created_at                    TEXT NOT NULL,
    excluded_candidates_coverage  TEXT NOT NULL DEFAULT 'UNKNOWN',
    CHECK ((turn_id IS NULL) = (agent_id IS NULL))
) STRICT;

INSERT INTO context_manifests_rebuilt
    SELECT id, session_id, turn_id, agent_id, task_id, context_demand_id,
           route_decision_id, model_constraints_fingerprint, context_limit,
           input_budget, output_reserve, selected_fragments,
           excluded_candidates, created_at, excluded_candidates_coverage
    FROM context_manifests;

DROP TABLE context_manifests;
ALTER TABLE context_manifests_rebuilt RENAME TO context_manifests;
CREATE INDEX context_manifests_turn_idx ON context_manifests(turn_id);

-- ------------------------------------------------------------------------------
-- Memories
-- ------------------------------------------------------------------------------

CREATE TABLE memories (
    id                  TEXT PRIMARY KEY,
    type                TEXT NOT NULL CHECK (type IN
        ('FACT', 'DECISION', 'CONSTRAINT', 'PREFERENCE', 'OBSERVATION',
         'HYPOTHESIS', 'KNOWN_FAILURE', 'PROCEDURE', 'EPISODE', 'OPEN_QUESTION')),
    subtype             TEXT,
    -- Empty only once forgotten.
    content             TEXT NOT NULL,
    importance          REAL NOT NULL CHECK (importance BETWEEN 0 AND 1),
    confidence          REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    authority           TEXT NOT NULL CHECK (authority IN
        ('SPECULATION', 'SUBAGENT_INFERENCE', 'AGENT_INFERENCE',
         'MULTI_AGENT_INFERENCE', 'EXTERNAL_SOURCE', 'AUTHORITATIVE_EXTERNAL',
         'REPOSITORY_DIRECT', 'TEST_REPRODUCED', 'TOOL_DIRECT_OBSERVATION',
         'USER_CONFIRMED', 'USER_EXPLICIT')),
    veracity            TEXT NOT NULL CHECK (veracity IN ('UNVERIFIED', 'VERIFIED', 'RETRACTED')),
    currency            TEXT NOT NULL CHECK (currency IN ('ACTIVE', 'SUPERSEDED', 'EXPIRED')),
    retention_tier      TEXT NOT NULL CHECK (retention_tier IN
        ('PINNED', 'DURABLE', 'NORMAL', 'WORKING', 'EPHEMERAL')),
    retrieval_priority  REAL NOT NULL CHECK (retrieval_priority BETWEEN 0 AND 1),
    visibility          TEXT NOT NULL CHECK (visibility IN
        ('SHARED_CANONICAL', 'TASK_TREE', 'AGENT_PRIVATE')),
    valid_from          TEXT,
    valid_until         TEXT,
    last_verified_at    TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    last_accessed_at    TEXT,
    access_count        INTEGER NOT NULL CHECK (access_count >= 0),
    created_by          TEXT NOT NULL CHECK (created_by IN
        ('PERSON', 'RULES', 'MODEL_CURATOR', 'CONSOLIDATION')),
    curator_version     TEXT,
    forgotten_at        TEXT,
    CHECK ((forgotten_at IS NULL) = (content <> '')),
    CHECK (currency <> 'SUPERSEDED' OR valid_until IS NOT NULL),
    CHECK (veracity <> 'RETRACTED' OR confidence = 0)
) STRICT;

CREATE INDEX memories_current_idx ON memories(currency, veracity);

-- One row per binding, so eligibility is a query over bindings rather than a
-- parse of a field.
CREATE TABLE memory_scope_bindings (
    memory_id  TEXT NOT NULL REFERENCES memories(id),
    kind       TEXT NOT NULL CHECK (kind IN ('GLOBAL', 'USER', 'PROJECT', 'TASK', 'SESSION')),
    scope_id   TEXT,
    PRIMARY KEY (memory_id, kind),
    CHECK ((kind = 'GLOBAL') = (scope_id IS NULL))
) STRICT;

CREATE INDEX memory_scope_bindings_scope_idx ON memory_scope_bindings(kind, scope_id);

CREATE TABLE memory_entities (
    memory_id  TEXT NOT NULL REFERENCES memories(id),
    entity     TEXT NOT NULL CHECK (entity <> ''),
    PRIMARY KEY (memory_id, entity)
) STRICT;

CREATE INDEX memory_entities_entity_idx ON memory_entities(entity);

CREATE TABLE memory_tags (
    memory_id  TEXT NOT NULL REFERENCES memories(id),
    tag        TEXT NOT NULL CHECK (tag <> ''),
    PRIMARY KEY (memory_id, tag)
) STRICT;

-- ------------------------------------------------------------------------------
-- Evidence and relations
-- ------------------------------------------------------------------------------

CREATE TABLE memory_evidence (
    memory_id              TEXT NOT NULL REFERENCES memories(id),
    evidence_kind          TEXT NOT NULL CHECK (evidence_kind IN ('EVENT', 'ARTIFACT', 'MEMORY')),
    evidence_id            TEXT NOT NULL,
    relation               TEXT NOT NULL CHECK (relation IN
        ('SUPPORTS', 'CONTRADICTS', 'DERIVED_FROM', 'VERIFIES', 'INVALIDATES',
         'CONTEXTUALIZES')),
    authority              TEXT NOT NULL CHECK (authority IN
        ('SPECULATION', 'SUBAGENT_INFERENCE', 'AGENT_INFERENCE',
         'MULTI_AGENT_INFERENCE', 'EXTERNAL_SOURCE', 'AUTHORITATIVE_EXTERNAL',
         'REPOSITORY_DIRECT', 'TEST_REPRODUCED', 'TOOL_DIRECT_OBSERVATION',
         'USER_CONFIRMED', 'USER_EXPLICIT')),
    independent_family_id  TEXT NOT NULL CHECK (independent_family_id <> ''),
    weight                 REAL CHECK (weight IS NULL OR weight BETWEEN 0 AND 1),
    PRIMARY KEY (memory_id, evidence_kind, evidence_id, relation)
) STRICT;

CREATE INDEX memory_evidence_source_idx ON memory_evidence(evidence_kind, evidence_id);

CREATE TABLE memory_relations (
    source_memory_id  TEXT NOT NULL REFERENCES memories(id),
    relation          TEXT NOT NULL CHECK (relation IN
        ('SUPPORTS', 'CONTRADICTS', 'SUPERSEDES', 'DERIVED_FROM', 'DEPENDS_ON',
         'RELATES_TO', 'CAUSED_BY', 'RESOLVED_BY', 'IMPLEMENTS', 'PART_OF')),
    target_memory_id  TEXT NOT NULL REFERENCES memories(id),
    created_at        TEXT NOT NULL,
    source_event_id   TEXT NOT NULL,
    PRIMARY KEY (source_memory_id, relation, target_memory_id),
    CHECK (source_memory_id <> target_memory_id)
) STRICT;

CREATE INDEX memory_relations_target_idx ON memory_relations(target_memory_id, relation);

-- ------------------------------------------------------------------------------
-- Proposals and their curation
-- ------------------------------------------------------------------------------

CREATE TABLE memory_proposals (
    id                TEXT PRIMARY KEY,
    proposed_by       TEXT NOT NULL CHECK (proposed_by IN ('AGENT', 'PERSON', 'RULES', 'CONSOLIDATION')),
    proposed_type     TEXT NOT NULL CHECK (proposed_type IN
        ('FACT', 'DECISION', 'CONSTRAINT', 'PREFERENCE', 'OBSERVATION',
         'HYPOTHESIS', 'KNOWN_FAILURE', 'PROCEDURE', 'EPISODE', 'OPEN_QUESTION')),
    -- Empty only once forgotten.
    proposed_content  TEXT NOT NULL,
    authority         TEXT NOT NULL CHECK (authority IN
        ('SPECULATION', 'SUBAGENT_INFERENCE', 'AGENT_INFERENCE',
         'MULTI_AGENT_INFERENCE', 'EXTERNAL_SOURCE', 'AUTHORITATIVE_EXTERNAL',
         'REPOSITORY_DIRECT', 'TEST_REPRODUCED', 'TOOL_DIRECT_OBSERVATION',
         'USER_CONFIRMED', 'USER_EXPLICIT')),
    rationale         TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN
        ('PROPOSED', 'SHADOW', 'ACCEPTED', 'REJECTED', 'MERGED', 'SUPERSEDED')),
    memory_id         TEXT REFERENCES memories(id),
    created_at        TEXT NOT NULL,
    decided_at        TEXT,
    forgotten_at      TEXT,
    CHECK ((status = 'PROPOSED') = (decided_at IS NULL)),
    CHECK (status NOT IN ('ACCEPTED', 'MERGED') OR memory_id IS NOT NULL),
    CHECK ((forgotten_at IS NULL) = (proposed_content <> ''))
) STRICT;

CREATE INDEX memory_proposals_status_idx ON memory_proposals(status);

-- `source_events[]`, in order.
CREATE TABLE memory_proposal_sources (
    proposal_id  TEXT NOT NULL REFERENCES memory_proposals(id),
    position     INTEGER NOT NULL CHECK (position >= 0),
    event_id     TEXT NOT NULL REFERENCES events(id),
    PRIMARY KEY (proposal_id, position)
) STRICT;

CREATE INDEX memory_proposal_sources_event_idx ON memory_proposal_sources(event_id);

-- `proposed_scope?`: no rows while the person is still asked.
CREATE TABLE memory_proposal_scope_bindings (
    proposal_id  TEXT NOT NULL REFERENCES memory_proposals(id),
    kind         TEXT NOT NULL CHECK (kind IN ('GLOBAL', 'USER', 'PROJECT', 'TASK', 'SESSION')),
    scope_id     TEXT,
    PRIMARY KEY (proposal_id, kind),
    CHECK ((kind = 'GLOBAL') = (scope_id IS NULL))
) STRICT;

CREATE TABLE memory_proposal_entities (
    proposal_id  TEXT NOT NULL REFERENCES memory_proposals(id),
    entity       TEXT NOT NULL CHECK (entity <> ''),
    PRIMARY KEY (proposal_id, entity)
) STRICT;

CREATE TABLE memory_curations (
    id               TEXT PRIMARY KEY,
    proposal_id      TEXT NOT NULL REFERENCES memory_proposals(id),
    action           TEXT NOT NULL CHECK (action IN
        ('REJECT', 'KEEP_SHADOW', 'PROMOTE', 'MERGE', 'SUPERSEDE')),
    curator          TEXT NOT NULL CHECK (curator IN ('RULES', 'MODEL')),
    curator_version  TEXT NOT NULL CHECK (curator_version <> ''),
    memory_id        TEXT REFERENCES memories(id),
    reason           TEXT NOT NULL,
    decided_at       TEXT NOT NULL,
    CHECK ((action IN ('PROMOTE', 'MERGE', 'SUPERSEDE')) = (memory_id IS NOT NULL))
) STRICT;

CREATE INDEX memory_curations_proposal_idx ON memory_curations(proposal_id);

-- ------------------------------------------------------------------------------
-- Episodes
-- ------------------------------------------------------------------------------

CREATE TABLE episode_details (
    memory_id            TEXT PRIMARY KEY REFERENCES memories(id),
    session_id           TEXT NOT NULL REFERENCES sessions(id),
    task_id              TEXT,
    started_at           TEXT NOT NULL,
    ended_at             TEXT NOT NULL,
    objective            TEXT NOT NULL,
    approach             TEXT NOT NULL,
    outcome              TEXT NOT NULL,
    -- Read whole, as an episode is; never queried element by element.
    failures             TEXT NOT NULL,
    decision_memory_ids  TEXT NOT NULL,
    artifact_ids         TEXT NOT NULL,
    unresolved           TEXT NOT NULL,
    first_event_id       TEXT NOT NULL REFERENCES events(id),
    last_event_id        TEXT NOT NULL REFERENCES events(id),
    -- Idempotent by range: one episode per covered range.
    UNIQUE (session_id, first_event_id, last_event_id)
) STRICT;

-- ------------------------------------------------------------------------------
-- Scope questions
-- ------------------------------------------------------------------------------

CREATE TABLE memory_scope_questions (
    id           TEXT PRIMARY KEY,
    proposal_id  TEXT NOT NULL REFERENCES memory_proposals(id),
    session_id   TEXT NOT NULL REFERENCES sessions(id),
    status       TEXT NOT NULL CHECK (status IN ('PENDING', 'ANSWERED', 'WITHDRAWN')),
    answer       TEXT CHECK (answer IS NULL OR answer IN ('PROJECT', 'EVERYWHERE')),
    asked_at     TEXT NOT NULL,
    answered_at  TEXT,
    CHECK ((status = 'ANSWERED') = (answer IS NOT NULL)),
    CHECK ((status = 'ANSWERED') = (answered_at IS NOT NULL))
) STRICT;

-- One question per proposal.
CREATE UNIQUE INDEX memory_scope_questions_proposal_idx ON memory_scope_questions(proposal_id);
CREATE INDEX memory_scope_questions_pending_idx ON memory_scope_questions(session_id, status);

-- ------------------------------------------------------------------------------
-- Embedding spaces and the derived indexes
-- ------------------------------------------------------------------------------

CREATE TABLE embedding_spaces (
    id          TEXT PRIMARY KEY,
    source      TEXT NOT NULL CHECK (source IN ('ENDPOINT', 'LOCAL')),
    model       TEXT NOT NULL CHECK (model <> ''),
    deployment  TEXT NOT NULL CHECK (deployment <> ''),
    dimensions  INTEGER NOT NULL CHECK (dimensions > 0),
    created_at  TEXT NOT NULL,
    UNIQUE (source, model, deployment, dimensions)
) STRICT;

-- Derived: one vector per memory or shadow proposal per space, little-endian
-- f32. Rebuilt from canonical memory; deleting it loses nothing canonical.
CREATE TABLE memory_vectors (
    owner_kind  TEXT NOT NULL CHECK (owner_kind IN ('MEMORY', 'PROPOSAL')),
    owner_id    TEXT NOT NULL,
    space_id    TEXT NOT NULL REFERENCES embedding_spaces(id),
    vector      BLOB NOT NULL,
    PRIMARY KEY (owner_kind, owner_id, space_id)
) STRICT;

-- Derived: full-text over memories and shadow proposals.
CREATE VIRTUAL TABLE memory_fts USING fts5(
    owner_kind UNINDEXED,
    owner_id UNINDEXED,
    content,
    tokenize = 'unicode61 remove_diacritics 2'
);
