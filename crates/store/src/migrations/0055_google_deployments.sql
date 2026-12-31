-- Google as a provider.
--
-- One table is rebuilt to change a check, by SQLite's own procedure, with
-- foreign key enforcement off and checked before the migration commits,
-- keeping every row:
--
--   * `deployments`, its providers admitting `GOOGLE`, a deployment served over
--     Google's Interactions API.
--
-- Its columns are 0021's with 0022's, their checks unchanged.
--
-- Numbered 0055, the next after 0054. No event payload's schema version moves:
-- the new provider is a new value of an existing list.
--
-- Conventions are 0001's: canonical textual identifiers, STRICT tables, no
-- cascades.

CREATE TABLE deployments_google (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    model_id                TEXT NOT NULL REFERENCES models(id),
    provider                TEXT NOT NULL CHECK (provider IN
                                ('ANTHROPIC', 'OPENAI', 'GOOGLE', 'OPENAI_COMPATIBLE',
                                 'SCRIPTED')),
    endpoint                TEXT NOT NULL CHECK (length(endpoint) > 0),
    region                  TEXT,
    credential_binding_id   TEXT REFERENCES credential_bindings(id),
    credential_pool_id      TEXT,
    service_tier            TEXT,
    context_override        INTEGER CHECK (context_override IS NULL OR context_override > 0),
    slots                   INTEGER CHECK (slots IS NULL OR slots > 0),
    local_network           INTEGER NOT NULL CHECK (local_network IN (0, 1)),
    pricing                 TEXT CHECK (pricing IS NULL OR json_valid(pricing)),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    workloads               TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(workloads) AND json_type(workloads) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'UNAVAILABLE')),
    config_digest           TEXT,
    provider_model          TEXT NOT NULL DEFAULT '' CHECK (
                                provider = 'SCRIPTED' OR length(provider_model) > 0)
) STRICT;

INSERT INTO deployments_google (
    id, name, model_id, provider, endpoint, region, credential_binding_id,
    credential_pool_id, service_tier, context_override, slots, local_network,
    pricing, policy_tags, workloads, status, config_digest, provider_model)
SELECT
    id, name, model_id, provider, endpoint, region, credential_binding_id,
    credential_pool_id, service_tier, context_override, slots, local_network,
    pricing, policy_tags, workloads, status, config_digest, provider_model
FROM deployments;

DROP TABLE deployments;
ALTER TABLE deployments_google RENAME TO deployments;

CREATE INDEX deployments_model_idx ON deployments(model_id);
