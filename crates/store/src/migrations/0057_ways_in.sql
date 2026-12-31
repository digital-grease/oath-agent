-- More ways to be given access with no key kept.
--
-- One table is rebuilt to change its checks, by SQLite's own procedure, with
-- foreign key enforcement off and checked before the migration commits,
-- keeping every row:
--
--   * `credential_bindings`, a `CLOUD_IDENTITY` binding's one source admitting
--     `OPENAI_FEDERATION`, an identity token exchanged at OpenAI;
--     `GOOGLE_CREDENTIALS`, Google's own credentials as its clients read them;
--     and `AWS_COMMAND`, a person's program that prints a session of Amazon's
--     each request is signed with; beside the two 0051 admitted.
--
-- Numbered 0057, the next after 0056. No event payload's schema version moves:
-- the new members are additive.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

CREATE TABLE credential_bindings_cloud (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
    credential_type         TEXT NOT NULL CHECK (credential_type IN
                                ('API_KEY', 'OAUTH', 'SUBSCRIPTION', 'CLOUD_IDENTITY', 'NONE')),
    provider_or_integration TEXT NOT NULL,
    principal_id            TEXT NOT NULL REFERENCES principals(id),
    storage_ref             TEXT NOT NULL CHECK (
                                json_valid(storage_ref) AND json_type(storage_ref) = 'array'),
    policy_tags             TEXT NOT NULL DEFAULT '[]' CHECK (
                                json_valid(policy_tags) AND json_type(policy_tags) = 'array'),
    status                  TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    -- A process's binding's destinations and whether it is revealed (0035).
    destinations            TEXT NOT NULL DEFAULT '[]' CHECK (
        json_valid(destinations) AND json_type(destinations) = 'array'
        AND json_array_length(destinations) <= 8
        AND (destinations = '[]' OR substr(provider_or_integration, 1, 8) = 'process:')),
    reveal                  INTEGER NOT NULL DEFAULT 0 CHECK (
        reveal IN (0, 1)
        AND (CASE
                 WHEN substr(provider_or_integration, 1, 8) = 'process:'
                 THEN credential_type = 'API_KEY' AND ((destinations <> '[]') <> (reveal = 1))
                 ELSE reveal = 0
             END)),
    -- The form a stand-in's credential takes in a request (0036).
    injection               TEXT CHECK (
        injection IS NULL
        OR (substr(provider_or_integration, 1, 8) = 'process:'
            AND destinations <> '[]'
            AND json_valid(injection)
            AND json_type(injection) = 'object'
            AND json_extract(injection, '$.kind') IN ('BEARER', 'BASIC', 'HEADER'))),
    -- A subscription is read from its account alone, and an account is read
    -- for a subscription alone. Any other binding has at most two sources,
    -- a keyring entry and an environment variable, or three when its second
    -- is a protected file, so each place is checked (a CHECK may not read
    -- the array with a subquery).
    CHECK (credential_type <> 'SUBSCRIPTION' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'ACCOUNT')),
    CHECK (credential_type = 'SUBSCRIPTION' OR (
        (json_array_length(storage_ref) <= 2
         OR (json_array_length(storage_ref) = 3
             AND json_extract(storage_ref, '$[1].kind') = 'PROTECTED_FILE'))
        AND coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'ACCOUNT'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'ACCOUNT')),
    -- An OAuth binding is read from its own integration's session alone, and
    -- a session is read for an OAuth binding alone.
    CHECK (credential_type <> 'OAUTH' OR (
        json_array_length(storage_ref) = 1
        AND json_extract(storage_ref, '$[0].kind') = 'OAUTH_SESSION'
        AND json_extract(storage_ref, '$[0].integration') = provider_or_integration)),
    CHECK (credential_type = 'OAUTH' OR (
        coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'OAUTH_SESSION'
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'OAUTH_SESSION')),
    -- A protected file is a keyring entry's next source alone, before at
    -- most one environment variable. Never a subscription's, an OAuth
    -- binding's or a cloud identity's, whose one source the checks hold, and a
    -- third source is an environment variable, so it is none of theirs either.
    CHECK (coalesce(json_extract(storage_ref, '$[0].kind'), '') <> 'PROTECTED_FILE'),
    CHECK (coalesce(json_extract(storage_ref, '$[1].kind'), '') <> 'PROTECTED_FILE'
           OR json_extract(storage_ref, '$[0].kind') = 'KEYRING'),
    CHECK (json_array_length(storage_ref) < 3
           OR json_extract(storage_ref, '$[2].kind') = 'ENVIRONMENT'),
    -- A cloud identity is a deployment's, read from a federation, a cloud's
    -- credentials or a command that prints access alone, and each is read for a
    -- cloud identity alone.
    CHECK (credential_type <> 'CLOUD_IDENTITY' OR (
        substr(provider_or_integration, 1, 11) = 'deployment:'
        AND json_array_length(storage_ref) = 1
        AND coalesce(json_extract(storage_ref, '$[0].kind'), '')
            IN ('ANTHROPIC_FEDERATION', 'ACCESS_COMMAND', 'OPENAI_FEDERATION',
                'GOOGLE_CREDENTIALS', 'AWS_COMMAND'))),
    CHECK (credential_type = 'CLOUD_IDENTITY' OR (
        coalesce(json_extract(storage_ref, '$[0].kind'), '')
            NOT IN ('ANTHROPIC_FEDERATION', 'ACCESS_COMMAND', 'OPENAI_FEDERATION',
                'GOOGLE_CREDENTIALS', 'AWS_COMMAND')
        AND coalesce(json_extract(storage_ref, '$[1].kind'), '')
            NOT IN ('ANTHROPIC_FEDERATION', 'ACCESS_COMMAND', 'OPENAI_FEDERATION',
                'GOOGLE_CREDENTIALS', 'AWS_COMMAND')))
) STRICT;

INSERT INTO credential_bindings_cloud
    (id, name, credential_type, provider_or_integration, principal_id, storage_ref,
     policy_tags, status, destinations, reveal, injection)
SELECT id, name, credential_type, provider_or_integration, principal_id, storage_ref,
       policy_tags, status, destinations, reveal, injection
FROM credential_bindings;

DROP TABLE credential_bindings;
ALTER TABLE credential_bindings_cloud RENAME TO credential_bindings;
