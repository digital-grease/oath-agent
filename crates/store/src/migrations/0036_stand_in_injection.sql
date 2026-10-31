-- The egress gateway's second half: the form a binding's credential takes in a
-- request ('s first disagreement).
--
-- A `process:<name>` binding that declares `destinations` gives a process a
-- stand-in, which the process's egress gateway replaces with the credential
-- at those destinations. How it writes the credential is the binding's:
-- `BEARER` (`Authorization: Bearer <credential>`), `BASIC` with the user
-- configuration names (`Authorization: Basic <base64 of user:credential>`)
-- or `HEADER` with a header's name (`<name>: <credential>`). Recorded as a
-- JSON object, `{"kind": ...}` and the kind's one field, read back through
-- the typed value, as `destinations` is (0035).
--
-- A migration of its own, not an amendment of 0035: 0035 is unreleased, but
-- a store that applied it records its checksum, and this build refuses a
-- store whose applied migration's checksum changed, so amending it would
-- refuse every development store that has run. One column by `ADD COLUMN`, and
-- no table.
--
-- The column is absent on every binding recorded so far. A binding for
-- processes recorded with destinations before this migration, which only a
-- development store can hold, keeps none: its stand-in is refused until its
-- declaration is read again, when the form `credentials.toml` now requires
-- is recorded with it. A new record with destinations and no form is
-- refused by the domain's rule before it reaches this table.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text,
-- STRICT tables, no cascades.

ALTER TABLE credential_bindings ADD COLUMN injection TEXT CHECK (
    injection IS NULL
    OR (substr(provider_or_integration, 1, 8) = 'process:'
        AND destinations <> '[]'
        AND json_valid(injection)
        AND json_type(injection) = 'object'
        AND json_extract(injection, '$.kind') IN ('BEARER', 'BASIC', 'HEADER')));
