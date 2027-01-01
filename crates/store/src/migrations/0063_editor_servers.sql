-- What a person let a server their editor passed do, in one folder.
--
--   * `editor_servers`: one row for each server they enabled there, by the digest of what it is: its
--     command or address, what it is run from, the names of its variables and a keyed hash of what
--     they hold, never what that is. Offered again in a later session of the folder and the same to
--     the last value, it takes part without being asked about; once they disable it, every row of its
--     name there is gone.
--
-- Numbered 0063, the next after 0062. A table is added; none is rebuilt and no row rewritten.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

CREATE TABLE editor_servers (
    folder       TEXT NOT NULL CHECK (folder LIKE '/%'),
    digest       TEXT NOT NULL,
    name         TEXT NOT NULL CHECK (length(name) > 0),
    reach        TEXT NOT NULL CHECK (json_valid(reach) AND json_type(reach) = 'object'),
    home         TEXT CHECK (home IS NULL OR length(home) = 32),
    enabled_by   TEXT NOT NULL REFERENCES principals(id),
    enabled_at   TEXT NOT NULL,
    PRIMARY KEY (folder, digest)
) STRICT;
