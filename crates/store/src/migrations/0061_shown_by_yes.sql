-- An artifact its person lets a model look at, whatever it is classed.
--
--   * `artifacts.shown_by_yes`: whether their yes lets a model be shown it wherever that model
--     is, though its class would keep it on this host: what a browser signed in as them at a site
--     was given there. 0 for every row written before this migration, each of which stays where its
--     class keeps it.
--
-- Numbered 0061, the next 0060. A column is added; no table is rebuilt and no row rewritten.
--
-- Conventions are 0001's: canonical textual identifiers, RFC 3339 UTC text, STRICT tables, no
-- cascades.

ALTER TABLE artifacts ADD COLUMN shown_by_yes INTEGER NOT NULL DEFAULT 0
    CHECK (shown_by_yes IN (0, 1));
