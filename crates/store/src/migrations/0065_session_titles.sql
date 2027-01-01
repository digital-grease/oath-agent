-- What a session is called.
--
--   * `sessions.title`: what its person calls it, what its agent called it last and how its first prompt
--     begins, each where there is one, as JSON. NULL where nobody has called it anything, as for every row
--     written before this migration.
--
-- Numbered 0065, the next after 0064. A column is added; no table is rebuilt and no row rewritten.

ALTER TABLE sessions ADD COLUMN title TEXT
    CHECK (title IS NULL OR (json_valid(title) AND json_type(title) = 'object'));
