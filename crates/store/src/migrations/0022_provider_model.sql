-- The name a deployment's provider knows its model. A model has a configured
-- name of its own and is served under another by each provider, so the name
-- sent on the wire is the deployment's.
--
-- Added rather than written into 0021, whose checksum is recorded wherever
-- it ran. No deployment was recorded before this migration, since nothing
-- recorded one, so every row it could meet is a scripted model's or none;
-- the scripted model sends nothing and needs no such name.

ALTER TABLE deployments ADD COLUMN provider_model TEXT NOT NULL DEFAULT '' CHECK (
    provider = 'SCRIPTED' OR length(provider_model) > 0);
