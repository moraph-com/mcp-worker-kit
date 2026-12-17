-- Client ID Metadata Documents (src/clientmeta.ts): a client whose client_id is an https URL gets a row in
-- oauth_clients like a registered one, with that URL as its id, so grants, the consent screen and the daily clean-up
-- treat both kinds alike. metadata_expires_at is when the fetched document must be fetched again; NULL for clients
-- that registered (POST /oauth/register).
ALTER TABLE oauth_clients ADD COLUMN metadata_expires_at TEXT;

-- One row per metadata document fetch, whether it worked or not, for the per-network limit on fetches
-- (METADATA_FETCHES_PER_HOUR). Without it, failed fetches would leave no trace, and anyone could make the server fetch
-- any address as often as they liked. Rows older than a day are removed by the daily clean-up.
CREATE TABLE IF NOT EXISTS client_metadata_fetches (
  network_hash TEXT NOT NULL,                  -- salted hash of the network that asked (src/util.ts networkKey)
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS client_metadata_fetches_network ON client_metadata_fetches(network_hash, created_at);
