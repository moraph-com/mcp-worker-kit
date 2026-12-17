-- Client ID Metadata Documents (src/clientmeta.ts): a client whose client_id is an https URL gets a row in
-- oauth_clients like a registered one, with that URL as its id, so grants, the consent screen and the daily clean-up
-- treat both kinds alike. metadata_expires_at is when the fetched document must be fetched again; NULL for clients
-- that registered (POST /oauth/register).
ALTER TABLE oauth_clients ADD COLUMN metadata_expires_at TEXT;
