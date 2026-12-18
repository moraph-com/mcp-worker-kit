-- OpenID Connect sign-ins for the connections page (src/oidc.ts) have no connection request behind them, so they are
-- limited per network instead: network_hash is the salted hash of the network that started the sign-in
-- (src/util.ts networkKey), NULL for sign-ins that answer a connection request (those are limited at /oauth/authorize).
ALTER TABLE oidc_logins ADD COLUMN network_hash TEXT;
CREATE INDEX IF NOT EXISTS oidc_logins_network ON oidc_logins(network_hash, expires_at);
