-- OpenID Connect sign-in (src/oidc.ts). Both tables hold only what an anonymous request can create, so the daily
-- clean-up (src/oauth.ts daily()) removes expired rows.

-- A sign-in in progress: the person has been sent to the identity provider and hasn't come back yet. state_hash ties
-- the callback to the browser that started it (an HttpOnly __Host- cookie holds the state itself).
CREATE TABLE IF NOT EXISTS oidc_logins (
  state_hash TEXT PRIMARY KEY,                 -- SHA-256 of the state sent to the provider and kept in the cookie
  code_verifier TEXT NOT NULL,                 -- PKCE verifier (RFC 7636), sent only to the token endpoint
  nonce TEXT NOT NULL,                         -- must come back in the ID token (OpenID Connect Core §3.1.2.1)
  next TEXT NOT NULL,                          -- where to return afterwards, already checked by safeNext
  expires_at TEXT NOT NULL
);

-- A signed-in browser, for the consent screen only. The token is stored as its SHA-256, like every other secret.
CREATE TABLE IF NOT EXISTS oidc_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
