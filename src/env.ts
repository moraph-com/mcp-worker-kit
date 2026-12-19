/**
 * @file The Worker's bindings and settings, as declared in `wrangler.jsonc` (vars and bindings) or set with
 * `wrangler secret put` (secrets).
 *
 * Every optional setting is off when it is unset or empty, and "off" is always the safer behaviour: no sign-in, no
 * development login, no extra allowed origins.
 */
export interface Env {
  /** The D1 database: OAuth state, users, the audit trail and the example notes (`migrations/`). */
  DB: D1Database;

  /**
   * The Cloudflare Access team domain, e.g. `yourteam.cloudflareaccess.com`. Together with `ACCESS_AUD`, this turns on
   * Access sign-in (`identity.ts`).
   */
  ACCESS_TEAM_DOMAIN?: string;
  /** The Access application's audience (AUD) tag. The Access JWT verifier checks a token's `aud` claim against it. */
  ACCESS_AUD?: string;
  /** Comma-separated emails that get the `admin` role under Access or OpenID Connect sign-in. Re-read on every tool call. */
  ADMIN_EMAILS?: string;

  /**
   * An OpenID Connect provider's issuer URL, e.g. `https://yourcompany.okta.com` or
   * `https://login.microsoftonline.com/<tenant>/v2.0`. Together with `OIDC_CLIENT_ID`, this turns on OpenID Connect
   * sign-in (`oidc.ts`). Register `https://<this host>/oidc/callback` as the redirect URI at the provider.
   */
  OIDC_ISSUER?: string;
  /** The client id this server is registered under at the OpenID Connect provider. */
  OIDC_CLIENT_ID?: string;
  /** The client secret, for a confidential client. Set it with `wrangler secret put OIDC_CLIENT_SECRET`. */
  OIDC_CLIENT_SECRET?: string;
  /** Scopes to ask for. Default `openid email profile`. */
  OIDC_SCOPES?: string;
  /** Comma-separated email domains whose verified addresses may sign in through OpenID Connect, e.g. `example.com`. */
  OIDC_ALLOWED_DOMAINS?: string;
  /** Comma-separated verified email addresses that may sign in through OpenID Connect. */
  OIDC_ALLOWED_EMAILS?: string;
  /**
   * `"1"`: anyone the OpenID Connect provider signs in may connect. Only for a provider that already limits who can
   * sign in, such as a single-tenant Entra ID or Okta directory; never for Google or a provider open to sign-ups.
   */
  OIDC_ALLOW_ANY_USER?: string;

  /**
   * `"1"` turns on the name-only development sign-in, and only on `localhost` / `127.0.0.1`. Set it in `.dev.vars` and
   * never in production. The hostname check means it does nothing on a real host anyway.
   */
  DEV_LOGIN?: string;

  /**
   * A secret salt for the per-network keys stored with registrations and authorization requests (`util.networkKey`).
   * Set it with `wrangler secret put IP_SALT`. Without it, the stored hashes can be reversed to IP addresses.
   */
  IP_SALT?: string;

  /**
   * Browser origins, besides this server's own, allowed to call `/mcp` and `/public` (comma-separated, e.g.
   * `http://localhost:6274` for the MCP Inspector's direct mode), or `*` for any.
   *
   * MCP requires servers to check `Origin` against DNS rebinding (Streamable HTTP, "Security Warning"). Requests
   * without an `Origin` header (assistants calling from their servers, native apps) are always allowed. See
   * `allowedOrigin` in `index.ts`.
   */
  ALLOWED_ORIGINS?: string;

  /**
   * Optional Workers Rate Limiting binding. When it's bound, every anonymous endpoint (`/public`, `/oauth/register`,
   * `/oauth/authorize`, `/oauth/token`, `/oauth/revoke` and `/oidc/*`) is limited per network, and signed-in `/mcp`
   * requests per connection (`ANONYMOUS` and `withinRateLimit` in `index.ts`). The binding is
   * commented out in `wrangler.jsonc`, which explains when to turn it on.
   */
  RATE_LIMITER?: RateLimit;
}
