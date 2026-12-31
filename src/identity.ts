/**
 * @file Who is approving a connection.
 *
 * The OAuth server (`oauth.ts`) never checks a password. It asks an {@link IdentityProvider} who is signed in in this
 * browser, and the provider uses whatever sign-in the organisation already has, with its two-step verification and
 * its rules. This keeps the kit out of the business of storing credentials, and it means removing someone from the
 * real directory also stops them here (immediately if the provider implements `lookupUser`, otherwise within
 * `GRANT_MAX_DAYS`).
 *
 * Four providers ship with the kit:
 *
 * - {@link accessProvider}: Cloudflare Access in front of `/oauth/continue`. It verifies the
 *   `Cf-Access-Jwt-Assertion` JWT: RS256 only, the key chosen by `kid` from the team's JWKS, then audience, issuer,
 *   expiry and not-before. This is the production choice.
 * - `oidcProvider` (`oidc.ts`): any OpenID Connect provider (Okta, Auth0, Entra ID, Google, Keycloak), with the
 *   Authorization Code flow and PKCE.
 * - {@link devProvider}: a name-only sign-in for `wrangler dev`. It is on only when `DEV_LOGIN=1` **and** the
 *   hostname is `localhost` or `127.0.0.1`, so a stray setting in production does nothing.
 * - {@link noProvider}: nothing is configured. `/public` works, and connecting to `/mcp` explains what to set up.
 *
 * For a sign-in that isn't OpenID Connect (your app's own session cookie, say), implement `IdentityProvider` and return
 * it from {@link providerFor}. The README section "Plugging in your sign-in" shows how.
 */
import { DEV_HOURS } from './config.ts';
import type { Env } from './env.ts';
import { verifyRs256, type Jwk } from './jwt.ts';
import { keySet } from './keyset.ts';
import { oidcConfigured, oidcProvider } from './oidc.ts';
import {
  adminRoles,
  ASCII_EMAIL,
  clean,
  esc,
  one,
  page,
  parseCookies,
  q,
  randomId,
  readUrlEncoded,
  safeNext,
  sameOrigin,
  sha256,
  sqlTime,
} from './util.ts';

/** A signed-in person, as the identity provider describes them. */
export interface User {
  /**
   * A stable, provider-scoped identifier such as `access:<sub>` or `dev:<name>`. Grants and audit records point at it.
   * Prefix it with the provider's name, so two providers can never give two different people the same id.
   */
  id: string;
  /** A display name, shown on the consent screen and sent to the assistant in `instructions`. */
  name: string;
  email?: string | null;
  /** Roles that tools' `access` rules can test, e.g. `admin`. */
  roles: string[];
}

/**
 * A person's row in the `users` table, as {@link IdentityProvider.admit} is given it. For adopters who write their own
 * provider's `admit`.
 *
 * @public
 */
export interface UserRow {
  id: string;
  name: string;
  email: string | null;
  /** A JSON array of strings, as stored. */
  roles: string;
}

/** A sign-in source. Return it from {@link providerFor} to put it in use. */
export interface IdentityProvider {
  /** A short name for logs and error pages. `'none'` is reserved for {@link noProvider}. */
  name: string;
  /**
   * The person signed in in this browser, or null. Called on the consent screen, both when it is shown (GET) and when
   * it is answered (POST), so the decision is always made by whoever is signed in at that moment.
   */
  currentUser(request: Request, env: Env, url: URL): Promise<User | null>;
  /**
   * Where to send someone who isn't signed in, or null if this provider has no sign-in page of its own.
   *
   * @param next - A path on this site to return to afterwards. It is already safe to use as a redirect target.
   */
  loginUrl(next: string, url: URL): string | null;
  /** Routes the provider serves itself (a login form, a callback), or null to let routing continue. */
  routes?(request: Request, env: Env, url: URL): Promise<Response | null>;
  /**
   * Optional: re-check a person on every tool call and every token refresh (still employed? still allowed?). Return
   * null to end all of their connections at once. Without it, the `users` table decides, through `users.disabled_at`
   * and {@link IdentityProvider.admit}.
   *
   * It costs a call of its own after the token is checked, on every `/mcp` request. If your check needs only the
   * person's `users` row, write `admit` instead: that row comes in the same D1 query as the token.
   */
  lookupUser?(id: string, env: Env): Promise<User | null>;
  /**
   * Optional, when there is no `lookupUser`: the person as they are now, from their `users` row (never a disabled
   * one), or null to refuse them. It must not do I/O: the row is read in the same D1 query that checks the token or
   * the grant, so a `/mcp` request needs one round trip to D1 before it is answered, not two. Without it, the row's
   * `roles` column gives the roles.
   */
  admit?(row: UserRow, env: Env): User | null;
  /**
   * Optional: where to sign out of this server, returning to `next` afterwards. The consent screen offers it as
   * "Not you?", so someone at a shared computer can switch accounts.
   */
  logoutUrl?(next: string): string;
}

/**
 * Picks the identity provider from the environment: Cloudflare Access, then OpenID Connect, then the development
 * sign-in. A real provider always wins over the development sign-in, so a leftover `DEV_LOGIN=1` can't take over.
 */
export function providerFor(env: Env): IdentityProvider {
  if (env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD) return accessProvider;
  if (oidcConfigured(env)) return oidcProvider;
  if (env.DEV_LOGIN === '1') return devProvider;
  return noProvider;
}

/** No sign-in configured: nobody can approve a connection, so only `/public` is useful. */
const noProvider: IdentityProvider = {
  name: 'none',
  currentUser: async () => null,
  loginUrl: () => null,
};

/** Parses a `users.roles` value (a JSON array of strings). Anything else counts as no roles. */
const parseRoles = (raw: string): string[] => {
  try {
    const v: unknown = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((r): r is string => typeof r === 'string') : [];
  } catch {
    return [];
  }
};

/**
 * The person behind a grant as they are **now**, or null if they may no longer use it.
 *
 * A provider's `lookupUser`, if it has one, has the final say. Otherwise the `users` table does, through the
 * provider's `admit`, and setting `disabled_at` there stops someone's assistants on their next request. The MCP
 * endpoint and the token endpoint read the same row in their own queries instead, with {@link userOf}, to save a D1
 * round trip. This one is for adopters who need to re-check someone by id, such as from a tool of their own.
 *
 * @public
 */
export async function resolveUser(id: string, env: Env, idp: IdentityProvider): Promise<User | null> {
  if (idp.lookupUser) return idp.lookupUser(id, env);
  const u = await one<UserRow>(
    env,
    'SELECT id, name, email, roles FROM users WHERE id = ? AND disabled_at IS NULL',
    id,
  );
  return u ? admitRow(u, env, idp) : null;
}

/** The provider's `admit`, or by default the row with its stored roles. */
const admitRow = (u: UserRow, env: Env, idp: IdentityProvider): User | null =>
  idp.admit ? idp.admit(u, env) : { id: u.id, name: u.name, email: u.email, roles: parseRoles(u.roles) };

/**
 * Columns and join that read a grant's person in the same query as the grant (`g` is `oauth_grants`), for
 * {@link userOf}. A disabled person comes back as no row, as in {@link resolveUser}.
 */
export const GRANT_USER_COLUMNS = 'u.id AS u_id, u.name AS u_name, u.email AS u_email, u.roles AS u_roles';
export const GRANT_USER_JOIN = 'LEFT JOIN users u ON u.id = g.user_id AND u.disabled_at IS NULL';

/** A row read with {@link GRANT_USER_COLUMNS}. */
export interface WithGrantUser {
  user_id: string;
  u_id: string | null;
  u_name: string | null;
  u_email: string | null;
  u_roles: string | null;
}

/**
 * {@link resolveUser} for a row that already holds the person's `users` columns ({@link GRANT_USER_COLUMNS}), so it
 * needs no D1 call of its own. A provider with `lookupUser` is still asked, as before.
 */
export async function userOf(row: WithGrantUser, env: Env, idp: IdentityProvider): Promise<User | null> {
  if (idp.lookupUser) return idp.lookupUser(row.user_id, env);
  if (row.u_id === null) return null;
  return admitRow({ id: row.u_id, name: row.u_name ?? '', email: row.u_email, roles: row.u_roles ?? '[]' }, env, idp);
}

// ---------------------------------------------------------------- Cloudflare Access
/** The team's signing keys, cached per isolate, with the same limits and throttle as OpenID Connect's. */
const accessKeys = keySet('Access JWKS');

/**
 * The JWK with this `kid` from the team's JWKS (`https://<team>/cdn-cgi/access/certs`), fetched through the shared
 * key-set cache: at most 64 KB, no redirects, a time limit, and a refetch at most every 30 seconds.
 *
 * @throws {IdentityUnavailableError} If there are no keys for the team to check with. `verifyAccessJwt` lets it through.
 */
async function accessKey(domain: string, kid: string): Promise<Jwk | null> {
  const keys = await accessKeys.keys(`https://${domain}/cdn-cgi/access/certs`, kid);
  return keys.find((k) => k.kid === kid) ?? null;
}

/**
 * Sign-in couldn't be checked just now (f033125f): the identity provider's keys can't be fetched and none are cached.
 * The person may well be signed in and the setup right, so callers say "try again" (503), never "not signed in".
 */
export class IdentityUnavailableError extends Error {
  override name = 'IdentityUnavailableError';
}

/** For tests: forget the cached keys and the refetch throttle. */
export const resetAccessKeys = (): void => accessKeys.reset();

/**
 * Verifies a Cloudflare Access JWT and returns its claims, or null if it isn't valid for this application.
 *
 * The header, key, signature, `exp` and `nbf` are checked by {@link verifyRs256}, the same check OpenID Connect
 * sign-in uses: RS256 only (no `none`, no HS256 with the public key, no `crit`), the key chosen by `kid` from the
 * team's JWKS and refused unless it is an RSA signing key of at least 2048 bits, and the signature verified before any
 * claim is trusted. Then the Access claims: `aud` contains `ACCESS_AUD` (this Access application, not another app of
 * the same team), `iss` is the team domain, and `sub` is present.
 *
 * @throws {IdentityUnavailableError} When the keys can't be fetched and none are cached (f033125f). Every other
 *   failure is a null.
 * @param now - Milliseconds since the epoch. Overridable for tests.
 */
export async function verifyAccessJwt(
  token: string,
  env: Env,
  now = Date.now(),
): Promise<Record<string, unknown> | null> {
  const r = await checkAccessJwt(token, env, now);
  return 'claims' in r ? r.claims : null;
}

/**
 * {@link verifyAccessJwt}, saying which check refused the token. The reason names a check and a setting, never
 * anything from the token, so it can be logged.
 */
async function checkAccessJwt(
  token: string,
  env: Env,
  now: number,
): Promise<{ claims: Record<string, unknown> } | { refused: string }> {
  const domain = String(env.ACCESS_TEAM_DOMAIN || '')
    .replace(/^https:\/\//, '')
    .replace(/\/+$/, '');
  if (!domain || !env.ACCESS_AUD) return { refused: 'ACCESS_TEAM_DOMAIN or ACCESS_AUD is not set' };
  const claims = await verifyRs256(
    token,
    (kid) => (kid === undefined ? Promise.resolve(null) : accessKey(domain, kid)),
    now,
  );
  if (!claims) return { refused: "the signature, key or expiry: not signed by the team's current keys, or expired" };
  const aud: unknown[] = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(env.ACCESS_AUD))
    return { refused: 'aud: the token is for another Access application than ACCESS_AUD' };
  if (claims.iss !== `https://${domain}`)
    return { refused: 'iss: the token is from another team than ACCESS_TEAM_DOMAIN' };
  if (typeof claims.sub !== 'string' || !claims.sub) return { refused: 'sub: the token names nobody' };
  return { claims };
}

/**
 * Cloudflare Access. Put an Access application in front of `/oauth/continue` (and only that path: the OAuth and MCP
 * endpoints are called by assistants, which can't pass an Access login).
 */
export const accessProvider: IdentityProvider = {
  name: 'cloudflare-access',
  async currentUser(request, env) {
    // Access adds the header on every request it lets through. The cookie is the fallback for a request that reaches
    // the Worker by another route on the same host.
    const token = request.headers.get('cf-access-jwt-assertion') || parseCookies(request).CF_Authorization;
    if (!token) return null;
    // A token that Access sent and this server refuses is a setup problem (ACCESS_AUD copied from another application,
    // the wrong team domain), not someone who isn't signed in. It used to be treated as the latter, with nothing logged.
    const r = await checkAccessJwt(token, env, Date.now());
    if (!('claims' in r)) {
      console.error(JSON.stringify({ msg: 'Cloudflare Access sign-in refused', check: r.refused }));
      return null;
    }
    const c = r.claims;
    const sub = c.sub as string; // verifyAccessJwt guarantees a non-empty string
    // Lower-cased only when plain ASCII: lower-casing the Kelvin sign (U+212A) would turn it into `k`, and the stored
    // email is what later role checks read.
    const raw = typeof c.email === 'string' ? c.email : null;
    const email = raw && ASCII_EMAIL.test(raw) ? raw.toLowerCase() : raw;
    return { id: `access:${sub}`, name: email || sub, email, roles: adminRoles(email, env) };
  },
  // On every tool call and refresh: the person must not be disabled in the users table, and their roles follow
  // ADMIN_EMAILS as it is now, not as it was when they connected. Access itself can't be asked here: it only vouches
  // for a browser that is passing through it, so GRANT_MAX_DAYS bounds how long a removal from Access goes unnoticed.
  // The users row comes with the token check (admit), so this costs no D1 call of its own.
  admit: (u, env) => ({ id: u.id, name: u.name, email: u.email, roles: adminRoles(u.email, env) }),
  // Access protects /oauth/continue itself, so a request that reaches the Worker there without a token means Access
  // isn't set up on that path. There is nowhere useful to send the person, and the error page says what's missing.
  loginUrl: () => null,
};

// ---------------------------------------------------------------- development sign-in
/** `__Host-`: Secure, Path=/ and no Domain, so another subdomain can't plant or read it (RFC 6265bis §4.1.3.2). */
const DEV_COOKIE = '__Host-kit_dev';
const MAX_FORM = 4 * 1024;
const devOn = (env: Env, url: URL) => env.DEV_LOGIN === '1' && ['localhost', '127.0.0.1'].includes(url.hostname);
const clearDevCookie = `${DEV_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

/**
 * Name-only sign-in for local development. Anyone can claim any name, including the `admin` role, so it exists only
 * on localhost. Sessions are stored hashed in `dev_sessions` (`users.disabled_at` still applies), which keeps the
 * code path the same as a real provider's.
 */
const devProvider: IdentityProvider = {
  name: 'dev',
  async currentUser(request, env, url) {
    if (!devOn(env, url)) return null;
    const token = parseCookies(request)[DEV_COOKIE];
    if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
    const row = await one<{ id: string; name: string; email: string | null; roles: string }>(
      env,
      `SELECT u.id, u.name, u.email, u.roles FROM dev_sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled_at IS NULL`,
      await sha256(token),
      sqlTime(Date.now()),
    );
    return row ? { id: row.id, name: row.name, email: row.email, roles: parseRoles(row.roles) } : null;
  },
  loginUrl: (next) => `/dev/login?next=${encodeURIComponent(next)}`,
  async routes(request, env, url) {
    if (url.pathname !== '/dev/login' && url.pathname !== '/dev/logout') return null;
    // A 404 rather than a 403 off localhost: a production host shouldn't even reveal that the route exists.
    if (!devOn(env, url)) return new Response('Not found', { status: 404 });
    const next = safeNext(url.searchParams.get('next'));
    if (url.pathname === '/dev/logout') {
      // End the session on the server too. Clearing the cookie alone would leave a token that still works.
      const token = parseCookies(request)[DEV_COOKIE];
      if (token) await q(env, 'DELETE FROM dev_sessions WHERE token_hash = ?', await sha256(token)).run();
      return new Response(null, { status: 302, headers: { location: '/', 'set-cookie': clearDevCookie } });
    }
    if (request.method === 'POST') {
      // Errors are titled as errors: the title is the first thing a screen reader says (WCAG 2.4.2).
      if (!sameOrigin(request)) return page('Can’t sign in', '<h1>That sign-in didn’t come from this page</h1>', 403);
      const f = await readUrlEncoded(request, MAX_FORM);
      if (!f) return page('Can’t sign in', '<h1>That form was too large</h1>', 413);
      const name = clean(f.get('name'), 60);
      if (!/[\p{L}\p{N}]/u.test(name))
        return page(
          'Can’t sign in',
          `<h1>Enter a name</h1><p>It needs at least one letter or digit.</p><p><a href="/dev/login?next=${esc(encodeURIComponent(next))}">Back</a></p>`,
          400,
        );
      // Letters and digits in any script make the id, so "Иван" and "Анна" are two people. Only a-z and 0-9 used to
      // count, which made every name without them the same account (dev:-), signed in without a word.
      const id = `dev:${name
        .normalize('NFKC')
        .toLowerCase()
        .replace(/[^\p{L}\p{N}]+/gu, '-')}`;
      const roles = f.get('admin') === '1' ? ['admin'] : [];
      const token = randomId(32);
      await env.DB.batch([
        q(
          env,
          `INSERT INTO users (id, name, roles) VALUES (?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name = excluded.name, roles = excluded.roles, updated_at = datetime('now')`,
          id,
          name,
          JSON.stringify(roles),
        ),
        q(
          env,
          'INSERT INTO dev_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)',
          await sha256(token),
          id,
          sqlTime(Date.now() + DEV_HOURS * 3600e3),
        ),
      ]);
      return new Response(null, {
        status: 302,
        headers: {
          location: next,
          'set-cookie': `${DEV_COOKIE}=${token}; Path=/; Max-Age=${DEV_HOURS * 3600}; HttpOnly; Secure; SameSite=Lax`,
          'cache-control': 'no-store',
        },
      });
    }
    return page(
      'Sign in (development)',
      `<h1>Development sign-in</h1>
<p class="small">This form exists only on localhost with <code>DEV_LOGIN=1</code>. It asks for a name and nothing else, so never turn it on anywhere real.</p>
<form method="post" action="/dev/login?next=${esc(encodeURIComponent(next))}">
<p><label>Name <input type="text" name="name" required maxlength="60" autofocus></label></p>
<p><label><input type="checkbox" name="admin" value="1"> Give this person the admin role</label></p>
<p><button type="submit">Sign in</button></p></form>`,
    );
  },
};
