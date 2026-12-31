/**
 * @file Sign-in through any OpenID Connect provider: Okta, Auth0, Microsoft Entra ID, Google, Keycloak, Authentik and
 * others. Set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and (for a confidential client) the secret `OIDC_CLIENT_SECRET`, and
 * register `https://<your host>/oidc/callback` as the redirect URI at the provider.
 *
 * The flow is the Authorization Code flow with PKCE (OpenID Connect Core §3.1, RFC 7636):
 *
 * 1. `/oauth/continue` finds nobody signed in and sends the browser to `/oidc/login?next=...`.
 * 2. `/oidc/login` creates a `state`, a `nonce` and a PKCE verifier, stores them (`oidc_logins`, the state hashed),
 *    puts the state in an `HttpOnly` `__Host-` cookie, and redirects to the provider's authorization endpoint.
 * 3. The provider sends the browser back to `/oidc/callback?code&state`. The state must match the cookie (so a
 *    callback started in another browser, or forged, is refused: login CSRF) and a stored, unexpired login, which is
 *    deleted as it is used (single use). The code is exchanged at the token endpoint with the verifier.
 * 4. The ID token is verified ({@link verifyIdToken}), a session is stored (`oidc_sessions`, hashed) and its token set
 *    in a cookie, and the browser returns to `next`, which is always a path on this site.
 *
 * Discovery (`/.well-known/openid-configuration`) and the provider's keys (JWKS) are fetched with a time limit and
 * cached per isolate. The discovery document's `issuer` must equal `OIDC_ISSUER` exactly (OpenID Connect Discovery
 * §4.3), and every endpoint must be https.
 *
 * **Who may sign in.** A provider will often issue tokens to people who shouldn't use this server: anyone with a
 * Google account, or anyone a tenant lets sign up. So a sign-in is refused unless `OIDC_ALLOWED_DOMAINS` or
 * `OIDC_ALLOWED_EMAILS` admits the person's verified email ({@link allowed}), or the operator sets
 * `OIDC_ALLOW_ANY_USER=1` because their provider already limits who can sign in (a single-tenant Entra ID or Okta
 * directory). With none of them set, nobody can sign in, and the page says what to set.
 *
 * The session only serves the consent screen. Connections are governed as with Cloudflare Access: `users.disabled_at`
 * stops someone at once, roles follow `ADMIN_EMAILS` as it is now, and `GRANT_MAX_DAYS` bounds how long a removal at
 * the provider goes unnoticed, because the provider can't be asked about a person on every tool call.
 */
import {
  KEYS_CACHE_SECONDS,
  KEYS_REFETCH_SECONDS,
  LOGIN_MINUTES,
  MAX_STALE_SECONDS,
  REQUESTS_PER_NETWORK,
  SESSION_HOURS,
  SKEW_SECONDS,
} from './config.ts';
import type { Env } from './env.ts';
import { verifyRs256, type Jwk } from './jwt.ts';
import { IdentityUnavailableError, type IdentityProvider } from './identity.ts';
import { getJson, keySet, ProviderHttpError } from './keyset.ts';
import { CONNECTIONS_PATH, hasPendingRequest } from './oauth.ts';
import {
  adminRoles,
  ASCII_EMAIL,
  b64url,
  clean,
  emailList,
  esc,
  networkKey,
  one,
  page,
  parseCookies,
  q,
  randomId,
  safeNext,
  sha256,
  sqlTime,
} from './util.ts';

const STATE_COOKIE = '__Host-kit_oidc_state';
const SESSION_COOKIE = '__Host-kit_oidc';
/** Set by sign-out, so the next sign-in asks the provider to sign someone in afresh. */
const SWITCH_COOKIE = '__Host-kit_oidc_switch';

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

let discovery: { issuer: string; at: number; doc: Discovery } | null = null;
let discoveryTried = 0;
const oidcKeys = keySet('OIDC keys');

/** For tests: forget cached discovery and keys. */
export const resetOidcCache = (): void => {
  discovery = null;
  discoveryTried = 0;
  oidcKeys.reset();
};

const trimSlashes = (s: string): string => {
  let end = s.length;
  while (end > 0 && s[end - 1] === '/') end--;
  return s.slice(0, end);
};
const issuerOf = (env: Env) => trimSlashes(String(env.OIDC_ISSUER || ''));
/** Whether OpenID Connect sign-in is configured. */
export const oidcConfigured = (env: Env): boolean => !!issuerOf(env) && !!env.OIDC_CLIENT_ID;

const httpsUrl = (v: unknown): v is string => {
  try {
    return typeof v === 'string' && new URL(v).protocol === 'https:';
  } catch {
    return false;
  }
};

/**
 * The provider's discovery document, cached. Its `issuer` must equal the configured issuer exactly, and every endpoint
 * must be https.
 *
 * @throws {IdentityUnavailableError} If it can't be fetched or doesn't check out, and nothing is cached.
 */
async function discover(env: Env): Promise<Discovery> {
  const issuer = issuerOf(env);
  if (discovery?.issuer === issuer && Date.now() - discovery.at < KEYS_CACHE_SECONDS * 1000) return discovery.doc;
  // During a provider outage, ask again at most every KEYS_REFETCH_SECONDS, so anonymous requests can't each cause a fetch.
  // A cached document may stand in through an outage, but not past MAX_STALE_SECONDS.
  const usable = discovery?.issuer === issuer && Date.now() - discovery.at <= MAX_STALE_SECONDS * 1000;
  if (Date.now() - discoveryTried < KEYS_REFETCH_SECONDS * 1000) {
    if (usable) return discovery!.doc;
    throw new IdentityUnavailableError('OIDC discovery: failed a moment ago');
  }
  discoveryTried = Date.now();
  try {
    const d = await getJson(`${issuer}/.well-known/openid-configuration`);
    if (d.issuer !== issuer && d.issuer !== `${issuer}/`)
      throw new Error(`issuer is ${String(d.issuer)}, not ${issuer}`);
    for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri'])
      if (!httpsUrl(d[k])) throw new Error(`${k} is missing or not https`);
    const doc = d as unknown as Discovery;
    discovery = { issuer, at: Date.now(), doc };
    return doc;
  } catch (e) {
    console.error(JSON.stringify({ msg: 'OIDC discovery failed', err: String(e) }));
    if (usable) return discovery!.doc; // through a short outage, keep the last good document
    throw new IdentityUnavailableError(`OIDC discovery: ${String(e)}`);
  }
}

/** The JWK with this `kid`, from the shared key-set cache (the same limits and throttle as Cloudflare Access). */
async function signingKey(jwksUri: string, kid: string | undefined): Promise<Jwk | null> {
  const keys = await oidcKeys.keys(jwksUri, kid);
  const rsa = keys.filter((k) => k.kty === 'RSA' && (k.use === undefined || k.use === 'sig'));
  // A key set with a single signing key may leave out kid; otherwise kid must match.
  return (kid ? rsa.find((k) => k.kid === kid) : rsa.length === 1 ? rsa[0] : undefined) ?? null;
}

/**
 * Verifies an ID token (OpenID Connect Core §3.1.3.7) and returns its claims, or which check refused it.
 *
 * 1. **Header, key, signature, `exp` and `nbf`:** {@link verifyRs256}, the check Cloudflare Access sign-in uses too
 *    (RS256 only, no `crit`, an RSA signing key of at least 2048 bits, the signature before any claim).
 * 2. **The key** is chosen by `kid` from the provider's JWKS.
 * 3. **The claims:** `iss` is the issuer; `aud` contains the client id, and if it names anyone else too, `azp` is the
 *    client id; `exp` hasn't passed, `nbf` has, and `iat` isn't in the future (each with leeway); `nonce` is the one
 *    sent; `sub` is present.
 *
 * A refusal names the check and, where one is to blame, the setting (`setup: true` for those), never anything from the
 * token, so it can be logged. It used to be a bare null, logged as `OIDC ID token refused` and nothing else.
 *
 * @throws {IdentityUnavailableError} When the keys can't be fetched: couldn't check is not the same as invalid.
 */
async function verifyIdToken(
  token: string,
  env: Env,
  doc: Discovery,
  nonce: string,
  now = Date.now(),
): Promise<{ claims: Record<string, unknown> } | { refused: string; setup?: true }> {
  const c = await verifyRs256(token, (kid) => signingKey(doc.jwks_uri, kid), now);
  if (!c) return { refused: "the signature, key or expiry: not signed by the provider's current keys, or expired" };
  const t = Math.floor(now / 1000);
  const aud: unknown[] = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (c.iss !== doc.issuer) return { refused: 'iss: the token is from another issuer than OIDC_ISSUER', setup: true };
  if (!aud.includes(env.OIDC_CLIENT_ID))
    return { refused: 'aud: the token is for another client than OIDC_CLIENT_ID', setup: true };
  if ((aud.length > 1 || c.azp !== undefined) && c.azp !== env.OIDC_CLIENT_ID)
    return { refused: 'azp: the token was issued to another client than OIDC_CLIENT_ID', setup: true };
  if (typeof c.iat !== 'number' || c.iat > t + SKEW_SECONDS)
    return { refused: "iat: missing, or in the future (is the provider's clock right?)" };
  if (c.nonce !== nonce) return { refused: 'nonce: not the one this sign-in sent' };
  if (typeof c.sub !== 'string' || !c.sub) return { refused: 'sub: the token names nobody' };
  return { claims: c };
}

/**
 * Whether this person may use the server: a verified email in `OIDC_ALLOWED_EMAILS` or at a domain in
 * `OIDC_ALLOWED_DOMAINS`, or anyone the provider vouches for when `OIDC_ALLOW_ANY_USER=1`. With none configured,
 * nobody. Checked at sign-in ({@link admits}) and again on every consent screen, tool call and refresh, so taking a
 * domain or address off the list takes effect at once.
 */
export function allowed(email: string | null, env: Env): boolean {
  if (env.OIDC_ALLOW_ANY_USER === '1') return true;
  if (!email || !ASCII_EMAIL.test(email)) return false;
  const domain = email.slice(email.lastIndexOf('@') + 1);
  return emailList(env.OIDC_ALLOWED_EMAILS).includes(email) || emailList(env.OIDC_ALLOWED_DOMAINS).includes(domain);
}

/**
 * {@link allowed}, plus one rule at sign-in for Google. Google marks a personal account made with a company address
 * as verified, and keeps it so after the person leaves; only the `hd` (hosted domain) claim shows the company manages
 * the account now. So under Google, admission by domain needs `hd` to be that domain. Admission by a listed address
 * or by `OIDC_ALLOW_ANY_USER` doesn't.
 */
export function admits(email: string | null, claims: Record<string, unknown>, issuer: string, env: Env): boolean {
  if (!allowed(email, env)) return false;
  if (env.OIDC_ALLOW_ANY_USER === '1' || emailList(env.OIDC_ALLOWED_EMAILS).includes(email ?? '')) return true;
  const google = new URL(issuer).hostname === 'accounts.google.com';
  return !google || claims.hd === email!.slice(email!.lastIndexOf('@') + 1);
}

export { modulusBits } from './jwt.ts';
const allowListSet = (env: Env) =>
  env.OIDC_ALLOW_ANY_USER === '1' ||
  emailList(env.OIDC_ALLOWED_EMAILS).length > 0 ||
  emailList(env.OIDC_ALLOWED_DOMAINS).length > 0;

/** A provider-scoped user id: `sub` is unique only within one issuer (OpenID Connect Core §2), so the issuer is in it. */
const userId = async (issuer: string, sub: string) => `oidc:${(await sha256(issuer)).slice(0, 8)}:${sub}`;

const callbackUrl = (url: URL) => `${url.origin}/oidc/callback`;
/** Callback errors that are the person's to resolve: they said no, or must sign in or choose an account first. */
const PERSON_ERRORS = new Set([
  'access_denied',
  'login_required',
  'consent_required',
  'interaction_required',
  'account_selection_required',
]);
const failPage = (msg: string, status = 400) =>
  page('Can’t sign in', `<h1>Can’t sign in</h1><p>${esc(msg)}</p><p><a href="/">Back</a></p>`, status);
const unavailable = () =>
  failPage('Sign-in couldn’t be checked just now. Try again in a minute.', 503).then((r) => {
    r.headers.set('retry-after', '60');
    return r;
  });

/** The OpenID Connect identity provider. {@link providerFor} picks it when `OIDC_ISSUER` and `OIDC_CLIENT_ID` are set. */
export const oidcProvider: IdentityProvider = {
  name: 'oidc',
  async currentUser(request, env) {
    const token = parseCookies(request)[SESSION_COOKIE];
    if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
    const row = await one<{ id: string; name: string; email: string | null }>(
      env,
      `SELECT u.id, u.name, u.email FROM oidc_sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled_at IS NULL`,
      await sha256(token),
      sqlTime(Date.now()),
    );
    // Only this provider's users, and only while the allowlist still admits them.
    if (!row || !row.id.startsWith('oidc:') || !allowed(row.email, env)) return null;
    return { id: row.id, name: row.name, email: row.email, roles: adminRoles(row.email, env) };
  },
  loginUrl: (next) => `/oidc/login?next=${encodeURIComponent(next)}`,
  logoutUrl: (next) => `/oidc/logout?next=${encodeURIComponent(next)}`,
  // On every tool call and refresh: the users table decides (disabled_at), the allowlist must still admit the person,
  // and roles follow ADMIN_EMAILS as it is now. Connections made under another provider end when this one takes over.
  async lookupUser(id, env) {
    if (!id.startsWith('oidc:')) return null;
    const u = await one<{ id: string; name: string; email: string | null }>(
      env,
      'SELECT id, name, email FROM users WHERE id = ? AND disabled_at IS NULL',
      id,
    );
    if (!u || !allowed(u.email, env)) return null;
    return { id: u.id, name: u.name, email: u.email, roles: adminRoles(u.email, env) };
  },
  async routes(request, env, url) {
    if (!['/oidc/login', '/oidc/callback', '/oidc/logout'].includes(url.pathname)) return null;
    if (!oidcConfigured(env)) return new Response('Not found', { status: 404 });
    if (url.pathname === '/oidc/logout') {
      // End the session on the server too, so the cookie's token stops working wherever it went. A GET is fine here:
      // a forged sign-out only signs someone out.
      const token = parseCookies(request)[SESSION_COOKIE];
      if (token) await q(env, 'DELETE FROM oidc_sessions WHERE token_hash = ?', await sha256(token)).run();
      const headers = new Headers({ location: safeNext(url.searchParams.get('next')), 'cache-control': 'no-store' });
      headers.append('set-cookie', `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
      // The provider may still have the previous person signed in. Ask it to sign someone in afresh next time, or
      // "Not you?" would bring the same person straight back.
      headers.append(
        'set-cookie',
        `${SWITCH_COOKIE}=1; Path=/; Max-Age=${LOGIN_MINUTES * 60}; HttpOnly; Secure; SameSite=Lax`,
      );
      return new Response(null, { status: 302, headers });
    }
    if (!allowListSet(env))
      return failPage(
        'Sign-in isn’t open to anyone yet: the server’s administrator needs to set OIDC_ALLOWED_DOMAINS or OIDC_ALLOWED_EMAILS (or OIDC_ALLOW_ANY_USER=1 if the sign-in provider already limits who can sign in).',
        403,
      );
    if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: { allow: 'GET' } });
    // An issuer that isn't an https URL (`yourcompany.okta.com` with no scheme, or `http://…`) used to fail discovery
    // like an outage: every sign-in page said "try again in a minute", which never works, and an http issuer would
    // have had its discovery document, and so its keys' address, fetched in the clear. It is a setting to fix.
    if (!httpsUrl(issuerOf(env)) || /[?#]/.test(issuerOf(env))) {
      console.error(JSON.stringify({ msg: 'OIDC_ISSUER is not an https URL', setting: 'OIDC_ISSUER' }));
      return failPage(
        'Sign-in isn’t set up correctly on this server, so trying again won’t help. Tell this server’s administrator: OIDC_ISSUER must be the provider’s https issuer URL.',
        500,
      );
    }
    let doc: Discovery;
    try {
      doc = await discover(env);
    } catch (e) {
      if (e instanceof IdentityUnavailableError) return unavailable();
      throw e;
    }

    if (url.pathname === '/oidc/login') {
      // Signing in answers a connection request, which /oauth/authorize limits per network, or opens the connections
      // page. That page has no request behind it, so its sign-ins are limited per network here, as connection requests
      // are: no one network can fill the table or keep anyone else from signing in.
      let network: string | null = null;
      if (!(await hasPendingRequest(request, env))) {
        if (safeNext(url.searchParams.get('next')) !== CONNECTIONS_PATH)
          return failPage(
            'Start connecting from your assistant: this page is part of that, and can’t be opened on its own.',
          );
        network = await networkKey(request, env);
        const open = await one<{ n: number }>(
          env,
          'SELECT COUNT(*) AS n FROM oidc_logins WHERE network_hash = ? AND expires_at > ?',
          network,
          sqlTime(Date.now()),
        );
        if ((open?.n ?? 0) >= REQUESTS_PER_NETWORK)
          return failPage('Too many sign-ins from your network. Wait a few minutes and try again.', 429);
      }
      const state = randomId(24);
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const nonce = randomId(16);
      await q(
        env,
        'INSERT INTO oidc_logins (state_hash, code_verifier, nonce, next, expires_at, network_hash) VALUES (?, ?, ?, ?, ?, ?)',
        await sha256(state),
        verifier,
        nonce,
        safeNext(url.searchParams.get('next')),
        sqlTime(Date.now() + LOGIN_MINUTES * 60e3),
        network,
      ).run();
      const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
      const to = new URL(doc.authorization_endpoint);
      for (const [k, v] of Object.entries({
        response_type: 'code',
        client_id: String(env.OIDC_CLIENT_ID),
        redirect_uri: callbackUrl(url),
        scope: env.OIDC_SCOPES || 'openid email profile',
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      }))
        to.searchParams.set(k, v);
      const switching = parseCookies(request)[SWITCH_COOKIE] === '1';
      // prompt=login (OpenID Connect Core §3.1.2.1): after "Not you?", the provider asks who is signing in.
      if (switching) to.searchParams.set('prompt', 'login');
      const headers = new Headers({ location: to.toString(), 'cache-control': 'no-store' });
      // Lax: the provider sends the browser back with a top-level GET, which Lax allows.
      headers.append(
        'set-cookie',
        `${STATE_COOKIE}=${state}; Path=/; Max-Age=${LOGIN_MINUTES * 60}; HttpOnly; Secure; SameSite=Lax`,
      );
      if (switching)
        headers.append('set-cookie', `${SWITCH_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
      return new Response(null, { status: 302, headers });
    }

    // /oidc/callback
    const clearState = `${STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
    const state = url.searchParams.get('state') || '';
    const cookieState = parseCookies(request)[STATE_COOKIE] || '';
    if (!/^[0-9a-f]{48}$/.test(state) || state !== cookieState)
      return failPage(
        'This sign-in was started in another browser or has expired. Go back to your assistant and try again.',
      );
    const hash = await sha256(state);
    const login = await one<{ code_verifier: string; nonce: string; next: string }>(
      env,
      'SELECT code_verifier, nonce, next FROM oidc_logins WHERE state_hash = ? AND expires_at > ?',
      hash,
      sqlTime(Date.now()),
    );
    // Single use, claimed atomically: of two callbacks with the same state, only one gets past here.
    const claimed = await q(env, 'DELETE FROM oidc_logins WHERE state_hash = ?', hash).run();
    if (!login || !(Number(claimed.meta?.changes) > 0))
      return failPage('This sign-in has expired or was already used. Go back to your assistant and try again.');
    const refused = url.searchParams.get('error');
    if (refused !== null) {
      // Every refusal used to read "cancelled or refused" and log nothing, so a setup mistake (a scope the provider
      // won't grant, a client it doesn't know) looked like the person's own choice, and the administrator never heard
      // of it. The code is logged (RFC 6749 §4.1.2.1 codes are plain ASCII), never error_description: some providers
      // put the person's email address in it. A refusal the person can resolve (PERSON_ERRORS, OpenID Connect Core
      // §3.1.2.6) is theirs; an outage at the provider is retried; anything else is the server's setup.
      const code = /^[A-Za-z0-9_.-]{1,64}$/.test(refused) ? refused : 'unrecognised';
      console.error(JSON.stringify({ msg: 'OIDC provider refused the sign-in', error: code }));
      if (PERSON_ERRORS.has(code))
        return failPage('The sign-in was cancelled or refused at your organisation’s sign-in page.', 403);
      if (code === 'temporarily_unavailable' || code === 'server_error') return unavailable();
      return failPage(
        `Your organisation’s sign-in page refused this server’s request (${code}), so trying again won’t help. This is a setup problem for the server’s administrator, not something you did.`,
        502,
      );
    }
    const code = url.searchParams.get('code');
    if (!code) return failPage('The sign-in page sent no code back.');

    let tokens: Record<string, unknown>;
    try {
      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: callbackUrl(url),
        code_verifier: login.code_verifier,
        client_id: String(env.OIDC_CLIENT_ID),
      });
      const headers: Record<string, string> = {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      };
      if (env.OIDC_CLIENT_SECRET) {
        // client_secret_basic (RFC 6749 §2.3.1): each part form-encoded, then Base64.
        const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, '+');
        headers.authorization = `Basic ${btoa(`${enc(String(env.OIDC_CLIENT_ID))}:${enc(env.OIDC_CLIENT_SECRET)}`)}`;
      }
      tokens = await getJson(doc.token_endpoint, { method: 'POST', headers, body: form.toString() });
    } catch (e) {
      console.error(JSON.stringify({ msg: 'OIDC code exchange failed', err: String(e) }));
      // The provider doesn't know this server as a client, or refused its secret (a wrong OIDC_CLIENT_ID or
      // OIDC_CLIENT_SECRET): every sign-in fails the same way, so "try again" would only send the person round again.
      if (
        e instanceof ProviderHttpError &&
        (e.status === 401 || e.code === 'invalid_client' || e.code === 'unauthorized_client')
      )
        return failPage(
          'Your organisation’s sign-in didn’t accept this server’s credentials, so trying again won’t help. Tell this server’s administrator: the sign-in setup needs fixing.',
          502,
        );
      return failPage(
        'Your organisation’s sign-in didn’t accept this sign-in. Go back to your assistant and try again.',
        502,
      );
    }
    if (typeof tokens.id_token !== 'string') return failPage('Your organisation’s sign-in sent no ID token.', 502);
    let checked: Awaited<ReturnType<typeof verifyIdToken>>;
    try {
      checked = await verifyIdToken(tokens.id_token, env, doc, login.nonce);
    } catch (e) {
      if (e instanceof IdentityUnavailableError) return unavailable();
      throw e;
    }
    if (!('claims' in checked)) {
      // The check that failed is logged (never the token or its claims), so the administrator can tell a wrong
      // OIDC_CLIENT_ID from a clock or key problem. A setting that doesn't match fails every sign-in alike, so the
      // person isn't sent round again to try.
      console.error(JSON.stringify({ msg: 'OIDC ID token refused', check: checked.refused }));
      return checked.setup
        ? failPage(
            'Your organisation’s sign-in vouched for you, but not to this server, so trying again won’t help. Tell this server’s administrator: the sign-in setup needs fixing.',
            502,
          )
        : failPage('The sign-in couldn’t be verified. Go back to your assistant and try again.', 401);
    }
    const claims = checked.claims;
    // An email the provider hasn't verified is never trusted for ADMIN_EMAILS.
    const email =
      typeof claims.email === 'string' && claims.email_verified === true ? claims.email.toLowerCase() : null;
    if (!admits(email, claims, doc.issuer, env)) {
      console.error(JSON.stringify({ msg: 'OIDC sign-in not on the allowlist', verified_email: !!email }));
      return failPage('Your account isn’t allowed to connect assistants to this server.', 403);
    }
    const name = clean(claims.name, 100) || email || String(claims.sub).slice(0, 100);
    const id = await userId(doc.issuer, String(claims.sub));
    const token = randomId(32);
    await env.DB.batch([
      q(
        env,
        `INSERT INTO users (id, name, email, roles) VALUES (?, ?, ?, '[]')
              ON CONFLICT(id) DO UPDATE SET name = excluded.name, email = excluded.email, updated_at = datetime('now')`,
        id,
        name,
        email,
      ),
      q(
        env,
        'INSERT INTO oidc_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)',
        await sha256(token),
        id,
        sqlTime(Date.now() + SESSION_HOURS * 3600e3),
      ),
    ]);
    const headers = new Headers({ location: login.next, 'cache-control': 'no-store' });
    headers.append('set-cookie', clearState);
    headers.append(
      'set-cookie',
      `${SESSION_COOKIE}=${token}; Path=/; Max-Age=${SESSION_HOURS * 3600}; HttpOnly; Secure; SameSite=Lax`,
    );
    return new Response(null, { status: 302, headers });
  },
};
