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
import { REQUESTS_PER_NETWORK } from './config.ts';
import type { Env } from './env.ts';
import { IdentityUnavailableError, MAX_STALE_SECONDS, type IdentityProvider } from './identity.ts';
import { CONNECTIONS_PATH, hasPendingRequest } from './oauth.ts';
import {
  b64url,
  b64urlDecode,
  clean,
  esc,
  networkKey,
  one,
  page,
  parseCookies,
  q,
  randomId,
  readBody,
  safeNext,
  sha256,
  sqlTime,
} from './util.ts';

const STATE_COOKIE = '__Host-kit_oidc_state';
const SESSION_COOKIE = '__Host-kit_oidc';
/** Set by sign-out, so the next sign-in asks the provider to sign someone in afresh. */
const SWITCH_COOKIE = '__Host-kit_oidc_switch';
/** How long the person has to finish signing in at the provider. */
const LOGIN_MINUTES = 10;
/** How long a sign-in lasts for the consent screen. Connections themselves last GRANT_MAX_DAYS. */
const SESSION_HOURS = 8;
const FETCH_TIMEOUT_MS = 5000;
/** Discovery and key sets are trusted this long, then fetched again. */
const CACHE_SECONDS = 600;
/** The shortest time between fetches when a token names an unknown key or the last fetch failed. */
const REFETCH_SECONDS = 30;
/** Allowed clock difference with the provider for `exp`, `nbf` and `iat` (RFC 7519 §4.1.4). */
const SKEW_SECONDS = 60;
/** Discovery documents, key sets and token responses are a few KB. */
const MAX_RESPONSE = 64 * 1024;

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}
type Jwk = JsonWebKey & { kid?: string };

let discovery: { issuer: string; at: number; doc: Discovery } | null = null;
let discoveryTried = 0;
let keys: { uri: string; at: number; keys: Jwk[] } | null = null;
let keysTried = 0;

/** For tests: forget cached discovery and keys. */
export const resetOidcCache = (): void => {
  discovery = null;
  discoveryTried = 0;
  keys = null;
  keysTried = 0;
};

const trimSlashes = (s: string): string => {
  let end = s.length;
  while (end > 0 && s[end - 1] === '/') end--;
  return s.slice(0, end);
};
const issuerOf = (env: Env) => trimSlashes(String(env.OIDC_ISSUER || ''));
/** Whether OpenID Connect sign-in is configured. */
export const oidcConfigured = (env: Env): boolean => !!issuerOf(env) && !!env.OIDC_CLIENT_ID;

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const httpsUrl = (v: unknown): v is string => {
  try {
    return typeof v === 'string' && new URL(v).protocol === 'https:';
  } catch {
    return false;
  }
};

/** GET a JSON object with a time limit and a size limit. */
async function getJson(url: string, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const res = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const text = await readBody(res, MAX_RESPONSE);
  if (text === null) throw new Error(`${new URL(url).pathname}: response over ${MAX_RESPONSE} bytes`);
  if (!res.ok) throw new Error(`${new URL(url).pathname}: HTTP ${res.status}`);
  const body: unknown = JSON.parse(text);
  if (!isRecord(body)) throw new Error(`${new URL(url).pathname}: not a JSON object`);
  return body;
}

/**
 * The provider's discovery document, cached. Its `issuer` must equal the configured issuer exactly, and every endpoint
 * must be https.
 *
 * @throws {IdentityUnavailableError} If it can't be fetched or doesn't check out, and nothing is cached.
 */
async function discover(env: Env): Promise<Discovery> {
  const issuer = issuerOf(env);
  if (discovery?.issuer === issuer && Date.now() - discovery.at < CACHE_SECONDS * 1000) return discovery.doc;
  // During a provider outage, ask again at most every REFETCH_SECONDS, so anonymous requests can't each cause a fetch.
  // A cached document may stand in through an outage, but not past MAX_STALE_SECONDS.
  const usable = discovery?.issuer === issuer && Date.now() - discovery.at <= MAX_STALE_SECONDS * 1000;
  if (Date.now() - discoveryTried < REFETCH_SECONDS * 1000) {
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

/** The JWK with this `kid`, fetching or refetching the key set as the cache and throttle allow. */
async function signingKey(jwksUri: string, kid: string | undefined): Promise<Jwk | null> {
  const now = Date.now();
  const cached = keys?.uri === jwksUri ? keys : null;
  const stale = !cached || now - cached.at >= CACHE_SECONDS * 1000;
  const unknownKid = !!cached && !cached.keys.some((k) => k.kid === kid);
  if ((stale || unknownKid) && now - keysTried >= REFETCH_SECONDS * 1000) {
    keysTried = now;
    try {
      const body = await getJson(jwksUri);
      keys = { uri: jwksUri, at: Date.now(), keys: Array.isArray(body.keys) ? (body.keys as Jwk[]) : [] };
    } catch (e) {
      console.error(JSON.stringify({ msg: 'OIDC key set fetch failed', err: String(e) }));
      if (!cached) throw new IdentityUnavailableError(`OIDC keys: ${String(e)}`);
    }
  }
  if (keys?.uri !== jwksUri) throw new IdentityUnavailableError('OIDC keys: none fetched yet');
  // As for Access: stale keys carry sign-in through an outage, but a revoked key mustn't work for as long as it lasts.
  if (Date.now() - keys.at > MAX_STALE_SECONDS * 1000)
    throw new IdentityUnavailableError('OIDC keys: cached keys too old and a refetch failed');
  const rsa = keys.keys.filter((k) => k.kty === 'RSA' && (k.use === undefined || k.use === 'sig'));
  // A key set with a single signing key may leave out kid; otherwise kid must match.
  return (kid ? rsa.find((k) => k.kid === kid) : rsa.length === 1 ? rsa[0] : undefined) ?? null;
}

const decodeJson = (part: string): unknown => JSON.parse(new TextDecoder().decode(b64urlDecode(part)));

/**
 * Verifies an ID token (OpenID Connect Core §3.1.3.7) and returns its claims, or null if it isn't valid.
 *
 * 1. **RS256 only**, whatever the header says otherwise: `none` and HS256-with-the-public-key are refused (RFC 8725).
 * 2. **The key** is chosen by `kid` from the provider's JWKS and imported as an RS256 key.
 * 3. **The signature** is verified before any claim is trusted.
 * 4. **The claims:** `iss` is the issuer; `aud` contains the client id, and if it names anyone else too, `azp` is the
 *    client id; `exp` hasn't passed, `nbf` has, and `iat` isn't in the future (each with leeway); `nonce` is the one
 *    sent; `sub` is present.
 *
 * @throws {IdentityUnavailableError} When the keys can't be fetched: couldn't check is not the same as invalid.
 */
export async function verifyIdToken(
  token: string,
  env: Env,
  doc: Discovery,
  nonce: string,
  now = Date.now(),
): Promise<Record<string, unknown> | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = decodeJson(parts[0]);
    // crit names extensions the verifier must understand; this one understands none (RFC 7515 §4.1.11).
    if (!isRecord(header) || header.alg !== 'RS256' || header.crit !== undefined) return null;
    const jwk = await signingKey(doc.jwks_uri, typeof header.kid === 'string' ? header.kid : undefined);
    // The key must be meant for RS256 (if it says) and at least 2048 bits, counted without leading zero padding.
    if (
      !jwk ||
      (jwk.alg !== undefined && jwk.alg !== 'RS256') ||
      typeof jwk.n !== 'string' ||
      modulusBits(jwk.n) < 2048
    )
      return null;
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      b64urlDecode(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
    if (!ok) return null;
    const c = decodeJson(parts[1]);
    if (!isRecord(c)) return null;
    const t = Math.floor(now / 1000);
    const aud: unknown[] = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (c.iss !== doc.issuer) return null;
    if (!aud.includes(env.OIDC_CLIENT_ID)) return null;
    if (aud.length > 1 && c.azp !== env.OIDC_CLIENT_ID) return null;
    if (c.azp !== undefined && c.azp !== env.OIDC_CLIENT_ID) return null;
    if (typeof c.exp !== 'number' || c.exp < t - SKEW_SECONDS) return null;
    if (typeof c.nbf === 'number' && c.nbf > t + SKEW_SECONDS) return null;
    if (typeof c.iat !== 'number' || c.iat > t + SKEW_SECONDS) return null;
    if (c.nonce !== nonce) return null;
    if (typeof c.sub !== 'string' || !c.sub) return null;
    return c;
  } catch (e) {
    if (e instanceof IdentityUnavailableError) throw e;
    return null;
  }
}

/** Roles from `ADMIN_EMAILS`, as under Access. Only a verified email counts. */
const rolesFor = (email: string | null, env: Env): string[] => {
  const admins = String(env.ADMIN_EMAILS || '')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return email && admins.includes(email) ? ['admin'] : [];
};

const list = (v: string | undefined) =>
  String(v || '')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

/** Plain ASCII only: lower-casing a look-alike such as the Kelvin sign (U+212A) would otherwise turn it into `k`. */
const ASCII_EMAIL = /^[\x21-\x7e]+@[\x21-\x7e]+$/;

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
  return list(env.OIDC_ALLOWED_EMAILS).includes(email) || list(env.OIDC_ALLOWED_DOMAINS).includes(domain);
}

/**
 * {@link allowed}, plus one rule at sign-in for Google. Google marks a personal account made with a company address
 * as verified, and keeps it so after the person leaves; only the `hd` (hosted domain) claim shows the company manages
 * the account now. So under Google, admission by domain needs `hd` to be that domain. Admission by a listed address
 * or by `OIDC_ALLOW_ANY_USER` doesn't.
 */
export function admits(email: string | null, claims: Record<string, unknown>, issuer: string, env: Env): boolean {
  if (!allowed(email, env)) return false;
  if (env.OIDC_ALLOW_ANY_USER === '1' || list(env.OIDC_ALLOWED_EMAILS).includes(email ?? '')) return true;
  const google = new URL(issuer).hostname === 'accounts.google.com';
  return !google || claims.hd === email!.slice(email!.lastIndexOf('@') + 1);
}

/** The size of an RSA modulus in bits, leading zero bytes and bits not counted. */
export function modulusBits(n: string): number {
  const bytes = b64urlDecode(n);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i) * 8 - (Math.clz32(bytes[i]) - 24);
}
const allowListSet = (env: Env) =>
  env.OIDC_ALLOW_ANY_USER === '1' ||
  list(env.OIDC_ALLOWED_EMAILS).length > 0 ||
  list(env.OIDC_ALLOWED_DOMAINS).length > 0;

/** A provider-scoped user id: `sub` is unique only within one issuer (OpenID Connect Core §2), so the issuer is in it. */
const userId = async (issuer: string, sub: string) => `oidc:${(await sha256(issuer)).slice(0, 8)}:${sub}`;

const callbackUrl = (url: URL) => `${url.origin}/oidc/callback`;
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
    return { id: row.id, name: row.name, email: row.email, roles: rolesFor(row.email, env) };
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
    return { id: u.id, name: u.name, email: u.email, roles: rolesFor(u.email, env) };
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
    if (url.searchParams.get('error'))
      return failPage('The sign-in was cancelled or refused at your organisation’s sign-in page.', 403);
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
      return failPage(
        'Your organisation’s sign-in didn’t accept this sign-in. Go back to your assistant and try again.',
        502,
      );
    }
    if (typeof tokens.id_token !== 'string') return failPage('Your organisation’s sign-in sent no ID token.', 502);
    let claims: Record<string, unknown> | null;
    try {
      claims = await verifyIdToken(tokens.id_token, env, doc, login.nonce);
    } catch (e) {
      if (e instanceof IdentityUnavailableError) return unavailable();
      throw e;
    }
    if (!claims) {
      console.error(JSON.stringify({ msg: 'OIDC ID token refused' }));
      return failPage('The sign-in couldn’t be verified. Go back to your assistant and try again.', 401);
    }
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
