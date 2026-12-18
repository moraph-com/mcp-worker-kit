/**
 * @file OpenID Connect sign-in (`src/oidc.ts`) against a fake provider with a real RSA key: the whole flow from
 * `/oauth/continue` to a consent screen, and each way a sign-in must be refused (another browser's state, a replayed
 * callback, a wrong nonce, audience, issuer, algorithm or expiry, an unverified email claiming admin).
 */
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import type { Env } from '../src/env.ts';
import { providerFor } from '../src/identity.ts';
import { daily } from '../src/oauth.ts';
import { resetOidcCache } from '../src/oidc.ts';
import { b64url } from '../src/util.ts';
import { ORIGIN, REDIRECT, pkce, registerClient, setup, type Kit } from './helpers.ts';

const ISSUER = 'https://idp.example';
const CLIENT = 'kit-client';
const SECRET = 'kit-secret';
const VARS = { OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT, OIDC_CLIENT_SECRET: SECRET } as Partial<Env>;
const realFetch = globalThis.fetch;

let keys: CryptoKeyPair;
let jwk: JsonWebKey;
/** What the fake provider puts in the next ID token, on top of the good claims. */
let override: Record<string, unknown> = {};
let header: Record<string, unknown> = { alg: 'RS256', kid: 'k1' };
let discoveryIssuer = ISSUER;
/** What the token endpoint was sent. */
let tokenRequest: { auth: string | null; form: URLSearchParams } | null = null;
/** nonce and code_challenge from the last authorization redirect, as the provider would remember them. */
let sent: { nonce: string; challenge: string } = { nonce: '', challenge: '' };

async function sign(claims: Record<string, unknown>) {
  const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const head = `${enc(header)}.${enc(claims)}`;
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keys.privateKey, new TextEncoder().encode(head));
  return `${head}.${b64url(sig)}`;
}

before(async () => {
  keys = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  jwk = (await crypto.subtle.exportKey('jwk', keys.publicKey)) as JsonWebKey;
});
beforeEach(() => {
  resetOidcCache();
  override = {};
  header = { alg: 'RS256', kid: 'k1' };
  discoveryIssuer = ISSUER;
  tokenRequest = null;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `${ISSUER}/.well-known/openid-configuration`)
      return Response.json({
        issuer: discoveryIssuer,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        jwks_uri: `${ISSUER}/keys`,
      });
    if (url === `${ISSUER}/keys`) return Response.json({ keys: [{ ...jwk, kid: 'k1', use: 'sig' }] });
    if (url === `${ISSUER}/token`) {
      const form = new URLSearchParams(String(init?.body));
      tokenRequest = { auth: new Headers(init?.headers).get('authorization'), form };
      // The provider checks PKCE, as a real one does.
      const digest = b64url(
        await crypto.subtle.digest('SHA-256', new TextEncoder().encode(form.get('code_verifier') ?? '')),
      );
      if (digest !== sent.challenge) return Response.json({ error: 'invalid_grant' }, { status: 400 });
      const t = Math.floor(Date.now() / 1000);
      const claims = {
        iss: ISSUER,
        aud: CLIENT,
        sub: 'u-42',
        name: 'Grace Hopper',
        email: 'Grace@Example.com',
        email_verified: true,
        nonce: sent.nonce,
        iat: t,
        exp: t + 300,
        ...override,
      };
      return Response.json({ id_token: await sign(claims), access_token: 'unused', token_type: 'Bearer' });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
});
after(() => {
  globalThis.fetch = realFetch;
});

const cookieOf = (res: Response, name: string) =>
  res.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .find((c) => c.startsWith(`${name}=`) && !c.endsWith('='));

/** /oauth/authorize, then /oauth/continue, which sends the browser to /oidc/login, which sends it to the provider. */
async function startSignIn(k: Kit) {
  const c = await registerClient(k);
  const { challenge } = await pkce();
  const qs = new URLSearchParams({
    response_type: 'code',
    client_id: c.client_id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    resource: `${ORIGIN}/mcp`,
  });
  const a = await k.call(`/oauth/authorize?${qs}`);
  const reqCookie = cookieOf(a, '__Host-kit_oauthreq')!;
  const next = a.headers.get('location')!;
  const toLogin = await k.call(next, { headers: { cookie: reqCookie } });
  assert.equal(toLogin.status, 302);
  const login = toLogin.headers.get('location')!;
  assert.match(login, /^\/oidc\/login\?next=/);
  const toProvider = await k.call(login);
  assert.equal(toProvider.status, 302);
  const at = new URL(toProvider.headers.get('location')!);
  sent = { nonce: at.searchParams.get('nonce')!, challenge: at.searchParams.get('code_challenge')! };
  return { reqCookie, next, at, stateCookie: cookieOf(toProvider, '__Host-kit_oidc_state')! };
}

/** The provider sends the browser back with a code. */
const callback = (k: Kit, state: string, cookie: string, extra = '') =>
  k.call(`/oidc/callback?code=the-code&state=${state}${extra}`, { headers: { cookie } });

describe('OpenID Connect sign-in', () => {
  it('is chosen when OIDC_ISSUER and OIDC_CLIENT_ID are set, after Access', () => {
    assert.equal(providerFor({ ...VARS } as Env).name, 'oidc');
    assert.equal(providerFor({ ...VARS, DEV_LOGIN: '1' } as Env).name, 'oidc');
    assert.equal(
      providerFor({ ...VARS, ACCESS_TEAM_DOMAIN: 't.example', ACCESS_AUD: 'a' } as Env).name,
      'cloudflare-access',
    );
  });

  it('signs in through the provider with PKCE and reaches the consent screen', async () => {
    const k = setup(VARS);
    const { reqCookie, next, at, stateCookie } = await startSignIn(k);
    assert.equal(`${at.origin}${at.pathname}`, `${ISSUER}/authorize`);
    assert.equal(at.searchParams.get('client_id'), CLIENT);
    assert.equal(at.searchParams.get('redirect_uri'), `${ORIGIN}/oidc/callback`);
    assert.equal(at.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(at.searchParams.get('scope'), 'openid email profile');
    const state = at.searchParams.get('state')!;
    assert.equal(stateCookie, `__Host-kit_oidc_state=${state}`);

    const back = await callback(k, state, stateCookie);
    assert.equal(back.status, 302, await back.clone().text());
    assert.equal(back.headers.get('location'), next);
    assert.equal(tokenRequest!.auth, `Basic ${btoa(`${CLIENT}:${SECRET}`)}`);
    assert.equal(tokenRequest!.form.get('redirect_uri'), `${ORIGIN}/oidc/callback`);
    const session = cookieOf(back, '__Host-kit_oidc')!;

    const consent = await k.call(next, { headers: { cookie: `${reqCookie}; ${session}` } });
    assert.equal(consent.status, 200);
    assert.match(await consent.text(), /Signed in as <strong>Grace Hopper<\/strong> \(grace@example\.com\)/);
    const [u] = k.rows("SELECT id, email FROM users WHERE id = 'oidc:u-42'");
    assert.deepEqual(u, { id: 'oidc:u-42', email: 'grace@example.com' });
    assert.equal(k.rows('SELECT * FROM oidc_logins').length, 0, 'the login is used up');
    assert.equal(k.rows('SELECT token_hash FROM oidc_sessions')[0].token_hash === session.split('=')[1], false);
  });

  it('refuses a callback from another browser, and a replayed one', async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    const state = at.searchParams.get('state')!;
    assert.equal((await callback(k, state, '')).status, 400, 'no state cookie: another browser');
    assert.equal((await callback(k, state, `__Host-kit_oidc_state=${'0'.repeat(48)}`)).status, 400);
    assert.equal((await callback(k, state, stateCookie)).status, 302);
    assert.equal((await callback(k, state, stateCookie)).status, 400, 'a state works once');
  });

  for (const [what, change, setHeader] of [
    ['a wrong nonce', { nonce: 'other' }],
    ['another audience', { aud: 'someone-else' }],
    ['several audiences without azp', { aud: [CLIENT, 'other'] }],
    ['another issuer', { iss: 'https://evil.example' }],
    ['an expired token', { exp: Math.floor(Date.now() / 1000) - 3600 }],
    ['no subject', { sub: '' }],
    ['alg none', {}, { alg: 'none', kid: 'k1' }],
    ['HS256', {}, { alg: 'HS256', kid: 'k1' }],
    ['an unknown key', {}, { alg: 'RS256', kid: 'k9' }],
  ] as [string, Record<string, unknown>, Record<string, unknown>?][])
    it(`refuses an ID token with ${what}`, async () => {
      const k = setup(VARS);
      const { at, stateCookie } = await startSignIn(k);
      override = change;
      if (setHeader) header = setHeader;
      const back = await callback(k, at.searchParams.get('state')!, stateCookie);
      assert.equal(back.status, 401, what);
      assert.equal(cookieOf(back, '__Host-kit_oidc'), undefined);
      assert.equal(k.rows('SELECT * FROM oidc_sessions').length, 0);
    });

  it('gives admin only for a verified email in ADMIN_EMAILS', async () => {
    for (const [verified, roles] of [
      [true, ['admin']],
      [false, []],
    ] as const) {
      const k = setup({ ...VARS, ADMIN_EMAILS: 'grace@example.com' });
      const { at, stateCookie } = await startSignIn(k);
      override = { email_verified: verified };
      const back = await callback(k, at.searchParams.get('state')!, stateCookie);
      const session = cookieOf(back, '__Host-kit_oidc')!;
      const user = await providerFor(k.env).currentUser(
        new Request(`${ORIGIN}/`, { headers: { cookie: session } }),
        k.env,
        new URL(ORIGIN),
      );
      assert.deepEqual(user?.roles, roles, `email_verified ${verified}`);
    }
  });

  it('says "try again" (503) when the discovery document names another issuer', async () => {
    const k = setup(VARS);
    discoveryIssuer = 'https://evil.example';
    const res = await k.call('/oidc/login?next=/');
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('retry-after'), '60');
  });

  it('only returns to a path on this site', async () => {
    const k = setup(VARS);
    const res = await k.call(`/oidc/login?next=${encodeURIComponent('https://evil.example/')}`);
    const at = new URL(res.headers.get('location')!);
    sent = { nonce: at.searchParams.get('nonce')!, challenge: at.searchParams.get('code_challenge')! };
    const back = await callback(k, at.searchParams.get('state')!, cookieOf(res, '__Host-kit_oidc_state')!);
    assert.equal(back.headers.get('location'), '/');
  });

  it('is not served when OpenID Connect is not configured', async () => {
    assert.equal((await setup().call('/oidc/login')).status, 404);
  });

  it('removes expired logins and sessions in the daily clean-up', async () => {
    const k = setup(VARS);
    await startSignIn(k);
    k.db.sqlite.prepare("UPDATE oidc_logins SET expires_at = '2000-01-01 00:00:00'").run();
    k.db.sqlite
      .prepare(
        "INSERT INTO oidc_sessions (token_hash, user_id, expires_at) VALUES ('h', 'oidc:x', '2000-01-01 00:00:00')",
      )
      .run();
    await daily(k.env);
    assert.equal(k.rows('SELECT * FROM oidc_logins').length, 0);
    assert.equal(k.rows('SELECT * FROM oidc_sessions').length, 0);
  });
});
