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
import { admits, allowed, modulusBits, oidcProvider, resetOidcCache } from '../src/oidc.ts';
import { b64url, safeNext } from '../src/util.ts';
import { ORIGIN, REDIRECT, pkce, registerClient, setup, type Kit } from './helpers.ts';

const ISSUER = 'https://idp.example';
const CLIENT = 'kit-client';
const SECRET = 'kit-secret';
const VARS = {
  OIDC_ISSUER: ISSUER,
  OIDC_CLIENT_ID: CLIENT,
  OIDC_CLIENT_SECRET: SECRET,
  OIDC_ALLOWED_DOMAINS: 'example.com',
} as Partial<Env>;
const realFetch = globalThis.fetch;

let keys: CryptoKeyPair;
let jwk: JsonWebKey;
/** What the fake provider puts in the next ID token, on top of the good claims. */
let override: Record<string, unknown> = {};
let header: Record<string, unknown> = { alg: 'RS256', kid: 'k1' };
let discoveryIssuer = ISSUER;
let tokenEndpoint = `${ISSUER}/token`;
/** Extra fields on the published key, such as alg. */
let keyExtra: Record<string, unknown> = {};
/** Spoil the signature of the next ID token. */
let badSignature = false;
/** What the token endpoint was sent. */
let tokenRequest: { auth: string | null; form: URLSearchParams } | null = null;
/** nonce and code_challenge from the last authorization redirect, as the provider would remember them. */
let sent: { nonce: string; challenge: string } = { nonce: '', challenge: '' };
/** Make the token endpoint answer with this status and JSON body instead of tokens. */
let tokenFails: { status: number; body: unknown } | null = null;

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
  tokenEndpoint = `${ISSUER}/token`;
  keyExtra = {};
  badSignature = false;
  tokenRequest = null;
  tokenFails = null;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `${ISSUER}/.well-known/openid-configuration`)
      return Response.json({
        issuer: discoveryIssuer,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: tokenEndpoint,
        jwks_uri: `${ISSUER}/keys`,
      });
    if (url === `${ISSUER}/keys`) return Response.json({ keys: [{ ...jwk, kid: 'k1', use: 'sig', ...keyExtra }] });
    if (url === `${ISSUER}/token`) {
      const form = new URLSearchParams(String(init?.body));
      tokenRequest = { auth: new Headers(init?.headers).get('authorization'), form };
      if (tokenFails) return Response.json(tokenFails.body, { status: tokenFails.status });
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
      let idToken = await sign(claims);
      if (badSignature) idToken = `${idToken.slice(0, -4)}AAAA`;
      return Response.json({ id_token: idToken, access_token: 'unused', token_type: 'Bearer' });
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

/** A browser with a connection request in progress, as /oauth/authorize leaves it: the cookie that /oidc/login needs. */
async function pendingRequest(k: Kit) {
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
  return cookieOf(await k.call(`/oauth/authorize?${qs}`), '__Host-kit_oauthreq')!;
}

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
  const toProvider = await k.call(login, { headers: { cookie: reqCookie } });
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
    // The id carries the issuer, since sub is unique only within one issuer.
    const [u] = k.rows("SELECT id, email FROM users WHERE id LIKE 'oidc:%'");
    assert.match(String(u.id), /^oidc:[0-9a-f]{8}:u-42$/);
    assert.equal(u.email, 'grace@example.com');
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

  // Each refusal is logged with the check that failed (never the token or its claims). One that a setting causes
  // (iss, aud, azp) fails every sign-in alike, so the person is sent to the administrator rather than round again.
  const SIG = 'the signature, key or expiry';
  for (const [what, change, check, setHeader] of [
    ['a wrong nonce', { nonce: 'other' }, 'nonce'],
    ['another audience', { aud: 'someone-else' }, 'aud'],
    ['several audiences without azp', { aud: [CLIENT, 'other'] }, 'azp'],
    ['another issuer', { iss: 'https://evil.example' }, 'iss'],
    ['an expired token', { exp: Math.floor(Date.now() / 1000) - 3600 }, SIG],
    ['no subject', { sub: '' }, 'sub'],
    ['a future nbf', { nbf: Math.floor(Date.now() / 1000) + 3600 }, SIG],
    ['no iat', { iat: undefined }, 'iat'],
    ['a future iat', { iat: Math.floor(Date.now() / 1000) + 3600 }, 'iat'],
    ['an azp naming another client', { azp: 'other' }, 'azp'],
    ['a crit header', {}, SIG, { alg: 'RS256', kid: 'k1', crit: ['exp'] }],
    ['alg none', {}, SIG, { alg: 'none', kid: 'k1' }],
    ['HS256', {}, SIG, { alg: 'HS256', kid: 'k1' }],
    ['an unknown key', {}, SIG, { alg: 'RS256', kid: 'k9' }],
  ] as [string, Record<string, unknown>, string, Record<string, unknown>?][])
    it(`refuses an ID token with ${what}, and logs which check refused it`, async () => {
      const quiet = console.error;
      const logged: string[] = [];
      console.error = (m: string) => void logged.push(String(m));
      try {
        const k = setup(VARS);
        const { at, stateCookie } = await startSignIn(k);
        override = change;
        if (setHeader) header = setHeader;
        const back = await callback(k, at.searchParams.get('state')!, stateCookie);
        const setupFault = ['iss', 'aud', 'azp'].includes(check);
        assert.equal(back.status, setupFault ? 502 : 401, what);
        const text = await back.text();
        if (setupFault) {
          assert.match(text, /administrator/);
          assert.match(text, /trying again won’t help/);
        } else assert.match(text, /Go back to your assistant and try again\./);
        assert.equal(cookieOf(back, '__Host-kit_oidc'), undefined);
        assert.equal(k.rows('SELECT * FROM oidc_sessions').length, 0);
        const line = logged.map((l) => JSON.parse(l) as { msg: string; check?: string }).find((l) => l.check);
        assert.equal(line?.msg, 'OIDC ID token refused');
        assert.ok(line?.check?.startsWith(check), line?.check);
        const all = logged.join('\n');
        for (const secret of ['Grace', 'u-42', 'evil.example', 'someone-else', sent.nonce])
          assert.ok(!all.includes(secret), `the log names nothing from the token (${secret})`);
      } finally {
        console.error = quiet;
      }
    });

  it('tells a refusal from a setup fault or an outage at the provider, and logs only the code', async () => {
    const quiet = console.error;
    const logged: string[] = [];
    console.error = (m: string) => void logged.push(String(m));
    try {
      const answer = async (error: string) => {
        const k = setup(VARS);
        const { at, stateCookie } = await startSignIn(k);
        const res = await k.call(
          `/oidc/callback?state=${at.searchParams.get('state')}&error=${encodeURIComponent(error)}&error_description=${encodeURIComponent('User grace@example.com is not assigned')}`,
          { headers: { cookie: stateCookie } },
        );
        assert.equal(tokenRequest, null, 'no code is exchanged');
        assert.equal(cookieOf(res, '__Host-kit_oidc'), undefined);
        return { status: res.status, retry: res.headers.get('retry-after'), text: await res.text() };
      };
      const declined = await answer('access_denied');
      assert.equal(declined.status, 403);
      assert.match(declined.text, /cancelled or refused/);

      const down = await answer('temporarily_unavailable');
      assert.equal(down.status, 503);
      assert.equal(down.retry, '60');
      assert.match(down.text, /Try again in a minute/);

      const setupFault = await answer('invalid_scope');
      assert.equal(setupFault.status, 502);
      assert.match(setupFault.text, /\(invalid_scope\)/);
      assert.match(setupFault.text, /administrator/);
      assert.doesNotMatch(setupFault.text, /cancelled/);

      const junk = await answer('<b>x</b>');
      assert.equal(junk.status, 502);
      assert.match(junk.text, /\(unrecognised\)/);

      const codes = logged.map((l) => JSON.parse(l) as { msg: string; error: string });
      assert.deepEqual(
        codes.map((c) => c.error),
        ['access_denied', 'temporarily_unavailable', 'invalid_scope', 'unrecognised'],
      );
      assert.ok(codes.every((c) => c.msg === 'OIDC provider refused the sign-in'));
      assert.ok(!logged.join('\n').includes('grace@'), 'error_description is never logged');
    } finally {
      console.error = quiet;
    }
  });

  it('says a refused client secret needs the administrator, not another try, and logs the code', async () => {
    const quiet = console.error;
    const logged: string[] = [];
    console.error = (m: string) => void logged.push(String(m));
    try {
      const exchange = async (status: number, body: unknown) => {
        const k = setup(VARS);
        const { at, stateCookie } = await startSignIn(k);
        tokenFails = { status, body };
        const res = await callback(k, at.searchParams.get('state')!, stateCookie);
        assert.equal(cookieOf(res, '__Host-kit_oidc'), undefined);
        return { status: res.status, text: await res.text() };
      };
      const secret = await exchange(401, { error: 'invalid_client', error_description: 'grace@example.com' });
      assert.equal(secret.status, 502);
      assert.match(secret.text, /administrator/);
      assert.doesNotMatch(secret.text, /try again\./);
      const unknown = await exchange(400, { error: 'unauthorized_client' });
      assert.match(unknown.text, /administrator/);
      // A code that is used up or expired is this sign-in's problem: starting again does help.
      const used = await exchange(400, { error: 'invalid_grant' });
      assert.equal(used.status, 502);
      assert.match(used.text, /Go back to your assistant and try again\./);
      assert.doesNotMatch(used.text, /administrator/);

      assert.deepEqual(
        logged.map((l) => (JSON.parse(l) as { err: string }).err),
        [
          'Error: /token: HTTP 401 (invalid_client)',
          'Error: /token: HTTP 400 (unauthorized_client)',
          'Error: /token: HTTP 400 (invalid_grant)',
        ],
      );
      assert.ok(!logged.join('\n').includes('grace@'), 'error_description is never logged');
    } finally {
      console.error = quiet;
    }
  });

  it('refuses a token whose signature does not verify', async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    badSignature = true;
    assert.equal((await callback(k, at.searchParams.get('state')!, stateCookie)).status, 401);
  });

  it('refuses a token signed by a key published for another algorithm', async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    keyExtra = { alg: 'PS256' };
    assert.equal((await callback(k, at.searchParams.get('state')!, stateCookie)).status, 401);
  });

  it('lets nobody sign in until an allowlist is set', async () => {
    const k = setup({ OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: CLIENT });
    const res = await k.call('/oidc/login?next=/');
    assert.equal(res.status, 403);
    assert.match(await res.text(), /OIDC_ALLOWED_DOMAINS/);
  });

  for (const [what, vars, claims, ok] of [
    ['a verified email at an allowed domain', { OIDC_ALLOWED_DOMAINS: 'example.com' }, {}, true],
    ['an allowed address', { OIDC_ALLOWED_DOMAINS: '', OIDC_ALLOWED_EMAILS: 'grace@example.com' }, {}, true],
    ['another domain', { OIDC_ALLOWED_DOMAINS: 'other.example' }, {}, false],
    ['an unverified email', { OIDC_ALLOWED_DOMAINS: 'example.com' }, { email_verified: false }, false],
    ['a look-alike domain', { OIDC_ALLOWED_DOMAINS: 'example.com' }, { email: 'g@evil-example.com' }, false],
    ['anyone, by explicit choice', { OIDC_ALLOWED_DOMAINS: '', OIDC_ALLOW_ANY_USER: '1' }, { email: undefined }, true],
  ] as [string, Partial<Env>, Record<string, unknown>, boolean][])
    it(`${ok ? 'admits' : 'refuses'} ${what}`, async () => {
      const k = setup({ ...VARS, ...vars });
      const { at, stateCookie } = await startSignIn(k);
      override = claims;
      const back = await callback(k, at.searchParams.get('state')!, stateCookie);
      assert.equal(back.status, ok ? 302 : 403, what);
      assert.equal(k.rows('SELECT * FROM oidc_sessions').length, ok ? 1 : 0);
    });

  it('says "try again" when the provider lists an endpoint that is not https', async () => {
    const k = setup(VARS);
    tokenEndpoint = 'http://idp.example/token';
    assert.equal((await k.call('/oidc/login?next=/')).status, 503);
  });

  it('refuses an expired sign-in, and a disabled person', async () => {
    const k = setup(VARS);
    const first = await startSignIn(k);
    k.db.sqlite.prepare("UPDATE oidc_logins SET expires_at = '2000-01-01 00:00:00'").run();
    assert.equal((await callback(k, first.at.searchParams.get('state')!, first.stateCookie)).status, 400);
    const { at, stateCookie } = await startSignIn(k);
    const session = cookieOf(await callback(k, at.searchParams.get('state')!, stateCookie), '__Host-kit_oidc')!;
    const who = () =>
      providerFor(k.env).currentUser(
        new Request(`${ORIGIN}/`, { headers: { cookie: session } }),
        k.env,
        new URL(ORIGIN),
      );
    assert.ok(await who());
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    assert.equal(await who(), null);
  });

  it('offers "Not you?" on the consent screen, and signs out for real', async () => {
    const k = setup(VARS);
    const { reqCookie, next, at, stateCookie } = await startSignIn(k);
    const session = cookieOf(await callback(k, at.searchParams.get('state')!, stateCookie), '__Host-kit_oidc')!;
    const consent = await (await k.call(next, { headers: { cookie: `${reqCookie}; ${session}` } })).text();
    assert.match(consent, /<a href="\/oidc\/logout\?next=[^"]+">Not you\?<\/a>/);
    const out = await k.call(`/oidc/logout?next=${encodeURIComponent(next)}`, { headers: { cookie: session } });
    assert.equal(out.status, 302);
    assert.equal(out.headers.get('location'), next);
    assert.equal(k.rows('SELECT * FROM oidc_sessions').length, 0, 'the session is gone on the server too');
  });

  it('gives admin only for a verified email in ADMIN_EMAILS', async () => {
    for (const [verified, roles] of [
      [true, ['admin']],
      [false, []],
    ] as const) {
      const k = setup({ ...VARS, OIDC_ALLOW_ANY_USER: '1', ADMIN_EMAILS: 'grace@example.com' });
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

  it('says an OIDC_ISSUER that is not an https URL is a setup fault, and fetches nothing', async () => {
    const quiet = console.error;
    const logged: string[] = [];
    console.error = (m: string) => void logged.push(String(m));
    const fetched: string[] = [];
    const fakeFetch = globalThis.fetch;
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      fetched.push(String(input));
      return fakeFetch(input, init);
    }) as typeof fetch;
    try {
      for (const issuer of ['idp.example', 'http://idp.example', 'https://idp.example?tenant=1', 'https://']) {
        resetOidcCache();
        const k = setup({ ...VARS, OIDC_ISSUER: issuer });
        for (const path of ['/oidc/login?next=/', '/oidc/callback?state=x&code=y']) {
          const res = await k.call(path);
          assert.equal(res.status, 500, `${issuer} ${path}`);
          assert.equal(res.headers.get('retry-after'), null, 'not an outage: no retry');
          const text = await res.text();
          assert.match(text, /trying again won’t help/);
          assert.match(text, /OIDC_ISSUER/);
        }
      }
      assert.deepEqual(fetched, [], 'no discovery document is fetched, over http or at all');
      const lines = logged.map((l) => JSON.parse(l) as { msg: string });
      assert.equal(lines.length, 8);
      assert.ok(lines.every((l) => l.msg === 'OIDC_ISSUER is not an https URL'));
      assert.ok(!logged.join('\n').includes('idp.example'), 'the setting is named, its value is not logged');
    } finally {
      console.error = quiet;
      globalThis.fetch = fakeFetch;
    }
  });

  it('stops trusting a cached discovery document and keys a day into an outage', async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    assert.equal((await callback(k, at.searchParams.get('state')!, stateCookie)).status, 302, 'all fetched and cached');
    const realNow = Date.now;
    const working = globalThis.fetch;
    try {
      globalThis.fetch = (async () => {
        throw new Error('provider down');
      }) as typeof fetch;
      Date.now = () => realNow() + 25 * 3600e3;
      const res = await k.call('/oidc/login?next=/', { headers: { cookie: await pendingRequest(k) } });
      assert.equal(res.status, 503, 'day-old discovery is not used');
    } finally {
      Date.now = realNow;
      globalThis.fetch = working;
    }
  });

  it('only returns to a path on this site', async () => {
    const k = setup(VARS);
    const res = await k.call(`/oidc/login?next=${encodeURIComponent('https://evil.example/')}`, {
      headers: { cookie: await pendingRequest(k) },
    });
    const at = new URL(res.headers.get('location')!);
    sent = { nonce: at.searchParams.get('nonce')!, challenge: at.searchParams.get('code_challenge')! };
    const back = await callback(k, at.searchParams.get('state')!, cookieOf(res, '__Host-kit_oidc_state')!);
    assert.equal(back.headers.get('location'), '/');
  });

  it('can only be opened by a browser that is connecting an assistant', async () => {
    const k = setup(VARS);
    const alone = await k.call('/oidc/login?next=/');
    assert.equal(alone.status, 400);
    assert.match(await alone.text(), /Start connecting from your assistant/);
    const forged = await k.call('/oidc/login?next=/', { headers: { cookie: `__Host-kit_oauthreq=${'0'.repeat(48)}` } });
    assert.equal(forged.status, 400, 'a made-up cookie matches no request');
    assert.equal(k.rows('SELECT * FROM oidc_logins').length, 0, 'nothing is stored for either');
    const ok = await k.call('/oidc/login?next=/', { headers: { cookie: await pendingRequest(k) } });
    assert.equal(ok.status, 302);
  });

  it('answers an unexpected failure on its pages with the error page, not JSON', async () => {
    const k = setup(VARS);
    k.env.DB = {
      prepare() {
        throw new Error('D1_ERROR: overloaded');
      },
    } as unknown as D1Database;
    // A well-formed request cookie, so the sign-in route reaches the database, which then fails.
    const res = await k.call('/oidc/login?next=/', { headers: { cookie: `__Host-kit_oauthreq=${'0'.repeat(48)}` } });
    assert.equal(res.status, 500);
    assert.match(res.headers.get('content-type') ?? '', /^text\/html/);
    assert.doesNotMatch(await res.text(), /D1_ERROR|overloaded/);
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

describe('OpenID Connect refusals from the provider', () => {
  /** Runs `fn` with console.error captured, and returns what it logged. */
  async function logs(fn: () => Promise<void>) {
    const original = console.error;
    const lines: string[] = [];
    console.error = (m: unknown) => void lines.push(String(m));
    try {
      await fn();
    } finally {
      console.error = original;
    }
    return lines;
  }

  it('blames a refusal on the person only when it is theirs, and logs the error code for the administrator', async () => {
    const k = setup(VARS);
    let res: Response | undefined;
    const declined = await logs(async () => {
      const { at, stateCookie } = await startSignIn(k);
      res = await callback(k, at.searchParams.get('state')!, stateCookie, '&error=access_denied');
    });
    assert.equal(res!.status, 403);
    assert.match(await res!.text(), /cancelled or refused/);
    assert.deepEqual(
      declined.map((l) => JSON.parse(l) as unknown),
      [{ msg: 'OIDC provider refused the sign-in', error: 'access_denied' }],
    );

    const misconfigured = await logs(async () => {
      const { at, stateCookie } = await startSignIn(k);
      res = await callback(
        k,
        at.searchParams.get('state')!,
        stateCookie,
        '&error=invalid_scope&error_description=grace%40example.com%20may%20not',
      );
    });
    assert.equal(res!.status, 502);
    const text = await res!.text();
    assert.match(text, /setup problem for the server.s administrator/);
    assert.match(text, /invalid_scope/);
    assert.doesNotMatch(misconfigured.join('\n'), /grace|may not/, 'the free-text description is never logged');
    assert.match(misconfigured.join('\n'), /"error":"invalid_scope"/);
  });

  it('never echoes an error that is not an error code', async () => {
    const k = setup(VARS);
    let res: Response | undefined;
    const lines = await logs(async () => {
      const { at, stateCookie } = await startSignIn(k);
      res = await callback(k, at.searchParams.get('state')!, stateCookie, `&error=${encodeURIComponent('<b>"x"</b>')}`);
    });
    assert.equal(res!.status, 502);
    assert.doesNotMatch(await res!.text(), /<b>/);
    assert.match(lines.join('\n'), /"error":"unrecognised"/);
  });

  it("logs the token endpoint's error code, not just its HTTP status", async () => {
    const k = setup(VARS);
    let res: Response | undefined;
    const lines = await logs(async () => {
      const { at, stateCookie } = await startSignIn(k);
      sent = { ...sent, challenge: 'not-the-challenge' }; // the fake provider answers 400 invalid_grant
      res = await callback(k, at.searchParams.get('state')!, stateCookie);
    });
    assert.equal(res!.status, 502);
    assert.match(lines.join('\n'), /OIDC code exchange failed.*HTTP 400 \(invalid_grant\)/);
  });
});

describe('OpenID Connect provider outages', () => {
  /** Wraps the fake provider so the URLs ending in `broken` fail as a network error would. */
  const failing = (...broken: string[]) => {
    const working = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (broken.some((b) => String(input).endsWith(b))) throw new Error('provider down');
      return working(input, init);
    }) as typeof fetch;
  };

  it("shows a 502 page when the provider's token endpoint can't be reached", async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    failing('/token');
    const res = await callback(k, at.searchParams.get('state')!, stateCookie);
    assert.equal(res.status, 502);
    assert.match(await res.text(), /didn.t accept this sign-in/);
  });

  it("answers 503 when the signing keys can't be fetched and none are cached", async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    failing('/keys');
    const res = await callback(k, at.searchParams.get('state')!, stateCookie);
    assert.equal(res.status, 503);
  });

  it('answers 503 at once, without asking the provider again, right after discovery failed', async () => {
    const k = setup(VARS);
    let asked = 0;
    const working = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/.well-known/openid-configuration')) {
        asked++;
        throw new Error('provider down');
      }
      return working(input, init);
    }) as typeof fetch;
    for (let i = 0; i < 2; i++) {
      const res = await k.call('/oidc/login?next=/', { headers: { cookie: await pendingRequest(k) } });
      assert.equal(res.status, 503, `attempt ${i + 1}`);
    }
    assert.equal(asked, 1, 'the second attempt within the refetch window did not ask again');
  });
});

describe('OpenID Connect allowlist and edge cases', () => {
  const env = (extra: Partial<Env> = {}) => ({ ...VARS, ...extra }) as Env;

  it('matches domains and addresses exactly, in plain ASCII', () => {
    const e = env({ OIDC_ALLOWED_DOMAINS: 'Example.com ', OIDC_ALLOWED_EMAILS: ' Ana@Other.org' });
    assert.ok(allowed('grace@example.com', e));
    assert.ok(allowed('ana@other.org', e));
    for (const no of [
      'bob@other.org',
      'g@sub.example.com',
      'g@example.com.evil.net',
      'g@example.com.',
      'g@evil-example.com',
      '\u212Aate@example.com',
      'grace@exampl\u0435.com',
      null,
    ])
      assert.equal(allowed(no as string | null, e), false, String(no));
  });

  it('under Google, admits a domain only with a matching hd claim', () => {
    const google = 'https://accounts.google.com';
    const e = env({ OIDC_ALLOWED_DOMAINS: 'example.com' });
    assert.equal(admits('g@example.com', {}, google, e), false, 'a personal account with a company address');
    assert.equal(admits('g@example.com', { hd: 'other.com' }, google, e), false);
    assert.ok(admits('g@example.com', { hd: 'example.com' }, google, e));
    assert.ok(admits('g@example.com', {}, ISSUER, e), 'other providers need no hd');
    assert.ok(
      admits('g@example.com', {}, google, env({ OIDC_ALLOWED_DOMAINS: '', OIDC_ALLOWED_EMAILS: 'g@example.com' })),
    );
  });

  it("checks the allowlist again after sign-in, and ignores other providers' users", async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    const session = cookieOf(await callback(k, at.searchParams.get('state')!, stateCookie), '__Host-kit_oidc')!;
    const id = k.rows("SELECT id FROM users WHERE id LIKE 'oidc:%'")[0].id as string;
    const req = new Request(`${ORIGIN}/`, { headers: { cookie: session } });
    assert.ok(await oidcProvider.currentUser(req, k.env, new URL(ORIGIN)));
    assert.ok(await oidcProvider.lookupUser!(id, k.env));
    const removed = { ...k.env, OIDC_ALLOWED_DOMAINS: 'other.com' } as Env;
    assert.equal(await oidcProvider.currentUser(req, removed, new URL(ORIGIN)), null, 'the consent screen');
    assert.equal(await oidcProvider.lookupUser!(id, removed), null, 'tool calls and refreshes');
    k.db.sqlite.prepare("INSERT INTO users (id, name, roles) VALUES ('access:x', 'X', '[]')").run();
    assert.equal(await oidcProvider.lookupUser!('access:x', { ...k.env, OIDC_ALLOW_ANY_USER: '1' } as Env), null);
  });

  it('puts the issuer in the user id', async () => {
    const k = setup(VARS);
    const { at, stateCookie } = await startSignIn(k);
    await callback(k, at.searchParams.get('state')!, stateCookie);
    const id = k.rows("SELECT id FROM users WHERE id LIKE 'oidc:%'")[0].id as string;
    const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ISSUER))).toString('hex');
    assert.equal(id, `oidc:${hash.slice(0, 8)}:u-42`);
  });

  it('after "Not you?", asks the provider to sign someone in afresh', async () => {
    const k = setup(VARS);
    const out = await k.call(`/oidc/logout?next=${encodeURIComponent('//evil.example')}`);
    assert.equal(out.headers.get('location'), '/', 'sign-out stays on this site');
    const sw = cookieOf(out, '__Host-kit_oidc_switch')!;
    assert.ok(sw);
    const req = await pendingRequest(k);
    const login = await k.call('/oidc/login?next=/', { headers: { cookie: `${sw}; ${req}` } });
    assert.equal(new URL(login.headers.get('location')!).searchParams.get('prompt'), 'login');
    const again = await k.call('/oidc/login?next=/', { headers: { cookie: req } });
    assert.equal(new URL(again.headers.get('location')!).searchParams.get('prompt'), null, 'only once');
  });

  it('counts key size without leading zero bytes', () => {
    const bytes = (n: number, lead = 0) =>
      b64url(new Uint8Array([...new Array(lead).fill(0), 0x80, ...new Array(n - 1).fill(1)]));
    assert.equal(modulusBits(bytes(256)), 2048);
    assert.equal(modulusBits(bytes(256, 1)), 2048, 'one leading zero byte, as some encoders add');
    assert.equal(modulusBits(bytes(128, 128)), 1024, 'a 1024-bit key padded to 256 bytes');
    assert.equal(modulusBits(b64url(new Uint8Array([0, 0]))), 0);
  });

  it('falls back to / for a return path outside printable ASCII', () => {
    assert.equal(safeNext('/\u4e2d'), '/');
    assert.equal(safeNext('/a b'), '/');
    assert.equal(safeNext('/oauth/continue?req=abc'), '/oauth/continue?req=abc');
  });
});

describe('OpenID Connect sign-in for the connections page', () => {
  const forPage = (k: Kit, ip = '203.0.113.7', cookie = '') =>
    k.call(`/oidc/login?next=${encodeURIComponent('/oauth/continue/connections')}`, {
      headers: { 'cf-connecting-ip': ip, ...(cookie ? { cookie } : {}) },
    });

  it('may start without a connection request, for that exact page only', async () => {
    const k = setup(VARS);
    assert.equal((await forPage(k)).status, 302);
    for (const next of [
      '/',
      '/oauth/continue/connections?x',
      '/oauth/continue/connections/',
      '/OAUTH/continue/connections',
    ])
      assert.equal((await k.call(`/oidc/login?next=${encodeURIComponent(next)}`)).status, 400, next);
  });

  it('is limited per network, so one network can’t lock anyone else out', async () => {
    const k = setup(VARS);
    for (let i = 0; i < 60; i++) assert.equal((await forPage(k)).status, 302);
    assert.equal((await forPage(k)).status, 429, 'the 61st from one network');
    assert.equal((await forPage(k, '198.51.100.9')).status, 302, 'another network is unaffected');
    const pending = await pendingRequest(k);
    const consent = await k.call('/oidc/login?next=/', {
      headers: { 'cf-connecting-ip': '203.0.113.7', cookie: pending },
    });
    assert.equal(consent.status, 302, 'a sign-in answering a connection request is never held up by it');
    // Expired sign-ins don't count.
    k.db.sqlite.prepare("UPDATE oidc_logins SET expires_at = '2000-01-01 00:00:00'").run();
    assert.equal((await forPage(k)).status, 302);
  });
});
