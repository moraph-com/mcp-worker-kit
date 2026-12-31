/**
 * @file Sign-in providers (`src/identity.ts`): Cloudflare Access JWT verification against a local key pair and a fake
 * JWKS endpoint, the localhost-only development sign-in, and the behaviour with no provider configured.
 */
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import worker from '../src/index.ts';
import type { Env } from '../src/env.ts';
import { accessProvider, IdentityUnavailableError, resetAccessKeys, verifyAccessJwt } from '../src/identity.ts';
import { b64url } from '../src/util.ts';
import { createD1 } from './d1.ts';
import { REDIRECT, connect, mcp, pkce, registerClient, setup, toolNames } from './helpers.ts';

const TEAM = 'example.cloudflareaccess.com';
const AUD = 'aud-tag-123';
const env = { ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD, ADMIN_EMAILS: 'Boss@Example.com' } as Env;

let keys: CryptoKeyPair;
let jwk: JsonWebKey;
const realFetch = globalThis.fetch;
let fetches = 0;
/** Simulates an Access outage: the JWKS endpoint answers 503. */
let down = false;
let lastSignal: AbortSignal | null | undefined;
/** More keys served beside k1, for tests of keys that must be refused. */
let extraKeys: JsonWebKey[] = [];
let lastRedirect: RequestInit['redirect'];
/** When set, the JWKS endpoint answers with this instead of the key set. */
let respond: (() => Response) | null = null;

async function sign(
  claims: Record<string, unknown>,
  kid = 'k1',
  key = keys.privateKey,
  header: Record<string, unknown> = {},
) {
  const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const head = `${enc({ alg: 'RS256', kid, typ: 'JWT', ...header })}.${enc(claims)}`;
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head));
  return `${head}.${b64url(sig)}`;
}
const now = () => Math.floor(Date.now() / 1000);
const good = (extra: Record<string, unknown> = {}) => ({
  aud: [AUD],
  iss: `https://${TEAM}`,
  sub: 'user-1',
  email: 'boss@example.com',
  exp: now() + 300,
  iat: now(),
  ...extra,
});

describe('Cloudflare Access sign-in', () => {
  before(async () => {
    keys = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    jwk = (await crypto.subtle.exportKey('jwk', keys.publicKey)) as JsonWebKey;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      fetches++;
      lastSignal = init?.signal;
      lastRedirect = init?.redirect;
      assert.equal(String(input), `https://${TEAM}/cdn-cgi/access/certs`);
      if (respond) return respond();
      if (down) return new Response('unavailable', { status: 503 });
      return new Response(JSON.stringify({ keys: [{ ...jwk, kid: 'k1' }, ...extraKeys] }));
    }) as typeof fetch;
  });
  after(() => {
    globalThis.fetch = realFetch;
  });
  beforeEach(() => {
    resetAccessKeys();
    fetches = 0;
    down = false;
    extraKeys = [];
    respond = null;
  });

  it('accepts a valid token and caches the keys', async () => {
    assert.equal((await verifyAccessJwt(await sign(good()), env))?.sub, 'user-1');
    assert.ok(await verifyAccessJwt(await sign(good()), env));
    assert.equal(fetches, 1);
  });

  // A misbehaving or hijacked endpoint mustn't make every isolate read an unbounded body during sign-in.
  it('Access refuses a key set over 64 KB', async (t) => {
    const logged = t.mock.method(console, 'error', () => {});
    const big = JSON.stringify({ keys: [{ ...jwk, kid: 'k1' }], pad: 'x'.repeat(64 * 1024) });
    respond = () => new Response(big);
    await assert.rejects(verifyAccessJwt(await sign(good()), env), IdentityUnavailableError);
    assert.match(String(logged.mock.calls[0].arguments[0]), /over 65536 bytes/);
  });

  // A provider's key set with junk entries beside the real key: the junk is skipped, the real key still works.
  it('Access skips key set entries that are not objects', async () => {
    extraKeys = [null, 5, 'k1', []] as unknown as JsonWebKey[];
    respond = () => new Response(JSON.stringify({ keys: [...extraKeys, { ...jwk, kid: 'k1' }] }));
    assert.equal((await verifyAccessJwt(await sign(good()), env))?.sub, 'user-1');
    // An unknown kid looks through the same list again, and is refused rather than crashing.
    assert.equal(await verifyAccessJwt(await sign(good(), 'k2'), env), null);
  });

  // A redirect could send the key fetch somewhere else: it is an error, never followed.
  it("Access doesn't follow a redirect for its key set", async (t) => {
    t.mock.method(console, 'error', () => {});
    respond = () => new Response(null, { status: 302, headers: { location: 'https://evil.example/certs' } });
    await assert.rejects(verifyAccessJwt(await sign(good()), env), IdentityUnavailableError);
    assert.equal(lastRedirect, 'manual');
    assert.equal(fetches, 1);
  });

  // Each case changes one thing about an otherwise valid token. The last two are the classic algorithm attacks: "none"
  // (no signature at all) and HS256 keyed with the RSA public key, which anyone can fetch (RFC 8725 §2.1).
  const cases: [string, () => Promise<string>][] = [
    ['the wrong audience', () => sign(good({ aud: ['someone-else'] }))],
    ['the wrong issuer', () => sign(good({ iss: 'https://evil.cloudflareaccess.com' }))],
    ['an expired token', () => sign(good({ exp: now() - 3600 }))],
    ['a token not valid yet', () => sign(good({ nbf: now() + 3600 }))],
    ['an unknown key id', () => sign(good(), 'k2')],
    [
      'a tampered payload',
      async () => {
        const [h, , s] = (await sign(good())).split('.');
        return `${h}.${b64url(new TextEncoder().encode(JSON.stringify(good({ sub: 'admin' }))))}.${s}`;
      },
    ],
    [
      'alg none',
      async () =>
        `${b64url(new TextEncoder().encode('{"alg":"none","kid":"k1"}'))}.${b64url(new TextEncoder().encode(JSON.stringify(good())))}.`,
    ],
    [
      'HS256 signed with the public key',
      async () => {
        const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
        const head = `${enc({ alg: 'HS256', kid: 'k1', typ: 'JWT' })}.${enc(good())}`;
        const hmac = await crypto.subtle.importKey(
          'raw',
          new TextEncoder().encode(JSON.stringify(jwk)),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign'],
        );
        return `${head}.${b64url(await crypto.subtle.sign('HMAC', hmac, new TextEncoder().encode(head)))}`;
      },
    ],
  ];
  for (const [what, token] of cases) {
    it(`rejects ${what}`, async () => {
      assert.equal(await verifyAccessJwt(await token(), env), null);
    });
  }

  it('rejects a token signed by another key', async () => {
    const other = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    assert.equal(await verifyAccessJwt(await sign(good(), 'k1', other.privateKey), env), null);
  });

  // The same checks as OpenID Connect sign-in (one shared checker, src/jwt.ts).
  it('Access refuses a token with a crit header', async () => {
    assert.ok(await verifyAccessJwt(await sign(good()), env), 'the same token without crit is accepted');
    assert.equal(await verifyAccessJwt(await sign(good(), 'k1', keys.privateKey, { crit: ['exp'] }), env), null);
  });

  it('Access refuses a key under 2048 bits', async () => {
    const small = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    extraKeys = [
      { ...((await crypto.subtle.exportKey('jwk', small.publicKey)) as JsonWebKey), kid: 'small' } as JsonWebKey,
    ];
    assert.equal(await verifyAccessJwt(await sign(good(), 'small', small.privateKey), env), null);
  });

  it('Access refuses a key meant for encryption or for another algorithm', async () => {
    extraKeys = [{ ...jwk, kid: 'enc', use: 'enc' } as JsonWebKey, { ...jwk, kid: 'ps', alg: 'PS256' } as JsonWebKey];
    assert.equal(await verifyAccessJwt(await sign(good(), 'enc'), env), null);
    assert.equal(await verifyAccessJwt(await sign(good(), 'ps'), env), null);
  });

  // Random kids must not turn every sign-in attempt into an outbound request.
  it('refetches keys for an unknown kid at most every 30 seconds', async () => {
    assert.ok(await verifyAccessJwt(await sign(good()), env));
    for (let i = 0; i < 5; i++) assert.equal(await verifyAccessJwt(await sign(good(), `random-${i}`), env), null);
    assert.equal(fetches, 1);
  });

  // Roles are never trusted from the time of consent: lookupUser recomputes them on every request.
  it('re-derives roles on every call, so removing someone from ADMIN_EMAILS takes effect at once', async () => {
    const db = createD1();
    const e = { ...env, DB: db as unknown as D1Database } as Env;
    db.sqlite.exec(
      "INSERT INTO users (id, name, email, roles) VALUES ('access:user-1', 'boss@example.com', 'boss@example.com', '[\"admin\"]')",
    );
    assert.deepEqual((await accessProvider.lookupUser!('access:user-1', e))?.roles, ['admin']);
    assert.deepEqual((await accessProvider.lookupUser!('access:user-1', { ...e, ADMIN_EMAILS: '' }))?.roles, []);
    db.sqlite.exec("UPDATE users SET disabled_at = datetime('now')");
    assert.equal(await accessProvider.lookupUser!('access:user-1', e), null);
  });

  it('maps the person and the admin role from ADMIN_EMAILS', async () => {
    const req = new Request('https://mcp.example/oauth/continue', {
      headers: { 'cf-access-jwt-assertion': await sign(good()) },
    });
    const u = await accessProvider.currentUser(req, env, new URL(req.url));
    assert.deepEqual(u, { id: 'access:user-1', name: 'boss@example.com', email: 'boss@example.com', roles: ['admin'] });
  });

  // A token Access sent but this server refuses (ACCESS_AUD from another application) was treated as nobody signed
  // in, with nothing logged: the administrator had no way to see why every sign-in failed.
  it('logs which check refused an Access token, and nothing from the token', async (t) => {
    const logged = t.mock.method(console, 'error', () => {});
    const req = new Request('https://mcp.example/oauth/continue', {
      headers: { 'cf-access-jwt-assertion': await sign(good({ aud: ['another-app'] })) },
    });
    assert.equal(await accessProvider.currentUser(req, env, new URL(req.url)), null);
    assert.equal(logged.mock.callCount(), 1);
    const line = String(logged.mock.calls[0].arguments[0]);
    assert.deepEqual(JSON.parse(line), {
      msg: 'Cloudflare Access sign-in refused',
      check: 'aud: the token is for another Access application than ACCESS_AUD',
    });
    assert.doesNotMatch(line, /boss|user-1|another-app/, 'no email, subject or claim value');

    const expired = new Request('https://mcp.example/oauth/continue', {
      headers: { 'cf-access-jwt-assertion': await sign(good({ exp: now() - 3600 })) },
    });
    assert.equal(await accessProvider.currentUser(expired, env, new URL(expired.url)), null);
    assert.match(String(logged.mock.calls[1].arguments[0]), /"check":"the signature, key or expiry/);

    // No token at all is simply nobody signed in: nothing to log.
    const none = new Request('https://mcp.example/oauth/continue');
    assert.equal(await accessProvider.currentUser(none, env, new URL(none.url)), null);
    assert.equal(logged.mock.callCount(), 2);
  });

  it('Access gives no admin role to an email with the Kelvin sign', async () => {
    const e = { ...env, ADMIN_EMAILS: 'admin@kitco.example' } as Env;
    const req = new Request('https://mcp.example/oauth/continue', {
      headers: { 'cf-access-jwt-assertion': await sign({ ...good(), email: 'admin@\u212Aitco.example' }) },
    });
    const u = await accessProvider.currentUser(req, e, new URL(req.url));
    assert.equal(u?.email, 'admin@\u212Aitco.example');
    assert.deepEqual(u?.roles, []);
  });

  // A failed fetch used to be retried on every request, so an outage multiplied outbound traffic. With no keys cached,
  // the token can't be checked at all: that is "unavailable", not "invalid" (f033125f), and it is logged.
  it('stops trusting cached keys a day into an outage, so a revoked key stops working', async () => {
    resetAccessKeys();
    down = false;
    assert.ok(await verifyAccessJwt(await sign(good()), env), 'keys fetched and cached');
    const realNow = Date.now;
    try {
      // An hour into an outage: the cached keys still carry sign-in.
      down = true;
      Date.now = () => realNow() + 3600e3;
      const t1 = Math.floor(Date.now() / 1000);
      assert.ok(await verifyAccessJwt(await sign(good({ iat: t1, exp: t1 + 300 })), env));
      // Over a day in: refused as "couldn't check", not accepted on day-old keys.
      Date.now = () => realNow() + 25 * 3600e3;
      const t2 = Math.floor(Date.now() / 1000);
      await assert.rejects(
        verifyAccessJwt(await sign(good({ iat: t2, exp: t2 + 300 })), env),
        IdentityUnavailableError,
      );
    } finally {
      Date.now = realNow;
      down = false;
      resetAccessKeys();
    }
  });

  it('during an Access outage, asks for the keys at most every 30 seconds, with a timeout', async (t) => {
    down = true;
    const logged = t.mock.method(console, 'error', () => {});
    await assert.rejects(verifyAccessJwt(await sign(good()), env), IdentityUnavailableError);
    await assert.rejects(verifyAccessJwt(await sign(good()), env), IdentityUnavailableError);
    assert.equal(fetches, 1);
    assert.ok(lastSignal instanceof AbortSignal, 'the fetch can time out');
    assert.equal(logged.mock.callCount(), 1);
    assert.match(String(logged.mock.calls[0].arguments[0]), /Access JWKS fetch failed; no cached keys/);
  });

  // f033125f: the consent page said "You aren't signed in … needs to protect /oauth/continue" during an Access outage,
  // sending the administrator after a setup that was right. It now asks for a retry (503); a bad token still gets 401.
  it('shows "try again" (503) when Access keys can\'t be fetched, and "not signed in" (401) for a bad signature', async (t) => {
    t.mock.method(console, 'error', () => {});
    const k = setup({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD });
    const c = await registerClient(k);
    const { challenge } = await pkce();
    const consent = async (token: string) => {
      const qs = new URLSearchParams({
        response_type: 'code',
        client_id: c.client_id,
        redirect_uri: REDIRECT,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      });
      const a = await k.call(`/oauth/authorize?${qs}`);
      return k.call(a.headers.get('location')!, {
        headers: { cookie: a.headers.getSetCookie()[0].split(';')[0], 'cf-access-jwt-assertion': token },
      });
    };
    down = true;
    const out = await consent(await sign(good()));
    assert.equal(out.status, 503);
    assert.equal(out.headers.get('retry-after'), '60');
    assert.match(await out.text(), /Sign-in couldn’t be checked just now/);

    resetAccessKeys();
    down = false;
    const other = (await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const bad = await consent(await sign(good(), 'k1', other.privateKey));
    assert.equal(bad.status, 401);
    assert.match(await bad.text(), /You aren’t signed in/);
  });
});

describe('development sign-in', () => {
  it('is off unless DEV_LOGIN=1', async () => {
    const k = setup({});
    assert.equal((await k.call('/dev/login')).status, 404);
  });

  // A DEV_LOGIN=1 copied into production by mistake must still do nothing.
  it('is off on any host but localhost, even with DEV_LOGIN=1', async () => {
    const db = createD1();
    const e = { DB: db as unknown as D1Database, DEV_LOGIN: '1' } as Env;
    const ctx = { waitUntil() {} } as unknown as ExecutionContext;
    const res = await worker.fetch(new Request('https://mcp.example.com/dev/login'), e, ctx);
    assert.equal(res.status, 404);
  });

  for (const next of ['//evil.example/x', '/\t/evil.example', '/\\evil.example', '/%0a/x\n']) {
    it(`only redirects to paths on this site after sign-in (${JSON.stringify(next)})`, async () => {
      const k = setup();
      const res = await k.call(`/dev/login?next=${encodeURIComponent(next)}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://localhost:8787' },
        body: 'name=Alice',
      });
      assert.equal(new URL(res.headers.get('location')!, 'http://localhost:8787').host, 'localhost:8787');
    });
  }
});

describe('development sign-in: sessions and limits', () => {
  it('refuses an oversized sign-in form without reading it whole', async () => {
    const k = setup();
    const res = await k.call('/dev/login?next=/', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://localhost:8787' },
      body: `name=A&pad=${'x'.repeat(10000)}`,
    });
    assert.equal(res.status, 413);
  });

  // Clearing the cookie alone left a session token that still worked until it expired.
  it('ends the session on the server at logout', async () => {
    const k = setup();
    const login = await k.call('/dev/login?next=/', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://localhost:8787' },
      body: 'name=Alice',
    });
    const cookie = login.headers.getSetCookie()[0].split(';')[0];
    assert.equal(k.rows('SELECT * FROM dev_sessions').length, 1);
    await k.call('/dev/logout', { headers: { cookie } });
    assert.equal(k.rows('SELECT * FROM dev_sessions').length, 0);
  });
  // Only a-z and 0-9 used to make the account id, so every name without them was the same account (dev:-): a second
  // person signing in as "Анна" got the first one's notes and connections, without being told.
  it('keeps people whose names use other scripts apart, and refuses a name with no letter or digit', async () => {
    const k = setup();
    const signIn = (name: string) =>
      k.call('/dev/login?next=/', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://localhost:8787' },
        body: new URLSearchParams({ name }).toString(),
      });
    for (const name of ['Иван', 'Анна', '李雷', 'Alice']) assert.equal((await signIn(name)).status, 302);
    assert.deepEqual(
      k.rows('SELECT id, name FROM users ORDER BY id').map((u) => `${u.id} ${u.name}`),
      ['dev:alice Alice', 'dev:анна Анна', 'dev:иван Иван', 'dev:李雷 李雷'],
    );
    const refused = await signIn('!!!');
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /at least one letter or digit/);
    assert.equal(k.rows('SELECT * FROM users').length, 4);
  });
});

describe('no sign-in configured', () => {
  it('explains that only public tools are available', async () => {
    const k = setup({});
    const c = await registerClient(k);
    const { challenge } = await pkce();
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: c.client_id,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    const a = await k.call(`/oauth/authorize?${qs}`);
    const res = await k.call(a.headers.get('location')!, {
      headers: { cookie: a.headers.getSetCookie()[0].split(';')[0] },
    });
    assert.equal(res.status, 401);
    assert.match(await res.text(), /Sign-in isn’t set up/);
  });
});

describe('switching sign-in providers', () => {
  // Each provider honours only connections made by people it signed in. Access used to accept any users row, and with
  // no sign-in configured the users table decided with the roles saved at consent, so a self-declared development
  // admin, or someone an earlier provider no longer admitted, kept working (and an admin stayed one).
  it('ends connections made under another provider, and all of them when sign-in is removed', async () => {
    const k = setup({ DEV_LOGIN: '1', ADMIN_EMAILS: 'boss@example.com' });
    const dev = await connect(k, { name: 'Mallory', admin: true });
    assert.ok((await toolNames(k, '/mcp', dev.access_token)).includes('audit_log'));
    const refresh = (t: { clientId: string; refresh_token: string }) =>
      k.call('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: t.clientId,
          refresh_token: t.refresh_token,
        }).toString(),
      });

    // Access takes over: the development connection no longer works, for tool calls or for refreshes.
    Object.assign(k.env, { ACCESS_TEAM_DOMAIN: 'team.example.com', ACCESS_AUD: 'aud-1' });
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, dev.access_token)).status, 401);
    assert.equal((await refresh(dev)).status, 400);

    // An OpenID Connect person's connection ends under Access too, even with an email on ADMIN_EMAILS.
    k.db.sqlite.exec(
      "INSERT INTO users (id, name, email) VALUES ('oidc:0123abcd:sub-1', 'Boss', 'boss@example.com'), ('access:sub-2', 'Boss', 'boss@example.com')",
    );
    assert.equal(await accessProvider.lookupUser!('oidc:0123abcd:sub-1', k.env), null);
    assert.deepEqual((await accessProvider.lookupUser!('access:sub-2', k.env))?.roles, ['admin']);

    // No sign-in at all: a fresh development connection made beforehand stops working, admin role and all.
    const k2 = setup({ DEV_LOGIN: '1' });
    const other = await connect(k2, { name: 'Trent', admin: true });
    delete (k2.env as Partial<Env>).DEV_LOGIN;
    assert.equal((await mcp(k2, '/mcp', 'tools/list', {}, other.access_token)).status, 401);
  });
});
