/**
 * @file Speed: how many D1 round trips each route waits for before it answers. In production every round trip is a
 * network call from the Worker to D1, so these counts, not the in-memory timings, are what a person waits for. Each
 * count here is a ceiling a change once brought down (HANDOFF.md, "Speed pass"); a change that adds a round trip to one
 * of these routes fails here and has to say why.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Env } from '../src/env.ts';
import { userOf, type IdentityProvider } from '../src/identity.ts';
import { sha256 } from '../src/util.ts';
import {
  authorizeFlow,
  connect,
  form,
  mcp,
  pkce,
  REDIRECT,
  registerClient,
  roundTrips,
  setup,
  toolNames,
  type Kit,
} from './helpers.ts';

const P = '2025-11-25';
const rpc = (method: string, params: unknown, token: string) => ({
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    authorization: `Bearer ${token}`,
    'mcp-protocol-version': P,
  },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
});

/** A live connection for `userId`, written straight into the tables, with its access token. */
async function seedConnection(k: Kit, userId: string, email: string): Promise<string> {
  const raw = 'a'.repeat(64);
  k.db.sqlite.prepare("INSERT INTO users (id, name, email, roles) VALUES (?, ?, ?, '[]')").run(userId, email, email);
  k.db.sqlite
    .prepare("INSERT INTO oauth_clients (id, name, redirect_uris) VALUES ('client_' || ?, 'Test', '[]')")
    .run('0'.repeat(32));
  k.db.sqlite
    .prepare("INSERT INTO oauth_grants (id, client_id, user_id, scopes) VALUES (?, 'client_' || ?, ?, 'read write')")
    .run('g'.repeat(32), '0'.repeat(32), userId);
  k.db.sqlite
    .prepare(
      "INSERT INTO oauth_tokens (token_hash, kind, grant_id, client_id, resource, expires_at) VALUES (?, 'access', ?, 'client_' || ?, 'http://localhost:8787/mcp', datetime('now', '+1 hour'))",
    )
    .run(await sha256(raw), 'g'.repeat(32), '0'.repeat(32));
  return `mcpat_${raw}`;
}

describe('speed: D1 round trips per route', () => {
  it('answers a signed-in /mcp request after one D1 round trip, checking the token and the person together', async () => {
    const k = setup();
    const { access_token } = await connect(k);
    for (const [method, params] of [
      ['tools/list', {}],
      ['prompts/list', {}],
      ['tools/call', { name: 'server_time', arguments: {} }],
    ] as const) {
      const { rounds, res } = await roundTrips(k, '/mcp', rpc(method, params, access_token));
      assert.equal(res.status, 200, method);
      assert.equal(rounds, 1, `${method} waited for ${rounds} D1 round trips`);
    }
  });

  it('does the same under Cloudflare Access, with roles from ADMIN_EMAILS as they are now', async () => {
    const vars = { ACCESS_TEAM_DOMAIN: 'team.example', ACCESS_AUD: 'aud', ADMIN_EMAILS: 'boss@example.com' };
    const k = setup(vars as Partial<Env>);
    const token = await seedConnection(k, 'access:user-1', 'boss@example.com');
    const { rounds, res } = await roundTrips(k, '/mcp', rpc('tools/list', {}, token));
    assert.equal(res.status, 200);
    assert.equal(rounds, 1);
    assert.ok((await toolNames(k, '/mcp', token)).includes('audit_log'), 'admin from ADMIN_EMAILS');
    k.env.ADMIN_EMAILS = '';
    assert.ok(!(await toolNames(k, '/mcp', token)).includes('audit_log'), 'taken off ADMIN_EMAILS: no longer admin');
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, token, P)).status, 401, 'disabled: refused at once');
  });

  it('does the same under OpenID Connect, which checks its allowlist again on every request', async () => {
    const vars = { OIDC_ISSUER: 'https://id.example', OIDC_CLIENT_ID: 'kit', OIDC_ALLOWED_DOMAINS: 'example.com' };
    const k = setup(vars as Partial<Env>);
    const token = await seedConnection(k, 'oidc:12345678:u-1', 'someone@example.com');
    const { rounds, res } = await roundTrips(k, '/mcp', rpc('tools/list', {}, token));
    assert.equal(res.status, 200);
    assert.equal(rounds, 1);
    k.env.OIDC_ALLOWED_DOMAINS = 'other.example';
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, token, P)).status, 401, 'off the allowlist: refused at once');
  });

  it("still asks a provider's own lookupUser, which may need a call of its own", async () => {
    const asked: string[] = [];
    const idp: IdentityProvider = {
      name: 'custom',
      currentUser: async () => null,
      loginUrl: () => null,
      lookupUser: async (id) => (asked.push(id), { id, name: 'From the directory', roles: ['x'] }),
    };
    const row = { user_id: 'app:1', u_id: 'app:1', u_name: 'From the table', u_email: null, u_roles: '[]' };
    assert.equal((await userOf(row, {} as Env, idp))?.name, 'From the directory');
    assert.deepEqual(asked, ['app:1']);
    assert.equal(await userOf({ ...row, u_id: null }, {} as Env, { ...idp, lookupUser: undefined }), null);
  });

  it('issues tokens for a code after three D1 round trips: client and code together, grant and person together, then the batch', async () => {
    const k = setup();
    const client = await registerClient(k);
    const { verifier, challenge } = await pkce();
    const code = (await authorizeFlow(k, client.client_id, challenge)).get('code')!;
    const body = { grant_type: 'authorization_code', client_id: client.client_id, code, code_verifier: verifier };
    const { rounds, res } = await roundTrips(k, '/oauth/token', form({ ...body, redirect_uri: REDIRECT }));
    assert.equal(res.status, 200, await res.clone().text());
    assert.equal(rounds, 3);
  });

  it('rotates a refresh token after three D1 round trips, and still refuses a disabled person', async () => {
    const k = setup();
    const t = await connect(k);
    const refresh = (token: string) =>
      form({ grant_type: 'refresh_token', client_id: t.clientId, refresh_token: token });
    const { rounds, res } = await roundTrips(k, '/oauth/token', refresh(t.refresh_token));
    assert.equal(res.status, 200, await res.clone().text());
    assert.equal(rounds, 3);
    const next = ((await res.json()) as { refresh_token: string }).refresh_token;
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    const refused = await k.call('/oauth/token', refresh(next));
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /can no longer connect/);
  });

  it('refuses an unknown client before looking at the code it sent, though both were read at once', async () => {
    const k = setup();
    const t = await connect(k);
    const res = await k.call(
      '/oauth/token',
      form({ grant_type: 'refresh_token', client_id: `client_${'f'.repeat(32)}`, refresh_token: t.refresh_token }),
    );
    assert.equal(res.status, 401);
    assert.equal(k.rows('SELECT used_at FROM oauth_tokens WHERE used_at IS NOT NULL').length, 0, 'nothing claimed');
  });
});
