/**
 * @file The Worker's own routes in `src/index.ts`: the info page at `GET /`, `robots.txt`, the CORS preflight every
 * path answers, and the JSON 404 for anything else.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PROMPTS } from '../src/prompts/index.ts';
import { RESOURCE_TEMPLATES, RESOURCES } from '../src/resources/index.ts';
import { TOOLS } from '../src/tools/index.ts';
import { esc } from '../src/util.ts';
import { setup } from './helpers.ts';

describe('basic routes', () => {
  it('GET / lists every tool, escaped, with a public cache header', async () => {
    const k = setup();
    const res = await k.call('/');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /^text\/html/);
    assert.equal(res.headers.get('cache-control'), 'public, max-age=600');
    const html = await res.text();
    assert.ok(TOOLS.length > 0);
    for (const t of TOOLS) {
      assert.ok(html.includes(`<code>${esc(t.name)}</code>`), `missing tool ${t.name}`);
      assert.ok(html.includes(esc(t.description)), `missing description of ${t.name}`);
    }
    assert.ok(html.includes('http://localhost:8787/mcp'));
  });

  it('GET / lists every resource and template by address, escaped', async () => {
    const html = await (await setup().call('/')).text();
    assert.match(html, /<h2>Resources<\/h2>/);
    for (const r of RESOURCES) assert.ok(html.includes(`<code>${esc(r.uri)}</code>`), `missing ${r.name}`);
    for (const t of RESOURCE_TEMPLATES)
      assert.ok(html.includes(`<code>${esc(t.uriTemplate)}</code>`), `missing ${t.name}`);
    assert.match(html, /<code>note:\/\/\{id\}<\/code><\/td><td>Anyone</);
  });

  it('GET / lists every prompt with who may use it', async () => {
    const html = await (await setup().call('/')).text();
    assert.ok(PROMPTS.length > 0);
    assert.match(html, /<h2>Prompts<\/h2>/);
    for (const p of PROMPTS) {
      assert.ok(html.includes(`<code>${esc(p.name)}</code>`), `missing prompt ${p.name}`);
      assert.ok(html.includes(esc(p.description)), `missing description of ${p.name}`);
    }
    assert.match(html, /<code>find_notes<\/code><\/td><td>Anyone</);
    assert.match(html, /<code>review_my_notes<\/code><\/td><td>Signed in</);
  });

  it('robots.txt is plain text and disallows all but /', async () => {
    const res = await setup().call('/robots.txt');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /^text\/plain/);
    assert.equal(await res.text(), 'User-agent: *\nAllow: /$\nDisallow: /\n');
  });

  it('OPTIONS answers 204 with CORS headers on /mcp and any other path', async () => {
    const k = setup();
    for (const path of ['/mcp', '/public', '/no-such-path']) {
      const res = await k.call(path, {
        method: 'OPTIONS',
        headers: { origin: 'https://assistant.example', 'access-control-request-method': 'POST' },
      });
      assert.equal(res.status, 204, path);
      assert.equal(res.headers.get('access-control-allow-origin'), '*');
      assert.match(res.headers.get('access-control-allow-methods') ?? '', /POST/);
      assert.match(res.headers.get('access-control-allow-headers') ?? '', /authorization/);
      assert.equal(res.headers.get('access-control-max-age'), '86400');
      assert.equal(await res.text(), '');
    }
  });

  it('an unknown path is a JSON 404', async () => {
    const res = await setup().call('/no-such-path');
    assert.equal(res.status, 404);
    assert.match(res.headers.get('content-type') ?? '', /^application\/json/);
    const body = (await res.json()) as { error: string };
    assert.match(body.error, /Not found/);
  });

  it('POST / is not the info page', async () => {
    const res = await setup().call('/', { method: 'POST' });
    assert.equal(res.status, 404);
  });
});
