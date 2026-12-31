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
import { CONNECTIONS_PATH } from '../src/oauth.ts';
import { connect, devLogin, setup } from './helpers.ts';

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

  it('GET / links to the connections page', async () => {
    const html = await (await setup().call('/')).text();
    assert.ok(html.includes('<a href="/oauth/continue/connections">your connections page</a>'));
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

  it('every table scrolls in its own labelled region, so a narrow screen never scrolls the page sideways', async () => {
    // WCAG 1.4.10 Reflow: at 320 CSS pixels the info page was 431px wide and the connections page 484px, with the
    // Disconnect buttons off-screen. A table now sits in a focusable, labelled region that scrolls by itself, and is
    // the containing block of the visually hidden column labels, so they can't widen the page either.
    const k = setup();
    await connect(k);
    const session = await devLogin(k);
    const pages = [
      await (await k.call('/')).text(),
      await (await k.call(CONNECTIONS_PATH, { headers: { cookie: session } })).text(),
    ];
    for (const html of pages) {
      const tables = html.match(/<table>/g) ?? [];
      assert.ok(tables.length > 0);
      const wrapped = html.match(/<div class="table" role="region" aria-label="[^"]+" tabindex="0"><table>/g) ?? [];
      assert.equal(wrapped.length, tables.length);
      assert.match(html, /\.table\{overflow-x:auto;max-width:100%;position:relative\}/);
    }
  });

  it('lets inline code break, so a long server address never pushes the page sideways', async () => {
    // WCAG 1.4.10 Reflow: the info page shows the address to connect to in <code>. With no hyphen in it
    // (https://mcp.examplecompany.com/public) it had nowhere to wrap: at 320 CSS pixels it was cut off and the page
    // was 345px wide. Inline code now breaks where it must.
    const html = await (await setup().call('/')).text();
    assert.match(html, /<p><strong>Public tools only:<\/strong> <code>http:\/\/localhost:8787\/public<\/code><\/p>/);
    const style = /<style>([^<]*)<\/style>/.exec(html)![1];
    assert.match(style, /(^|\})code\{[^}]*overflow-wrap:break-word[^}]*\}/);
  });

  it('sizes checkboxes from the text, so they grow with a larger font setting', async () => {
    // Browsers draw a checkbox 13px square at any font size: with a 32px default the consent page's "Also allow it
    // to…" box was a speck beside 32px text. Checkboxes are now sized in em, like the text they sit beside.
    const style = /<style>([^<]*)<\/style>/.exec(await (await setup().call('/')).text())![1];
    const rule = /input\[type=checkbox\]\{([^}]*)\}/.exec(style)?.[1] ?? '';
    assert.match(rule, /(^|;)width:[\d.]+em(;|$)/);
    assert.match(rule, /(^|;)height:[\d.]+em(;|$)/);
  });

  it('keeps a text field inside its column, however large the font', async () => {
    // WCAG 1.4.10 Reflow: a text field is about 20 characters wide, so with a 32px default font the development
    // sign-in's Name field was 565px wide and the page scrolled sideways on a 320px screen.
    const html = await (await setup().call('/dev/login?next=/')).text();
    assert.match(html, /<input type="text" name="name"/);
    const style = /<style>([^<]*)<\/style>/.exec(html)![1];
    const rule = /\}input\[type=text\]\{([^}]*)\}/.exec(style)?.[1] ?? '';
    assert.match(rule, /(^|;)max-width:100%(;|$)/);
    assert.match(rule, /(^|;)box-sizing:border-box(;|$)/);
    // The heading's longest word ("Development", 48px at that setting) may break too.
    assert.match(style, /(^|[}\s])h1\{[^}]*overflow-wrap:break-word[^}]*\}/);
  });

  it('sizes text from the browser’s default font size, so a larger setting makes every page larger', async () => {
    // With `body{font:16px…}` a browser set to a 24px default still showed 16px body text, while the `rem`-sized
    // heading and hints grew to 36px and 21px. No font size in the stylesheet may be in pixels.
    const html = await (await setup().call('/')).text();
    const style = /<style>([^<]*)<\/style>/.exec(html)![1];
    assert.match(style, /body\{font:100%\/1\.5 /);
    assert.doesNotMatch(style, /font(-size)?:[^;}]*\d+px/);
  });

  it('the keyboard focus ring stands out from the page in light and in dark mode', async () => {
    // WCAG 2.4.7 and 1.4.11: the browser's default ring (#101010 in Chromium) was about 1:1 against the dark page
    // (#151515), so in dark mode focus could not be seen. Every page shares this stylesheet.
    const css = /<style>([^<]*)<\/style>/.exec(await (await setup().call('/')).text())![1];
    const [light, dark] = css.split('@media (prefers-color-scheme:dark)');
    const lum = (short: string) => {
      const hex = short.length === 4 ? short.replace(/[0-9a-f]/g, (d) => d + d) : short;
      const [r, g, b] = [1, 3, 5].map((i) => {
        const c = parseInt(hex.slice(i, i + 2), 16) / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const ratio = (a: string, b: string) => {
      const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m);
      return (x + 0.05) / (y + 0.05);
    };
    const bg = (s: string) => /body\{[^}]*background:(#[0-9a-f]{6}|#[0-9a-f]{3})\b/.exec(s)![1];
    const ringLight = /:focus-visible\{outline:2px solid (#[0-9a-f]{6}|#[0-9a-f]{3});outline-offset:2px\}/.exec(
      light,
    )![1];
    const ringDark = /:focus-visible\{outline-color:(#[0-9a-f]{6}|#[0-9a-f]{3})\}/.exec(dark)![1];
    assert.ok(ratio(ringLight, bg(light)) >= 3, `light ${ratio(ringLight, bg(light))}`);
    assert.ok(ratio(ringDark, bg(dark)) >= 3, `dark ${ratio(ringDark, bg(dark))}`);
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

describe('errors thrown while handling a request', () => {
  // A database that is down: every query throws, with a message that must never reach the client.
  const SECRET = 'db exploded: secret detail';
  function broken() {
    const k = setup();
    k.env.DB = {
      prepare() {
        throw new Error(SECRET);
      },
    } as unknown as D1Database;
    return k;
  }
  const quiet = () => {
    const original = console.error;
    const lines: string[] = [];
    console.error = (...a: unknown[]) => {
      lines.push(a.map(String).join(' '));
    };
    return {
      lines,
      restore: () => {
        console.error = original;
      },
    };
  };

  it("answer in each route's own format, with CORS on /mcp, and never show the error", async () => {
    const log = quiet();
    try {
      const k = broken();
      const mcp = await k.call('/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer mcpat_${'a'.repeat(64)}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.equal(mcp.status, 500);
      assert.equal(mcp.headers.get('access-control-allow-origin'), '*');
      const rpc = await mcp.text();
      assert.deepEqual(JSON.parse(rpc), {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32603, message: 'Something went wrong. Try again shortly.' },
      });

      const token = await k.call('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: `mcprt_${'b'.repeat(64)}`,
          client_id: `client_${'c'.repeat(32)}`,
        }).toString(),
      });
      assert.equal(token.status, 500);
      assert.equal(token.headers.get('cache-control'), 'no-store');
      const oauthBody = await token.text();
      assert.equal(JSON.parse(oauthBody).error, 'server_error');

      const page = await k.call(`/oauth/continue?req=${'d'.repeat(32)}`, {
        headers: { cookie: '__Host-kit_oauthreq=x' },
      });
      assert.equal(page.status, 500);
      assert.match(page.headers.get('content-type') ?? '', /^text\/html/);
      const html = await page.text();
      assert.match(html, /Something went wrong/);

      for (const body of [rpc, oauthBody, html])
        assert.ok(!body.includes(SECRET), 'the error text stays out of the answer');
      // Each failure is logged once, as JSON, with its path and the error.
      const logged = log.lines.map((l) => JSON.parse(l) as { msg: string; path: string; err: string });
      assert.deepEqual(
        logged.map((l) => l.path),
        ['/mcp', '/oauth/token', '/oauth/continue'],
      );
      assert.ok(logged.every((l) => l.msg === 'unhandled error' && l.err.includes(SECRET)));
    } finally {
      log.restore();
    }
  });
});
