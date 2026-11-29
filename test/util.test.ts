/**
 * @file The request-reading and text helpers in `src/util.ts` on their own: the body-size guard, cookie parsing, the
 * CSRF same-origin check, the JSON content-type test, HTML escaping, display-text cleaning, base64url and the SQLite
 * time format. (`network` and `safeNext` are in `validate.test.ts`.)
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  b64url,
  b64urlDecode,
  clean,
  esc,
  fromSqlTime,
  isJson,
  parseCookies,
  readBody,
  readUrlEncoded,
  sameOrigin,
  sqlTime,
} from '../src/util.ts';

const enc = new TextEncoder();

/** A POST whose body arrives in the given chunks with no Content-Length, as a chunked upload does. */
const streamed = (chunks: string[]): Request =>
  new Request('https://kit.example/x', {
    method: 'POST',
    body: new ReadableStream<Uint8Array>({
      start(c) {
        for (const s of chunks) c.enqueue(enc.encode(s));
        c.close();
      },
    }),
    duplex: 'half',
  } as RequestInit);

describe('readBody (body-size guard)', () => {
  it('returns the text of a body within the limit', async () => {
    const r = new Request('https://kit.example/x', { method: 'POST', body: 'hello' });
    assert.equal(await readBody(r, 5), 'hello');
  });

  it("returns '' when there is no body", async () => {
    assert.equal(await readBody(new Request('https://kit.example/x'), 10), '');
  });

  it('refuses a declared Content-Length over the limit before reading', async () => {
    const r = new Request('https://kit.example/x', {
      method: 'POST',
      body: 'hi',
      headers: { 'content-length': '1000' },
    });
    assert.equal(await readBody(r, 10), null);
  });

  it('counts streamed bytes when no length is declared', async () => {
    assert.equal(await readBody(streamed(['abc', 'def']), 6), 'abcdef');
    assert.equal(await readBody(streamed(['abc', 'def', 'g']), 6), null);
  });

  it('counts bytes, not characters', async () => {
    // "é" is two bytes in UTF-8.
    assert.equal(await readBody(streamed(['éé']), 3), null);
    assert.equal(await readBody(streamed(['éé']), 4), 'éé');
  });

  it('decodes a multi-byte character split across chunks', async () => {
    const bytes = enc.encode('é');
    const r = new Request('https://kit.example/x', {
      method: 'POST',
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(bytes.slice(0, 1));
          c.enqueue(bytes.slice(1));
          c.close();
        },
      }),
      duplex: 'half',
    } as RequestInit);
    assert.equal(await readBody(r, 10), 'é');
  });

  it('readUrlEncoded parses the fields, or gives null when the body is too large', async () => {
    const form = await readUrlEncoded(
      new Request('https://kit.example/x', { method: 'POST', body: 'a=1&b=x%20y' }),
      100,
    );
    assert.equal(form?.get('a'), '1');
    assert.equal(form?.get('b'), 'x y');
    assert.equal(await readUrlEncoded(streamed(['a=12345']), 3), null);
  });
});

describe('parseCookies', () => {
  const cookies = (header?: string) =>
    parseCookies(new Request('https://kit.example/', header === undefined ? {} : { headers: { cookie: header } }));

  it('gives {} without a Cookie header', () => assert.deepEqual(cookies(), {}));

  it('parses and percent-decodes values, trimming around names and values', () =>
    assert.deepEqual(cookies('a=1;  b = x%20y ;c='), { a: '1', b: 'x y', c: '' }));

  it('keeps a malformed percent-escape as raw text instead of throwing', () =>
    assert.deepEqual(cookies('bad=%E0%A4%A; ok=1'), { bad: '%E0%A4%A', ok: '1' }));

  it('lets the last of a repeated name win', () => assert.deepEqual(cookies('s=first; s=second'), { s: 'second' }));

  it('skips parts without a name', () => assert.deepEqual(cookies('=orphan; novalue; k=v'), { k: 'v' }));

  it('keeps "=" inside a value', () => assert.deepEqual(cookies('t=a=b=c'), { t: 'a=b=c' }));
});

describe('sameOrigin (CSRF check for form posts)', () => {
  const post = (headers: Record<string, string>) =>
    sameOrigin(new Request('https://kit.example/oauth/consent', { method: 'POST', headers }));

  it('accepts a matching Origin', () => assert.equal(post({ origin: 'https://kit.example' }), true));

  it('refuses another origin, scheme or port', () => {
    assert.equal(post({ origin: 'https://evil.example' }), false);
    assert.equal(post({ origin: 'http://kit.example' }), false);
    assert.equal(post({ origin: 'https://kit.example:8443' }), false);
    assert.equal(post({ origin: 'null' }), false);
  });

  it('lets Origin decide even when Sec-Fetch-Site says same-origin', () =>
    assert.equal(post({ origin: 'https://evil.example', 'sec-fetch-site': 'same-origin' }), false));

  it('falls back to Sec-Fetch-Site without an Origin', () => {
    assert.equal(post({ 'sec-fetch-site': 'same-origin' }), true);
    assert.equal(post({ 'sec-fetch-site': 'same-site' }), false);
    assert.equal(post({ 'sec-fetch-site': 'cross-site' }), false);
  });

  it('refuses a post with neither header', () => assert.equal(post({}), false));
});

describe('isJson', () => {
  const ct = (v?: string) => isJson(new Request('https://kit.example/', v ? { headers: { 'content-type': v } } : {}));

  it('accepts application/json with parameters and in any case', () => {
    assert.equal(ct('application/json'), true);
    assert.equal(ct('application/json; charset=utf-8'), true);
    assert.equal(ct('Application/JSON'), true);
    assert.equal(ct(' application/json ;charset=utf-8'), true);
  });

  it('refuses other or missing types', () => {
    assert.equal(ct(), false);
    assert.equal(ct('text/plain'), false);
    assert.equal(ct('application/json-patch+json'), false);
    assert.equal(ct('application/x-www-form-urlencoded'), false);
  });
});

describe('esc (HTML escaping)', () => {
  it('escapes the five HTML-special characters', () =>
    assert.equal(esc(`<a href="x" title='y'>&</a>`), '&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;'));

  it('escapes the & of an existing entity again', () => assert.equal(esc('&amp;'), '&amp;amp;'));

  it('prints numbers and booleans, and turns anything else into an empty string', () => {
    assert.equal(esc(42), '42');
    assert.equal(esc(false), 'false');
    assert.equal(esc(null), '');
    assert.equal(esc(undefined), '');
    assert.equal(esc({ toString: () => '<script>' }), '');
    assert.equal(esc(['<b>']), '');
  });
});

describe('clean (one line of display text)', () => {
  it('turns control characters into spaces and trims', () =>
    assert.equal(clean('\tname\r\nInjected: header\u0000\u007f'), 'name  Injected: header'));

  it('cuts to max characters (200 by default)', () => {
    assert.equal(clean('abcdef', 3), 'abc');
    assert.equal(clean('x'.repeat(500)).length, 200);
  });

  it('cuts after trimming, so leading spaces do not use up the limit', () =>
    assert.equal(clean('   abcdef', 3), 'abc'));

  it('accepts numbers and booleans, and gives an empty string for anything else', () => {
    assert.equal(clean(7), '7');
    assert.equal(clean(true), 'true');
    assert.equal(clean(null), '');
    assert.equal(clean({ name: 'x' }), '');
  });
});

describe('base64url', () => {
  it('encodes without padding and with the URL-safe alphabet', () => {
    assert.equal(b64url(new Uint8Array([0xfb, 0xff, 0xbf])), '-_-_');
    assert.equal(b64url(new Uint8Array([0x66])), 'Zg');
    assert.equal(b64url(new Uint8Array([0x66, 0x6f])), 'Zm8');
    assert.equal(b64url(new Uint8Array()), '');
  });

  it('accepts an ArrayBuffer as well as a Uint8Array', () =>
    assert.equal(b64url(new Uint8Array([1, 2, 3]).buffer), b64url(new Uint8Array([1, 2, 3]))));

  it('decodes with or without padding', () => {
    assert.deepEqual(b64urlDecode('Zg'), new Uint8Array([0x66]));
    assert.deepEqual(b64urlDecode('Zg=='), new Uint8Array([0x66]));
    assert.deepEqual(b64urlDecode('-_-_'), new Uint8Array([0xfb, 0xff, 0xbf]));
  });

  it('round-trips every byte value', () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    for (let n = 0; n <= 4; n++) assert.deepEqual(b64urlDecode(b64url(all.slice(n))), all.slice(n));
  });

  it('throws on text that is not base64url', () => assert.throws(() => b64urlDecode('not base64!')));
});

describe('sqlTime / fromSqlTime', () => {
  it("writes SQLite's datetime('now') format in UTC", () =>
    assert.equal(sqlTime(Date.UTC(2026, 0, 2, 3, 4, 5, 678)), '2026-01-02 03:04:05'));

  it('round-trips to the second', () => {
    const ms = Date.UTC(2026, 10, 28, 23, 59, 59);
    assert.equal(fromSqlTime(sqlTime(ms)), ms);
    assert.equal(fromSqlTime(sqlTime(ms + 999)), ms);
  });

  it('sorts as text in time order', () => {
    const times = [Date.UTC(2026, 8, 9), Date.UTC(2026, 9, 1), Date.UTC(2027, 0, 1, 0, 0, 1)].map(sqlTime);
    assert.deepEqual([...times].sort(), times);
  });
});
