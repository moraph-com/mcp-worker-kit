/**
 * @file Startup checks on tools (`toolProblem` in `src/tools/index.ts`): names, output schemas, and annotations, above
 * all a write tool that claims to be read-only, which a client could run without asking the person.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LIST_PAGE_SIZE } from '../src/config.ts';
import { promptsFor } from '../src/mcp.ts';
import { PROMPTS } from '../src/prompts/index.ts';
import { TOOLS, toolProblem } from '../src/tools/index.ts';
import type { Tool } from '../src/tools/types.ts';
import { mcp, setup } from './helpers.ts';

const tool = (extra: Partial<Tool>): Tool => ({
  name: 'test_tool',
  title: 'Test',
  description: 'A test tool.',
  inputSchema: { type: 'object', properties: {} },
  access: 'public',
  run: async () => ({}),
  ...extra,
});

describe('toolProblem', () => {
  it('passes every tool the server ships with, and well-formed hints', () => {
    for (const t of TOOLS) assert.equal(toolProblem(t), null, t.name);
    assert.equal(toolProblem(tool({ write: true, annotations: { readOnlyHint: false, destructiveHint: true } })), null);
    assert.equal(toolProblem(tool({ annotations: { readOnlyHint: true, openWorldHint: false } })), null);
    assert.equal(toolProblem(tool({ annotations: { title: 'Shown name', readOnlyHint: true } as never })), null);
    assert.equal(toolProblem(tool({ annotations: { readOnlyHint: true, idempotentHint: true } })), null);
  });

  it('refuses a write tool that says it is read-only', () => {
    assert.match(String(toolProblem(tool({ write: true, annotations: { readOnlyHint: true } }))), /readOnlyHint: true/);
  });

  it('refuses unknown or non-boolean hints, bad names and non-object output schemas', () => {
    const bad = [
      tool({ annotations: { readOnlyHint: 'yes' } as never }),
      tool({ annotations: { safeHint: true } as never }),
      tool({ annotations: null as never }),
      tool({ annotations: { readOnlyHint: true, destructiveHint: true } }),
      // What's sent is what's checked: a toJSON can't turn a write tool read-only behind the check's back.
      tool({
        write: true,
        annotations: Object.defineProperty({}, 'toJSON', { value: () => ({ readOnlyHint: true }) }),
      }),
      tool({ name: 'has space' }),
      tool({ outputSchema: { type: 'array' } as never }),
      tool({ icons: [{ src: 'http://example.com/i.png' }] }),
      tool({ inputSchema: { type: 'object', properties: { q: { type: 'string', pattern: '(' } } } }),
      tool({ inputSchema: { type: 'object', properties: { q: { type: 'string', pattern: '^a+$' } } } }),
      tool({ outputSchema: { type: 'object', anyOf: [{ pattern: '(' }] } }),
    ];
    for (const t of bad) assert.ok(toolProblem(t), JSON.stringify(t.annotations ?? t.name));
  });
});

describe('lists', () => {
  it('fit on one page when short, with no nextCursor', async () => {
    const k = setup();
    for (const [method, key] of [
      ['tools/list', 'tools'],
      ['prompts/list', 'prompts'],
      ['resources/list', 'resources'],
      ['resources/templates/list', 'resourceTemplates'],
    ]) {
      const r = (await mcp(k, '/public', method)).body.result;
      assert.ok(Array.isArray(r[key]), method);
      assert.equal(r.nextCursor, undefined, method);
    }
  });

  it('come in pages of LIST_PAGE_SIZE when long, and every item once', async () => {
    const extra = Array.from({ length: 2 * LIST_PAGE_SIZE + 50 }, (_, i) => ({
      name: `test_page_${String(i).padStart(3, '0')}`,
      title: 'Page test',
      description: 'For paging.',
      access: 'public' as const,
      get: async () => [],
    }));
    PROMPTS.push(...extra);
    try {
      const k = setup();
      const whole = promptsFor(null).length; // what /public may see
      const names: string[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        const r = (await mcp(k, '/public', 'prompts/list', cursor ? { cursor } : {})).body.result;
        assert.ok(r.prompts.length <= LIST_PAGE_SIZE);
        names.push(...r.prompts.map((p: { name: string }) => p.name));
        cursor = r.nextCursor;
        pages++;
      } while (cursor);
      assert.equal(pages, Math.ceil(whole / LIST_PAGE_SIZE));
      assert.equal(names.length, whole);
      assert.equal(new Set(names).size, whole);
    } finally {
      PROMPTS.splice(PROMPTS.indexOf(extra[0]!), extra.length);
    }
  });

  it('refuse a cursor the server did not give', async () => {
    const k = setup();
    for (const cursor of ['abc', 'p0', 'p-1', 'p01', 'p999999', 5, null, '']) {
      const r = await mcp(k, '/public', 'tools/list', { cursor });
      assert.equal(r.body.error?.code, -32602, JSON.stringify(cursor));
    }
  });
});
