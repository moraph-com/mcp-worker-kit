/**
 * @file Startup checks on tools (`toolProblem` in `src/tools/index.ts`): names, output schemas, and annotations, above
 * all a write tool that claims to be read-only, which a client could run without asking the person.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LIST_PAGE_SIZE } from '../src/config.ts';
import { promptsFor, resourcesFor, toolsFor } from '../src/mcp.ts';
import { PROMPTS } from '../src/prompts/index.ts';
import { RESOURCES } from '../src/resources/index.ts';
import { TOOLS, toolProblem } from '../src/tools/index.ts';
import type { Tool } from '../src/tools/types.ts';
import { connect, mcp, setup, type Kit } from './helpers.ts';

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

  it('toolProblem refuses a name over 64 characters', () => {
    // The audit trail keeps 64 characters of the name: two longer names sharing their first 64 would share a record.
    assert.equal(toolProblem(tool({ name: 'a'.repeat(64) })), null);
    assert.match(String(toolProblem(tool({ name: 'a'.repeat(65) }))), /longer than 64 characters/);
  });
});

describe('lists', () => {
  const METHODS = [
    ['tools/list', 'tools'],
    ['prompts/list', 'prompts'],
    ['resources/list', 'resources'],
    ['resources/templates/list', 'resourceTemplates'],
  ] as const;

  /** Every page of a list, at most 20 pages, so broken paging fails instead of looping forever. */
  async function pages(k: Kit, method: string, key: string, token?: string) {
    const names: string[][] = [];
    let cursor: string | undefined;
    do {
      const r = (await mcp(k, token ? '/mcp' : '/public', method, cursor ? { cursor } : {}, token)).body.result;
      names.push(r[key].map((x: { name: string }) => x.name));
      cursor = r.nextCursor;
      assert.ok(names.length < 20, `${method} kept giving a nextCursor`);
    } while (cursor);
    return names;
  }

  it('fit on one page when short, with no nextCursor, and take a null cursor as the first page', async () => {
    const k = setup();
    for (const [method, key] of METHODS) {
      assert.equal((await pages(k, method, key)).length, 1, method);
      const r = (await mcp(k, '/public', method, { cursor: null })).body;
      assert.ok(Array.isArray(r.result?.[key]), method);
    }
  });

  it('come in pages of LIST_PAGE_SIZE when long, every item once, with no empty page at an exact multiple', async () => {
    const prompt = (i: number) => ({
      name: `test_page_${String(i).padStart(3, '0')}`,
      title: 'Page test',
      description: 'For paging.',
      access: 'public' as const,
      get: async () => [],
    });
    const resource = (i: number) => ({
      name: `test_res_${i}`,
      uri: `kit://test/page/${i}`,
      title: 'Page test',
      description: 'For paging.',
      mimeType: 'text/plain',
      access: 'public' as const,
      read: async () => ({ text: '' }),
    });
    const k = setup();
    for (const extraCount of [2 * LIST_PAGE_SIZE + 50, 3 * LIST_PAGE_SIZE - promptsFor(null).length]) {
      const extra = Array.from({ length: extraCount }, (_, i) => prompt(i));
      PROMPTS.push(...extra);
      try {
        const whole = promptsFor(null).length; // what /public may see
        const got = await pages(k, 'prompts/list', 'prompts');
        assert.ok(got.every((p) => p.length <= LIST_PAGE_SIZE));
        assert.equal(got.length, Math.ceil(whole / LIST_PAGE_SIZE), `${whole} prompts`);
        assert.equal(new Set(got.flat()).size, whole);
      } finally {
        PROMPTS.splice(PROMPTS.indexOf(extra[0]!), extra.length);
      }
    }
    const extra = Array.from({ length: LIST_PAGE_SIZE + 5 }, (_, i) => resource(i));
    RESOURCES.push(...extra);
    try {
      const got = await pages(k, 'resources/list', 'resources');
      assert.equal(got.length, 2);
      assert.equal(new Set(got.flat()).size, resourcesFor(null).resources.length);
    } finally {
      RESOURCES.splice(RESOURCES.indexOf(extra[0]!), extra.length);
    }
  });

  it('carry on from the same place when what the caller may see changes between pages', async () => {
    // Every third tool writes, so a read-only connection sees fewer: a positional cursor would skip or repeat.
    const extra = Array.from({ length: 2 * LIST_PAGE_SIZE }, (_, i) => ({
      name: `test_scope_${String(i).padStart(3, '0')}`,
      title: 'Scope test',
      description: 'For paging.',
      inputSchema: { type: 'object' as const, properties: {} },
      access: 'signed_in' as const,
      ...(i % 3 === 0 ? { write: true } : {}),
      run: async () => ({}),
    }));
    TOOLS.push(...extra);
    try {
      const k = setup();
      const read = await connect(k, { name: 'Uma' });
      const write = await connect(k, { name: 'Uma', write: true });
      const first = (await mcp(k, '/mcp', 'tools/list', {}, read.access_token)).body.result;
      const next = (await mcp(k, '/mcp', 'tools/list', { cursor: first.nextCursor }, write.access_token)).body.result;
      const order = TOOLS.map((t) => t.name);
      const seen = first.tools.map((t: { name: string }) => t.name);
      const rest = next.tools.map((t: { name: string }) => t.name);
      assert.ok(
        rest.every((n: string) => !seen.includes(n)),
        'no tool repeated',
      );
      // The second page starts with the write list's first tool after where the first page stopped, so a write tool
      // between the last read tool sent and the next one isn't skipped.
      const lastSeen = order.indexOf(seen.at(-1)!);
      const expected = toolsFor({ id: 'x', name: 'Uma', email: null, roles: [] }, new Set(['read', 'write']))
        .map((t) => t.name)
        .find((n) => order.indexOf(n) > lastSeen);
      assert.equal(rest[0], expected);
    } finally {
      TOOLS.splice(TOOLS.indexOf(extra[0]!), extra.length);
    }
  });

  it('refuse a cursor naming no item, on every list', async () => {
    const k = setup();
    for (const [method] of METHODS)
      for (const cursor of ['abc', 'p100', 'a:', 'a:no_such_item', 'n:x', 5, '']) {
        const r = await mcp(k, '/public', method, { cursor });
        assert.equal(r.body.error?.code, -32602, `${method} ${JSON.stringify(cursor)}`);
      }
  });
});
