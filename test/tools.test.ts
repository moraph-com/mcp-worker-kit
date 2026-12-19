/**
 * @file Startup checks on tools (`toolProblem` in `src/tools/index.ts`): names, output schemas, and annotations, above
 * all a write tool that claims to be read-only, which a client could run without asking the person.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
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
  it('are sent whole: a cursor gets the same list and no nextCursor', async () => {
    const k = setup();
    for (const [method, key] of [
      ['tools/list', 'tools'],
      ['prompts/list', 'prompts'],
      ['resources/list', 'resources'],
      ['resources/templates/list', 'resourceTemplates'],
    ]) {
      const whole = (await mcp(k, '/public', method)).body.result;
      const paged = (await mcp(k, '/public', method, { cursor: 'abc' })).body.result;
      assert.deepEqual(paged[key], whole[key], method);
      assert.equal(paged.nextCursor, undefined, method);
    }
  });
});
