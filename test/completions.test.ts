/**
 * @file Argument completions (`src/completions.ts`, `completion/complete` in `src/mcp.ts`): suggestions for prompt
 * arguments and template variables, scoped to what the caller can see, capped at 100, and refused for hidden refs.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { connect, mcp, setup, type Kit } from './helpers.ts';

const ask = (k: Kit, ref: unknown, argument: unknown, token?: string) =>
  mcp(k, token ? '/mcp' : '/public', 'completion/complete', { ref, argument }, token);
const note = (k: Kit, id: string, owner: string | null) =>
  k.db.sqlite.prepare("INSERT INTO notes (id, owner_id, title, body) VALUES (?, ?, 't', 'b')").run(id, owner);

describe('completions', () => {
  it('are declared in initialize', async () => {
    const r = await mcp(setup(), '/public', 'initialize', { protocolVersion: '2025-11-25' });
    assert.deepEqual(r.body.result.capabilities.completions, {});
  });

  it('suggest values for a prompt argument, by what was typed, ignoring case', async () => {
    const k = setup();
    const { access_token } = await connect(k);
    const r = await ask(
      k,
      { type: 'ref/prompt', name: 'review_my_notes' },
      { name: 'focus', value: 'D' },
      access_token,
    );
    assert.deepEqual(r.body.result.completion, { values: ['deadlines', 'decisions'], total: 2, hasMore: false });
  });

  it('answer an argument with no completer with an empty list', async () => {
    const r = await ask(setup(), { type: 'ref/prompt', name: 'find_notes' }, { name: 'topic', value: 'a' });
    assert.deepEqual(r.body.result.completion, { values: [], total: 0, hasMore: false });
  });

  it('suggest only note ids the caller can read', async () => {
    const k = setup();
    const alice = await connect(k, { name: 'Alice' });
    const aliceId = k.rows("SELECT id FROM users WHERE name = 'Alice'")[0].id as string;
    note(k, 'note_pub', null);
    note(k, 'note_alice', aliceId);
    note(k, 'note_bob', 'dev:Bob');
    const ref = { type: 'ref/resource', uri: 'note://{id}' };
    const anon = await ask(k, ref, { name: 'id', value: 'note_' });
    assert.deepEqual(anon.body.result.completion.values, ['note_pub']);
    const mine = await ask(k, ref, { name: 'id', value: 'note_' }, alice.access_token);
    assert.deepEqual([...mine.body.result.completion.values].sort(), ['note_alice', 'note_pub']);
    // % and _ are literal: "note%" matches nothing.
    assert.deepEqual((await ask(k, ref, { name: 'id', value: 'note%' })).body.result.completion.values, []);
  });

  it('send at most 100 values and say there are more', async () => {
    const k = setup();
    for (let i = 0; i < 150; i++) note(k, `n${String(i).padStart(3, '0')}`, null);
    const r = await ask(k, { type: 'ref/resource', uri: 'note://{id}' }, { name: 'id', value: 'n' });
    assert.equal(r.body.result.completion.values.length, 100);
    assert.equal(r.body.result.completion.hasMore, true);
    assert.equal(r.body.result.completion.total, undefined);
  });

  it('answer a hidden prompt like a missing one, and refuse bad requests', async () => {
    const k = setup();
    const hidden = await ask(k, { type: 'ref/prompt', name: 'review_my_notes' }, { name: 'focus', value: '' });
    const missing = await ask(k, { type: 'ref/prompt', name: 'nope' }, { name: 'focus', value: '' });
    assert.equal(hidden.body.error.message, 'Unknown prompt.');
    assert.equal(missing.body.error.message, 'Unknown prompt.');
    for (const [ref, argument] of [
      [{ type: 'ref/resource', uri: 'nope://{x}' }, { name: 'x' }],
      [{ type: 'ref/other' }, { name: 'x' }],
      [null, { name: 'x' }],
      [{ type: 'ref/prompt', name: 'find_notes' }, { value: 'x' }],
      [
        { type: 'ref/prompt', name: 'find_notes' },
        { name: 'topic', value: 'x'.repeat(1001) },
      ],
    ])
      assert.equal((await ask(k, ref, argument)).body.error.code, -32602);
  });

  it('never send completers to clients in prompts/list', async () => {
    const k = setup();
    const { access_token } = await connect(k);
    const r = await mcp(k, '/mcp', 'prompts/list', {}, access_token);
    const review = r.body.result.prompts.find((p: { name: string }) => p.name === 'review_my_notes');
    assert.deepEqual(Object.keys(review.arguments[0]).sort(), ['description', 'name']);
  });
});
