/**
 * @file Resources (`src/resources/`, `resources/list`, `resources/templates/list` and `resources/read` in
 * `src/mcp.ts`): who sees what, reading through a template, "not found" for hidden and missing alike, the audit
 * record, and URI template matching.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { matchTemplate } from '../src/resources/types.ts';
import { connect, mcp, setup, type Kit } from './helpers.ts';

const note = (k: Kit, id: string, owner: string | null, title: string) =>
  k.db.sqlite
    .prepare('INSERT INTO notes (id, owner_id, title, body) VALUES (?, ?, ?, ?)')
    .run(id, owner, title, `${title} body`);
const read = (k: Kit, uri: unknown, token?: string) =>
  mcp(k, token ? '/mcp' : '/public', 'resources/read', { uri }, token);
const notFound = (r: Awaited<ReturnType<typeof mcp>>, uri: string) => {
  assert.equal(r.body.error.code, -32002);
  assert.equal(r.body.error.message, 'Resource not found');
  assert.deepEqual(r.body.error.data, { uri });
};

describe('resources', () => {
  it('are declared in initialize', async () => {
    const r = await mcp(setup(), '/public', 'initialize', { protocolVersion: '2025-11-25' });
    assert.deepEqual(r.body.result.capabilities.resources, { subscribe: false, listChanged: false });
  });

  it('list fixed resources and templates', async () => {
    const k = setup();
    const list = await mcp(k, '/public', 'resources/list');
    assert.deepEqual(list.body.result.resources, [
      {
        uri: 'kit://server/about',
        name: 'about',
        title: 'About MCP Worker Kit',
        description: 'What this server is for and how assistants should use it.',
        mimeType: 'text/markdown',
      },
    ]);
    const templates = await mcp(k, '/public', 'resources/templates/list');
    assert.equal(templates.body.result.resourceTemplates[0].uriTemplate, 'note://{id}');
  });

  it('read a fixed resource', async () => {
    const r = await read(setup(), 'kit://server/about');
    const [c] = r.body.result.contents;
    assert.equal(c.uri, 'kit://server/about');
    assert.equal(c.mimeType, 'text/markdown');
    assert.match(c.text, /`search_notes`/);
    assert.match(c.text, /`find_notes`/);
  });

  it('read a public note through the template, and record the read without its URI', async () => {
    const k = setup();
    note(k, 'note_pub1', null, 'Opening hours');
    const r = await read(k, 'note://note_pub1');
    assert.match(r.body.result.contents[0].text, /^# Opening hours\n\nOpening hours body/);
    const [row] = k.rows('SELECT tool, ok, error FROM tool_calls');
    assert.deepEqual(row, { tool: 'resource:note', ok: 1, error: null });
  });

  it("answer someone else's private note exactly like a missing one", async () => {
    const k = setup();
    const alice = await connect(k, { name: 'Alice' });
    const bob = await connect(k, { name: 'Bob' });
    const aliceId = k.rows("SELECT id FROM users WHERE name = 'Alice'")[0].id as string;
    note(k, 'note_priv1', aliceId, 'Alice private');
    assert.match(
      (await read(k, 'note://note_priv1', alice.access_token)).body.result.contents[0].text,
      /Alice private/,
    );
    notFound(await read(k, 'note://note_priv1', bob.access_token), 'note://note_priv1');
    notFound(await read(k, 'note://note_priv1'), 'note://note_priv1');
    notFound(await read(k, 'note://no_such_note', bob.access_token), 'note://no_such_note');
  });

  it('refuse a URI that fits nothing, a bad uri parameter, and an encoded slash', async () => {
    const k = setup();
    notFound(await read(k, 'file:///etc/passwd'), 'file:///etc/passwd');
    notFound(await read(k, 'note://a%2Fb'), 'note://a%2Fb');
    for (const bad of [undefined, '', 42, 'x'.repeat(2001)]) {
      const r = await read(k, bad);
      assert.equal(r.body.error.code, -32602);
    }
  });
});

describe('matchTemplate', () => {
  it('matches level-1 variables, one path segment each, percent-decoded', () => {
    assert.deepEqual(matchTemplate('note://{id}', 'note://abc'), { id: 'abc' });
    assert.deepEqual(matchTemplate('docs://{team}/{doc}.md', 'docs://ops/run%20book.md'), {
      team: 'ops',
      doc: 'run book',
    });
    assert.equal(matchTemplate('note://{id}', 'note://a/b'), null);
    assert.equal(matchTemplate('note://{id}', 'note://'), null);
    assert.equal(matchTemplate('note://{id}', 'note://%E0%A4%A'), null);
    assert.equal(matchTemplate('a.b://{x}', 'aXb://y'), null, 'literal parts are not regular expressions');
  });
});
