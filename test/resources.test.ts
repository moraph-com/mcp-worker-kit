/**
 * @file Resources (`src/resources/`, `resources/list`, `resources/templates/list` and `resources/read` in
 * `src/mcp.ts`): who sees what, reading through a template, "not found" for hidden and missing alike, the audit
 * record, and URI template matching.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { RESOURCE_TEMPLATES, RESOURCES } from '../src/resources/index.ts';
import { annotationsProblem, base64, matchTemplate, templateProblem } from '../src/resources/types.ts';
import { ToolError } from '../src/tools/types.ts';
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
    assert.match(c.text, /## Resources\n\n- `kit:\/\/server\/about`: .*\n- `note:\/\/\{id\}`: /);
    // Only what this caller can use: no signed-in or admin tools for an anonymous reader.
    for (const hidden of ['audit_log', 'revoke_connection', 'create_note', 'review_my_notes'])
      assert.doesNotMatch(c.text, new RegExp(hidden));
  });

  it('describe the tools a signed-in caller can use, and still not the admin ones', async () => {
    const k = setup();
    const { access_token } = await connect(k, { write: true });
    const text = (await read(k, 'kit://server/about', access_token)).body.result.contents[0].text as string;
    assert.match(text, /`create_note`/);
    assert.match(text, /`review_my_notes`/);
    assert.doesNotMatch(text, /audit_log/);
  });

  it("leave out a resource the caller can't read", async () => {
    const hidden = {
      name: 'test_admin_doc',
      uri: 'kit://test/admin',
      title: 'Admin',
      description: 'Admins only.',
      mimeType: 'text/plain',
      access: (u: { roles: string[] }) => u.roles.includes('admin'),
      read: async () => ({ text: '' }),
    };
    RESOURCES.push(hidden);
    try {
      const text = (await read(setup(), 'kit://server/about')).body.result.contents[0].text as string;
      assert.doesNotMatch(text, /kit:\/\/test\/admin/);
      // Signed in, the role rule itself decides: left out without the role, listed with it.
      const k = setup();
      const user = await connect(k, { name: 'Uma' });
      const admin = await connect(k, { name: 'Ada', admin: true });
      const about = async (t: string) =>
        (await read(k, 'kit://server/about', t)).body.result.contents[0].text as string;
      assert.doesNotMatch(await about(user.access_token), /kit:\/\/test\/admin/);
      assert.match(await about(admin.access_token), /kit:\/\/test\/admin/);
    } finally {
      RESOURCES.splice(RESOURCES.indexOf(hidden), 1);
    }
  });

  it('refuse a hidden resource even when a public template also fits its URI, and record the refusal', async () => {
    const k = setup();
    const secret = {
      name: 'test_payroll',
      uri: 'kit://reports/payroll',
      title: 'Payroll',
      description: 'Admins only.',
      mimeType: 'text/plain',
      access: (u: { roles: string[] }) => u.roles.includes('admin'),
      read: async () => ({ text: 'salaries' }),
    };
    const open = {
      name: 'test_report',
      uriTemplate: 'kit://reports/{name}',
      title: 'Report',
      description: 'Any report.',
      mimeType: 'text/plain',
      access: 'public' as const,
      read: async (_c: unknown, v: Record<string, string>) => ({ text: `public report ${v.name}` }),
    };
    RESOURCES.push(secret);
    RESOURCE_TEMPLATES.unshift(open);
    try {
      notFound(await read(k, 'kit://reports/payroll'), 'kit://reports/payroll');
      const user = await connect(k);
      notFound(await read(k, 'kit://reports/payroll', user.access_token), 'kit://reports/payroll');
      const admin = await connect(k, { admin: true, name: 'Ada' });
      assert.equal(
        (await read(k, 'kit://reports/payroll', admin.access_token)).body.result.contents[0].text,
        'salaries',
      );
      assert.equal((await read(k, 'kit://reports/q3')).body.result.contents[0].text, 'public report q3');
      const refusals = k.rows('SELECT tool, ok, error FROM tool_calls WHERE ok = 0');
      assert.deepEqual(refusals, [
        { tool: 'resource:test_payroll', ok: 0, error: 'Not available to this account.' },
        { tool: 'resource:test_payroll', ok: 0, error: 'Not available to this account.' },
      ]);
    } finally {
      RESOURCES.splice(RESOURCES.indexOf(secret), 1);
      RESOURCE_TEMPLATES.splice(RESOURCE_TEMPLATES.indexOf(open), 1);
    }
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

describe('resource audit trail', () => {
  it('records a read that fails, a read that finds nothing, and nothing for a URI that fits no resource', async () => {
    const k = setup();
    const failing = [
      {
        name: 'test_says_no',
        uri: 'kit://test/no',
        title: 'No',
        description: 'Refuses.',
        mimeType: 'text/plain',
        access: 'public' as const,
        read: async (): Promise<never> => {
          throw new ToolError('Not today.');
        },
      },
      {
        name: 'test_breaks',
        uri: 'kit://test/broken',
        title: 'Broken',
        description: 'Fails inside.',
        mimeType: 'text/plain',
        access: 'public' as const,
        read: async (): Promise<never> => {
          throw new Error('SQLITE_ERROR: secret table name');
        },
      },
    ];
    RESOURCES.push(...failing);
    try {
      const no = await read(k, 'kit://test/no');
      assert.deepEqual([no.body.error.code, no.body.error.message], [-32602, 'Not today.']);
      const broken = await read(k, 'kit://test/broken');
      assert.equal(broken.body.error.code, -32603);
      assert.doesNotMatch(JSON.stringify(broken.body), /SQLITE|secret/);
      notFound(await read(k, 'note://no_such_note'), 'note://no_such_note');
      notFound(await read(k, 'nothing://fits'), 'nothing://fits');
      assert.deepEqual(k.rows('SELECT tool, ok, error FROM tool_calls ORDER BY id'), [
        { tool: 'resource:test_says_no', ok: 0, error: 'Not today.' },
        {
          tool: 'resource:test_breaks',
          ok: 0,
          error: 'Something went wrong reading this resource. Try again shortly.',
        },
        { tool: 'resource:note', ok: 0, error: 'Not found.' },
      ]);
    } finally {
      for (const r of failing) RESOURCES.splice(RESOURCES.indexOf(r), 1);
    }
  });

  it('send binary contents as a base64 blob, and refuse a read that gives neither or both', async () => {
    const k = setup();
    // Every byte value, and more than one 32 KiB piece of base64(), so the chunking is exercised.
    const bytes = Uint8Array.from({ length: 70_000 }, (_, i) => (i * 7) % 256);
    const res = (name: string, out: unknown) => ({
      name,
      uri: `kit://test/${name}`,
      title: name,
      description: 'Test.',
      mimeType: 'application/octet-stream',
      access: 'public' as const,
      read: async () => out as never,
    });
    const added = [
      res('bin', { blob: bytes }),
      res('png', { blob: new Uint8Array([137, 80, 78, 71]), mimeType: 'image/png' }),
      res('both', { text: 'x', blob: bytes }),
      res('neither', {}),
      res('array', { blob: [1, 2, 3] }),
      res('badtype', { text: 'x', mimeType: 7 }),
    ];
    RESOURCES.push(...added);
    try {
      const bin = await read(k, 'kit://test/bin');
      assert.deepEqual(Object.keys(bin.body.result.contents[0]).sort(), ['blob', 'mimeType', 'uri']);
      assert.equal(bin.body.result.contents[0].mimeType, 'application/octet-stream');
      assert.deepEqual(new Uint8Array(Buffer.from(bin.body.result.contents[0].blob, 'base64')), bytes);
      const png = await read(k, 'kit://test/png');
      assert.deepEqual(png.body.result.contents, [{ uri: 'kit://test/png', mimeType: 'image/png', blob: 'iVBORw==' }]);
      for (const bad of ['both', 'neither', 'array', 'badtype']) {
        const r = await read(k, `kit://test/${bad}`);
        assert.equal(r.body.error.code, -32603, bad);
      }
      assert.deepEqual(
        k.rows('SELECT tool, ok FROM tool_calls ORDER BY id').map((r) => r.ok),
        [1, 1, 0, 0, 0, 0],
      );
    } finally {
      for (const r of added) RESOURCES.splice(RESOURCES.indexOf(r), 1);
    }
  });
});

describe('resource annotations', () => {
  it('accept valid hints and sizes, and refuse malformed ones', () => {
    assert.equal(annotationsProblem(undefined), null);
    assert.equal(
      annotationsProblem({ audience: ['user', 'assistant'], priority: 0.5, lastModified: '2026-12-20T09:30:00Z' }, 0),
      null,
    );
    assert.equal(annotationsProblem({ priority: 1, lastModified: '2026-12-20T09:30:00.123+11:00' }, 1024), null);
    assert.equal(annotationsProblem({ lastModified: '2024-02-29T23:59:59-05:30' }), null);
    const bad: [unknown, unknown?][] = [
      [null],
      [[]],
      [{ audience: [] }],
      [{ audience: ['user', 'user'] }],
      [{ audience: ['system'] }],
      [{ audience: 'user' }],
      [{ priority: 2 }],
      [{ priority: -0.1 }],
      [{ priority: Number.NaN }],
      [{ priority: '1' }],
      [{ lastModified: '2026-12-20' }],
      [{ lastModified: '2026-12-20T09:30:00' }],
      [{ lastModified: '2026-13-45T09:30:00Z' }],
      // Dates Date.parse rolls over but clients refuse.
      [{ lastModified: '2026-02-30T00:00:00Z' }],
      [{ lastModified: '2026-04-31T00:00:00Z' }],
      [{ lastModified: '2025-02-29T00:00:00Z' }],
      [{ lastModified: '2026-01-01T24:00:00Z' }],
      [{ lastModified: '2026-01-01T10:00:00+24:00' }],
      [{ tags: ['x'] }],
      [undefined, -1],
      [undefined, 1.5],
      [undefined, '10'],
    ];
    for (const [a, size] of bad) assert.ok(annotationsProblem(a, size), JSON.stringify([a, size]));
  });

  it("are listed with the resource or template that has them, with a fixed resource's size", async () => {
    const annotations = { audience: ['user' as const], priority: 0.8, lastModified: '2026-12-20T09:30:00Z' };
    const common = {
      title: 'Hinted',
      description: 'Has hints.',
      mimeType: 'text/plain',
      access: 'public' as const,
      annotations,
    };
    const resource = {
      ...common,
      name: 'test_hinted',
      uri: 'kit://test/hinted',
      size: 42,
      read: async () => ({ text: '' }),
    };
    const template = { ...common, name: 'test_hinted_tpl', uriTemplate: 'hinted://{id}', read: async () => null };
    RESOURCES.push(resource);
    RESOURCE_TEMPLATES.push(template);
    try {
      const k = setup();
      const listed = (await mcp(k, '/public', 'resources/list')).body.result.resources;
      assert.deepEqual(
        listed.find((r: { name: string }) => r.name === 'test_hinted'),
        {
          uri: 'kit://test/hinted',
          name: 'test_hinted',
          title: 'Hinted',
          description: 'Has hints.',
          mimeType: 'text/plain',
          size: 42,
          annotations,
        },
      );
      const templates = (await mcp(k, '/public', 'resources/templates/list')).body.result.resourceTemplates;
      assert.deepEqual(templates.find((t: { name: string }) => t.name === 'test_hinted_tpl').annotations, annotations);
    } finally {
      RESOURCES.splice(RESOURCES.indexOf(resource), 1);
      RESOURCE_TEMPLATES.splice(RESOURCE_TEMPLATES.indexOf(template), 1);
    }
  });
});

describe('base64', () => {
  it('matches Buffer for views, empty input and large input, with and without the native encoder', () => {
    const big = Uint8Array.from({ length: 200_000 }, (_, i) => (i * 31) % 256);
    const inputs = [new Uint8Array(0), big, big.subarray(3, 70_003), Buffer.from(big.subarray(10, 1_000))];
    for (const bytes of inputs) {
      const expected = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
      assert.equal(base64(bytes), expected);
      // An own toBase64 of undefined hides the runtime's, so the fallback path runs.
      Object.defineProperty(bytes, 'toBase64', { value: undefined });
      assert.equal(base64(bytes), expected);
    }
  });
});

describe('matchTemplate', () => {
  it('matches level-1 variables, one path segment each, percent-decoded', () => {
    assert.deepEqual({ ...matchTemplate('note://{id}', 'note://abc') }, { id: 'abc' });
    assert.deepEqual(
      { ...matchTemplate('docs://{team}/{doc}.md', 'docs://ops/run%20book.md') },
      {
        team: 'ops',
        doc: 'run book',
      },
    );
    assert.equal(matchTemplate('note://{id}', 'note://a/b'), null);
    assert.equal(matchTemplate('note://{id}', 'note://'), null);
    assert.equal(matchTemplate('note://{id}', 'note://%E0%A4%A'), null);
    assert.equal(matchTemplate('a.b://{x}', 'aXb://y'), null, 'literal parts are not regular expressions');
    assert.equal(matchTemplate('note://{id}', 'note://a%2Fb'), null, 'an encoded slash is still a slash');
    assert.equal(
      matchTemplate('n://{__proto__}', 'n://x')?.['__proto__'],
      'x',
      'a variable called __proto__ keeps its value',
    );
  });

  it('refuses templates that could backtrack for seconds, or are malformed', () => {
    assert.equal(templateProblem('note://{id}'), null);
    assert.equal(templateProblem('docs://{team}/{doc}.md'), null);
    assert.match(templateProblem('report://{year}-{month}')!, /need a \/ between/);
    assert.match(templateProblem('x://{a}{b}')!, /need a \/ between/);
    assert.match(templateProblem('n://{id}/{id}')!, /repeated/);
    assert.match(templateProblem('n://{+path}')!, /simple/);
    assert.match(templateProblem('n://fixed')!, /no variables/);
  });

  it('match a long URI that does not fit quickly', () => {
    const started = Date.now();
    assert.equal(matchTemplate('docs://{team}/{doc}.md', `docs://${'-'.repeat(2000)}/x`), null);
    // Milliseconds here; a template that backtracks takes seconds on far shorter input (about 10 s at 400 characters
    // for {a}-{b}-{c}). A one-second limit catches that without failing on a slow or loaded machine.
    assert.ok(Date.now() - started < 1000);
  });
});

describe('instructions', () => {
  it("don't point to the about resource when it's gone", async () => {
    const saved = RESOURCES.splice(0, RESOURCES.length);
    try {
      const r = await mcp(setup(), '/public', 'initialize', { protocolVersion: '2025-11-25' });
      assert.doesNotMatch(r.body.result.instructions, /kit:\/\/server\/about/);
    } finally {
      RESOURCES.push(...saved);
    }
  });
});
