/**
 * @file The official MCP TypeScript SDK client against this server, in-process: every `npm test` checks that a real
 * client can list and call tools (validating `structuredContent` against each `outputSchema`, as the SDK does), read
 * resources and get prompts, on `/public` and signed in. `npm run test:workerd` checks the same over HTTP in
 * Cloudflare's runtime, with the OAuth sign-in; this one needs neither.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ORIGIN, connect, setup } from './helpers.ts';

type Kit = ReturnType<typeof setup>;

/** An SDK client whose requests go straight to the Worker's fetch handler. */
async function sdkClient(k: Kit, path: string, token?: string) {
  const transport = new StreamableHTTPClientTransport(new URL(path, ORIGIN), {
    fetch: async (url, init) => {
      const u = new URL(url);
      return k.call(u.pathname + u.search, init);
    },
    ...(token ? { requestInit: { headers: { Authorization: `Bearer ${token}` } } } : {}),
  });
  const client = new Client({ name: 'mcp-worker-kit-sdk-test', version: '1.0.0' });
  await client.connect(transport);
  return client;
}

describe('the official MCP SDK client', () => {
  it('on /public: lists and calls tools, with structured results that fit their outputSchema', async () => {
    const k = setup();
    const client = await sdkClient(k, '/public');
    try {
      const tools = (await client.listTools()).tools;
      assert.ok(tools.some((t) => t.name === 'server_time' && t.outputSchema));
      // The SDK checks structuredContent against the listed outputSchema and throws if it doesn't fit.
      const time = await client.callTool({ name: 'server_time', arguments: {} });
      assert.equal(time.isError, undefined);
      assert.equal(typeof (time.structuredContent as { now: unknown }).now, 'string');
      const search = await client.callTool({ name: 'search_notes', arguments: { query: '' } });
      assert.ok(Array.isArray((search.structuredContent as { notes: unknown }).notes));
      const about = await client.readResource({ uri: 'kit://server/about' });
      assert.match(String((about.contents[0] as { text?: string }).text), /server_time/);
    } finally {
      await client.close();
    }
  });

  it('signed in: creates a note and finds it, both results validated against their outputSchema', async () => {
    const k = setup();
    const t = await connect(k, { write: true });
    const client = await sdkClient(k, '/mcp', t.access_token);
    try {
      // The SDK checks results only against output schemas it has seen in tools/list.
      const listed = (await client.listTools()).tools;
      assert.ok(listed.find((x) => x.name === 'create_note')?.outputSchema);
      const created = await client.callTool({ name: 'create_note', arguments: { title: 'SDK note', body: 'hello' } });
      assert.equal(created.isError, undefined, JSON.stringify(created.content));
      const { id } = created.structuredContent as { id: string };
      const found = await client.callTool({ name: 'search_notes', arguments: { query: 'SDK' } });
      const notes = (found.structuredContent as { notes: { id: string; private: boolean }[] }).notes;
      assert.deepEqual(
        notes.map((n) => [n.id, n.private]),
        [[id, true]],
      );
      // Each note found comes with a resource_link, and the client can open it.
      const blocks = found.content as { type: string; uri?: string; title?: string; mimeType?: string }[];
      const link = blocks.find((b) => b.type === 'resource_link');
      assert.deepEqual(link && [link.uri, link.title, link.mimeType], [`note://${id}`, 'SDK note', 'text/markdown']);
      const note = await client.readResource({ uri: `note://${id}` });
      assert.match(String((note.contents[0] as { text?: string }).text), /hello/);
      const prompt = await client.getPrompt({ name: 'review_my_notes', arguments: {} });
      assert.ok(prompt.messages.length > 0);
    } finally {
      await client.close();
    }
  });
});
