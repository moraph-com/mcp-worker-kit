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
import { LIST_PAGE_SIZE } from '../src/config.ts';
import { PROMPTS } from '../src/prompts/index.ts';
import { userAudio, userImage, userResource } from '../src/prompts/types.ts';
import { RESOURCES } from '../src/resources/index.ts';
import { TOOLS } from '../src/tools/index.ts';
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

  it('reads a binary resource and gets a prompt with an image and a binary attachment', async () => {
    const bytes = Uint8Array.from({ length: 300 }, (_, n) => n % 256);
    const resource = {
      name: 'test_bytes',
      uri: 'kit://test/bytes',
      title: 'Bytes',
      description: 'Binary.',
      mimeType: 'application/octet-stream',
      access: 'public' as const,
      size: bytes.length,
      icons: [
        { src: 'https://example.com/bytes.png', mimeType: 'image/png', sizes: ['48x48'], theme: 'dark' as const },
      ],
      annotations: { audience: ['assistant' as const], priority: 0.2, lastModified: '2026-12-20T09:30:00Z' },
      read: async () => ({ blob: bytes }),
    };
    const prompt = {
      name: 'test_pictures',
      title: 'Pictures',
      description: 'An image and a PDF.',
      icons: [{ src: 'data:image/svg+xml;base64,PHN2Zy8+', mimeType: 'image/svg+xml', sizes: ['any'] }],
      access: 'public' as const,
      get: async () => [
        userImage(bytes, 'image/png'),
        userResource('kit://test/doc', 'application/pdf', bytes),
        userAudio(bytes, 'audio/wav'),
      ],
    };
    RESOURCES.push(resource);
    PROMPTS.push(prompt);
    const client = await sdkClient(setup(), '/public');
    try {
      // The SDK checks each result against the MCP schema and throws if it doesn't fit.
      const listed = (await client.listResources()).resources.find((r) => r.name === 'test_bytes');
      assert.deepEqual([listed?.size, listed?.annotations?.priority], [300, 0.2]);
      assert.equal(listed?.icons?.[0]?.theme, 'dark');
      const prompts = (await client.listPrompts()).prompts;
      assert.equal(prompts.find((p) => p.name === 'test_pictures')?.icons?.[0]?.sizes?.[0], 'any');
      const read = await client.readResource({ uri: 'kit://test/bytes' });
      const blob = (read.contents[0] as { blob?: string }).blob ?? '';
      assert.deepEqual(new Uint8Array(Buffer.from(blob, 'base64')), bytes);
      const got = await client.getPrompt({ name: 'test_pictures' });
      assert.deepEqual(
        got.messages.map((m) => m.content.type),
        ['image', 'resource', 'audio'],
      );
      const image = got.messages[0].content as { data: string };
      assert.deepEqual(new Uint8Array(Buffer.from(image.data, 'base64')), bytes);
      const pdf = got.messages[1].content as { resource: { blob: string } };
      assert.deepEqual(new Uint8Array(Buffer.from(pdf.resource.blob, 'base64')), bytes);
      const audio = got.messages[2]!.content as { data: string; mimeType: string };
      assert.deepEqual([new Uint8Array(Buffer.from(audio.data, 'base64')), audio.mimeType], [bytes, 'audio/wav']);
    } finally {
      await client.close();
      RESOURCES.splice(RESOURCES.indexOf(resource), 1);
      PROMPTS.splice(PROMPTS.indexOf(prompt), 1);
    }
  });

  it('pages through a long tool list with nextCursor', async () => {
    const extra = Array.from({ length: LIST_PAGE_SIZE + 50 }, (_, i) => ({
      name: `test_page_tool_${i}`,
      title: 'Page test',
      description: 'For paging.',
      inputSchema: { type: 'object' as const, properties: {} },
      access: 'public' as const,
      run: async () => ({}),
    }));
    TOOLS.push(...extra);
    const client = await sdkClient(setup(), '/public');
    try {
      const names: string[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        const page = await client.listTools(cursor ? { cursor } : {});
        names.push(...page.tools.map((t) => t.name));
        cursor = page.nextCursor;
        pages++;
      } while (cursor);
      assert.ok(pages >= 2);
      for (const t of extra) assert.ok(names.includes(t.name), t.name);
      assert.equal(new Set(names).size, names.length);
    } finally {
      await client.close();
      TOOLS.splice(TOOLS.indexOf(extra[0]!), extra.length);
    }
  });
});
