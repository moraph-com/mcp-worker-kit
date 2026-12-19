/**
 * @file Connects the official MCP TypeScript SDK client (`@modelcontextprotocol/sdk`) to a running server's `/public`
 * endpoint and uses every feature the kit offers there: tools, prompts, resources, templates and completions. Run by
 * `npm run test:workerd` after the smoke check, so a change that a real MCP client can't work with fails before a release.
 *
 * It reads only, like the smoke check, apart from the audit rows the calls themselves record.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Check } from './smoke.ts';

/** An error's message, or its name and cause when the message is empty (some SDK errors have none). */
const describe = (e: unknown): string => {
  if (!(e instanceof Error)) return String(e);
  const cause = e.cause instanceof Error ? e.cause.message : typeof e.cause === 'string' ? e.cause : '';
  return e.message || [e.name, cause].filter(Boolean).join(': ') || 'failed with no message';
};

export async function sdkCheck(base: string): Promise<Check[]> {
  const client = new Client({ name: 'mcp-worker-kit-sdk-check', version: '1.0.0' });
  const checks: Check[] = [];
  const check = async (name: string, run: () => Promise<string>) => {
    try {
      checks.push({ name: `SDK: ${name}`, ok: true, detail: await run() });
    } catch (e) {
      checks.push({ name: `SDK: ${name}`, ok: false, detail: describe(e) });
    }
  };
  const need = (cond: unknown, what: string) => {
    if (!cond) throw new Error(what);
  };
  await check('connect', async () => {
    await client.connect(new StreamableHTTPClientTransport(new URL('/public', base)));
    const caps = Object.keys(client.getServerCapabilities() ?? {});
    for (const c of ['tools', 'prompts', 'resources', 'completions']) need(caps.includes(c), `no ${c} capability`);
    return `${client.getServerVersion()?.name} ${client.getServerVersion()?.version}, offers ${caps.join(', ')}`;
  });
  if (!checks[0].ok) return checks;
  try {
    await check('tools', async () => {
      const tools = (await client.listTools()).tools.map((t) => t.name);
      need(tools.includes('server_time'), 'server_time is not listed');
      const r = await client.callTool({ name: 'server_time', arguments: {} });
      need(!r.isError && r.structuredContent, 'server_time returned no structured result');
      return `${tools.length} listed, server_time answered`;
    });
    await check('links', async () => {
      // A tool result links to resources (MCP 2025-06-18+): each note search_notes finds comes back as a resource_link
      // the client can open.
      const r = await client.callTool({ name: 'search_notes', arguments: { query: '' } });
      const links = (r.content as { type: string; uri?: string }[]).filter((c) => c.type === 'resource_link');
      need(links.length > 0, 'search_notes returned no resource links');
      const note = await client.readResource({ uri: links[0].uri! });
      need(note.contents.length > 0, 'the linked note could not be read');
      return `${links.length} notes linked, the first read`;
    });
    await check('prompts', async () => {
      const r = await client.getPrompt({ name: 'find_notes', arguments: { topic: 'budgets' } });
      const first = r.messages[0]?.content;
      need(first?.type === 'text' && first.text.includes('budgets'), 'find_notes built no message about the topic');
      return `${(await client.listPrompts()).prompts.length} listed, find_notes built its message`;
    });
    await check('resources and completions', async () => {
      need((await client.listResourceTemplates()).resourceTemplates.length, 'no templates listed');
      const about = await client.readResource({ uri: 'kit://server/about' });
      need(about.contents[0]?.mimeType === 'text/markdown', 'kit://server/about is not markdown');
      const ids = (
        await client.complete({
          ref: { type: 'ref/resource', uri: 'note://{id}' },
          argument: { name: 'id', value: '' },
        })
      ).completion.values;
      need(ids.length, 'no note ids suggested');
      const note = await client.readResource({ uri: `note://${ids[0]}` });
      need(note.contents[0] && 'text' in note.contents[0], 'the suggested note could not be read');
      return `about read, ${ids.length} note ids suggested, the first read`;
    });
    await check('missing resource', async () => {
      try {
        await client.readResource({ uri: 'note://no-such-note' });
      } catch (e) {
        need((e as { code?: number }).code === -32002, `wrong error: ${(e as Error).message}`);
        return 'refused with -32002';
      }
      throw new Error('a missing note was answered, not refused');
    });
  } finally {
    await client.close().catch(() => {});
  }
  return checks;
}
