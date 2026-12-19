/**
 * @file Icons (`src/icons.ts`): which icons are accepted at startup, and that tools, prompts, resources and templates
 * list theirs (and only theirs) in `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list`.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { iconProblem, type Icon } from '../src/icons.ts';
import { SERVER } from '../src/config.ts';
import { PROMPTS } from '../src/prompts/index.ts';
import { RESOURCE_TEMPLATES, RESOURCES } from '../src/resources/index.ts';
import { TOOLS } from '../src/tools/index.ts';
import { mcp, setup } from './helpers.ts';

describe('iconProblem', () => {
  it('accepts https and inline image icons with valid details, and no icons at all', () => {
    assert.equal(iconProblem(undefined), null);
    assert.equal(
      iconProblem([
        { src: 'https://example.com/icon.png', mimeType: 'image/png', sizes: ['48x48', '96x96'], theme: 'light' },
        { src: 'data:image/svg+xml;base64,PHN2Zy8+', mimeType: 'image/svg+xml', sizes: ['any'], theme: 'dark' },
        { src: 'data:image/png,abc' },
        { src: 'https://example.com/i.svg', mimeType: 'image/svg+xml; charset=utf-8' },
      ]),
      null,
    );
  });

  it('refuses unsafe sources and malformed details', () => {
    const bad: unknown[] = [
      [],
      'https://example.com/icon.png',
      [null],
      [{ src: 'http://example.com/icon.png' }],
      [{ src: 'javascript:alert(1)' }],
      [{ src: 'data:text/html,<script>' }],
      [{ src: 'file:///etc/passwd' }],
      [{ src: 'https://example.com/a b.png' }],
      [{ src: 'https://example.com/a\u0000.png' }],
      [{ src: 'https://' }],
      [{ src: 'https://example.com/i.png', mimeType: 'text/html' }],
      [{ src: 'https://example.com/i.png', sizes: ['48'] }],
      [{ src: 'https://example.com/i.png', sizes: [] }],
      [{ src: 'https://example.com/i.png', theme: 'blue' }],
      [{ src: 'https://example.com/i.png', size: '48x48' }],
    ];
    for (const icons of bad) assert.ok(iconProblem(icons), JSON.stringify(icons));
  });
});

describe('icons in listings', () => {
  it('are listed for the items that have them, and left out for the rest', async () => {
    const icons: Icon[] = [{ src: 'https://example.com/i.png', mimeType: 'image/png', sizes: ['48x48'] }];
    const common = { title: 'With icon', description: 'Has an icon.', access: 'public' as const, icons };
    const tool = {
      ...common,
      name: 'test_icon_tool',
      inputSchema: { type: 'object' as const, properties: {} },
      run: async () => ({}),
    };
    const prompt = { ...common, name: 'test_icon_prompt', get: async () => [] };
    const resource = {
      ...common,
      name: 'test_icon_res',
      uri: 'kit://test/icon',
      mimeType: 'text/plain',
      read: async () => ({ text: '' }),
    };
    const template = {
      ...common,
      name: 'test_icon_tpl',
      uriTemplate: 'icon://{id}',
      mimeType: 'text/plain',
      read: async () => null,
    };
    TOOLS.push(tool);
    PROMPTS.push(prompt);
    RESOURCES.push(resource);
    RESOURCE_TEMPLATES.push(template);
    try {
      const k = setup();
      const list = async (method: string, key: string) =>
        (await mcp(k, '/public', method)).body.result[key] as { name: string; icons?: Icon[] }[];
      for (const [method, key, name] of [
        ['tools/list', 'tools', 'test_icon_tool'],
        ['prompts/list', 'prompts', 'test_icon_prompt'],
        ['resources/list', 'resources', 'test_icon_res'],
        ['resources/templates/list', 'resourceTemplates', 'test_icon_tpl'],
      ]) {
        const items = await list(method, key);
        assert.deepEqual(items.find((x) => x.name === name)?.icons, icons, method);
        assert.ok(
          items.filter((x) => x.name !== name).every((x) => !('icons' in x)),
          method,
        );
      }
    } finally {
      TOOLS.splice(TOOLS.indexOf(tool), 1);
      PROMPTS.splice(PROMPTS.indexOf(prompt), 1);
      RESOURCES.splice(RESOURCES.indexOf(resource), 1);
      RESOURCE_TEMPLATES.splice(RESOURCE_TEMPLATES.indexOf(template), 1);
    }
  });

  it("include the server's own icons in initialize when it has them", async () => {
    const icons: Icon[] = [{ src: 'https://example.com/server.png', mimeType: 'image/png' }];
    const before = await mcp(setup(), '/public', 'initialize', { protocolVersion: '2025-11-25' });
    assert.ok(!('icons' in before.body.result.serverInfo));
    SERVER.icons = icons;
    try {
      const r = await mcp(setup(), '/public', 'initialize', { protocolVersion: '2025-11-25' });
      assert.deepEqual(r.body.result.serverInfo.icons, icons);
    } finally {
      delete SERVER.icons;
    }
  });
});
