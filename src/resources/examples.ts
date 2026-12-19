/**
 * @file Example resources. Replace them with your own, or leave both lists empty: the server then doesn't offer
 * resources at all.
 *
 * - `kit://server/about` (public): a short description of the server, built from the tools, prompts and resources
 *   this caller may use (`toolsFor`, `promptsFor`, `resourcesFor`), so an assistant can read what the server is for. It
 *   never names anything the caller can't see.
 * - `note://{id}` (public): one note in full, by the id `search_notes` returns. Like `search_notes`, anyone can read a
 *   public note and a signed-in person can also read their own. Someone else's private note is "not found".
 */
import { SERVER } from '../config.ts';
import { all, one } from '../util.ts';
import type { Resource, ResourceTemplate } from './types.ts';

export const EXAMPLE_RESOURCES: Resource[] = [
  {
    name: 'about',
    uri: 'kit://server/about',
    title: `About ${SERVER.title}`,
    description: 'What this server is for and how assistants should use it.',
    mimeType: 'text/markdown',
    access: 'public',
    async read(c) {
      // Imported when read, not at startup: mcp.ts imports this file, so a static import would be a cycle.
      const { promptsFor, resourcesFor, toolsFor } = await import('../mcp.ts');
      const list = (items: { name: string; description: string }[]) =>
        items.map((i) => `- \`${i.name}\`: ${i.description}`).join('\n');
      const { resources, templates } = resourcesFor(c.user);
      const readable = [
        ...resources.map((r) => ({ name: r.uri, description: r.description })),
        ...templates.map((t) => ({ name: t.uriTemplate, description: t.description })),
      ];
      return {
        text: `# ${SERVER.title}\n\nA Model Context Protocol server (version ${SERVER.version}).\n\n## Tools\n\n${list(toolsFor(c.user, c.scopes))}\n\n## Prompts\n\n${list(promptsFor(c.user)) || 'None.'}\n\n## Resources\n\n${list(readable) || 'None.'}\n\nTools, prompts and resources you can't use aren't offered to you. Every tool call is recorded, never its contents.\n`,
      };
    },
  },
];

export const EXAMPLE_TEMPLATES: ResourceTemplate[] = [
  {
    name: 'note',
    uriTemplate: 'note://{id}',
    title: 'Note',
    description: 'One note in full, by the id search_notes gives. Public notes, and your own when signed in.',
    mimeType: 'text/markdown',
    access: 'public',
    async read(c, { id }) {
      // owner_id = '' never matches a real owner, so an anonymous caller reads public notes only.
      const n = await one<{ title: string; body: string; created_at: string }>(
        c.env,
        'SELECT title, body, created_at FROM notes WHERE id = ? AND (owner_id IS NULL OR owner_id = ?)',
        id,
        c.user?.id ?? '',
      );
      return n ? { text: `# ${n.title}\n\n${n.body}\n\n_Saved ${n.created_at} UTC._\n` } : null;
    },
    complete: {
      // Ids of notes this caller can read, newest first, that start with what was typed. % _ and \ are literal. This
      // scans the notes a caller can read, which is fine for an example; on a large table, add an index that fits.
      async id(c, value) {
        const rows = await all<{ id: string }>(
          c.env,
          `SELECT id FROM notes WHERE (owner_id IS NULL OR owner_id = ?) AND id LIKE ? ESCAPE '\\'
           ORDER BY created_at DESC, id LIMIT 101`,
          c.user?.id ?? '',
          `${value.replace(/[\\%_]/g, '\\$&')}%`,
        );
        return rows.map((r) => r.id);
      },
    },
  },
];
