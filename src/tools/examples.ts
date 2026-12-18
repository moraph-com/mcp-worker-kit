/**
 * @file Example tools over the demo `notes` table. Replace them with your own, and keep the pattern:
 *
 * - **Read tools** (`readOnlyHint: true`) can be rich. That's where assistants are most useful.
 * - **Write tools** (`write: true`) cover everyday actions only, and their descriptions tell the assistant to confirm
 *   with the person first.
 * - **Every query is scoped to `c.user`.** The tool acts as the person, so it sees what they see and nothing more.
 *
 * The two connection tools let anyone review and end their own connections, even over a read-only connection:
 * ending a connection is the safe direction, so it never needs the write scope.
 */
import { SERVER } from '../config.ts';
import { liveConnections, revokeGrant } from '../oauth.ts';
import { all, one, q, randomId } from '../util.ts';
import { fail, lim, str, type Tool } from './types.ts';

/** Demo tools over the `notes` table, plus an admin-only view of the audit trail. */
export const EXAMPLE_TOOLS: Tool[] = [
  {
    name: 'server_time',
    title: 'Server time',
    description: 'The current time on the server (UTC) and the server version. Useful to check the connection works.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    // An output schema tells clients what the result holds; the server checks every result against it.
    outputSchema: {
      type: 'object',
      properties: {
        now: { type: 'string', format: 'date-time' },
        server: { type: 'string' },
        version: { type: 'string' },
      },
      required: ['now', 'server', 'version'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    access: 'public',
    run: async () => ({ now: new Date().toISOString(), server: SERVER.name, version: SERVER.version }),
  },
  {
    name: 'search_notes',
    title: 'Search notes',
    description:
      'Search notes by words in the title or body. Everyone sees public notes; signed in, you also see your own.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', maxLength: 200, description: 'Words to look for; empty lists the newest notes.' },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
      },
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: {
        notes: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              id: { type: 'string' },
              title: { type: 'string' },
              body: { type: 'string' },
              created_at: { type: 'string' },
              private: { type: 'boolean', description: "True for the caller's own notes; false for public ones." },
            },
            required: ['id', 'title', 'body', 'created_at', 'private'],
            additionalProperties: false,
          },
        },
      },
      required: ['notes'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    access: 'public',
    // Each note found links to its note://{id} resource. The search only returns notes the caller can read.
    links: (data) =>
      (data as { notes: { id: string; title: string }[] }).notes.map((n) => ({
        uri: `note://${n.id}`,
        name: n.id,
        title: n.title,
        mimeType: 'text/markdown',
      })),
    async run(c, args) {
      // At most eight words, so a query can't be turned into an arbitrarily long chain of LIKE clauses.
      const words = str(args.query, 200).split(/\s+/).filter(Boolean).slice(0, 8);
      // SQLite (and so D1, which has no ICU) ignores case in LIKE for ASCII letters only: "É" never matches "é".
      // So each word is tried twice, folded to lower case and to upper case in JavaScript. "émile" and "Émile" then
      // both find "Émile Zola" (as ÉMILE), and "ÉCOLE" finds "école" (as école).
      // % and _ in what the person typed are literal characters, not wildcards: escape them, and say which escape
      // character is in use.
      const one = "(title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')";
      const like = words.map(() => `(${one} OR ${one})`).join(' AND ');
      const pattern = (w: string) => `%${w.replace(/[\\%_]/g, '\\$&')}%`;
      const binds = words.flatMap((w) => {
        const [lo, up] = [pattern(w.toLowerCase()), pattern(w.toUpperCase())];
        return [lo, lo, up, up];
      });
      // owner_id = '' never matches a real owner, so an anonymous caller sees public notes only.
      const notes = await all<{ id: string; title: string; body: string; created_at: string; private: number }>(
        c.env,
        `SELECT id, title, body, created_at, owner_id IS NOT NULL AS private FROM notes
        WHERE (owner_id IS NULL OR owner_id = ?)${like ? ` AND ${like}` : ''} ORDER BY created_at DESC, id LIMIT ?`,
        c.user?.id ?? '',
        ...binds,
        lim(args.limit),
      );
      return { notes: notes.map((n) => ({ ...n, private: !!n.private })) };
    },
  },
  {
    name: 'create_note',
    title: 'Create a note',
    description: 'Save a private note for the signed-in person. Confirm the text with them first.',
    inputSchema: {
      type: 'object',
      properties: { title: { type: 'string', maxLength: 120 }, body: { type: 'string', maxLength: 4000 } },
      required: ['title', 'body'],
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: { id: { type: 'string' }, title: { type: 'string' }, saved: { type: 'boolean', enum: [true] } },
      required: ['id', 'title', 'saved'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
    access: 'signed_in',
    write: true,
    async run(c, args) {
      const title = str(args.title, 120) || fail('A note needs a title.');
      const body = str(args.body, 4000) || fail('A note needs some text.');
      const id = `note_${randomId(8)}`;
      await q(
        c.env,
        'INSERT INTO notes (id, owner_id, title, body) VALUES (?, ?, ?, ?)',
        id,
        c.user!.id,
        title,
        body,
      ).run();
      return { id, title, saved: true };
    },
  },
  {
    name: 'audit_log',
    title: 'Audit log',
    description:
      'Recent tool calls, prompt requests (prompt:<name>) and resource reads (resource:<name>) on this server: who, which one, outcome and time taken (never arguments, addresses or results). Admins only.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 50 },
        kind: {
          type: 'string',
          enum: ['tool', 'prompt', 'resource'],
          description: 'Only tool calls, only prompt requests, or only resource reads.',
        },
        failed_only: { type: 'boolean', description: 'Only refusals and failures, the rows a reviewer usually wants.' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
    access: (u) => u.roles.includes('admin'),
    async run(c, args) {
      // Prompt and resource rows are named prompt:<name> and resource:<name>; tool names never contain a colon.
      const kind = args.kind as 'tool' | 'prompt' | 'resource' | undefined;
      const where: string[] = [];
      const binds: unknown[] = [];
      if (kind === 'tool') where.push("tool NOT LIKE '%:%'");
      else if (kind) {
        where.push('tool LIKE ?');
        binds.push(`${kind}:%`);
      }
      if (args.failed_only) where.push('ok = 0');
      return {
        calls: await all(
          c.env,
          `SELECT tool, user_id, ok, error, ms, created_at FROM tool_calls${where.length ? ` WHERE ${where.join(' AND ')}` : ''}
           ORDER BY id DESC LIMIT ?`,
          ...binds,
          lim(args.limit),
        ),
      };
    },
  },
];

/** Every person can see and end their own connections, even on a read-only connection. */
export const CONNECTION_TOOLS: Tool[] = [
  {
    name: 'my_connections',
    title: 'My connections',
    description: 'The assistants connected to your account: name, what they may do, when connected and last used.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
    access: 'signed_in',
    run: async (c) => ({
      connections: (await liveConnections(c.env, c.user!.id)).map((g) => ({
        ...g,
        scopes: g.scopes.split(' '),
        this_connection: g.id === c.grant?.id,
      })),
    }),
  },
  {
    name: 'revoke_connection',
    title: 'Revoke a connection',
    description:
      'End one of your connections (from my_connections). Ending this_connection disconnects this assistant now.',
    inputSchema: {
      type: 'object',
      properties: { connection_id: { type: 'string', maxLength: 64 } },
      required: ['connection_id'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    access: 'signed_in',
    async run(c, args) {
      const id = str(args.connection_id, 64);
      // `AND user_id = ?` is the authorization check: someone else's connection id simply isn't found.
      const g = await one(
        c.env,
        'SELECT id FROM oauth_grants WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
        id,
        c.user!.id,
      );
      if (!g) fail('No active connection of yours has that id. Use my_connections to list them.');
      await revokeGrant(c.env, id, `user:${c.user!.id}`);
      return { revoked: id };
    },
  },
];
