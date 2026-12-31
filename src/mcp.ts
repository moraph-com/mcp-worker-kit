/**
 * @file The MCP endpoint: JSON-RPC 2.0 over Streamable HTTP, stateless, answering in JSON.
 *
 * `index.ts` routes `/public` (anonymous) and `/mcp` (after `oauth.authenticate`) here. This file decides what each
 * caller may see and do, runs tools, builds prompts, reads resources, answers completions, and writes the audit trail.
 *
 * ## Transport (MCP 2025-11-25, basic/transports)
 *
 * - **POST only.** GET gets 405, because there is no server-to-client event stream. DELETE gets 405 as well, because
 *   there are no sessions to end. Both are answers the spec allows.
 * - **Answers are `application/json`**, never SSE. Notifications and client responses get `202 Accepted` with no
 *   body.
 * - **`Origin` is checked** against DNS rebinding ({@link originAllowed}). An `Origin` that isn't allowed gets 403.
 * - **`MCP-Protocol-Version`** must name a version in `PROTOCOLS`, otherwise the answer is 400. When the header is
 *   missing, 2025-03-26 is assumed, as the spec says.
 * - **Batches** (up to {@link MAX_BATCH} messages) are accepted only for versions before 2025-06-18, which removed
 *   them from the protocol.
 * - **Bodies** must be `application/json` and at most {@link MAX_BODY} bytes, and the size is counted while reading.
 *
 * ## Authorization of tools
 *
 * {@link toolsFor} is the **only** place that decides which tools a caller may use. `tools/list` shows exactly that
 * list, and `tools/call` re-checks against it, so a hidden tool can't be called by guessing its name.
 *
 * Prompts ({@link promptsFor}) and resources ({@link resourcesFor}) follow the same `access` rules. A hidden prompt,
 * resource or template gets the same answer as a missing one, in `prompts/get`, `resources/read` and
 * `completion/complete` alike. A resource URI is matched against every resource before access is checked, so a hidden
 * resource's URI is never served by another template that happens to fit it.
 *
 * When the only thing standing between a signed-in caller and a tool is the `write` scope (asked {@link toolsFor}
 * again with `write` added), `tools/call` answers HTTP 403 with a `WWW-Authenticate: Bearer error="insufficient_scope"`
 * step-up challenge (MCP 2025-11-25 authorization, "Scope Challenge Handling"), so the client can ask the person for
 * the scope instead of telling them to reconnect by hand. The tool doesn't run. Inside a batch (protocol versions
 * before 2025-06-18) one HTTP status can't answer for every message, so the refusal stays a tool error there.
 *
 * ## Audit trail
 *
 * Every `tools/call`, `prompts/get` and `resources/read` writes one `tool_calls` row: who, which tool (or
 * `prompt:<name>`, `resource:<name>`), whether it worked, how long it took, and for a failure, the message. Completions
 * arrive on every keystroke and aren't recorded. That includes refusals, because denied attempts are what a reviewer looks for. The row never
 * holds arguments, resource URIs or results, which can contain anything the person typed. That's why schema failures are recorded
 * with a fixed message instead of the validator's text, which can quote the caller's argument names.
 */
import { LIST_PAGE_SIZE, PROTOCOLS, SERVER, instructions } from './config.ts';
import type { Env } from './env.ts';
import type { User } from './identity.ts';
import { insufficientScope, type Grant } from './oauth.ts';
import { MAX_COMPLETION_INPUT, MAX_COMPLETIONS, type Completer } from './completions.ts';
import { withIcons } from './icons.ts';
import { AUDIT_LABEL_MAX } from './names.ts';
import { PROMPTS } from './prompts/index.ts';
import { MAX_PROMPT_ARGUMENT, type Prompt, type PromptMessage } from './prompts/types.ts';
import { RESOURCE_TEMPLATES, RESOURCES } from './resources/index.ts';
import { base64, matchTemplate, type Resource, type ResourceTemplate } from './resources/types.ts';
import { TOOLS } from './tools/index.ts';
import { ToolError, type ResourceLink, type Tool, type ToolContext } from './tools/types.ts';
import { check } from './tools/validate.ts';
import { CORS, isJson, json, q, readBody } from './util.ts';

/** Largest request body accepted. Tool arguments are small, and anything bigger is a mistake or an attack. */
const MAX_BODY = 64 * 1024;
/** Most messages in one batch. Each one can be a tool call, so this caps the work one request can cause. */
const MAX_BATCH = 20;
/** Assumed when `MCP-Protocol-Version` is absent (MCP 2025-11-25 transports, "Protocol Version Header"). */
const DEFAULT_PROTOCOL = '2025-03-26';
/** The first version without JSON-RPC batching (MCP 2025-06-18 changelog). */
const BATCHES_REMOVED = '2025-06-18';
/** The first MCP version with `resource_link` content in tool results. */
const LINKS_ADDED = '2025-06-18';

/** The first MCP version with audio content. */
const AUDIO_ADDED = '2025-03-26';
/** What the audit row says for a schema failure. The validator's own message can quote the caller's input. */
const AUDIT_BAD_ARGUMENTS = 'Arguments didn’t match the tool’s inputSchema.';

/** Standard JSON-RPC 2.0 error codes (JSON-RPC 2.0 §5.1). */
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const INTERNAL_ERROR = -32603;
/** MCP's code for a resource that doesn't exist (MCP 2025-11-25 server/resources, "Error Handling"). */
const RESOURCE_NOT_FOUND = -32002;
/** Longest URI `resources/read` accepts. */
const MAX_URI = 2000;

/**
 * The tools this caller may see and call.
 *
 * @param user - The signed-in person, or null on `/public`.
 * @param scopes - The connection's granted scopes. Empty on `/public`.
 * @returns Tools whose `access` rule admits the caller. On a signed-in connection without the `write` scope, write
 *   tools are left out. (A write tool with `access: 'public'` stays on `/public`, where nobody has scopes. Use that
 *   only for something like a contact form.)
 */
export function toolsFor(user: User | null, scopes: Set<string>): Tool[] {
  return TOOLS.filter((t) => {
    if (t.write && user && !scopes.has('write')) return false;
    if (t.access === 'public') return true;
    if (!user) return false;
    if (t.access === 'signed_in') return true;
    return typeof t.access === 'function' && t.access(user);
  });
}

/**
 * The prompts this caller may see and get: `access` as for tools. Prompts change nothing, so scopes don't matter.
 *
 * @param user - The signed-in person, or null on `/public`.
 */
export function promptsFor(user: User | null): Prompt[] {
  return PROMPTS.filter((p) => admits(p.access, user));
}

/** Whether an `access` rule (prompts, resources) admits this caller. */
const admits = (access: Prompt['access'], user: User | null): boolean =>
  access === 'public' || (!!user && (access === 'signed_in' || (typeof access === 'function' && access(user))));

/**
 * The resources and resource templates this caller may see and read: `access` as for prompts. Reading changes
 * nothing, so scopes don't matter.
 */
export function resourcesFor(user: User | null): { resources: Resource[]; templates: ResourceTemplate[] } {
  return {
    resources: RESOURCES.filter((r) => admits(r.access, user)),
    templates: RESOURCE_TEMPLATES.filter((r) => admits(r.access, user)),
  };
}

/**
 * Reads the resource at `uri` for this caller.
 *
 * The URI is matched against every resource, visible or not (a fixed resource first, then templates in list order),
 * and only then is `access` checked. So a URI belonging to a hidden resource is refused, never served by some other
 * template that also fits it. A hidden resource, a URI that fits nothing, and a template read that finds nothing all
 * answer "not found", so a hidden resource can't be told from a missing one. Each read and each refusal is recorded
 * under `resource:<name>`, never with its URI.
 */
async function readResource(c: ToolContext, uri: string): Promise<object> {
  const fixed = RESOURCES.find((r) => r.uri === uri);
  let found: { def: Resource | ResourceTemplate; vars: Record<string, string> | null } | null = fixed
    ? { def: fixed, vars: null }
    : null;
  for (const t of RESOURCE_TEMPLATES) {
    if (found) break;
    const vars = matchTemplate(t.uriTemplate, uri);
    if (vars) found = { def: t, vars };
  }
  if (!found) return { error: RESOURCE_NOT_FOUND };
  const started = Date.now();
  const { def, vars } = found;
  if (!admits(def.access, c.user)) {
    audit(c, `resource:${def.name}`, 'Not available to this account.', started);
    return { error: RESOURCE_NOT_FOUND };
  }
  let content: object | null;
  try {
    const out = vars ? await (def as ResourceTemplate).read(c, vars) : await (def as Resource).read(c);
    content = out && { uri, mimeType: out.mimeType ?? def.mimeType, ...body(out) };
  } catch (e) {
    const message =
      e instanceof ToolError ? e.message : 'Something went wrong reading this resource. Try again shortly.';
    if (!(e instanceof ToolError))
      console.error(
        JSON.stringify({ msg: 'resource error', resource: def.name, err: String((e as Error)?.stack || e) }),
      );
    audit(c, `resource:${def.name}`, message, started);
    return { error: e instanceof ToolError ? INVALID_PARAMS : INTERNAL_ERROR, message };
  }
  if (!content) {
    audit(c, `resource:${def.name}`, 'Not found.', started);
    return { error: RESOURCE_NOT_FOUND };
  }
  audit(c, `resource:${def.name}`, null, started);
  return { contents: [content] };
}

/**
 * One page of a list (MCP pagination): at most {@link LIST_PAGE_SIZE} items from where `cursor` says, and a
 * `nextCursor` when more remain. Cursors are opaque to clients; here one names the last item already sent (`a:<name>`).
 * A page resumes at the first item the caller can see that comes after that item in `order`, the full list in its
 * fixed order. So if what the caller may see changes between pages (a connection gains the `write` scope, a role is
 * removed), the listing carries on from the same place instead of skipping or repeating items by position. A cursor
 * naming no item in the list gets -32602, as the spec asks; a missing or null one means the first page.
 */
function paged(id: Id, key: string, items: { name: string }[], order: string[], cursor: unknown): object {
  let start = 0;
  if (cursor !== undefined && cursor !== null) {
    const at = typeof cursor === 'string' && cursor.startsWith('a:') ? order.indexOf(cursor.slice(2)) : -1;
    if (at < 0) return rpcError(id, INVALID_PARAMS, 'Invalid cursor.');
    const position = new Map(order.map((name, i) => [name, i]));
    start = items.findIndex((x) => (position.get(x.name) ?? -1) > at);
    if (start < 0) start = items.length;
  }
  const end = start + LIST_PAGE_SIZE;
  return result(id, {
    [key]: items.slice(start, end),
    ...(end < items.length ? { nextCursor: `a:${items[end - 1].name}` } : {}),
  });
}

/**
 * A prompt message as clients get it: image and audio data and embedded resource bytes go out base64-encoded. Audio
 * is refused for a client older than MCP 2025-03-26, which can't take it. A message whose
 * bytes aren't a `Uint8Array` is a bug in the prompt, so it throws and the caller gets the generic error.
 */
function wireMessage(m: PromptMessage, protocol: string): object {
  const wrong = (what: string): never => {
    throw new Error(`A prompt message is malformed: ${what}.`);
  };
  const str = (v: unknown, what: string) => (typeof v === 'string' ? v : wrong(`${what} must be a string`));
  const bytes = (b: unknown) => (b instanceof Uint8Array ? base64(b) : wrong('bytes must be a Uint8Array'));
  const { role, content } = (m ?? {}) as unknown as Partial<Record<string, unknown>>;
  if (role !== 'user' && role !== 'assistant') wrong('role must be user or assistant');
  const c = (content ?? {}) as Partial<Record<string, unknown>>;
  switch (c.type) {
    case 'text':
      return { role, content: { type: 'text', text: str(c.text, 'text') } };
    case 'audio':
      if (protocol < AUDIO_ADDED)
        throw new ToolError(`This prompt includes audio, which needs a client on MCP ${AUDIO_ADDED} or later.`);
    // falls through
    case 'image':
      return { role, content: { type: c.type, data: bytes(c.data), mimeType: str(c.mimeType, 'mimeType') } };
    case 'resource': {
      const r = (c.resource ?? {}) as Partial<Record<string, unknown>>;
      const head = { uri: str(r.uri, 'uri'), mimeType: str(r.mimeType, 'mimeType') };
      if (typeof r.text === 'string' && r.blob === undefined)
        return { role, content: { type: 'resource', resource: { ...head, text: r.text } } };
      if (r.blob !== undefined && r.text === undefined)
        return { role, content: { type: 'resource', resource: { ...head, blob: bytes(r.blob) } } };
      return wrong('an embedded resource needs either text or blob');
    }
    default:
      return wrong('unknown content type');
  }
}

/**
 * A resource's `text`, or its bytes as a base64 `blob`. A read that gives neither, or both, is a bug in the resource,
 * so it throws and the caller gets the generic error.
 */
function body(out: object): { text: string } | { blob: string } {
  const { text, blob, mimeType } = out as { text?: unknown; blob?: unknown; mimeType?: unknown };
  if (mimeType !== undefined && typeof mimeType !== 'string') throw new Error('A resource mimeType must be a string.');
  if (typeof text === 'string' && blob === undefined) return { text };
  if (blob instanceof Uint8Array && text === undefined) return { blob: base64(blob) };
  throw new Error('A resource read must give either text (a string) or blob (a Uint8Array).');
}

/**
 * Whether the request's `Origin` may use the MCP endpoints.
 *
 * MCP 2025-11-25 transports, "Security Warning": servers "MUST validate the Origin header on all incoming
 * connections to prevent DNS rebinding attacks", and must answer 403 when it is present and invalid. The rule here:
 *
 * - **No `Origin` header:** allowed. Assistants call from their own servers or from native apps, not from a web page.
 *   DNS rebinding needs a browser, and a browser always sends `Origin` on these requests.
 * - **This server's own origin:** allowed.
 * - **Anything else:** allowed only if listed in `ALLOWED_ORIGINS`, or if that setting is `*`.
 *
 * `*` is a reasonable choice for a public deployment. These endpoints use no cookies, so a page that a visitor's
 * browser happens to load can only do what any anonymous caller could already do (`/public`), or what a bearer token
 * the page already holds allows (`/mcp`).
 */
export function originAllowed(request: Request, env: Env, url: URL): boolean {
  const origin = request.headers.get('origin');
  if (origin === null || origin === url.origin) return true;
  const allowed = String(env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return allowed.includes('*') || allowed.includes(origin);
}

/** The definition `tools/list` shows for a tool. `run` and `access` stay on the server. */
const listed = (t: Tool) => ({
  name: t.name,
  title: t.title,
  ...withIcons(t.icons),
  description: t.description,
  inputSchema: t.inputSchema,
  ...(t.outputSchema ? { outputSchema: t.outputSchema } : {}),
  annotations: t.annotations,
});
const listedResource = (r: Resource) => ({
  uri: r.uri,
  name: r.name,
  title: r.title,
  ...withIcons(r.icons),
  description: r.description,
  mimeType: r.mimeType,
  ...(r.size !== undefined ? { size: r.size } : {}),
  ...(r.annotations ? { annotations: r.annotations } : {}),
});
const listedTemplate = (t: ResourceTemplate) => ({
  uriTemplate: t.uriTemplate,
  name: t.name,
  title: t.title,
  ...withIcons(t.icons),
  description: t.description,
  mimeType: t.mimeType,
  ...(t.annotations ? { annotations: t.annotations } : {}),
});
const listedPrompt = (p: Prompt) => ({
  name: p.name,
  title: p.title,
  ...withIcons(p.icons),
  description: p.description,
  arguments: (p.arguments ?? []).map(({ name, description, required }) => ({ name, description, required })),
});
type Id = string | number | null;
const rpcError = (id: Id, code: number, message: string) => ({ jsonrpc: '2.0', id, error: { code, message } });
const result = (id: Id, value: unknown) => ({ jsonrpc: '2.0', id, result: value });

/** Why a tool the caller asked for isn't theirs to use, in words the assistant can pass on. */
function refusal(c: ToolContext, t: Tool): string {
  if (!c.user) return `${t.name} needs you to sign in: connect to ${c.url.origin}/mcp instead of /public.`;
  if (t.write && !c.scopes.has('write'))
    return `${t.name} changes things, and this connection is read-only. Reconnect and allow actions to use it.`;
  return `${t.name} isn’t available to your account.`;
}

/**
 * Records one tool call in `tool_calls`, without slowing down the answer.
 *
 * The write is handed to `waitUntil`, so the response doesn't wait for D1. If the write fails, the failure is logged
 * rather than thrown: a logging failure must not change what the assistant receives.
 *
 * @param error - The message to record, or null for success. **Never pass arguments, results or text the caller
 *   chose.**
 */
function audit(c: ToolContext, tool: string, error: string | null, started: number): void {
  c.ctx.waitUntil(
    q(
      c.env,
      'INSERT INTO tool_calls (grant_id, user_id, tool, ok, error, ms) VALUES (?, ?, ?, ?, ?, ?)',
      c.grant?.id ?? null,
      c.user?.id ?? null,
      tool.slice(0, AUDIT_LABEL_MAX),
      error ? 0 : 1,
      error ? error.slice(0, 200) : null,
      Date.now() - started,
    )
      .run()
      .catch((e: unknown) => console.error(JSON.stringify({ msg: 'audit write failed', tool, err: String(e) }))),
  );
}
/** A `tools/call` refused for want of a scope: {@link rpc} turns it into the 403 step-up challenge. */
class StepUp {
  readonly id: string | number;
  readonly needed: string[];
  readonly message: string;
  constructor(id: string | number, needed: string[], message: string) {
    this.id = id;
    this.needed = needed;
    this.message = message;
  }
}

/**
 * Whether granting `write` would let this caller use `t`. Asks {@link toolsFor} again rather than repeating its rules,
 * so a write tool hidden for another reason too (a role rule, say) gets the plain refusal, not a step-up that couldn't
 * help.
 */
const needsWrite = (c: ToolContext, t: Tool): boolean =>
  !!c.user && !c.scopes.has('write') && toolsFor(c.user, new Set([...c.scopes, 'write'])).includes(t);

/** What the assistant is told when a write tool fails with anything but a {@link ToolError}. */
export const UNKNOWN_WRITE_FAILURE =
  'Something went wrong, and this change may already have been made. Check before trying again.';

const toolError = (text: string) => ({ content: [{ type: 'text', text }], isError: true });
const isPlainObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Runs a tool the caller may use, and returns the `tools/call` result. */
async function call(c: ToolContext, t: Tool, args: Record<string, unknown>) {
  const started = Date.now();
  // Bad arguments come back as a tool result with isError, not as a protocol error, so the assistant sees what to fix
  // and can try again (MCP 2025-11-25 server/tools, "Error Handling").
  const invalid = check(args, t.inputSchema);
  if (invalid) {
    audit(c, t.name, AUDIT_BAD_ARGUMENTS, started);
    return toolError(invalid);
  }
  let data: unknown;
  let links: object[];
  try {
    // What the client gets is the JSON text, so check and send exactly that: NaN and Infinity become null, toJSON()
    // runs, and undefined fields go, before the outputSchema check rather than after it. A value JSON can't hold
    // (a BigInt, a cycle) throws here and is handled as a bug in the tool.
    const json = JSON.stringify(await t.run(c, args));
    data = json === undefined ? null : (JSON.parse(json) as unknown);
    // A result that breaks the tool's own outputSchema is the tool's bug, not something the assistant can fix: it is
    // handled like any other unexpected error below, and the mismatch is logged. Clients may check structuredContent
    // against the schema and reject the whole result anyway.
    if (t.outputSchema) {
      const wrong = isPlainObject(data) ? check(data, t.outputSchema, 'result') : 'result must be an object.';
      if (wrong) throw new Error(`The result didn't match the tool's outputSchema: ${wrong}`);
    }
    links = c.protocol >= LINKS_ADDED ? resourceLinks(t.links?.(data) ?? []) : [];
  } catch (e) {
    // Only a ToolError's message reaches the assistant. Anything else could carry SQL, stack traces or internal
    // names, so the assistant gets a generic message and the details go to the Worker's logs. A write tool can fail
    // after its change was made (a D1 timeout after the INSERT committed), so "try again" could make it twice: the
    // assistant is told to check first.
    const message =
      e instanceof ToolError
        ? e.message
        : t.write
          ? UNKNOWN_WRITE_FAILURE
          : 'Something went wrong running this tool. Try again shortly.';
    if (!(e instanceof ToolError))
      console.error(JSON.stringify({ msg: 'tool error', tool: t.name, err: String((e as Error)?.stack || e) }));
    audit(c, t.name, message, started);
    return toolError(message);
  }
  audit(c, t.name, null, started);
  // structuredContent must be a JSON object (MCP 2025-06-18+). Any other value goes out as text only. The text copy is
  // kept for clients that predate structuredContent ("SHOULD also return the serialized JSON in a TextContent block").
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }, ...links],
    ...(isPlainObject(data) ? { structuredContent: data } : {}),
  };
}

/**
 * A tool's links as `resource_link` content blocks: the known fields only, so a link can't set its own `type` or add
 * anything else, and a link without a string `uri` and `name` (which clients require) is a bug in the tool.
 */
function resourceLinks(links: ResourceLink[]): object[] {
  return links.map((l) => {
    const { uri, name, title, description, mimeType } = l as unknown as Partial<Record<string, unknown>>;
    if (typeof uri !== 'string' || typeof name !== 'string') throw new Error('A link needs a string uri and name.');
    const optional = Object.entries({ title, description, mimeType }).filter(([, v]) => typeof v === 'string');
    return { type: 'resource_link', uri, name, ...Object.fromEntries(optional) };
  });
}

/**
 * Answers one JSON-RPC message.
 *
 * @param inBatch - The message arrived inside a batch, where `initialize` isn't allowed (MCP 2025-03-26 lifecycle).
 * @returns The response object, or null when nothing should be sent back: for a notification, or for a response
 *   from the client to a server request. Outside a batch, a call that only the `write` scope would allow returns a
 *   {@link StepUp} instead.
 */
async function handle(c: ToolContext, msg: unknown, inBatch: boolean): Promise<object | StepUp | null> {
  if (!isPlainObject(msg)) return rpcError(null, INVALID_REQUEST, 'Invalid Request');
  // A response from the client (to a request this server never sends): accept it and say nothing (202).
  if (msg.jsonrpc === '2.0' && msg.method === undefined && 'id' in msg && ('result' in msg || 'error' in msg))
    return null;
  // MCP narrows JSON-RPC ids: "MUST be a string or integer" and "MUST NOT be null" (MCP basic, "Requests"). An object
  // id echoed back would be malformed JSON-RPC, so it's refused with id null, as JSON-RPC 2.0 §5 says to do when the id
  // can't be read.
  const hasId = 'id' in msg;
  const idOk = typeof msg.id === 'string' || (typeof msg.id === 'number' && Number.isInteger(msg.id));
  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || (hasId && !idOk))
    return rpcError(idOk ? (msg.id as Id) : null, INVALID_REQUEST, 'Invalid Request');
  if (!hasId) return null; // a notification (initialized, cancelled, …): nothing to answer
  const id = msg.id as string | number;
  const method = msg.method;
  if (msg.params !== undefined && !isPlainObject(msg.params))
    return rpcError(id, INVALID_PARAMS, 'params must be an object.');
  const params = msg.params ?? {};

  switch (method) {
    case 'initialize': {
      if (inBatch) return rpcError(id, INVALID_REQUEST, 'initialize can’t be part of a batch.');
      const asked = params.protocolVersion;
      return result(id, {
        protocolVersion: typeof asked === 'string' && PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0],
        capabilities: {
          tools: { listChanged: false },
          ...(PROMPTS.length ? { prompts: { listChanged: false } } : {}),
          ...(PROMPTS.length || RESOURCE_TEMPLATES.length ? { completions: {} } : {}),
          ...(RESOURCES.length || RESOURCE_TEMPLATES.length
            ? { resources: { subscribe: false, listChanged: false } }
            : {}),
        },
        serverInfo: SERVER,
        instructions: instructions(
          c.user ? c.user.name : null,
          // Only the about resource's own rule is asked, so another resource's access check can't affect initialize.
          RESOURCES.some((r) => r.uri === 'kit://server/about' && admits(r.access, c.user)),
        ),
      });
    }
    case 'ping':
      return result(id, {});
    case 'tools/list':
      return paged(
        id,
        'tools',
        toolsFor(c.user, c.scopes).map(listed),
        TOOLS.map((t) => t.name),
        params.cursor,
      );
    case 'tools/call': {
      if (typeof params.name !== 'string') return rpcError(id, INVALID_PARAMS, 'name must be text.');
      const t = TOOLS.find((x) => x.name === params.name);
      if (!t) return rpcError(id, INVALID_PARAMS, `Unknown tool: ${String(params.name).slice(0, 60)}`);
      // Same list as tools/list: knowing a hidden tool's name doesn't get you anywhere.
      if (!toolsFor(c.user, c.scopes).includes(t)) {
        const why = refusal(c, t);
        audit(c, t.name, why, Date.now());
        if (!inBatch && needsWrite(c, t)) return new StepUp(id, [...c.scopes, 'write'].sort(), why);
        return result(id, toolError(why));
      }
      if (params.arguments !== undefined && !isPlainObject(params.arguments))
        return rpcError(id, INVALID_PARAMS, 'arguments must be an object.');
      return result(id, await call(c, t, params.arguments ?? {}));
    }
    case 'resources/list':
      return paged(
        id,
        'resources',
        resourcesFor(c.user).resources.map(listedResource),
        RESOURCES.map((r) => r.name),
        params.cursor,
      );
    case 'resources/templates/list':
      return paged(
        id,
        'resourceTemplates',
        resourcesFor(c.user).templates.map(listedTemplate),
        RESOURCE_TEMPLATES.map((t) => t.name),
        params.cursor,
      );
    case 'completion/complete':
      return complete(c, id, params);
    case 'resources/read': {
      const uri = params.uri;
      if (typeof uri !== 'string' || !uri || uri.length > MAX_URI)
        return rpcError(id, INVALID_PARAMS, `uri must be text of at most ${MAX_URI} characters.`);
      const out = (await readResource(c, uri)) as { error?: number; message?: string };
      if (out.error === RESOURCE_NOT_FOUND)
        return {
          jsonrpc: '2.0',
          id,
          error: { code: RESOURCE_NOT_FOUND, message: 'Resource not found', data: { uri } },
        };
      if (out.error) return rpcError(id, out.error, out.message ?? 'Error');
      return result(id, out);
    }
    case 'prompts/list':
      return paged(
        id,
        'prompts',
        promptsFor(c.user).map(listedPrompt),
        PROMPTS.map((p) => p.name),
        params.cursor,
      );
    case 'prompts/get': {
      // A hidden prompt gets the same answer as one that doesn't exist, so its name gives nothing away.
      if (typeof params.name !== 'string') return rpcError(id, INVALID_PARAMS, 'name must be text.');
      const p = promptsFor(c.user).find((x) => x.name === params.name);
      const started = Date.now();
      if (!p) {
        // A prompt that exists but is hidden from this caller is recorded as a refusal, as tools are. A name that
        // matches no prompt isn't: it would let anyone write names of their choosing into the audit trail.
        const hidden = PROMPTS.find((x) => x.name === params.name);
        if (hidden) audit(c, `prompt:${hidden.name}`, 'Not available to this account.', started);
        return rpcError(id, INVALID_PARAMS, `Unknown prompt: ${String(params.name).slice(0, 60)}`);
      }
      // Argument errors are recorded with a fixed message: the real one can name what the caller typed.
      const refuse = (message: string) => {
        audit(c, `prompt:${p.name}`, 'Arguments didn’t match the prompt.', started);
        return rpcError(id, INVALID_PARAMS, message);
      };
      const given = params.arguments ?? {};
      if (!isPlainObject(given)) return refuse('arguments must be an object.');
      const declared = p.arguments ?? [];
      // No prototype, so a declared argument called `constructor` or `toString` is missing until it's given.
      const args: Record<string, string> = Object.create(null) as Record<string, string>;
      for (const [k, v] of Object.entries(given)) {
        // Argument names are checked against the prompt's own list, so an unknown name is never echoed back.
        if (!declared.some((a) => a.name === k)) return refuse('Unknown argument.');
        if (typeof v !== 'string' || [...v].length > MAX_PROMPT_ARGUMENT)
          return refuse(`${k} must be text of at most ${MAX_PROMPT_ARGUMENT} characters.`);
        if (v.trim()) args[k] = v.trim();
      }
      const missing = declared.find((a) => a.required && !args[a.name]);
      if (missing) return refuse(`${missing.name} is required.`);
      // Recorded like a tool call, under prompt:<name> and never with its arguments: a prompt can read data.
      try {
        const messages = (await p.get(c, args)).map((m) => wireMessage(m, c.protocol));
        audit(c, `prompt:${p.name}`, null, started);
        return result(id, { description: p.description, messages });
      } catch (e) {
        const message =
          e instanceof ToolError ? e.message : 'Something went wrong building this prompt. Try again shortly.';
        if (!(e instanceof ToolError))
          console.error(JSON.stringify({ msg: 'prompt error', prompt: p.name, err: String((e as Error)?.stack || e) }));
        audit(c, `prompt:${p.name}`, message, started);
        return rpcError(id, e instanceof ToolError ? INVALID_PARAMS : INTERNAL_ERROR, message);
      }
    }
    default:
      return rpcError(id, METHOD_NOT_FOUND, `Method not found: ${method.slice(0, 60)}`);
  }
}

/**
 * `completion/complete`: suggestions for one argument of a prompt, or one variable of a resource template, that this
 * caller may see. A hidden prompt or template gets the same answer as a missing one. An argument with no completer
 * gets an empty list, as the spec allows.
 */
async function complete(c: ToolContext, id: string | number, params: Record<string, unknown>): Promise<object> {
  const ref = params.ref,
    argument = params.argument,
    context = params.context;
  if (!isPlainObject(ref) || !isPlainObject(argument) || typeof argument.name !== 'string')
    return rpcError(id, INVALID_PARAMS, 'ref and argument.name are required.');
  if (typeof argument.value !== 'string') return rpcError(id, INVALID_PARAMS, 'argument.value must be text.');
  const value = argument.value;
  if ([...value].length > MAX_COMPLETION_INPUT)
    return rpcError(id, INVALID_PARAMS, `argument.value must be at most ${MAX_COMPLETION_INPUT} characters.`);
  const given = isPlainObject(context) && isPlainObject(context.arguments) ? context.arguments : {};
  const filled = Object.create(null) as Record<string, string>;
  for (const [k, v] of Object.entries(given)) if (typeof v === 'string') filled[k] = v.slice(0, MAX_COMPLETION_INPUT);

  let completer: Completer | undefined;
  if (ref.type === 'ref/prompt') {
    const p = typeof ref.name === 'string' ? promptsFor(c.user).find((x) => x.name === ref.name) : undefined;
    if (!p) return rpcError(id, INVALID_PARAMS, 'Unknown prompt.');
    completer = p.arguments?.find((a) => a.name === argument.name)?.complete;
  } else if (ref.type === 'ref/resource') {
    const t =
      typeof ref.uri === 'string' ? resourcesFor(c.user).templates.find((x) => x.uriTemplate === ref.uri) : undefined;
    if (!t) return rpcError(id, INVALID_PARAMS, 'Unknown resource template.');
    completer = t.complete && Object.hasOwn(t.complete, argument.name) ? t.complete[argument.name] : undefined;
  } else return rpcError(id, INVALID_PARAMS, 'ref.type must be ref/prompt or ref/resource.');

  let values: string[] = [];
  if (completer) {
    try {
      values = (await completer(c, value, filled)).filter((v): v is string => typeof v === 'string');
    } catch (e) {
      console.error(JSON.stringify({ msg: 'completion error', err: String((e as Error)?.stack || e) }));
      return rpcError(id, INTERNAL_ERROR, 'Something went wrong suggesting values. Try again shortly.');
    }
  }
  return result(id, {
    completion: {
      values: values.slice(0, MAX_COMPLETIONS),
      // A completer may stop looking after one more than fits (as note ids do), so a cut-short list has no total.
      ...(values.length > MAX_COMPLETIONS ? { hasMore: true } : { total: values.length, hasMore: false }),
    },
  });
}

const accepted = () => new Response(null, { status: 202, headers: CORS });

/**
 * Handles one HTTP request to `/public` or `/mcp`, after `index.ts` has checked the `Origin` and, for `/mcp`,
 * authenticated the caller.
 *
 * @param caller - The authenticated connection, or null on `/public`.
 */
export async function rpc(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  url: URL,
  caller: { user: User; scopes: Set<string>; grant: Grant } | null,
): Promise<Response> {
  if (request.method !== 'POST')
    return new Response('This MCP endpoint answers POST requests only (no event stream).', {
      status: 405,
      headers: { allow: 'POST, OPTIONS', ...CORS },
    });
  const version = request.headers.get('mcp-protocol-version');
  if (version !== null && !PROTOCOLS.includes(version)) {
    return json(
      rpcError(
        null,
        INVALID_REQUEST,
        `Unsupported MCP-Protocol-Version ${version.slice(0, 40)}; this server supports ${PROTOCOLS.join(', ')}.`,
      ),
      400,
    );
  }
  if (!isJson(request))
    return json(rpcError(null, INVALID_REQUEST, 'Send JSON-RPC as Content-Type: application/json.'), 415);
  const text = await readBody(request, MAX_BODY);
  if (text === null) return json(rpcError(null, INVALID_REQUEST, 'Request too large'), 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return json(rpcError(null, PARSE_ERROR, 'Parse error'), 400);
  }
  const c: ToolContext = {
    env,
    ctx,
    request,
    url,
    user: caller?.user ?? null,
    scopes: caller?.scopes ?? new Set(),
    grant: caller?.grant ?? null,
    protocol: version ?? DEFAULT_PROTOCOL,
  };
  if (Array.isArray(body)) {
    if ((version ?? DEFAULT_PROTOCOL) >= BATCHES_REMOVED)
      return json(
        rpcError(
          null,
          INVALID_REQUEST,
          `JSON-RPC batches aren't part of MCP ${version}. Send one message per request.`,
        ),
        400,
      );
    if (!body.length || body.length > MAX_BATCH) return json(rpcError(null, INVALID_REQUEST, 'Invalid Request'), 400);
    const out = [];
    // One at a time, in order: a batch is a convenience, not a way to run 20 tools in parallel against D1.
    for (const m of body) {
      const r = await handle(c, m, true);
      if (r && !(r instanceof StepUp)) out.push(r); // handle() never steps up inside a batch
    }
    return out.length ? json(out) : accepted();
  }
  const out = await handle(c, body, false);
  if (out instanceof StepUp) return insufficientScope(url, out.id, out.needed, out.message);
  return out ? json(out) : accepted();
}
