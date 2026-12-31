/**
 * @file What a resource is (MCP 2025-11-25 server/resources).
 *
 * A resource is data the assistant (or the person, through their assistant's picker) can read by URI, such as a
 * document or a record. Two kinds:
 *
 * - **A resource** has one fixed URI (`kit://server/about`) and is listed by `resources/list`.
 * - **A resource template** has a URI template with variables (`note://{id}`), listed by `resources/templates/list`.
 *   Any URI that fits it is read through it. Only simple `{name}` variables are supported (RFC 6570 level 1), each
 *   one matches a single path segment (never a `/`), and two variables must have a `/` between them
 *   ({@link templateProblem}).
 *
 * A URI is matched against every resource before `access` is checked (`readResource` in `mcp.ts`): a fixed resource
 * first, then templates in list order. Keep templates from overlapping, or list the narrower one first.
 *
 * `access` works as it does for tools and prompts. A resource or template that reads data must scope every query to
 * `c.user`. Reads are recorded in the audit trail like tool calls, under `resource:<name>`, never with the URI.
 */
import type { Completer } from '../completions.ts';
import type { Icon } from '../icons.ts';
import type { User } from '../identity.ts';
import type { ToolContext } from '../tools/types.ts';
import { isDate } from '../tools/formats.ts';

/**
 * What reading a resource gives: its text, or its bytes ({@link ResourceBlob}), and its media type.
 *
 * For adopters: the return type of your own resources' `read`.
 *
 * @public
 */
export type ResourceContents = ResourceText | ResourceBlob;

/**
 * A text resource, such as Markdown or JSON. For adopters writing a resource's `read`.
 *
 * @public
 */
export interface ResourceText {
  text: string;
  /** Defaults to the resource's own `mimeType`. */
  mimeType?: string;
}

/**
 * A binary resource, such as an image or a PDF. It's sent base64-encoded (`blob` in MCP). For adopters writing a
 * resource's `read`.
 *
 * @public
 */
export interface ResourceBlob {
  blob: Uint8Array;
  /** Defaults to the resource's own `mimeType`. */
  mimeType?: string;
}

interface Common {
  /** Unique among resources and templates, 1–128 characters of `A-Z a-z 0-9 _ - .`. Used in the audit trail. */
  name: string;
  title: string;
  /** Shown next to the resource by clients that show icons (MCP 2025-11-25). Checked at startup. */
  icons?: Icon[];
  description: string;
  mimeType: string;
  /** Hints for the client (MCP "Annotations"), sent with the listing. Checked at startup ({@link annotationsProblem}). */
  annotations?: ResourceAnnotations;
  access: 'public' | 'signed_in' | ((user: User) => boolean);
}

/**
 * Hints for clients about a resource. Like tool annotations, they come from you and are advisory.
 *
 * - `audience`: who it's meant for. `["user"]` suits something to show the person, `["assistant"]` context for the
 *   model.
 * - `priority`: how much it matters, from 0 (optional) to 1 (effectively required).
 * - `lastModified`: when it last changed, as an ISO 8601 date and time with an offset (`2026-12-20T09:30:00Z`).
 *
 * For adopters: the type of a resource's `annotations`, for building them outside the resource itself.
 *
 * @public
 */
export interface ResourceAnnotations {
  audience?: ('user' | 'assistant')[];
  priority?: number;
  lastModified?: string;
}

/**
 * Whether `s` is a date and time as the official SDK accepts in annotations (zod's `iso.datetime({ offset: true })`):
 * uppercase `T`, seconds, optional fraction, and `Z` or `+hh:mm`. Stricter than RFC 3339, which allows more.
 */
function isStrictDateTime(s: unknown): boolean {
  const m = typeof s === 'string' && /^(.{10})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-](\d{2}):(\d{2}))$/.exec(s);
  if (!m || !isDate(m[1])) return false;
  const offsetOk = m[6] === 'Z' || (Number(m[7]) <= 23 && Number(m[8]) <= 59);
  return Number(m[2]) <= 23 && Number(m[3]) <= 59 && Number(m[4]) <= 59 && offsetOk;
}

/** Why resource annotations or a size can't be sent, or null if they can. Checked at startup (`resources/index.ts`). */
export function annotationsProblem(annotations: unknown, size?: unknown): string | null {
  if (size !== undefined && !(Number.isSafeInteger(size) && (size as number) >= 0))
    return 'size must be a whole number of bytes';
  if (annotations === undefined) return null;
  if (typeof annotations !== 'object' || annotations === null || Array.isArray(annotations))
    return 'annotations must be an object';
  const { audience, priority, lastModified, ...rest } = annotations as Partial<Record<string, unknown>>;
  if (Object.keys(rest).length) return `annotations has an unknown field (${Object.keys(rest).join(', ')})`;
  if (
    audience !== undefined &&
    (!Array.isArray(audience) ||
      !audience.length ||
      new Set(audience).size !== audience.length ||
      audience.some((a) => a !== 'user' && a !== 'assistant'))
  )
    return 'audience must list user and/or assistant, each once';
  if (priority !== undefined && !(typeof priority === 'number' && priority >= 0 && priority <= 1))
    return 'priority must be a number from 0 to 1';
  if (lastModified !== undefined && !isStrictDateTime(lastModified))
    return 'lastModified must be an ISO 8601 date and time with an offset';
  return null;
}

/** A resource with one fixed URI. */
export interface Resource extends Common {
  uri: string;
  /** Its size in bytes, if known, so a client can tell how much reading it will cost. */
  size?: number;
  read(c: ToolContext): Promise<ResourceContents>;
}

/** A family of resources sharing a URI template. */
export interface ResourceTemplate extends Common {
  uriTemplate: string;
  /**
   * Reads the resource the variables name.
   *
   * @param vars - Every variable in the template, percent-decoded. Each is non-empty and contains no `/`.
   * @returns The resource, or null when there is none this caller may read: the answer is then "not found", the same
   *   as for a URI that matches nothing, so a hidden resource can't be told from a missing one.
   */
  read(c: ToolContext, vars: Record<string, string>): Promise<ResourceContents | null>;
  /** Suggestions for each variable while the person types (`completion/complete`), by variable name. */
  complete?: Record<string, Completer>;
}

/**
 * Base64 for a binary resource's `blob`. Uses the runtime's native `Uint8Array.prototype.toBase64` where there is one
 * (about a millisecond for 2 MB). Elsewhere it builds the string in 32 KiB pieces with `fromCharCode.apply`: spreading
 * the bytes instead takes seconds for a few megabytes, and one call on the whole array overflows the call stack.
 */
export function base64(bytes: Uint8Array): string {
  const native = (bytes as Uint8Array & { toBase64?: () => string }).toBase64;
  if (typeof native === 'function') return native.call(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000)
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000) as unknown as number[]);
  return btoa(s);
}

/**
 * Why a URI template can't be used, or null if it can. Checked at startup (`resources/index.ts`).
 *
 * Two variables must be separated by a `/`. Each variable matches one path segment, so with a `/` between them a
 * failed match gives up quickly. Without one (`{year}-{month}`), a long URI that doesn't fit can take seconds of
 * backtracking, long enough to use up a Worker's CPU time on one request.
 */
export function templateProblem(template: string): string | null {
  const parts = template.split(/(\{[A-Za-z0-9_]+\})/);
  const names = parts.filter((p) => /^\{[A-Za-z0-9_]+\}$/.test(p)).map((p) => p.slice(1, -1));
  if (parts.some((p) => /[{}]/.test(p) && !/^\{[A-Za-z0-9_]+\}$/.test(p)))
    return 'only simple {name} variables are supported';
  if (!names.length) return 'it has no variables (make it a resource)';
  if (new Set(names).size !== names.length) return 'a variable name is repeated';
  for (let i = 2; i < parts.length - 1; i += 2)
    if (!parts[i].includes('/')) return 'two variables need a / between them';
  return null;
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Matches `uri` against a level-1 URI template.
 *
 * @returns The variables, percent-decoded, or null if the URI doesn't fit (or a variable can't be decoded).
 */
export function matchTemplate(template: string, uri: string): Record<string, string> | null {
  const names: string[] = [];
  const pattern = template
    .split(/(\{[A-Za-z0-9_]+\})/)
    .map((part) => {
      const m = /^\{([A-Za-z0-9_]+)\}$/.exec(part);
      if (!m) return escapeRegExp(part);
      names.push(m[1]);
      return '([^/?#]+)';
    })
    .join('');
  const found = new RegExp(`^${pattern}$`).exec(uri);
  if (!found) return null;
  const vars = Object.create(null) as Record<string, string>;
  try {
    names.forEach((n, i) => (vars[n] = decodeURIComponent(found[i + 1])));
  } catch {
    return null;
  }
  return Object.values(vars).some((v) => v.includes('/')) ? null : vars;
}
