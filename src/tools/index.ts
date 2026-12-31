/**
 * @file Every tool the server offers. Add yours to `TOOLS`. `toolsFor` in `mcp.ts` decides who sees which.
 *
 * The checks below run once, when the Worker starts. A duplicate or malformed name fails the deploy, instead of
 * producing a server that clients can't use.
 */
import { CONNECTION_TOOLS, EXAMPLE_TOOLS } from './examples.ts';
import { iconProblem } from '../icons.ts';
import { AUDIT_LABEL_MAX, MCP_NAME } from '../names.ts';
import type { Tool } from './types.ts';
import { schemaProblem } from './validate.ts';

/** Every tool, in the order `tools/list` shows them (after filtering by `toolsFor`). */
export const TOOLS: Tool[] = [...EXAMPLE_TOOLS, ...CONNECTION_TOOLS];

const HINTS = ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'];

/** Why a tool can't be offered, or null if it can. Names are checked for uniqueness separately, below. */
export function toolProblem(t: Tool): string | null {
  if (!MCP_NAME.test(t.name)) return `Tool name ${JSON.stringify(t.name)} isn't a valid MCP tool name`;
  // The name is the audit trail's label, so it must fit the tool column: two names never share a record.
  if (t.name.length > AUDIT_LABEL_MAX)
    return `Tool name ${JSON.stringify(t.name)} is longer than ${AUDIT_LABEL_MAX} characters, the audit trail's limit`;
  const icon = iconProblem(t.icons);
  if (icon) return `Tool ${t.name}: ${icon}`;
  // MCP: an output schema describes structuredContent, which is always a JSON object.
  if (t.outputSchema && t.outputSchema.type !== 'object') return `Tool ${t.name}: outputSchema must have type "object"`;
  const schema =
    schemaProblem(t.inputSchema, 'inputSchema', true) ??
    (t.outputSchema ? schemaProblem(t.outputSchema, 'outputSchema') : null);
  if (schema) return `Tool ${t.name}: ${schema}`;
  // Checked as clients will get them: the JSON that's sent, not the object (a toJSON could differ from it).
  const sent: unknown = t.annotations === undefined ? {} : JSON.parse(JSON.stringify(t.annotations) ?? 'null');
  if (typeof sent !== 'object' || sent === null || Array.isArray(sent))
    return `Tool ${t.name}: annotations must be an object`;
  const hints = sent as Partial<Record<string, unknown>>;
  for (const [k, v] of Object.entries(hints)) {
    if (k === 'title' && typeof v === 'string') continue; // MCP allows a display title here too.
    if (!HINTS.includes(k) || typeof v !== 'boolean')
      return `Tool ${t.name}: annotations.${k} isn't a known true/false hint`;
  }
  if (hints.readOnlyHint === true && hints.destructiveHint === true)
    return `Tool ${t.name}: a read-only tool can't also be destructive`;
  // Clients may run a read-only tool without asking the person first. A write tool that claims to be read-only would
  // have its changes made unconfirmed.
  if (t.write && hints.readOnlyHint === true)
    return `Tool ${t.name} changes data (write: true) but says readOnlyHint: true`;
  return null;
}

const names = new Set<string>();
for (const t of TOOLS) {
  const problem = toolProblem(t);
  if (problem) throw new Error(problem);
  if (names.has(t.name)) throw new Error(`Two tools are called ${t.name}`);
  names.add(t.name);
}
