/**
 * @file Every prompt the server offers. Add yours to `PROMPTS`. `promptsFor` in `mcp.ts` decides who sees which.
 *
 * When `PROMPTS` is empty, `initialize` doesn't declare the prompts capability. The checks below run once, when the
 * Worker starts, so a duplicate or malformed name fails the deploy.
 */
import { EXAMPLE_PROMPTS } from './examples.ts';
import { iconProblem } from '../icons.ts';
import { AUDIT_LABEL_MAX, MCP_NAME as NAME } from '../names.ts';
import type { Prompt } from './types.ts';

/** Every prompt, in the order `prompts/list` shows them (after filtering by `promptsFor`). */
export const PROMPTS: Prompt[] = [...EXAMPLE_PROMPTS];

const names = new Set<string>();
for (const p of PROMPTS) {
  // prompt:<name> must fit the audit trail's 64-character tool column, so two names never share a row.
  if (!NAME.test(p.name) || `prompt:${p.name}`.length > AUDIT_LABEL_MAX)
    throw new Error(`Prompt name ${JSON.stringify(p.name)} isn't valid (at most 57 characters of A-Z a-z 0-9 _ - .)`);
  if (names.has(p.name)) throw new Error(`Two prompts are called ${p.name}`);
  names.add(p.name);
  const icon = iconProblem(p.icons);
  if (icon) throw new Error(`Prompt ${p.name}: ${icon}`);
  const args = new Set<string>();
  for (const a of p.arguments ?? []) {
    if (!NAME.test(a.name) || args.has(a.name))
      throw new Error(`Prompt ${p.name} has a missing, malformed or repeated argument name`);
    args.add(a.name);
  }
}
