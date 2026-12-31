/**
 * @file Every resource and resource template the server offers. Add yours to `RESOURCES` or `RESOURCE_TEMPLATES`.
 * `resourcesFor` in `mcp.ts` decides who sees which.
 *
 * When both lists are empty, `initialize` doesn't declare the resources capability. The checks below run once, when
 * the Worker starts, so a duplicate name or URI, or a malformed one, fails the deploy.
 */
import { EXAMPLE_RESOURCES, EXAMPLE_TEMPLATES } from './examples.ts';
import { iconProblem } from '../icons.ts';
import { AUDIT_LABEL_MAX, MCP_NAME as NAME } from '../names.ts';
import { annotationsProblem, templateProblem, type Resource, type ResourceTemplate } from './types.ts';

export const RESOURCES: Resource[] = [...EXAMPLE_RESOURCES];
export const RESOURCE_TEMPLATES: ResourceTemplate[] = [...EXAMPLE_TEMPLATES];

const names = new Set<string>();
const uris = new Set<string>();
for (const r of [...RESOURCES, ...RESOURCE_TEMPLATES]) {
  // The audit trail's tool column holds 64 characters, and resource:<name> must fit, so two names never share a row.
  if (!NAME.test(r.name) || `resource:${r.name}`.length > AUDIT_LABEL_MAX)
    throw new Error(`Resource name ${JSON.stringify(r.name)} isn't valid (at most 55 characters of A-Z a-z 0-9 _ - .)`);
  if (names.has(r.name)) throw new Error(`Two resources are called ${r.name}`);
  names.add(r.name);
  const icon = iconProblem(r.icons);
  if (icon) throw new Error(`Resource ${r.name}: ${icon}`);
  const hints = annotationsProblem(r.annotations, 'uri' in r ? r.size : undefined);
  if (hints) throw new Error(`Resource ${r.name}: ${hints}`);
  const uri = 'uri' in r ? r.uri : r.uriTemplate;
  if (!/^[a-z][a-z0-9+.-]*:\S+$/.test(uri)) throw new Error(`Resource ${r.name} has a malformed URI`);
  if (uris.has(uri)) throw new Error(`Two resources share ${uri}`);
  uris.add(uri);
  const problem = 'uriTemplate' in r ? templateProblem(r.uriTemplate) : null;
  if (problem) throw new Error(`Template ${r.name} can't be used: ${problem}`);
  // A completer for a variable the template doesn't have would never run: catch the typo at startup.
  for (const v of Object.keys(('complete' in r && r.complete) || {}))
    if ('uriTemplate' in r && !r.uriTemplate.includes(`{${v}}`))
      throw new Error(`Template ${r.name} completes ${v}, which isn't one of its variables`);
}
