/**
 * @file Every resource and resource template the server offers. Add yours to `RESOURCES` or `RESOURCE_TEMPLATES`.
 * `resourcesFor` in `mcp.ts` decides who sees which.
 *
 * When both lists are empty, `initialize` doesn't declare the resources capability. The checks below run once, when
 * the Worker starts, so a duplicate name or URI, or a malformed one, fails the deploy.
 */
import { EXAMPLE_RESOURCES, EXAMPLE_TEMPLATES } from './examples.ts';
import type { Resource, ResourceTemplate } from './types.ts';

export const RESOURCES: Resource[] = [...EXAMPLE_RESOURCES];
export const RESOURCE_TEMPLATES: ResourceTemplate[] = [...EXAMPLE_TEMPLATES];

const NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const names = new Set<string>();
const uris = new Set<string>();
for (const r of [...RESOURCES, ...RESOURCE_TEMPLATES]) {
  if (!NAME.test(r.name)) throw new Error(`Resource name ${JSON.stringify(r.name)} isn't valid`);
  if (names.has(r.name)) throw new Error(`Two resources are called ${r.name}`);
  names.add(r.name);
  const uri = 'uri' in r ? r.uri : r.uriTemplate;
  if (!/^[a-z][a-z0-9+.-]*:\S+$/.test(uri)) throw new Error(`Resource ${r.name} has a malformed URI`);
  if (uris.has(uri)) throw new Error(`Two resources share ${uri}`);
  uris.add(uri);
  if ('uriTemplate' in r && !/\{[A-Za-z0-9_]+\}/.test(r.uriTemplate))
    throw new Error(`Template ${r.name} has no variables: make it a resource`);
}
