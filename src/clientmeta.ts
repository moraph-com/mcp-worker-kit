/**
 * @file Client ID Metadata Documents (MCP 2025-11-25 authorization, "Client ID Metadata Documents";
 * draft-ietf-oauth-client-id-metadata-document): a client identifies itself with an HTTPS URL as its `client_id`, and
 * the document at that URL describes it. The server fetches the document instead of asking the client to register.
 *
 * This file only decides whether a URL may be a `client_id`, fetches the document and checks it. Storing and caching
 * the result is `src/oauth.ts`'s job (`resolveClient`).
 *
 * ## What is checked
 *
 * - **The URL** ({@link okClientIdUrl}): `https:`, a path, no fragment, no user name or password, no `.` or `..`
 *   segments, and a host name rather than an IP address or `localhost`. The server fetches whatever URL it is given,
 *   so these rules keep it from being pointed at addresses that only make sense inside a network.
 * - **The fetch**: no redirects followed (the document must be at the URL itself), a time limit and a byte limit, so a
 *   slow or huge document can't hold a request open or fill an isolate's memory.
 * - **The document**: its `client_id` must equal the URL exactly, it must have a `client_name` (MCP 2025-11-25 requires
 *   `client_id`, `client_name` and `redirect_uris`), `redirect_uris` follow the same rules as dynamic
 *   registration, and the client must be public (`token_endpoint_auth_method` `none`). A document can't carry a shared
 *   secret, because anyone can read it. `private_key_jwt` isn't supported, so such a client is refused with a message
 *   that says so.
 */
import { clean, readBody } from './util.ts';

/** The draft recommends that servers accept documents of at least 5 KB, and that is what real clients send. */
export const MAX_METADATA_BYTES = 5 * 1024;
/** How long to wait for the document. Like the Access JWKS fetch, a hung fetch would hold the request open. */
export const METADATA_TIMEOUT_MS = 5000;
/** The longest a `client_id` URL may be. Registered redirect URIs have the same limit. */
const MAX_URL = 500;
/** Cache bounds for a fetched document. At least a minute, so a burst of requests fetches it once; at most a day. */
export const MIN_CACHE_SECONDS = 60;
export const MAX_CACHE_SECONDS = 86400;
/** Used when the response says nothing about caching. */
export const DEFAULT_CACHE_SECONDS = 3600;

/** A checked client metadata document: what the server stores about the client. */
export interface ClientMetadata {
  id: string;
  name: string;
  redirectUris: string[];
  uri: string | null;
  /** How long the document may be used before it is fetched again. */
  cacheSeconds: number;
}

/** A refusal, with a sentence for the person on the error page. */
export class MetadataError extends Error {}

/** Whether a string looks like a URL `client_id` at all (as opposed to a registered `client_<hex>` id). */
export const isUrlClientId = (id: string | null): id is string => !!id && id.startsWith('https://');

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Whether `id` may be used as a client ID metadata document URL.
 *
 * @param ownHost - This server's host. A document on the server itself is refused, so a request can't make the
 *   Worker fetch itself.
 */
export function okClientIdUrl(id: string, ownHost: string): boolean {
  if (id.length > MAX_URL) return false;
  let u: URL;
  try {
    u = new URL(id);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.hash || id.includes('#')) return false;
  // A path is required, and it must be the path as written: `new URL` resolves dot segments, so compare with the input.
  if (u.pathname === '/' || !id.slice(u.origin.length).startsWith(u.pathname)) return false;
  if (u.pathname.split('/').some((s) => s === '.' || s === '..' || s === '%2e' || s === '%2e%2e')) return false;
  const host = u.hostname.toLowerCase();
  // A trailing dot names the same host (`localhost.` is `localhost`), so it would slip past the checks below.
  if (host.endsWith('.')) return false;
  if (host.startsWith('[') || IPV4.test(host)) return false;
  if (host === 'localhost' || host.endsWith('.localhost') || !host.includes('.')) return false;
  if (host === ownHost.toLowerCase()) return false;
  return true;
}

/** Seconds a response may be cached for, from its `Cache-Control`, kept within the bounds above. */
export function cacheSeconds(cacheControl: string | null): number {
  const cc = (cacheControl || '').toLowerCase();
  if (/(^|,)\s*(no-store|no-cache)\b/.test(cc)) return MIN_CACHE_SECONDS;
  const m = /(^|,)\s*max-age\s*=\s*"?(\d+)/.exec(cc);
  const s = m ? Number(m[2]) : DEFAULT_CACHE_SECONDS;
  return Math.min(MAX_CACHE_SECONDS, Math.max(MIN_CACHE_SECONDS, s));
}

/**
 * Fetches and checks the client metadata document at `id`.
 *
 * @param okRedirect - The redirect URI rule dynamic registration uses (passed in to keep this file free of a cycle
 *   with `src/oauth.ts`).
 * @throws {MetadataError} With a sentence fit for the person when the URL, the fetch or the document is refused.
 */
export async function fetchClientMetadata(
  id: string,
  ownHost: string,
  okRedirect: (u: string) => boolean,
): Promise<ClientMetadata> {
  if (!okClientIdUrl(id, ownHost))
    throw new MetadataError(
      'The assistant’s client_id isn’t a usable address (it must be an https URL with a path, on a public host name).',
    );
  let res: Response;
  try {
    res = await fetch(id, {
      redirect: 'manual',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
    });
  } catch {
    throw new MetadataError('The assistant’s description couldn’t be fetched from its client_id address.');
  }
  if (res.status !== 200) {
    await res.body?.cancel();
    // The status itself isn't shown: the page would otherwise tell anyone what an address of their choice answers.
    throw new MetadataError(
      'The assistant’s client_id address didn’t answer with its description (redirects aren’t followed).',
    );
  }
  let text: string | null;
  try {
    text = await readBody(res, MAX_METADATA_BYTES);
  } catch {
    throw new MetadataError('The assistant’s description couldn’t be fetched from its client_id address.');
  }
  if (text === null) throw new MetadataError('The assistant’s description is larger than 5 KB.');
  let m: unknown;
  try {
    m = JSON.parse(text);
  } catch {
    throw new MetadataError('The assistant’s description isn’t JSON.');
  }
  if (!m || typeof m !== 'object' || Array.isArray(m))
    throw new MetadataError('The assistant’s description isn’t a JSON object.');
  const meta = m as Record<string, unknown>;
  if (meta.client_id !== id)
    throw new MetadataError('The assistant’s description names a different client_id from the address it is at.');
  if (meta.client_secret !== undefined || meta.client_secret_expires_at !== undefined)
    throw new MetadataError('The assistant’s description contains a client secret, which a public document can’t.');
  const method = meta.token_endpoint_auth_method ?? 'none';
  if (method !== 'none')
    throw new MetadataError(
      `The assistant authenticates with ${clean(method, 40) || 'an unknown method'}; this server accepts only public clients (none) by client_id address.`,
    );
  const name = clean(meta.client_name, 100);
  if (!name) throw new MetadataError('The assistant’s description has no client_name.');
  const uris: unknown[] = Array.isArray(meta.redirect_uris) ? meta.redirect_uris : [];
  if (
    !uris.length ||
    uris.length > 10 ||
    !uris.every((u): u is string => typeof u === 'string' && u.length <= MAX_URL && okRedirect(u))
  )
    throw new MetadataError(
      'The assistant’s description must list 1 to 10 redirect_uris: https URLs, loopback http URLs or app schemes.',
    );
  return {
    id,
    name,
    redirectUris: uris,
    uri:
      typeof meta.client_uri === 'string' && meta.client_uri.length <= 300 && /^https:\/\//.test(meta.client_uri)
        ? meta.client_uri
        : null,
    cacheSeconds: cacheSeconds(res.headers.get('cache-control')),
  };
}
