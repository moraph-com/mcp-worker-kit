/**
 * @file Fetching JSON from an identity provider, and the cached, throttled key set both sign-in providers check
 * tokens with: Cloudflare Access (`identity.ts`) and OpenID Connect (`oidc.ts`). One copy, so a limit added for one
 * provider can't be missing from the other.
 */
import { FETCH_TIMEOUT_MS, KEYS_CACHE_SECONDS, KEYS_REFETCH_SECONDS, MAX_STALE_SECONDS } from './config.ts';
import { IdentityUnavailableError } from './identity.ts';
import { isRecord, type Jwk } from './jwt.ts';
import { readBody } from './util.ts';

/** Discovery documents, key sets and token responses are a few KB. */
const MAX_RESPONSE = 64 * 1024;

/**
 * A provider endpoint answered with an error status. `code` is the OAuth `error` (RFC 6749 §5.2) from its JSON body
 * when it gave one in plain ASCII, so a caller can tell a refused client from a passing fault. The body's other fields
 * (`error_description` can name the person) are never kept.
 */
export class ProviderHttpError extends Error {
  readonly status: number;
  readonly code: string | null;
  constructor(path: string, status: number, code: string | null) {
    super(`${path}: HTTP ${status}${code ? ` (${code})` : ''}`);
    this.status = status;
    this.code = code;
  }
}

/** The OAuth `error` code of an error response's body, or null. */
const errorCode = (text: string): string | null => {
  try {
    const b: unknown = JSON.parse(text);
    return isRecord(b) && typeof b.error === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(b.error) ? b.error : null;
  } catch {
    return null;
  }
};

/**
 * GET (or `init`) a JSON object with a time limit and a size limit, never following a redirect: a redirect is refused
 * as an error, so a hijacked or misconfigured endpoint can't send the request somewhere else.
 *
 * @throws {ProviderHttpError} For an answer that isn't 2xx.
 */
export async function getJson(url: string, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const path = new URL(url).pathname;
  const res = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const text = await readBody(res, MAX_RESPONSE);
  if (text === null) throw new Error(`${path}: response over ${MAX_RESPONSE} bytes`);
  if (!res.ok) throw new ProviderHttpError(path, res.status, errorCode(text));
  // JSON.parse's own message quotes the text around the fault ("id_token": eyJhbGciOi...), and callers log what this
  // throws: from a token endpoint that is part of a token or the person's email address. Say only where it failed.
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`${path}: not valid JSON`);
  }
  if (!isRecord(body)) throw new Error(`${path}: not a JSON object`);
  return body;
}

/** A per-isolate cache of one provider's key set. */
interface KeySet {
  /**
   * The cached keys for `uri`, fetching or refetching as the cache and throttle allow: when they are older than the
   * cache time, or don't include `kid`, at most every 30 seconds.
   *
   * @throws {IdentityUnavailableError} If there are no keys to check with: the fetch failed with none cached, the
   *   throttle holds the next try, or the cached keys are over a day old and a refetch failed.
   */
  keys(uri: string, kid: string | undefined): Promise<Jwk[]>;
  /** For tests: forget the cached keys and the refetch throttle. */
  reset(): void;
}

/**
 * A key-set cache. `label` names the provider in logs and errors (`Access JWKS`, `OIDC keys`).
 */
export function keySet(label: string): KeySet {
  /** `at` is the time of the last successful fetch. */
  let cache: { uri: string; at: number; keys: Jwk[] } | null = null;
  /** The time of the last fetch attempt, successful or not. Used to throttle refetches. */
  let tried = 0;
  return {
    async keys(uri, kid) {
      const now = Date.now();
      const cached = cache?.uri === uri ? cache : null;
      const stale = !cached || now - cached.at >= KEYS_CACHE_SECONDS * 1000;
      const unknownKid = !!cached && !cached.keys.some((k) => k.kid === kid);
      if ((stale || unknownKid) && now - tried >= KEYS_REFETCH_SECONDS * 1000) {
        tried = now;
        try {
          const body = await getJson(uri);
          // Only entries that are objects: one null or number in the list used to throw a TypeError on every later
          // lookup (k.kid of null), so every sign-in failed with a generic 500 although the good keys were there.
          cache = {
            uri,
            at: Date.now(),
            keys: Array.isArray(body.keys) ? (body.keys.filter(isRecord) as unknown as Jwk[]) : [],
          };
        } catch (e) {
          // Keep using stale keys through a short outage rather than locking everyone out. Keys are only replaced by a
          // successful fetch, so a failure can't remove a key that has been revoked.
          if (!cached) {
            console.error(
              JSON.stringify({
                msg: `${label} fetch failed; no cached keys, so sign-in cannot be checked`,
                err: String(e),
              }),
            );
            throw new IdentityUnavailableError(`${label}: ${String(e)}`);
          }
          console.error(JSON.stringify({ msg: `${label} refetch failed; using cached keys`, err: String(e) }));
        }
      }
      // (f033125f) No keys at all (a fresh isolate during an outage, inside the refetch throttle after a failed fetch):
      // the token can't be checked either way, which is not the same as a token that fails the check.
      if (cache?.uri !== uri) throw new IdentityUnavailableError(`${label}: no keys fetched yet`);
      // Cached keys carry sign-in through a short outage, but not forever: a key the provider has revoked would
      // otherwise keep working for as long as the outage lasts. Past MAX_STALE_SECONDS, sign-in waits for fresh keys.
      if (Date.now() - cache.at > MAX_STALE_SECONDS * 1000)
        throw new IdentityUnavailableError(`${label}: cached keys too old and a refetch failed`);
      return cache.keys;
    },
    reset() {
      cache = null;
      tried = 0;
    },
  };
}
