/**
 * @file The one RS256 token check, shared by Cloudflare Access sign-in (`identity.ts`) and OpenID Connect sign-in
 * (`oidc.ts`). Each provider finds its own key and checks its own claims (audience, issuer, nonce and so on); the parts
 * that must be the same everywhere live here, so a fix to one sign-in path can't miss the other.
 */
import { b64urlDecode } from './util.ts';

/** A key from a JWKS: a JSON Web Key and the `kid` that names it. */
export type Jwk = JsonWebKey & { kid?: string };

/** Allowed clock difference with the token's issuer for `exp`, `nbf` and `iat` (RFC 7519 §4.1.4). */
export const SKEW_SECONDS = 60;
/** The smallest RSA key accepted (RFC 7518 §3.3: 2048 bits or larger). */
export const MIN_RSA_BITS = 2048;

export const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export const decodeJson = (part: string): unknown => JSON.parse(new TextDecoder().decode(b64urlDecode(part)));

/** The size of an RSA modulus in bits, leading zero bytes and bits not counted. */
export function modulusBits(n: string): number {
  const bytes = b64urlDecode(n);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i) * 8 - (Math.clz32(bytes[i]) - 24);
}

/**
 * Verifies an RS256 JWT's header, key and signature, and its `exp` and `nbf`, and returns its claims, or null.
 *
 * 1. **The algorithm is pinned to RS256.** `alg` comes from the token and the attacker controls the token, so the
 *    verifier never lets it choose: `none`, and HS256 signed with the public key (algorithm confusion, RFC 8725 §2.1
 *    and §3.1), are both refused. A header with `crit` is refused too: it names extensions the verifier must
 *    understand, and this one understands none (RFC 7515 §4.1.11).
 * 2. **The key** comes from `keyFor(kid)`. It must be RSA, meant for signing (`use`, if given, is `sig`) and for RS256
 *    (`alg`, if given), and at least {@link MIN_RSA_BITS} bits. It is imported as an RS256 key whatever else it says.
 * 3. **The signature** over `header.payload` is verified before any claim is read.
 * 4. **The time:** `exp` is present and hasn't passed, and `nbf`, if present, has (both with {@link SKEW_SECONDS} of
 *    leeway). The caller checks every other claim.
 *
 * Any malformed token is a null. An error thrown by `keyFor` (the keys couldn't be fetched) is passed on, because
 * couldn't check is not the same as invalid.
 *
 * @param now - Milliseconds since the epoch.
 */
export async function verifyRs256(
  token: string,
  keyFor: (kid: string | undefined) => Promise<Jwk | null>,
  now: number,
): Promise<Record<string, unknown> | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let header: unknown;
  try {
    header = decodeJson(parts[0]);
  } catch {
    return null;
  }
  if (!isRecord(header) || header.alg !== 'RS256' || header.crit !== undefined) return null;
  if (header.kid !== undefined && typeof header.kid !== 'string') return null;
  const jwk = await keyFor(header.kid);
  if (
    !jwk ||
    jwk.kty !== 'RSA' ||
    (jwk.use !== undefined && jwk.use !== 'sig') ||
    (jwk.alg !== undefined && jwk.alg !== 'RS256') ||
    typeof jwk.n !== 'string' ||
    typeof jwk.e !== 'string'
  )
    return null;
  try {
    if (modulusBits(jwk.n) < MIN_RSA_BITS) return null;
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      b64urlDecode(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
    if (!ok) return null;
    const claims = decodeJson(parts[1]);
    if (!isRecord(claims)) return null;
    const t = Math.floor(now / 1000);
    if (typeof claims.exp !== 'number' || claims.exp < t - SKEW_SECONDS) return null;
    if (typeof claims.nbf === 'number' && claims.nbf > t + SKEW_SECONDS) return null;
    return claims;
  } catch {
    return null;
  }
}
