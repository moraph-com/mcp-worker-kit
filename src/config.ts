/**
 * @file What this server calls itself, what people can allow an assistant to do, and how long everything lasts.
 * Change these first when you adopt the kit.
 *
 * Every lifetime, time limit and rate limit lives here, sign-in's included, so a security reviewer can see all of them
 * in one place. Size limits on bodies and fields stay beside the code that reads them. The defaults follow
 * the OAuth 2.0 Security BCP (RFC 9700): short-lived access tokens, rotating refresh tokens, single-use codes valid
 * for minutes, and a hard cap on how long a connection lasts without the person signing in again.
 */
import { iconProblem, type Icon } from './icons.ts';
import { clean } from './util.ts';

/**
 * Sent as `serverInfo` on `initialize`, and shown on the info and consent pages. Add `icons` (MCP 2025-11-25, `src/icons.ts`) for clients
 * that show the server's icon in their list of connected servers.
 */
export const SERVER: { name: string; title: string; version: string; icons?: Icon[] } = {
  name: 'mcp-worker-kit',
  title: 'MCP Worker Kit',
  version: '0.7.0',
};
const serverIcon = iconProblem(SERVER.icons);
if (serverIcon) throw new Error(`SERVER: ${serverIcon}`);

/**
 * Most items in one page of `tools/list`, `prompts/list`, `resources/list` or `resources/templates/list` (MCP
 * pagination). A longer list ends each page with a `nextCursor`, which clients pass back for the next page.
 */
export const LIST_PAGE_SIZE = 100;

/**
 * MCP protocol versions this server speaks, newest first. `initialize` answers with the client's version when it's
 * listed and with the newest one otherwise (MCP lifecycle, "Version Negotiation"). A request whose
 * `MCP-Protocol-Version` header names anything else gets 400 (MCP 2025-11-25 transports, "Protocol Version Header").
 */
export const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];

/**
 * OAuth scopes, with the sentence the consent screen shows for each one. `read` is always granted. `write` is
 * granted only if the person ticks the box, so a connection is read-only unless someone actively chose otherwise.
 */
export const SCOPES: Record<string, string> = {
  read: 'See what your account can see through this server’s tools.',
  write:
    'Take everyday actions your account can take through this server’s tools. Never approvals, deletions, payments or access changes.',
};

/**
 * The `instructions` sent to the assistant on `initialize`. Say what the data is and how the assistant should treat
 * it.
 *
 * @param who - The signed-in person's display name, or null on `/public`.
 * @param about - Whether this caller can read `kit://server/about`, so the instructions can point to it.
 */
export function instructions(who: string | null, about = false): string {
  // The name comes from the identity provider: one line, cut short, so it can't add instructions of its own.
  const name = who === null ? '' : clean(who, 100);
  return `This server answers from live data${who !== null ? `, as ${name || 'the signed-in person'}, limited to what that account may see and do` : ' (public information only: connect to /mcp and sign in for more)'}.
- Quote what tools return exactly; never invent records, people or commitments.
${about ? '- Read kit://server/about for the tools, prompts and resources available here.\n' : ''}- Before any tool that changes something (not read-only), confirm the details with the person.
- Approvals, access changes and payments happen on the service's own website, not through these tools.`;
}

/**
 * Access-token lifetime. Short, because a bearer token works for whoever holds it. One hour bounds the damage from
 * a leaked token, and refreshing every hour costs nothing (MCP 2025-11-25 authorization, "Token Theft": authorization
 * servers SHOULD issue short-lived access tokens).
 */
export const ACCESS_SECONDS = 3600;
/** Refresh-token lifetime. Each refresh replaces the token (rotation, RFC 9700 §4.14.2), and the grant cap below still applies. */
export const REFRESH_DAYS = 30;
/**
 * The longest a connection lasts, however often it's refreshed. After that, the person signs in again through your
 * identity provider. Someone removed there therefore loses their assistants within this time, even when the provider
 * can't be asked directly (Cloudflare Access can't).
 */
export const GRANT_MAX_DAYS = 30;
/** Authorization-code lifetime. RFC 6749 §4.1.2 recommends at most 10 minutes; five is plenty for a redirect. */
export const CODE_SECONDS = 300;
/** How long a started authorization (sign-in, then the consent screen) stays valid. */
export const REQUEST_MINUTES = 15;

/**
 * Dynamic client registrations allowed per network (`util.network`) per hour.
 *
 * Registration is open by design (RFC 7591, and MCP clients rely on it), so this limit is what keeps the table from
 * being flooded. Hosted assistants register from their providers' servers, so many of your users can share one
 * network here. Raise the limit if a large rollout through a hosted assistant hits it.
 */
export const REGISTRATIONS_PER_HOUR = 30;
/**
 * Client ID Metadata Document fetches per network per hour, successful or not (`src/clientmeta.ts`). Each one makes the
 * server fetch an address the caller chose, so it is limited like a registration. Cached documents cost nothing.
 */
export const METADATA_FETCHES_PER_HOUR = 30;
/**
 * Authorization requests a network may have started in any `REQUEST_MINUTES` window. Each one is a D1 row, and
 * `/oauth/authorize` takes no credentials, so without this limit one script could write rows indefinitely. These
 * requests come from people's browsers, so only a very large office behind a single NAT address gets near the limit.
 */
export const REQUESTS_PER_NETWORK = 60;
/** How long tool-call records are kept (about 13 months). Grants are kept as long, so an audit row's grant still exists. */
export const AUDIT_DAYS = 395;
/** Registered clients that have no connection are removed after this many days. */
export const UNUSED_CLIENT_DAYS = 30;

// ---------------------------------------------------------------- sign-in (`src/identity.ts`, `src/oidc.ts`, `src/keyset.ts`, `src/jwt.ts`)
/** How long the person has to finish signing in at an OpenID Connect provider (`src/oidc.ts`). */
export const LOGIN_MINUTES = 10;
/**
 * How long an OpenID Connect sign-in lasts for the consent screen (`src/oidc.ts`). Connections themselves last
 * `GRANT_MAX_DAYS`.
 */
export const SESSION_HOURS = 8;
/** How long a development sign-in lasts (`devProvider`, `wrangler dev` on localhost only). */
export const DEV_HOURS = 12;
/**
 * How long the Cloudflare Access key set and the OpenID Connect discovery document and key set are trusted before
 * they are fetched again.
 */
export const KEYS_CACHE_SECONDS = 600;
/**
 * The shortest time between fetches of a key set or discovery document when a token names an unknown `kid` or the
 * last fetch failed. Providers rotate their keys, so an unknown `kid` is worth one refetch. Without this throttle,
 * though, a stream of tokens with random `kid`s, or a provider outage, would turn every sign-in attempt into an
 * outbound request.
 */
export const KEYS_REFETCH_SECONDS = 30;
/** The oldest a cached key set or discovery document may be and still be used while refetches fail. */
export const MAX_STALE_SECONDS = 86_400;
/**
 * Allowed clock difference with the identity provider when checking `exp`, `nbf` and `iat` (RFC 7519 §4.1.4), for
 * Cloudflare Access and OpenID Connect alike.
 */
export const SKEW_SECONDS = 60;
/**
 * How long to wait for an outbound fetch: the Access key set, OpenID Connect discovery, keys and token responses, and
 * Client ID Metadata Documents. A hung fetch would otherwise hold the request open.
 */
export const FETCH_TIMEOUT_MS = 5000;

// ---------------------------------------------------------------- Client ID Metadata Documents (`src/clientmeta.ts`)
/** Cache bounds for a fetched document. At least a minute, so a burst of requests fetches it once; at most a day. */
export const METADATA_MIN_CACHE_SECONDS = 60;
export const METADATA_MAX_CACHE_SECONDS = 86_400;
/** Used when the response says nothing about caching. */
export const METADATA_DEFAULT_CACHE_SECONDS = 3600;
