# Handoff

Notes for whoever picks this up next: defects found and fixed, and what each fix does not prove.

## Fault hunt (December 2026)

Every route was fuzzed first with empty, wrong-typed, oversized and malformed input (JSON-RPC methods and params,
every tool argument, prompt and completion arguments, resource URIs, registration metadata, token and revocation
forms, and the HTML routes with broken cookies and query strings). None of it gave a 500 or a logged unhandled error.
The defects below were found otherwise.

1. **Pages scrolled sideways on a narrow screen (accessibility).** At 320 CSS pixels the info page at `/` was 431px
   wide and the connections page 484px, with the Disconnect buttons off-screen (WCAG 1.4.10 Reflow). Tables are now
   built with `table()` in `src/util.ts`: each sits in a labelled, focusable region that scrolls by itself and is the
   containing block of its visually hidden labels. Test: `test/index.test.ts`, "every table scrolls in its own
   labelled region". Checked in Chromium at 320px and 1200px, light and dark: no page is wider than the screen. The
   test checks the markup and the style rule, not the rendered width.

2. **Development sign-in merged people without saying so (silent failure).** `/dev/login` made the account id from
   a-z and 0-9 only, so every name without them became `dev:-`: "Иван" signing in after "Анна" got her notes and
   connections. The id now keeps letters and digits in any script (NFKC, lower case), and a name with no letter or
   digit gets a 400 saying it needs one. Ids of names in a-z and 0-9 are unchanged. Test: `test/identity.test.ts`,
   "keeps people whose names use other scripts apart". This is the localhost-only sign-in; the Access and OpenID
   Connect ids come from the provider's subject and were never affected.

3. **Revocation blamed the client for a bad body (an error that said the wrong thing).** `/oauth/revoke` answered
   broken JSON, a JSON array or a body over 16 KB with 401 `invalid_client` "Unknown client.", so a client's developer
   went looking for a credentials problem. It now answers 400 `invalid_request`, with the same message as
   `/oauth/token`, and revokes nothing. Test: `test/oauth.test.ts`, "says a body it can’t read is a bad request".

## Fault hunt (December 2026, second pass)

The first pass's fuzzing was repeated against what changed since; again no 500 and no logged unhandled error. The
defects below were found by reading each route's error answers and log lines.

1. **Rate-limited requests were answered in the wrong format (an error the person couldn't read).** With the
   optional `RATE_LIMITER` binding, a refused request got OAuth's error JSON on every route: a person signing in at
   `/oauth/authorize` or `/oidc/login` saw a page of raw JSON, and an MCP client on `/mcp` or `/public` got a body
   that isn't JSON-RPC. The 429 now comes in the route's own format, as the 500 from an unhandled error already did
   (both use `inRouteFormat` in `src/index.ts`): JSON-RPC with CORS on the MCP endpoints, OAuth JSON on the token,
   register and revoke endpoints, and an HTML page on the browser routes, each with `Retry-After: 60`. Test:
   `test/mcp.test.ts`, "says no in the format of the route asked". Not proven: what each assistant shows of a
   JSON-RPC error that comes with HTTP 429.

Not fixed, and already failing on the default branch before this work: `npm run lint` stops at
`scripts/unused-exports.ts`, which flags `MIN_RSA_BITS` and `decodeJson` in `src/jwt.ts` (exported, used only in
that file). ESLint itself passes. Drop the two `export` keywords to make `npm run check` pass again.
