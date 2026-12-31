# Handoff

Notes for whoever picks this up next: defects found and fixed, and what each fix does not prove.

## Speed pass (December 2026)

Every page and route was timed through the real `fetch` handler, with each D1 call made to wait 10 ms (a round trip
from a Worker to D1 is of that order) and with large tables (50,000 notes, 50,000 pending requests, 250,000 audit
rows) to look for full scans. The bench is a scratch script, not committed; the counts it measures are kept by
`test/speed.test.ts`, which holds every D1 call and counts the rounds a request waits for before it is answered
(`roundTrips` in `test/helpers.ts`). The pages that need no D1 (`/`, `/public`) answer in under 1 ms and were left
alone. Scans were found only in the daily clean-up (a cron job, not a route) and in the demo `notes` queries (about
4 ms at 50,000 notes), so nothing was changed for them. Round trips to D1, one after another, are what make the
routes slow, so the fixes below remove them.

1. **Every signed-in `/mcp` request waited for D1 twice before it started.** `authenticate` read the token and its
   grant, then, in a second query, the person (`resolveUser`, or the provider's `lookupUser`, which for Access and
   OpenID Connect was the same `users` read plus a rule). The person's `users` row now comes in the token's query
   (`GRANT_USER_COLUMNS`, `userOf` in `src/identity.ts`), and the built-in providers' rule moved from `lookupUser` to
   a new optional `admit(row, env)`, which is given that row and does no I/O. A provider that still defines
   `lookupUser` is still asked, as before. With 10 ms per D1 call, `initialize`, `tools/list` and `prompts/list` went
   from 21.9 ms to 11.3 ms, and every tool call, prompt and resource read is 10 ms quicker. Test:
   `test/speed.test.ts`, "answers a signed-in /mcp request after one D1 round trip", and the same under Access and
   OpenID Connect, which also check that disabling someone, taking them off `ADMIN_EMAILS` or off the OpenID Connect
   allowlist still takes effect on the next request. Not proven: the time saved on real D1, which depends on how far
   the Worker runs from the database.

2. **The token endpoint waited for D1 five times in a row.** Exchanging a code and rotating a refresh token each read
   the client, then the code or token, then the grant, then the person, then wrote the batch. The client and the code
   or token are now read at the same time (neither depends on the other; the row is only looked at once the client is
   known), and the grant comes with its person's `users` row in one query (`liveGrant` in `src/oauth.ts`). Three
   round trips instead of five: with 10 ms per D1 call, a refresh went from 54.0 ms to 33.2 ms and a code exchange
   from 54.2 ms to 33.1 ms. Assistants refresh every hour on every connection, so this is the busiest route after
   `/mcp`. Test: `test/speed.test.ts`, "issues tokens for a code after three D1 round trips" and "rotates a refresh
   token after three D1 round trips, and still refuses a disabled person"; "refuses an unknown client before looking
   at the code it sent" checks that the earlier read changes nothing for a wrong client. The existing tests of code
   reuse, refresh reuse, races and revoked grants (`test/oauth.test.ts`) pass unchanged.

3. **The consent screen waited for four D1 calls in a row, and the connections page for three.** Showing the consent
   screen read the request, then its client, then the sign-in, then whether the person is disabled; pressing Allow
   did the same and then wrote the batch. The request now comes with its client in one query (`ownRequest`), and the
   sign-in is checked at the same time, since neither depends on the other. Its answer, or its failure, is only used
   once the request is known to be good, so an expired request is still reported first. The connections page reads
   the list together with the disabled check, and shows it only if the person isn't disabled; after a disconnect the
   list is still read afterwards. With 10 ms per D1 call, the consent screen went from 42.8 ms to 22.1 ms, Allow from
   54.1 ms to 33.1 ms, and the connections page from 32.3 ms to 22.0 ms. Test: `test/speed.test.ts`, "shows and
   answers the consent screen after two and three D1 round trips", "still says an expired request first, even when
   checking the sign-in fails too", and "shows the connections page after two D1 round trips". The pages look the
   same: their HTML didn't change, and they were looked at in Chromium at 320px and 1200px, light and dark. One
   change in behaviour: on a request that turns out to be expired, Access may now log a refused token, which it
   didn't when the request was checked first.

Not done: the daily clean-up's `DELETE ... WHERE expires_at < ?` statements scan their tables (no index on
`expires_at`). It runs once a day from the cron, not on any route, so it was left alone.

## Accessibility pass on the shared HTML pages (December 2026)

The pages all share `page()` and its stylesheet in `src/util.ts`. Each page (info, connections, consent, development
sign-in, error) was rendered from the test harness and checked in Chromium at 320px and 1200px, light and dark: axe-core
(WCAG 2.0–2.2 A/AA and best practice) found nothing, every control has a label, and every text colour is at least
4.5:1. The defects below were found by tabbing through each page and reading its title.

1. **Keyboard focus could not be seen in dark mode (focus, contrast).** The pages left the focus ring to the browser.
   Chromium's is near-black (#101010), about 1:1 against the dark page (#151515), so in dark mode a keyboard user
   could not tell which button or link had focus (WCAG 2.4.7, 1.4.11). The stylesheet now sets `:focus-visible` to a
   2px ring in the text colour of each scheme, offset by 2px so it never sits on a button's own fill: 17:1 in light
   mode, 16:1 in dark. Test: `test/index.test.ts`, "the keyboard focus ring stands out from the page in light and in
   dark mode", which reads the served stylesheet and computes both ratios. Checked by tabbing in Chromium, light and
   dark; other browsers' rings were not looked at, but this rule replaces them.

2. **Errors and results had the title of the page that works (labels).** The title is the first thing a screen reader
   says on a new page. The development sign-in's three errors were titled "Sign in", the connections page's errors
   "Your connections", and so was the page after Disconnect. Its result sits in a `role="status"`, which is not
   announced when it is already there on load. So a failure or a disconnect opened as the plain page (WCAG 2.4.2,
   4.1.3). The errors are now titled "Can’t sign in" and "Can’t show your connections", and after a disconnect the
   title is "Disconnected – Your connections" or "Already ended – Your connections". Test:
   `test/connections.test.ts`, "titles each result and error page by what happened". Not checked with a real screen
   reader.

## Accessibility pass on the shared page styles, text size (December 2026)

Every HTML page (info, development sign-in, consent, connections, errors) is built by `page()` in `src/util.ts` with
one shared stylesheet, so that is where these were found and fixed. Each page was first run through axe-core
(WCAG 2.0 to 2.2 A and AA, and best practice) in Chromium at 320px and 1200px, light and dark. That found nothing:
labels, names, headings and text contrast already pass. The defects below were found by looking.

1. **A larger default font size in the browser didn't make the text larger (resize text).** The stylesheet set
   `body{font:16px…}`. With the browser's default at 24px, body text, buttons and inputs stayed at 16px, while the
   `rem`-sized heading and hints grew to 36px and 21px, so the small print came out larger than the text it explains.
   Body text is now `100%` of the browser's default. Test: `test/index.test.ts`, "sizes text from the browser’s
   default font size". Checked in Chromium with a 24px default: body text 24px, hints 21px. The test checks the
   style rule, not the rendered size.

2. **The focused Allow and Sign in buttons looked the same as unfocused ones (focus visible).** The stylesheet left
   the focus ring to the browser. Chromium's ring is dark on the inside and white on the outside, so on the dark
   primary buttons on the light page neither half showed (WCAG 2.4.7, and 1.4.11 for the ring's contrast). The
   stylesheet now draws `:focus-visible` as a 2px ring in the page's text colour (#1a1a1a light, #eee dark), 2px clear
   of the control. Test: `test/index.test.ts`, "draws its own focus ring". Checked in Chromium, light and dark: a
   screenshot diff of each button and table region before and after Tab now changes about 500 pixels for every
   control (the light Allow button changed about 200 before, all of it anti-aliasing at the corners), and the ring
   around Disconnect isn't clipped by its scrolling table. Only Chromium was available, so Firefox and Safari weren't
   looked at.

No third defect was found in labels, focus or contrast, so this pass stops at two.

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

2. **Every refusal at the OpenID Connect provider read "cancelled" and was never logged (silent failure).** When the
   provider sent the browser back with `error=...`, `/oidc/callback` always said "The sign-in was cancelled or refused"
   and logged nothing, so a setup fault such as `invalid_scope` (a scope in `OIDC_SCOPES` the provider won't grant) or
   `unauthorized_client` looked like the person's own choice, and the administrator had no line to find. Now
   `access_denied` keeps that message (403); `temporarily_unavailable` and `server_error` get the "try again in a
   minute" page (503, `Retry-After`); any other code gets a 502 that names the code and says to tell the
   administrator. Each is logged as `OIDC provider refused the sign-in` with the code only; `error_description` is
   never logged, because some providers put the person's email address in it. Test: `test/oidc.test.ts`, "tells a
   refusal from a setup fault or an outage at the provider". Not proven against a real provider: the codes are
   RFC 6749 §4.1.2.1's, and which ones a given provider sends for which mistake varies.

3. **A refused client secret sent the person round in circles (an error that said the wrong thing).** When the
   provider's token endpoint refused this server itself (a wrong `OIDC_CLIENT_SECRET` or `OIDC_CLIENT_ID`), every
   sign-in failed with "Go back to your assistant and try again", which can never work, and the log line said only
   `/token: HTTP 401`. `getJson` (`src/keyset.ts`) now throws `ProviderHttpError` carrying the status and the OAuth
   `error` code from the body (never `error_description`), the log line names the code, and a 401, `invalid_client`
   or `unauthorized_client` tells the person that retrying won't help and the administrator must fix the setup. Other
   failures (`invalid_grant`, an outage) still say try again. Test: `test/oidc.test.ts`, "says a refused client
   secret needs the administrator". Not proven against a real provider.

## Fault hunt, second pass (December 2026)

1. **OpenID Connect refusals from the provider left the administrator nothing to go on (silent failure).** When the
   provider sent the browser back with `error=invalid_scope` or `unauthorized_client` (a typo in `OIDC_SCOPES`, a
   client not allowed to sign in), the person was told they had cancelled, with a 403, and nothing was logged; a
   refused code exchange was logged as a bare `HTTP 400`. Now the provider's error code (never its free-text
   description, and `unrecognised` for anything that isn't an error code) is logged, the token endpoint's code is added
   to the exchange log line (`HTTP 400 invalid_client`), and only `access_denied` and the sign-in-required codes are
   put to the person; the rest get a 502 that names the code and says it is a setup problem. Tests:
   `test/oidc.test.ts`, "OpenID Connect refusals from the provider". Not proven against a real provider; the codes
   are those of RFC 6749 §4.1.2.1 and OpenID Connect Core §3.1.2.6.

2. **A refused Cloudflare Access sign-in looked like no sign-in at all (silent failure).** When Access passed a token
   that this server refused (`ACCESS_AUD` copied from another Access application, the wrong `ACCESS_TEAM_DOMAIN`, an
   expired token), the person was told they weren't signed in and nothing was logged. Each refusal now logs one line
   naming the check that failed (`aud`, `iss`, `sub`, or the signature, key or expiry), never the token, its subject
   or its email, and the consent and connections pages say the sign-in may have been refused and that the logs say
   why. A request with no token at all still logs nothing. Test: `test/identity.test.ts`, "logs which check refused
   an Access token, and nothing from the token". The signature, key and expiry checks are still reported as one
   reason, because `verifyRs256` in `src/jwt.ts` is shared with OpenID Connect and answers only yes or no.

3. **One junk entry in a provider's key set broke every sign-in.** If the Cloudflare Access or OpenID Connect key set
   held anything but objects in `keys` (a `null`, a number), the next lookup threw a TypeError, and every sign-in got
   the generic "Something went wrong" page although the real keys were there. Entries that aren't objects are now
   skipped when the key set is fetched (`src/keyset.ts`), for both providers. Test: `test/identity.test.ts`, "Access
   skips key set entries that are not objects".

Not fixed, and already failing on the default branch before this work: `npm run lint` stops at
`scripts/unused-exports.ts`, which flags `MIN_RSA_BITS` and `decodeJson` in `src/jwt.ts` (exported, used only in
that file). ESLint itself passes. Drop the two `export` keywords to make `npm run check` pass again.
