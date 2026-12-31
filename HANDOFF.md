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
