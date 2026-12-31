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
