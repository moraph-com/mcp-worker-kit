# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Upgrading

- **The Worker refuses to start** with a tool whose name is longer than 64 characters. The audit trail keeps 64
  characters of the name, so two tools whose names shared their first 64 were recorded as one, and `audit_log` showed
  the wrong tool. Shorten the name. Prompts and resources already had this limit.

### Added

- `npm run test:workerd` also checks links in tool results in Cloudflare's runtime: `search_notes` returns a
  `resource_link` for each note it finds, and the official SDK client reads the first one.
- `npm run lint` also fails on an export in `src/` that nothing outside its own file imports
  (`scripts/unused-exports.ts`). Mark one meant for adopters with a `@public` tag in its doc comment.

### Changed

- Fifteen names that only their own file used are no longer exported, among them `devProvider`, `noProvider`,
  `verifyIdToken`, `redirectMatches` and the client metadata cache limits. The resource and prompt types adopters
  write against (`ResourceContents`, `ResourceText`, `ResourceBlob`, `ResourceAnnotations`, `PromptArgument`) stay
  exported, marked `@public`.

### Fixed

- `/oidc/callback` logs which check refused an ID token (`check` on the `OIDC ID token refused` line), never the token
  or its claims. When a setting is to blame (the token's `iss`, `aud` or `azp` doesn't match `OIDC_ISSUER` or
  `OIDC_CLIENT_ID`), the person gets a 502 saying the administrator must fix the setup, not a 401 asking them to try
  again.
- An `OIDC_ISSUER` that isn't an https URL (no scheme, `http://`, a query or fragment) gets a 500 page naming the
  setting and the log line `OIDC_ISSUER is not an https URL`, and nothing is fetched. It used to look like an outage
  (503, "try again in a minute"), and an `http://` issuer's discovery document was fetched in the clear.
- `/oauth/revoke` answers a body it can't read (broken JSON, a JSON array, over 16 KB) with 400 `invalid_request`, as
  `/oauth/token` does. It answered 401 `invalid_client` "Unknown client.", for a client whose id was fine.
- The development sign-in keeps people apart whatever script their names use. It built the account id from a-z and 0-9
  only, so every name without them ("Иван", "Анна", "李雷") was one account, `dev:-`, and the second person to sign in
  got the first one's notes and connections without being told. A name with no letter or digit is now refused with a
  message saying so. Names in a-z and 0-9 keep the ids they had.
- On a narrow screen (320 CSS pixels) the info page at `/` and the connections page no longer scroll sideways. Their
  tables were wider than the screen, so the whole page scrolled and the Disconnect buttons were off-screen (WCAG 1.4.10
  Reflow). Each table now scrolls in its own labelled region, which can be focused to scroll it from the keyboard.
- Tool names over 64 characters are refused at startup instead of being cut short in the audit trail. Tools, prompts
  and resources share one name rule (`src/names.ts`), with the audit trail's 64-character limit beside it.
- A sign-in provider's key set with an entry that isn't an object (a `null`, a number) no longer makes every sign-in
  fail with a generic error: such entries are skipped.

## [0.7.0] - 2026-12-20

### Upgrading from 0.6

Your own tools, prompts and resources may need a change. Each of these used to pass and now doesn't:

- **The Worker refuses to start** with a tool whose `inputSchema` has a `pattern` without a `maxLength` beside it, or
  a pattern that repeats a repeating group (`(a+)+`). It also refuses an invalid `pattern` anywhere in a tool schema, a
  bound that isn't a number, an `outputSchema` that isn't `type: "object"`, and a `write: true` tool that says
  `readOnlyHint: true`. The error names the tool. Add the `maxLength`, simplify the pattern or fix the hint.
- **More of each schema is enforced.** `const`, `exclusiveMinimum`/`exclusiveMaximum`, `pattern` and the formats
  `date-time`, `date`, `email`, `uri` and `uuid` were passed to clients unchecked; now arguments that don't fit them
  are refused, and results that don't fit a tool's `outputSchema` get the generic error.
- **Lists come in pages of 100** (`LIST_PAGE_SIZE`). Clients that follow `nextCursor`, as the MCP spec says they
  should, see everything; a cursor the server didn't give is now refused with `-32602` instead of ignored.
- **Malformed prompt messages and resource reads** (a missing `mimeType`, both `text` and `blob`) get the generic
  error instead of reaching the client.

### Added

- **Structured tool results.** Tools can declare an `outputSchema` (MCP 2025-06-18+), listed by `tools/list` so
  clients know the shape of `structuredContent`. Every result is checked against it as the JSON the client gets (so
  `NaN` or a `toJSON()` can't slip past): one that doesn't fit is treated as a bug in the tool, so the assistant gets
  the generic failure message and the mismatch is logged. `server_time`, `search_notes` and `create_note` have one as
  examples. A field the schema doesn't list is reported as "isn't a known field".
- **Links in tool results.** Tools can add links to resources (`links`, sent as MCP `resource_link` content after the
  text), only to clients on MCP 2025-06-18 or later, which accept them. Each link must have a string `uri` and `name`,
  and only its known fields are sent. `search_notes` links each note it found to `note://<id>`.
- **Binary content.** A resource's `read` may return `{ blob }` with a `Uint8Array` (an image, a PDF). Prompts can
  share images (`userImage`), audio (`userAudio`, for clients on MCP 2025-03-26 or later; an older one gets an error
  that says so) and binary attachments (`userResource` with a `Uint8Array`). Bytes go out base64-encoded, with the
  runtime's native encoder where there is one. A malformed read or message (neither `text` nor `blob`, both, a missing
  `mimeType`, an unknown role or content type) gets the generic error and is recorded as a failure.
- **Icons** (MCP 2025-11-25): tools, prompts, resources, templates and the server can each list `icons`. Only `https:`
  and inline `data:image/` sources are accepted, without control characters, checked when the Worker starts.
- **Resource hints.** Resources and templates can carry annotations (`audience`, `priority`, `lastModified`, which
  must be a real date and time), and a fixed resource its `size` in bytes, sent with the listings.
- **More of JSON Schema checked.** The argument and result checker understands `const`,
  `exclusiveMinimum`/`exclusiveMaximum`, `pattern` and `format` (`date-time`, `date`, `email`, `uri`, `uuid`, checked
  exactly as the official SDK checks them), which it used to pass on unchecked.
- **Startup checks on what clients are told.** The Worker refuses to start with a tool schema a client couldn't
  compile (an invalid `pattern` anywhere in it, a bound that isn't a number), an `inputSchema` pattern without a
  `maxLength` or with a repeated repeating group, an `outputSchema` that isn't `type: "object"`, a write tool that
  says `readOnlyHint: true` (which a client could run without asking), a read-only tool that says it's destructive, or
  an unknown or non-boolean tool hint. The tool checks are in `toolProblem` (`src/tools/index.ts`).
- **Paged lists.** `tools/list`, `prompts/list`, `resources/list` and `resources/templates/list` come in pages of
  `LIST_PAGE_SIZE` (100) with a `nextCursor` while more remain. A cursor names the last item sent, so a listing carries
  on from the same place if what the caller may see changes between pages. A cursor naming no item gets `-32602`.
  `npm run smoke` follows the pages, so it counts every item.
- `kit://server/about` also lists the resources and templates the caller can read, and the `instructions` sent on
  `initialize` point to it when the caller can read it.
- The signed-in person's name in the `instructions` is cleaned to one line of at most 100 characters, so a name from
  the identity provider can't add instructions of its own. `clean()` now also turns C1 control characters and Unicode
  line separators into spaces.
- **Tests with the official client.** `npm test` runs the MCP SDK client against the server in-process
  (`test/sdk.test.ts`): tools with their output schemas checked by the SDK, links, binary resources, images, audio and
  attachments in prompts, resource hints and icons, on `/public` and signed in. `test/formats.test.ts` checks the
  kit's formats against ajv-formats itself on 60 sample values.

### Changed

- README: the Features list, the Security model, the Limits (the checker covers part of JSON Schema) and the tool
  and resource examples cover the additions above. SECURITY.md names result checking and the startup checks in its
  scope.

## [0.6.1] - 2026-12-19

### Added

- The home page links to the connections page (#106).
- `npm run test:workerd` also ends the SDK client's connection on the connections page and checks the client is refused
  afterwards, in Cloudflare's runtime (#107).

### Changed

- The template matching speed test allows one second instead of 100 ms, so it doesn't fail on a busy machine; the
  slow pattern it guards against takes seconds on far shorter input (#108).
- A test checks that the version the server reports (`SERVER.version`) is the package version.

## [0.6.0] - 2026-12-19

A connections page where people see and end their own assistant connections, and the daily clean-up checked in
Cloudflare's runtime. **Apply `migrations/0004_oidc_login_network.sql` (`npm run db:migrate`) before deploying.**

### Added

- A connections page at `/oauth/continue/connections`: a signed-in person sees the assistants connected to their
  account (name, access, when connected and last used) and disconnects any of them. Only their own connections are
  shown or can be ended, the form works only from the page, and disconnecting ends the tokens at once. The consent
  screen links to it. Under OpenID Connect, signing in for this page needs no connection request, so those sign-ins
  are limited per network (60 open at once). **Apply `migrations/0004_oidc_login_network.sql` before deploying.**

### Added

- `npm run test:workerd` also runs the daily clean-up (the cron handler) in Cloudflare's runtime, after the other checks
  have written grants, notes and audit rows, so a clean-up statement real D1 refuses fails before a release.

## [0.5.4] - 2026-12-18

Checks with the official MCP SDK client, CI running them, and updated development dependencies. Nothing changes in the
Worker itself. No new migration.

### Added

- `npm run test:workerd` also connects the official MCP TypeScript SDK client and uses every feature on `/public`
  (tools, prompts, resources, templates, completions), so a change a real MCP client can't work with fails before a
  release. The SDK is a development dependency only; the kit still has no runtime dependencies.
- `npm run test:workerd` also signs the SDK client in to `/mcp` through the kit's OAuth server, the way an assistant
  does (discovery, dynamic registration, PKCE, consent, token exchange), then calls a write tool and a signed-in
  prompt.
- CI runs `npm run test:workerd` once per run (Node 24) (#98).
- The README shows how to connect from your own code with the official MCP SDK, in a type-checked example (#101).

### Security

- The lockfile takes `semver` 7.8.6, for a moderate denial-of-service advisory in a development dependency (#99). The
  deployed Worker has no runtime dependencies and was never exposed.

### Changed

- CI: pull requests from forks always run on GitHub-hosted runners, never self-hosted (#95).
- Development dependencies updated within their ranges, Wrangler 4.176 among them (#100).

## [0.5.3] - 2026-12-18

Sign-in hardening: day-old cached keys are no longer trusted during an outage, and OpenID Connect sign-in can only be
started while connecting an assistant. No new migration.

### Security

- Cached signing keys (Cloudflare Access and OpenID Connect) and the OpenID Connect discovery document carry sign-in
  through a provider outage for at most a day (`MAX_STALE_SECONDS`). After that, sign-in answers "try again" instead of
  trusting day-old keys, so a key the provider revoked during a long outage stops working.

### Changed

- OpenID Connect sign-in (`/oidc/login`) can only be started by a browser with a connection request in progress from
  `/oauth/authorize`, which is limited per network. Requests straight to `/oidc/login` are refused and store nothing,
  so the sign-in table can't be filled without the optional `RATE_LIMITER`.

## [0.5.2] - 2026-12-18

Refused prompt requests in the audit trail, the error page on the OpenID Connect pages, accurate docs, and
`npm run test:workerd`. No new migration.

### Added

- `npm run test:workerd` runs the smoke check against the Worker in Cloudflare's runtime (`wrangler dev`), with every
  migration applied to a fresh local D1.

### Fixed

- Refused prompt requests are recorded in the audit trail, as refused tool calls and resource reads already were: a
  prompt hidden from the caller, and bad or missing arguments (with a fixed message, never the caller's input). A name
  that matches no prompt is still not recorded.
- An unexpected error on the OpenID Connect pages (`/oidc/`) answers with the error page, like the other sign-in pages,
  instead of plain JSON.
- Documentation: the secrets list includes `OIDC_CLIENT_SECRET`; Entra ID sign-in needs `OIDC_ALLOW_ANY_USER=1`
  (it sends no `email_verified`); the failure table lists the OpenID Connect log lines; an outdated milestone link is
  gone.

## [0.5.1] - 2026-12-18

Security fixes for OpenID Connect sign-in. If you use it, upgrade from 0.5.0. No new migration.

### Fixed

- OpenID Connect sign-in, from a second independent review of 0.5.0:
  - The allowlist is checked again on every consent screen, tool call and refresh, not only at sign-in, so removing a
    domain or address from `OIDC_ALLOWED_DOMAINS` or `OIDC_ALLOWED_EMAILS` ends those connections at once.
    Connections made under another provider end when OpenID Connect takes over.
  - Under Google, admission by domain also needs the `hd` (hosted domain) claim to match, because Google keeps a
    personal account made with a company address marked verified after the person has left the company.
  - "Not you?" now makes the provider sign someone in afresh (`prompt=login`) instead of returning the same person.
  - Emails must be plain ASCII to match the allowlist or `ADMIN_EMAILS` (a look-alike such as the Kelvin sign lowered
    to `k`). Keys under 2048 bits are refused even when padded with leading zero bytes. A return path outside
    printable ASCII falls back to `/` instead of failing the sign-in. `/oidc/logout` is rate limited.
  - The README no longer suggests `users.roles` for admins under Entra ID, which the provider never read.

## [0.5.0] - 2026-12-18

Built-in OpenID Connect sign-in, so teams on Okta, Auth0, Microsoft Entra ID, Google or Keycloak no longer write their
own identity provider. **Apply `migrations/0003_oidc.sql` (`npm run db:migrate`) before deploying.**

### Added

- OpenID Connect sign-in (`src/oidc.ts`): set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and the secret `OIDC_CLIENT_SECRET` to
  sign people in through Okta, Auth0, Microsoft Entra ID, Google, Keycloak or any other OpenID Connect provider,
  instead of writing an `IdentityProvider`. Authorization Code flow with PKCE, a browser-bound `state` and a `nonce`;
  the ID token is checked for an RS256 signature from the provider's key set, issuer, audience and `azp`, expiry and
  nonce. Nobody can sign in until `OIDC_ALLOWED_DOMAINS` or `OIDC_ALLOWED_EMAILS` says who may (verified emails), or
  `OIDC_ALLOW_ANY_USER=1` for a provider that already limits sign-in. `ADMIN_EMAILS` applies only to verified emails.
  The consent screen offers "Not you?" to sign out. **Apply `migrations/0003_oidc.sql` before deploying.**

## [0.4.1] - 2026-12-18

Fixes from independent reviews of 0.4.0. No new migration.

### Fixed

- `npm run smoke` now checks that the database answers (one read-only sign-in lookup), so a missing D1 binding, a wrong
  `database_id` or unapplied migrations fail the check instead of passing all of it. It also gives up on a request after
  15 seconds, reports redirects instead of following them, and runs when the checkout is reached through a symlink or a
  path with spaces (it used to print nothing and exit 0 there).
- A Deny on the consent page that arrives after an Allow in another tab has already answered the request now shows
  "already answered" instead of also sending `access_denied` to the assistant, which had already been given a code.
  The approval also checks again, inside its transaction, that the request hasn't expired.

## [0.4.0] - 2026-12-18

A post-deploy smoke check, filters on the audit log, and steadier behaviour when the database or the server fails. No
new migration.

### Added

- `audit_log` (admins) filters by `kind` (`tool`, `prompt` or `resource`) and `failed_only`, so a reviewer can list
  just the refusals and failures, or just the resource reads.
- `npm run smoke -- <url>` checks a deployed server without signing in: the home page, both OAuth metadata documents,
  `initialize`, the public tools, resources and prompts on `/public`, and the 401 sign-in challenge on `/mcp`. It
  prints a ✓ or ✗ for each with what was wrong, exits 1 on any failure, and creates nothing.

### Changed

- When a write tool fails for an unexpected reason, the assistant is told the change may already have been made and to
  check before trying again, instead of "Try again shortly", so a retry after a timeout no longer makes the change
  twice. Read tools keep the old message.

### Fixed

- A database failure while refreshing a token, or exchanging a code, no longer ends the person's connection when it
  happens before the new tokens are saved. The token is claimed and the new pair written in one transaction, so such a
  failure rolls back and the client's retry works instead of being taken for theft (#56). If the save succeeds but the
  answer is lost on the way back, the retry still counts as reuse and ends the connection, as before.
- A failed write of a connection's "last used" time no longer fails the `/mcp` request; it is recorded after the
  answer and logged if it fails (#62).
- An unexpected error while handling a request answers in that route's own format (JSON-RPC on `/mcp` and `/public`,
  an OAuth error on the token, registration and revocation endpoints, the error page elsewhere), with CORS headers and
  one log line, instead of Cloudflare's HTML error page (#63).
- Approving a connection request saves the grant and code and ends the request in one transaction. A failed save no
  longer leaves the person an "expired" page with no way to press Allow again, and two Allow presses at the same moment
  can no longer issue two codes for one request (#57).
- During a Cloudflare Access outage, the consent page no longer says "You aren't signed in" and blames the setup. When
  Access's signing keys can't be fetched and none are cached, it answers 503 "Sign-in couldn't be checked just now. Try
  again in a minute." with `Retry-After: 60`, and the failure is logged. A token that fails the check still gets 401.

## [0.3.0] - 2026-12-18

Suggestions while people fill in prompts and resource addresses, a rate limit per signed-in connection, and prompts
that attach data instead of pasting it. No new migration.

### Added

- The home page lists resources and templates by address, alongside tools and prompts.
- Argument completions (MCP `completion/complete`): suggestions for prompt arguments and resource template variables
  while the person types, for prompts and templates the caller can see, at most 100 at a time. Examples: the `focus`
  argument of `review_my_notes` and the `id` of `note://{id}` (only notes the caller can read).

### Changed

- `review_my_notes` attaches each note as an embedded resource (`note://<id>`, the same text `resources/read` gives)
  instead of pasting the notes into its request, so clients show them as data rather than as the person's own words.
  New helper: `userResource()` in `src/prompts/types.ts`.
- The optional `RATE_LIMITER` binding now also limits signed-in `/mcp` requests, keyed by connection rather than by
  network, so one busy assistant can't slow down others that share its network. Completions, which arrive on every
  keystroke, are covered.

## [0.2.0] - 2026-12-18

Every MCP 2025-11-25 server feature a stateless server can offer: prompts and resources join tools, and assistants can
connect with a Client ID Metadata Document instead of registering. **Apply `migrations/0002_client_metadata.sql`
(`npm run db:migrate`) before deploying.**

### Added

- Resources (MCP server/resources): `resources/list`, `resources/templates/list` and `resources/read`, with the same
  access rules as tools, level-1 URI templates, "not found" for hidden and missing resources alike, and each read in
  the audit trail. Examples: `kit://server/about` and `note://{id}`. See "Adding resources" in the README.
- Prompts (MCP server/prompts): `prompts/list` and `prompts/get`, with the same access rules as tools, argument checks
  before a prompt runs, and two examples, `find_notes` (public) and `review_my_notes` (signed in, reads only the
  person's own notes). `initialize` declares the prompts capability when there are any. See "Adding prompts" in the
  README.
- Client ID Metadata Documents (MCP 2025-11-25 authorization): an assistant can use an https URL as its `client_id`
  instead of registering, and the server fetches the document at that URL for its name and redirect URIs. The fetch
  has a 5-second, 5 KB limit, follows no redirects and is limited per network (30 an hour), the document is cached for its `max-age` (one minute to one
  day), only public clients are accepted, and the consent screen shows the URL's host. The authorization server
  metadata says `client_id_metadata_document_supported: true`. Apply the new migration
  (`migrations/0002_client_metadata.sql`) before deploying.

### Changed

- A read-only connection that calls a write tool now gets HTTP 403 with a `WWW-Authenticate` step-up challenge
  (`error="insufficient_scope"`, `scope="read write"`) instead of a tool error, so the client can ask for
  the `write` scope without the person reconnecting by hand. The tool still doesn't run, and the refusal is still in
  the audit trail. Inside a batch the refusal stays a tool error.

### Fixed

- Text arguments are cut to their limit by Unicode character, as the argument checker counts them, not by
  UTF-16 unit. A note title full of emoji is no longer saved at half length ending in a broken character.

## [0.1.0] - 2026-10-19

First public release.

### Added

- Remote MCP server on Cloudflare Workers: Streamable HTTP with stateless JSON responses, protocol versions
  2024-11-05 to 2025-11-25 (checked through the `MCP-Protocol-Version` header), notifications, and batches for the
  versions that have them.
- `/public` endpoint for anonymous use and `/mcp` endpoint behind OAuth.
- OAuth 2.1 authorization server: protected-resource and authorization-server metadata, dynamic client registration,
  authorization code with PKCE S256, rotating refresh tokens with reuse detection, revocation, and resource indicators
  at both authorize and token. Tokens are bound to the resource they were issued for. Loopback redirect URIs match on
  any port. Codes and refresh tokens are claimed atomically, so a race counts as reuse. Connections last at most
  `GRANT_MAX_DAYS`. Every secret is stored as its SHA-256 only.
- Authorization errors are shown on a page with a link back instead of an automatic redirect, so open registration
  can't turn the server into an open redirector (RFC 9700 §4.11.2). The consent screen warns when the assistant
  returns to a loopback address or an app scheme.
- `IdentityProvider` interface, with Cloudflare Access JWT verification (RS256 only, JWKS cached with throttled,
  time-limited refetches, roles re-read on every call) and a localhost-only development sign-in.
- Tool model with `public`, `signed_in` and custom access rules, a `write` flag tied to the `write` scope, and
  `inputSchema` enforced (own properties only) before a tool runs. Tool names are checked at startup.
- Audit trail of every tool call, refusals included. It never stores arguments, results or caller-chosen text. A
  daily clean-up cron removes expired rows, grants and audit records older than `AUDIT_DAYS`, and registered clients
  that never connected. `my_connections` lists live connections only.
- `Origin` check on the MCP endpoints (403 for origins outside `ALLOWED_ORIGINS`).
- Abuse limits: request bodies capped and counted in bytes while reading (forms included). Registrations and pending
  authorization requests are limited per network (IPv4 address or IPv6 /64, salted with `IP_SALT`). An optional
  Workers Rate Limiting binding covers the anonymous endpoints.
- Example tools: `server_time`, `search_notes`, `create_note`, `audit_log`, `my_connections` and `revoke_connection`.
- Tooling: TypeScript type checks, ESLint (typescript-eslint, type-aware), Prettier, `node:test` suite against an
  in-memory D1, CI on Node 22 and 24 with SHA-pinned actions, Dependabot, issue and PR templates, Code of Conduct.

[Unreleased]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.5.4...v0.6.0
[0.5.4]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/moraph-com/mcp-worker-kit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/moraph-com/mcp-worker-kit/releases/tag/v0.1.0
