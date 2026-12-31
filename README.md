# Fusion Center Labs — mcp-worker-kit

A remote MCP server on Cloudflare Workers: OAuth 2.1 with PKCE, read/write consent, pluggable sign-in (Cloudflare Access and OpenID Connect built in) and an audit trail.

[![CI](https://github.com/moraph-com/mcp-worker-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/moraph-com/mcp-worker-kit/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-informational.svg)](https://modelcontextprotocol.io/specification/2025-11-25)
![Platform: Cloudflare Workers](https://img.shields.io/badge/platform-Cloudflare%20Workers-orange.svg)

> Part of the Moraph portfolio · Open work: [issues](https://github.com/moraph-com/mcp-worker-kit/issues) · Initiative: [moraph-com/mcp-worker-kit#25](https://github.com/moraph-com/mcp-worker-kit/issues/25)

## Overview

A remote [Model Context Protocol](https://modelcontextprotocol.io) server on Cloudflare Workers, with OAuth 2.1 sign-in,
permission tiers and an audit trail. Connect Claude, ChatGPT, Cursor or any MCP client to your data. The assistant acts
as the person using it and never goes further than that person may. It serves every MCP feature a stateless server
can: tools, prompts, resources and argument completions, each with the same access rules and recorded in the audit
trail (completions aside).

Extracted from the MCP server behind [mcp.moraph.com](https://mcp.moraph.com), with Moraph's own tools, accounts and
data taken out.

It is for teams that want to connect AI assistants (Claude, ChatGPT, Cursor or any MCP client) to their own data behind their existing sign-in. It is a starting point you deploy to your own Cloudflare account, not a hosted service. The current release is [v0.7.0](https://github.com/moraph-com/mcp-worker-kit/releases/tag/v0.7.0) (2026-12-20); see [CHANGELOG.md](CHANGELOG.md).

The kit is published by Fusion Center Labs, the open-source work of the [Moraph Fusion Center](https://www.moraph.com/fusioncenter), Moraph's engineering unit.

## Features

- **Two endpoints.** `/public` needs no sign-in and serves public tools. `/mcp` needs an OAuth token and adds what the
  signed-in person's account may see and do.
- **OAuth 2.1 the way the MCP spec asks for it.** Discovery metadata (RFC 9728, RFC 8414), dynamic client registration
  (RFC 7591), authorization code with PKCE S256 only, rotating refresh tokens with reuse detection, revocation
  (RFC 7009), and audience-bound tokens (RFC 8707).
- **Bring your own sign-in.** The server never checks a password. A small `IdentityProvider` interface asks your existing
  sign-in who the person is. Cloudflare Access and OpenID Connect (Okta, Auth0, Entra ID, Google, Keycloak) are built in.
- **Read by default, write by consent.** People always grant `read`. `write` is a separate checkbox on the consent
  screen, and read-only connections never see write tools. One deliberate exception: `my_connections` and
  `revoke_connection` work on read-only connections too, so a person can always end their own connections from the
  assistant.
- **Arguments checked before tools run.** Each tool's `inputSchema` is enforced, so a tool only ever sees arguments that
  fit it. Mistakes go back to the assistant as a message it can act on.
- **Every call recorded, never its contents.** `tool_calls` keeps who, which tool, the outcome and the time taken,
  refusals included. Prompt requests and resource reads are recorded the same way, as `prompt:<name>` and
  `resource:<name>`. It never stores arguments, addresses, results or anything else the caller typed.
- **Small and dependency-free.** TypeScript, D1 and no runtime dependencies. It's small enough to read in one
  sitting, and every module explains its design decisions with the RFC or MCP spec section behind them.
- **Example tools.** `server_time`, `search_notes`, `create_note`, `audit_log`, `my_connections` and `revoke_connection` (`src/tools/examples.ts`).
- **A connections page.** At `/oauth/continue/connections`, a signed-in person sees every assistant connected to their
  account and disconnects any of them, without needing the assistant's help. The consent screen links to it.
- **Prompts.** Message templates the person picks in their assistant, with the same access rules as tools. Examples:
  `find_notes` and `review_my_notes` (`src/prompts/examples.ts`).
- **Resources.** Data an assistant reads by URI, fixed (`kit://server/about`) or through a template (`note://{id}`),
  with the same access rules and recorded in the audit trail (`src/resources/examples.ts`).
- **Structured, rich results.** A tool can declare an `outputSchema`, and its results are checked against it before
  they're sent. It can also link to resources the client can open. Resources can be text or binary (an image, a PDF),
  and prompts can include images, audio (MCP 2025-03-26 and later) and attachments. Tools, prompts, resources and the
  server can carry icons, and resources hints such as audience and priority.
- **Paged lists.** `tools/list`, `prompts/list` and the resource lists come in pages of `LIST_PAGE_SIZE` (100,
  `src/config.ts`), with a `nextCursor` while more remain, so each answer stays small however many tools a server has.
- **Four MCP versions.** 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25. A client gets only what its version can
  read: no resource links or audio for older ones.
- **Daily clean-up.** A cron trigger (`17 4 * * *`) removes expired OAuth rows, old grants and audit records older than 13 months.

## Tech stack

- **Language:** TypeScript (no runtime dependencies), checked with `tsc`, ESLint (type-aware typescript-eslint) and Prettier.
- **Runtime:** Cloudflare Workers (`wrangler.jsonc`, `compatibility_date` 2026-10-01, observability on).
- **Cloudflare bindings:** D1 database `DB` (`mcp-worker-kit`, migrations in `migrations/`); cron trigger for the daily clean-up; optional Workers Rate Limiting binding `RATE_LIMITER` (commented out by default).
- **Protocols:** MCP Streamable HTTP (stateless JSON, protocol versions 2024-11-05 to 2025-11-25), OAuth 2.1 (RFC 9728, RFC 8414, RFC 7591, RFC 7009, RFC 8707, PKCE S256).
- **Sign-in:** Cloudflare Access or OpenID Connect (both built in), or your own `IdentityProvider`.
- **Tests:** `node:test` against an in-memory D1 stand-in built on `node:sqlite`; Node 22.18 or later.

## Repository structure

```
src/                 Worker source (routes, MCP endpoint, OAuth server, identity providers, config, utilities)
src/tools/           Tool type, argument checking, example tools and the tool list
src/prompts/         Prompt type, example prompts and the prompt list
src/resources/       Resource and template types, example resources and the resource lists
migrations/          D1 schema (0001_init.sql, then 0002_...), with what each column is for
scripts/             smoke.ts (`npm run smoke`), unused-exports.ts (`npm run lint`), and sdk-check.ts, sdk-oauth-check.ts and test-workerd.ts (`npm run test:workerd`)
test/                node:test suites for OAuth, MCP, identity and validation, plus the in-memory D1 stand-in
.github/             CI workflow, Dependabot config, issue forms and PR template
wrangler.jsonc       Worker configuration: D1 binding, cron, vars, optional rate limiter
```

| File                       | What                                                                                     |
| -------------------------- | ---------------------------------------------------------------------------------------- |
| `src/index.ts`             | Routes, the `Origin` check, the optional rate limiter, the daily clean-up cron           |
| `src/mcp.ts`               | JSON-RPC over Streamable HTTP (stateless JSON), `toolsFor()`, the audit record           |
| `src/oauth.ts`             | The authorization server and `authenticate()`                                            |
| `src/clientmeta.ts`        | Client ID Metadata Documents: which URLs may be fetched, the fetch, the document's rules |
| `src/identity.ts`          | `IdentityProvider`, Cloudflare Access, the development sign-in                           |
| `src/oidc.ts`              | OpenID Connect sign-in: discovery, PKCE, ID token checks, sessions                       |
| `src/tools/`               | Tool type, argument and result checks (`validate.ts`, `formats.ts`), examples, the list  |
| `src/prompts/`             | Prompt type, example prompts, the prompt list                                            |
| `src/resources/`           | Resource and template types, URI template matching, example resources, the lists         |
| `src/config.ts`            | Server name, scopes, instructions, every lifetime, time limit and rate limit             |
| `src/icons.ts`             | The icon type, and the startup check that each icon is safe to send                      |
| `src/util.ts`              | Hashing, the byte-capped body reader, per-network keys, JSON and strict-CSP HTML helpers |
| `migrations/0001_init.sql` | Tables, with what each column is for                                                     |
| `migrations/000N_*.sql`    | Later: `0002` client metadata expiry, `0003` OpenID Connect sign-in, `0004` its limit    |

## Getting started

### Prerequisites

Node 22.18 or later (`engines` in `package.json`) and a Cloudflare account. Sign Wrangler in to it first with
`npx wrangler login`.

### Install and deploy to your account

```sh
git clone https://github.com/moraph-com/mcp-worker-kit && cd mcp-worker-kit
npm install
npx wrangler d1 create mcp-worker-kit        # put the printed database_id in wrangler.jsonc
npm run db:migrate
npx wrangler secret put IP_SALT              # any long random string, e.g. from `openssl rand -hex 32`
npx wrangler deploy
npm run smoke -- https://mcp-worker-kit.<your-subdomain>.workers.dev   # checks it answers as MCP clients expect
```

Your server is now at `https://mcp-worker-kit.<your-subdomain>.workers.dev`, and `/public` works straight away.
`npm run smoke` reads the home page, the OAuth metadata, `/public`, the sign-in challenge on `/mcp`, and one sign-in
lookup that has to read the database, so a missing database or unapplied migrations show up. It prints a ✓ or ✗ for
each with what was wrong and exits 1 if any failed. Each request has a 15-second limit and a redirect is reported, not
followed. It creates nothing, so it is safe to run against production. To let
people sign in, set up an identity provider ([below](#plugging-in-your-sign-in)).

Tokens are bound to the host they were issued on. If you add a custom domain, connect assistants through that domain:
tokens issued there won't work on the `workers.dev` address, and the reverse is true too.

### Try it locally

```sh
cp .dev.vars.example .dev.vars                # turns on DEV_LOGIN=1, the name-only development sign-in
npm run db:migrate:local
npm run dev                                   # http://localhost:8787
npm run smoke -- http://localhost:8787        # in another terminal: the same checks as after a deploy
```

`DEV_LOGIN=1` turns on a name-only sign-in form. It works only on `localhost` and `127.0.0.1`, whatever the setting
says. Never set it anywhere else.

### Environment variables and secrets

| Setting                                | Where                            | What                                                                              |
| -------------------------------------- | -------------------------------- | --------------------------------------------------------------------------------- |
| `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`     | `vars` in `wrangler.jsonc`       | Turn on Cloudflare Access sign-in ([below](#plugging-in-your-sign-in))            |
| `ADMIN_EMAILS`                         | `vars`                           | Comma-separated emails with the `admin` role under Access or OpenID Connect       |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`        | `vars`                           | Turn on OpenID Connect sign-in ([below](#plugging-in-your-sign-in))               |
| `OIDC_CLIENT_SECRET`                   | `wrangler secret put`            | The OpenID Connect client secret, for a confidential client                       |
| `OIDC_ALLOWED_DOMAINS`, `_EMAILS`      | `vars`                           | OIDC sign-in allowlist (verified emails): required unless `OIDC_ALLOW_ANY_USER=1` |
| `OIDC_SCOPES`                          | `vars`                           | Scopes asked of the provider (default `openid email profile`)                     |
| `OIDC_ALLOW_ANY_USER`                  | `vars`                           | `1`: anyone the provider signs in, only for a provider that limits sign-in        |
| `ALLOWED_ORIGINS`                      | `vars`                           | Browser origins allowed to call `/mcp` and `/public` besides this one, or `*`     |
| `IP_SALT`                              | `wrangler secret put`            | Salt for the per-network keys stored with registrations and sign-in attempts      |
| `RATE_LIMITER`                         | `ratelimits` in `wrangler.jsonc` | Optional rate limit: anonymous endpoints per network, `/mcp` per connection       |
| `DEV_LOGIN`                            | `.dev.vars` only                 | `1` turns on the development sign-in, on localhost only                           |
| Lifetimes, limits, scopes, server name | `src/config.ts`                  | Access token 1 h, connection 30 days max, sign-in 8 h, clock skew 60 s, …         |

### Tests and checks

```sh
npm test               # node:test against an in-memory D1 stand-in (node:sqlite); Node 22.18+ runs the TypeScript directly
npm run typecheck
npm run lint           # ESLint with type-aware typescript-eslint rules, then the unused-export check
npm run format         # Prettier, rewrites files (format:check only checks)
npm run check          # typecheck, lint, format check and tests: what CI runs, less the bundle step and test:workerd
npm run test:workerd   # smoke check + the official MCP SDK client, against the Worker in Cloudflare's runtime
```

The tests drive the real `fetch` handler through the full flows: registration rules, the PKCE flow, the wrong
verifier, code reuse, refresh rotation and reuse detection (including two requests racing, with simulated D1 latency),
grant lifetimes, token audience, revocation, open-redirect and consent protections, `Origin` checks, scope filtering,
refusals, argument checking (including prototype-named keys), JSON-RPC edge cases, protocol versions, the audit trail,
Access JWT verification (tampered, expired, wrong-audience, `alg: none` and HS256-confusion tokens) and the dev sign-in's
localhost lock.

`npm run test:workerd` covers what the in-memory tests can't: it applies every migration to a fresh local D1, starts
the Worker with `wrangler dev` (Cloudflare's own runtime), runs `npm run smoke` against it, and then connects the
official MCP TypeScript SDK client (`@modelcontextprotocol/sdk`, a development dependency) to use every feature on
`/public` as a real assistant would: tools, prompts, resources, templates and completions. Last, the SDK connects to
`/mcp` the whole way an assistant signs in: discovery, dynamic client registration, PKCE, the consent screen (played
through the development sign-in, which this local server turns on) and the token exchange, then calls a write tool and
a signed-in prompt. The person then disconnects that assistant on the connections page, and the SDK client must be
refused. Finally it runs the daily clean-up (the cron handler) once, in the real runtime. It takes about a minute,
so it isn't part of `npm test`. Run it before a release and after changing migrations or dependencies.

## Deployment

This repository is a template: each adopter deploys it to their own Cloudflare account with `npm run deploy` (`wrangler deploy`), after `npm run db:migrate` applies the D1 migrations remotely. The secrets are `IP_SALT` (`npx wrangler secret put IP_SALT`) and, if you use OpenID Connect sign-in, `OIDC_CLIENT_SECRET`; everything else is in `vars` in `wrangler.jsonc`.

- CI (`.github/workflows/ci.yml`) runs on pushes to `main` and on pull requests: typecheck, lint, format check and tests on Node 22 and 24, then bundles the Worker with `wrangler deploy --dry-run`, and on Node 24 runs `npm run test:workerd` (the smoke check and the official MCP SDK client against the Worker in Cloudflare's runtime). On pull requests it also refuses commits that carry AI co-author or "Generated with" lines. CI does not deploy.
- Releases are tagged `vX.Y.Z` and recorded in [CHANGELOG.md](CHANGELOG.md) (Keep a Changelog, Semantic Versioning).
- **Upgrading your copy:** merge the new release tag into your copy, read the release's "Upgrading from" notes in
  [CHANGELOG.md](CHANGELOG.md) for anything your own tools, prompts or resources need, then run `npm install`,
  `npm run check`, `npm run db:migrate` (a no-op when there's no new migration) and `npm run deploy`. Before 1.0 a minor
  release may change what the server accepts; the notes say what.
- This README covers the kit and its tagged releases only; it does not describe how any particular deployment, such as [mcp.moraph.com](https://mcp.moraph.com), is built.

## Project management

Work is tracked in this repository's [issues](https://github.com/moraph-com/mcp-worker-kit/issues), under the initiative [moraph-com/mcp-worker-kit#25](https://github.com/moraph-com/mcp-worker-kit/issues/25).

- **Hierarchy:** Initiative > Epic > Feature / Task / Bug, built with sub-issues and GitHub issue types (no type labels). This repo's Epics include [MCP 2025-11-25 spec gaps](https://github.com/moraph-com/mcp-worker-kit/issues/7), [Dependabot and CI health](https://github.com/moraph-com/mcp-worker-kit/issues/8) and [Documentation & developer experience](https://github.com/moraph-com/mcp-worker-kit/issues/26).
- **Issue forms:** [Bug report](https://github.com/moraph-com/mcp-worker-kit/issues/new?template=bug_report.yml) and [Feature request](https://github.com/moraph-com/mcp-worker-kit/issues/new?template=feature_request.yml). Security problems go through a private advisory, not an issue.
- **Labels:** `needs-triage`, `needs-info`, `blocked`, `security`, `performance`, `accessibility`, `documentation`, `dependencies`, `good first issue`, `help wanted`, plus `platform:worker`, `platform:mcp` and `area:oauth`, `area:mcp-protocol`, `area:ci`.
- **Board fields:** Status (Backlog, Ready, In progress, In review, Done), Priority (P0–P3), Size (XS–XL), Iteration (two weeks), Start and Target date, Platform, Area.
- **Pull requests:** link the issue with `Closes #n` so merging moves it to Done. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [PR template](.github/pull_request_template.md).

## Reference

### Connect an assistant

| Client                | How                                                                                   |
| --------------------- | ------------------------------------------------------------------------------------- |
| Claude (web, desktop) | Settings → Connectors → Add custom connector → `https://<your-host>/mcp`              |
| Claude Code           | `claude mcp add --transport http my-server https://<your-host>/mcp`                   |
| Public tools only     | Use `https://<your-host>/public`: no sign-in                                          |
| MCP Inspector         | `npx @modelcontextprotocol/inspector`, transport "Streamable HTTP", URL as above (\*) |

(\*) The Inspector's default proxy mode works as is. Its direct (in-browser) mode sends an `Origin` header, so add that
origin to `ALLOWED_ORIGINS`, e.g. `http://localhost:6274`.

The assistant finds the sign-in endpoints by itself: a request to `/mcp` without a token gets a `401` whose
`WWW-Authenticate` header points to the metadata.

**From your own code**, use the official MCP TypeScript SDK (`@modelcontextprotocol/sdk`). The public endpoint needs
no sign-in:

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const client = new Client({ name: 'my-agent', version: '1.0.0' });
await client.connect(new StreamableHTTPClientTransport(new URL('https://mcp.example.com/public')));
const { tools } = await client.listTools();
const result = await client.callTool({ name: 'search_notes', arguments: { query: 'budget' } });
```

For `/mcp`, pass an `authProvider` (the SDK's `OAuthClientProvider`) to the transport. The SDK then discovers the
sign-in server, registers itself, runs the authorization code flow with PKCE and keeps the tokens fresh;
your code only opens the authorization page for the person and hands the code back with `transport.finishAuth(code)`.
[`scripts/sdk-oauth-check.ts`](scripts/sdk-oauth-check.ts) is a complete working example, run by
`npm run test:workerd`. Both connections are checked there against the Worker in Cloudflare's runtime.

### How it fits together

```mermaid
sequenceDiagram
    participant A as Assistant (MCP client)
    participant W as Worker
    participant B as Person's browser
    participant I as Your sign-in (IdentityProvider)
    A->>W: POST /mcp (no token)
    W-->>A: 401, WWW-Authenticate → /.well-known/oauth-protected-resource
    A->>W: GET metadata, POST /oauth/register
    A->>B: open /oauth/authorize (PKCE S256, resource=/mcp)
    B->>W: /oauth/authorize → /oauth/continue
    W->>I: who is this?
    I-->>W: user (or redirect to sign in)
    W-->>B: consent screen: read, and write only if ticked
    B->>W: Allow
    W-->>B: 302 to the assistant with a one-time code (+ iss)
    A->>W: POST /oauth/token (code + verifier)
    W-->>A: access token (1 h) + refresh token (30 days, rotated)
    A->>W: POST /mcp tools/list, tools/call (Bearer)
    W->>W: re-check token audience, grant and person, filter tools, run, record the call
```

### Security model

- **Secrets are stored hashed.** Client secrets, authorization codes, access and refresh tokens, and dev sessions are
  stored as SHA-256 only. A database leak doesn't hand out working tokens.
- **Codes and refresh tokens are single-use.** Codes last 5 minutes. If a code or refresh token is used twice, the
  server assumes it leaked and revokes the whole connection. "Used" is claimed with a conditional update, so two
  requests racing with the same token can't both win.
- **Tokens work only where they were issued for.** Each token records its resource (RFC 8707, `<origin>/mcp`), and
  `/mcp` refuses tokens issued for anything else.
- **Access is checked on every call, not once.** Each request re-checks the token, the grant and the person
  (`users.disabled_at`, or your provider's `lookupUser`), and the person's roles as they are now. Disabling someone
  stops all their assistants at once, and token refreshes for them stop too.
- **People can end connections themselves.** The connections page (`/oauth/continue/connections`) lists only the
  signed-in person's own connections. Disconnecting is a form that works only from that page (`Origin` checked) and
  only on the person's own connection, and it ends the connection's tokens at once. The page sits under
  `/oauth/continue`, so an Access application that protects `/oauth/continue` covers it. Under OpenID Connect, signing
  in for this page needs no connection request, so those sign-ins are limited per network instead (60 open at once).
- **Connections end.** A connection lasts at most `GRANT_MAX_DAYS` (30) however often it's refreshed, and then the person
  signs in through your identity provider again. Someone removed from your sign-in loses their assistants within that
  time, even when the provider can't be asked directly (Cloudflare Access can't).
- **The consent step is tied to one browser.** An authorization request only continues in the browser that started
  it (an `HttpOnly`, `__Host-` cookie). The approval form checks `Origin`.
- **Client metadata documents are fetched carefully.** A URL `client_id` must be https with a path, on a host name
  (never an IP address, `localhost` or this server itself), with no user name, password, fragment or dot segments.
  The fetch follows no redirects, stops after 5 seconds or 5 KB, and the document's own `client_id` must equal the URL
  exactly, and it must name the client (`client_name`). Every fetch, failed ones included, counts against a per-network
  limit (`METADATA_FETCHES_PER_HOUR`, 30), and an error never says what the address answered. The consent screen shows the URL's host, which
  the client can't fake, as well as the name the document gives.
- **Redirects are strict.** Redirect URIs must match a registered one exactly. The one exception is the port of a
  loopback http URI, which native apps choose at run time (RFC 8252). URIs can be https, loopback http or a desktop-app
  scheme, never `javascript:`, `data:` or fragments. Registration is open, so the server never redirects anyone to an
  address they haven't seen first. Errors in an authorization request are shown on a page with a link back, never
  redirected automatically (RFC 9700 §4.11.2). The consent screen names where the person will return to, and warns
  when that's an app on their own computer.
- **HTML pages have strict headers.** There are no scripts at all. The policy is `default-src 'none'`, the one inline
  stylesheet is allowed by hash, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `no-store`, and `form-action` is
  limited to this site and the assistant's own return address.
- **MCP endpoints check `Origin`.** A browser request from an origin that isn't allowed gets 403, as the Streamable HTTP
  spec requires against DNS rebinding.
- **Requests are bounded.** Bodies are capped (64 KB for MCP, 16 KB for OAuth, 4 KB for the dev sign-in) and counted in
  bytes as they're read, so an oversized request is never held in memory. Registrations (30 per hour) and pending
  sign-ins (60 per 15 minutes) are limited per network, which means an IPv4 address or an IPv6 /64. The optional
  `RATE_LIMITER` binding covers every anonymous endpoint per network, and signed-in `/mcp` requests per connection,
  so one busy assistant can't slow down others that share its network.
- **What clients are told is checked.** A tool that changes data (`write: true`) can't say `readOnlyHint: true`, which
  could let a client run it without asking the person. A schema a client couldn't compile, an argument `pattern`
  without a `maxLength` or with a repeated repeating group, and an icon that isn't `https:` or an inline image stop
  the Worker from starting. A result that doesn't fit the tool's `outputSchema`, and a malformed resource or prompt
  message, get the generic error instead of reaching the client, and the failure is recorded.
- **Calls are audited without their contents.** `tool_calls` records tool calls, prompt requests and resource reads,
  with refusals and failures and the message the assistant saw. For argument errors, which can quote what was typed, it records a fixed message instead. The cron
  job removes rows after 13 months.

#### What assistants can't do: keep it that way

The pattern this kit is built for:

1. **Reading** is what assistants are good at. Make it rich.
2. **Everyday actions** like creating a note, raising a ticket or adding a comment go behind `write: true`, which
   requires the person to opt in. Tool descriptions tell the assistant to confirm the details first.
3. **Anything consequential stays on your own site, behind your own confirmation screens.** That includes approvals,
   deletions of other people's data, payments, role or access changes, invitations and downloads of confidential
   documents. Don't write tools for them. Give the assistant a link instead.

### Plugging in your sign-in

`src/identity.ts` picks a provider from the environment:

| Setting                               | Provider                                                                                 |
| ------------------------------------- | ---------------------------------------------------------------------------------------- |
| `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` | **Cloudflare Access** (below)                                                            |
| `OIDC_ISSUER` and `OIDC_CLIENT_ID`    | **OpenID Connect**: Okta, Auth0, Microsoft Entra ID, Google, Keycloak and others (below) |
| `DEV_LOGIN=1` (localhost only)        | **Development** name-only sign-in                                                        |
| nothing                               | **None.** `/public` works, and connecting to `/mcp` explains that sign-in isn't set up   |

**Cloudflare Access.** Create an Access application that covers `https://<your-host>/oauth/continue`, and only that
path, because assistants call the other endpoints directly and can't pass an Access login. Set `ACCESS_TEAM_DOMAIN` to
your team domain, the full host (for example `yourteam.cloudflareaccess.com`), and `ACCESS_AUD` to the application's AUD tag. The Worker verifies the `Cf-Access-Jwt-Assertion`
JWT: an RS256 signature against your team's published keys (cached, refetched when Access rotates them, and used through an outage for at most a day), then
audience, issuer and expiry. `ADMIN_EMAILS` gives listed people the `admin` role, re-read on every call. Access is
only asked at sign-in, so `GRANT_MAX_DAYS` decides how long a connection outlives someone's removal from Access. To
cut someone off sooner, set `users.disabled_at`:
`npx wrangler d1 execute mcp-worker-kit --remote --command "UPDATE users SET disabled_at = datetime('now') WHERE email = 'name@example.com'"`.
After changing `vars` for Access or OpenID Connect, run `npm run deploy` again.

**OpenID Connect.** Register a web application at your provider with the redirect URI
`https://<your-host>/oidc/callback`. Set `OIDC_ISSUER` to its issuer URL (for example `https://yourcompany.okta.com`
or `https://login.microsoftonline.com/<tenant>/v2.0`) and `OIDC_CLIENT_ID` to the client id, put the client secret in
with `npx wrangler secret put OIDC_CLIENT_SECRET`. Getting started has already applied every migration. An older
deployment needs `npm run db:migrate` after upgrading: `0003` (0.5.0) adds the sign-in tables and `0004` (0.6.0) its
limit.

Then say **who may sign in**, because a provider will often sign in people who shouldn't use your server (anyone with a
Google account, or anyone your tenant lets sign up). `OIDC_ALLOWED_DOMAINS` (for example `example.com`) admits verified
emails at those domains, and `OIDC_ALLOWED_EMAILS` admits listed addresses. If your provider already limits who can
sign in, such as a single-tenant Entra ID or Okta directory, set `OIDC_ALLOW_ANY_USER=1` instead. Never use that with
Google or a provider open to sign-ups. Until one of these is set, nobody can sign in, and the sign-in page says so. The
list is checked again on every request, so taking a domain or address off it ends those connections at once. With
Google, a domain on the list also needs Google's `hd` (hosted domain) claim to match, because Google keeps a personal
account made with a company address marked verified after the person has left.

Sign-in uses the Authorization Code flow with PKCE, a `state` bound to the browser by a cookie and a `nonce`. It can
only be started by a browser that is connecting an assistant (it has a request from `/oauth/authorize`, which is limited
per network), or by a person opening the connections page, whose sign-ins are limited per network on their own
(60 open at once). Any other request straight to `/oidc/login` stores nothing. The ID
token must be RS256-signed by a key from the provider's published key set, from the configured issuer, for this
client, in date and carrying the nonce, or the sign-in is refused. The provider's discovery document must name the
same issuer. `ADMIN_EMAILS` gives the `admin` role, but only for an email the provider marks as verified
(`email_verified`). **Entra ID doesn't send `email_verified`**, so under Entra ID neither allowlist admits anyone and
`ADMIN_EMAILS` never applies: use `OIDC_ALLOW_ANY_USER=1` with a single-tenant app registration (which limits sign-in to
your directory), and your own `IdentityProvider` if you need an admin role. The consent screen offers "Not you?"
to sign out. `OIDC_SCOPES` changes the scopes asked for (default `openid email profile`). As with Access, the provider
is only asked at sign-in, so `GRANT_MAX_DAYS` bounds how long a connection outlives a removal there; `users.disabled_at`
cuts someone off at once.

To use something else, such as your app's session cookie, implement the interface and return it from
`providerFor()`:

```ts
import type { IdentityProvider } from './identity.ts';

export const myProvider: IdentityProvider = {
  name: 'my-app',
  async currentUser(request, env) {
    const session = await mySession(request, env); // your existing cookie or JWT check
    return session
      ? { id: `app:${session.userId}`, name: session.name, email: session.email, roles: session.roles }
      : null;
  },
  loginUrl: (next) => `https://app.example.com/login?return_to=${encodeURIComponent(`https://mcp.example.com${next}`)}`,
  // Optional: re-check on every tool call and refresh (still employed? still allowed?). Return null to end their connections.
  async lookupUser(id, env) {
    return myUserById(id.replace(/^app:/, ''), env);
  },
};
```

Never write a provider that accepts a password typed into this server. The point is that the assistant's sign-in goes
through the sign-in your people already trust, with its two-step verification and its rules.

### Adding tools

A tool is an object in `src/tools/`, added to `TOOLS` in `src/tools/index.ts`:

```ts
import { all } from '../util.ts';
import { lim, type Tool } from './types.ts';

export const listInvoices: Tool = {
  name: 'list_invoices',
  title: 'List invoices',
  description: 'Invoices for your organization, newest first.',
  inputSchema: {
    type: 'object',
    properties: { limit: { type: 'integer', minimum: 1, maximum: 50 } },
    additionalProperties: false,
  },
  // Optional: the shape of what run returns. Results are checked against it, and clients can rely on it.
  outputSchema: {
    type: 'object',
    properties: {
      invoices: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            number: { type: 'string' },
            total: { type: 'number' },
            due: { type: ['string', 'null'], format: 'date' }, // a nullable column comes back as null
          },
          required: ['number', 'total'],
        },
      },
    },
    required: ['invoices'],
  },
  annotations: { readOnlyHint: true },
  access: (user) => user.roles.includes('billing'), // or 'public' | 'signed_in'
  async run(c, args) {
    // Scope every query to the person: orgOf() is your own lookup.
    return { invoices: await all(c.env, 'SELECT … WHERE org_id = ? LIMIT ?', orgOf(c.user!), lim(args.limit)) };
  },
  // Optional: link each invoice to the invoice://{number} resource below, so the client can open it.
  links: (data) =>
    (data as { invoices: { number: string }[] }).invoices.map((i) => ({
      uri: `invoice://${i.number}`,
      name: i.number,
    })),
};
```

- `access` decides who sees the tool. `write: true` also hides it from signed-in connections without the `write`
  scope. `toolsFor()` in `src/mcp.ts` is the only place that decision is made, and `tools/call` uses the same check.
  (A write tool with `access: 'public'` is offered on `/public`. Use that only for something like a contact form.)
- `inputSchema` is enforced before `run` (`src/tools/validate.ts`): types, `required`, `additionalProperties: false`,
  `enum`, `const`, lengths, `pattern`, ranges (inclusive and exclusive), array items, and `format` for `date-time`,
  `date`, `email`, `uri` and `uuid`, checked as the official MCP SDK checks them. Other keywords such as `oneOf` or
  other formats are passed to clients but not checked, so check those in `run` if they matter. A schema a client
  couldn't compile (an invalid `pattern` anywhere in it, a bound that isn't a number) stops the Worker from starting.
  An `inputSchema` pattern runs on what callers send, so it needs a `maxLength` beside it and can't repeat a repeating
  group such as `(a+)+`, the usual shape of a pattern that backtracks for minutes. That check catches the common shape,
  not every slow pattern: keep patterns simple.
- `outputSchema` is optional. It tells clients the shape of what `run` returns, so they can rely on the fields of
  `structuredContent` (see `server_time`, `search_notes` and `create_note`). When a tool has one, every result is checked against it, as the MCP
  specification requires. A result that doesn't fit is a bug in the tool: the assistant gets the generic failure
  message and the mismatch goes to the logs.
- `links` is optional too. It turns a result into links to resources (`resource_link` content), so a client can open
  what the tool found: `search_notes` links each note to `note://<id>`. Link only to what the caller can read. Each
  link needs a string `uri` and `name`, and links go only to clients on MCP 2025-06-18 or later, since older ones
  reject the whole result.
- Throw `ToolError` (or call `fail('…')`) for a message the assistant should pass on. That message is also recorded
  in the audit trail, so don't put argument values in it. Any other error becomes a generic message, and the details
  go to the Worker's logs, not to the assistant. For a `write: true` tool that message says the change may already
  have been made and to check before trying again, because a failure (a D1 timeout, say) can come after the write
  committed. Make write tools safe to repeat where you can, for example by taking an id the client supplies.
- Annotations such as `readOnlyHint` are hints for clients, not a security boundary. `access` and `write` are. Clients
  may run a read-only tool without asking, so a `write: true` tool that says `readOnlyHint: true` stops the Worker from
  starting, as does an unknown hint.
- `icons` is optional: images clients that show icons put next to the tool, such as
  `[{ src: 'https://example.com/invoice.png', mimeType: 'image/png', sizes: ['48x48'] }]` (MCP 2025-11-25). Prompts,
  resources, templates and `SERVER` in `src/config.ts` take the same. A `src` must be an `https:` URL or an inline
  `data:image/` URI; anything else stops the Worker from starting (`src/icons.ts`).
- Scope every query to `c.user`. The tool runs as the person, so it should see what they see and nothing more.

### Adding prompts

A prompt is a message template the person picks in their assistant, often from a slash menu. It's an object in
`src/prompts/`, added to `PROMPTS` in `src/prompts/index.ts`:

```ts
import { userText, type Prompt } from './types.ts';

export const weeklyReport: Prompt = {
  name: 'weekly_report',
  title: 'Draft my weekly report',
  description: 'A first draft of this week’s report from your open invoices.',
  arguments: [{ name: 'audience', description: 'Who will read it.', required: true }],
  access: 'signed_in', // or 'public' | (user) => boolean, as for tools
  get: async (c, args) => [userText(`Use the list_invoices tool, then draft my weekly report for ${args.audience}.`)],
};
```

- Prompts follow the same `access` rules as tools (`promptsFor()` in `src/mcp.ts`). A hidden prompt is answered as if
  it didn't exist. They change nothing, so there is no `write` flag. Each `prompts/get` is recorded in the audit trail
  as `prompt:<name>`, never with its arguments, because a prompt can read data.
- Every argument must be text of at most 1,000 characters, and arrives trimmed. Undeclared arguments and missing required ones
  are refused before `get` runs.
- The best prompts point the assistant at your tools, which then fetch data under their own rules. A prompt that reads
  data itself, like `review_my_notes`, must scope every query to `c.user`, exactly like a tool. Attach data with
  `userResource(uri, mimeType, text)`, an embedded resource the client shows as an attachment, rather than pasting it
  into the request, which the client treats as the person's own words. Give it a `Uint8Array` instead of text for
  binary data such as a PDF, share a picture with `userImage(bytes, mimeType)`, and a recording with
  `userAudio(bytes, mimeType)` (clients on MCP 2025-03-26 or later; an older one gets an error). Bytes go out base64-encoded.
- Give an argument a `complete` function and assistants suggest values while the person types
  (`completion/complete`). `fromList([...])` in `src/completions.ts` covers a fixed list. Completions run on every
  keystroke, so they aren't recorded in the audit trail: suggest only what the caller could read anyway.
- Leave `PROMPTS` empty and the server doesn't declare the prompts capability at all.

### Adding resources

A resource is data an assistant can read by URI. Give it a fixed `uri`, or a `uriTemplate` with `{variables}` for a
family of them, and add it to `RESOURCES` or `RESOURCE_TEMPLATES` in `src/resources/index.ts`:

```ts
import { one } from '../util.ts';
import type { ResourceTemplate } from './types.ts';

export const invoice: ResourceTemplate = {
  name: 'invoice',
  uriTemplate: 'invoice://{number}',
  title: 'Invoice',
  description: 'One invoice of your organization, by number.',
  mimeType: 'application/json',
  // Optional hints for clients: who it's for and how much it matters (0 to 1).
  annotations: { audience: ['user', 'assistant'], priority: 0.6 },
  access: (user) => user.roles.includes('billing'), // or 'public' | 'signed_in'
  async read(c, { number }) {
    // Scope the query to the person. null means "not found", the same answer as for a URI that fits nothing.
    const row = await one(c.env, 'SELECT … WHERE number = ? AND org_id = ?', number, orgOf(c.user!));
    return row ? { text: JSON.stringify(row) } : null;
  },
};
```

- Templates take simple `{name}` variables only (RFC 6570 level 1). Each matches one path segment, percent-decoded,
  never containing `/`, and two variables need a `/` between them (`{year}/{month}`, not `{year}-{month}`), which
  keeps matching fast. A template that breaks these rules stops the Worker from starting.
- A URI is matched before access is checked: a fixed resource first, then templates in list order. A URI that belongs
  to a hidden resource is refused, never served by another template that also fits it. Keep templates from
  overlapping, or list the narrower one first.
- A resource the caller may not read, and one that `read` returns null for, both answer `-32002 Resource not found`, so
  a hidden resource can't be told from a missing one.
- Each read and each refusal is recorded in the audit trail as `resource:<name>`, never with its URI.
- `read` returns `{ text }` for text, or `{ blob }` with a `Uint8Array` for binary data such as an image or a PDF,
  which is sent base64-encoded. Either may also set `mimeType`, which replaces the resource's own for that read.
- `annotations` (optional) tells clients who a resource is for and how much it matters:
  `{ audience: ['user'], priority: 0.8, lastModified: '2026-12-20T09:30:00Z' }`. A fixed resource can also give its
  `size` in bytes. Both are hints, sent with the listing and checked when the Worker starts.
- `complete: { variable: async (c, typed) => [...] }` suggests values for a template variable, as `note://{id}` does
  with the ids of notes the caller can read.
- Leave both lists empty and the server doesn't declare the resources capability at all.

### When something fails

A failure never shows the caller an exception, SQL or stack trace. The caller gets a short fixed message, and the
details go to the Worker's logs as one JSON line, with a `msg` field you can filter and alert on in Workers Logs
(observability is on in `wrangler.jsonc`).

| `msg` in the log                                                         | What happened                                                                                                                                          | What the caller sees                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tool error`                                                             | A tool threw anything but a `ToolError`                                                                                                                | A tool result with `isError`: "Something went wrong running this tool. Try again shortly." For a `write: true` tool: "Something went wrong, and this change may already have been made. Check before trying again."                                                                                        |
| `prompt error`                                                           | A prompt's `get` threw anything but a `ToolError`                                                                                                      | JSON-RPC error `-32603`: "Something went wrong building this prompt. Try again shortly."                                                                                                                                                                                                                   |
| `resource error`                                                         | A resource's `read` threw anything but a `ToolError`                                                                                                   | JSON-RPC error `-32603`: "Something went wrong reading this resource. Try again shortly."                                                                                                                                                                                                                  |
| `completion error`                                                       | A completer threw                                                                                                                                      | JSON-RPC error `-32603`: "Something went wrong suggesting values. Try again shortly."                                                                                                                                                                                                                      |
| `unhandled error`                                                        | Anything else thrown while a request was handled, such as a database outage                                                                            | HTTP 500 in the route's own format, all saying "Something went wrong. Try again shortly.": a JSON-RPC error `-32603` with CORS headers on `/mcp` and `/public`, `server_error` JSON on `/oauth/token`, `/oauth/register` and `/oauth/revoke`, and an error page on the consent, `/oidc/` and `/dev/` pages |
| `audit write failed`                                                     | The `tool_calls` row for a call couldn't be written                                                                                                    | Nothing: the answer has already gone. The row isn't retried, so that call is missing from the audit trail.                                                                                                                                                                                                 |
| `last_used_at write failed`                                              | The connection's last-used time couldn't be saved                                                                                                      | Nothing: the call goes ahead. `my_connections` shows an older time.                                                                                                                                                                                                                                        |
| `Access JWKS refetch failed; using cached keys`                          | Cloudflare Access's signing keys couldn't be fetched, and older ones were cached                                                                       | Nothing: sign-in is checked with the cached keys.                                                                                                                                                                                                                                                          |
| `Access JWKS fetch failed; no cached keys, so sign-in cannot be checked` | The same, with no keys cached                                                                                                                          | On the consent page, HTTP 503 with `Retry-After: 60`: "Sign-in couldn't be checked just now. Try again in a minute."                                                                                                                                                                                       |
| `OIDC discovery failed`                                                  | The provider's discovery document couldn't be fetched or didn't check out                                                                              | On the sign-in pages, HTTP 503 with `Retry-After: 60`: "Sign-in couldn't be checked just now." A cached document is used if there is one.                                                                                                                                                                  |
| `OIDC_ISSUER is not an https URL`                                        | `OIDC_ISSUER` has no `https://` scheme (or is `http://`, or carries a query or fragment), so discovery isn't tried                                     | On the sign-in pages, HTTP 500: "Sign-in isn't set up correctly on this server, so trying again won't help."                                                                                                                                                                                               |
| `OIDC key set fetch failed`                                              | The provider's signing keys couldn't be fetched                                                                                                        | Nothing if older keys are cached; otherwise HTTP 503 with `Retry-After: 60`.                                                                                                                                                                                                                               |
| `OIDC code exchange failed`                                              | The provider's token endpoint refused the code or didn't answer                                                                                        | HTTP 502: "Your organisation's sign-in didn't accept this sign-in."                                                                                                                                                                                                                                        |
| `OIDC ID token refused`                                                  | The ID token failed a check; `check` names which (signature, key or expiry; `iss`; `aud`; `azp`; `iat`; `nonce`; `sub`), never anything from the token | For `iss`, `aud` or `azp`, a setting that doesn't match the provider: HTTP 502 saying trying again won't help and the administrator must fix the setup. Otherwise HTTP 401: "The sign-in couldn't be verified."                                                                                            |
| `OIDC sign-in not on the allowlist`                                      | A verified sign-in that the allowlist doesn't admit                                                                                                    | HTTP 403: "Your account isn't allowed to connect assistants to this server."                                                                                                                                                                                                                               |

A `ToolError` is how a tool, prompt or resource refuses on purpose: its message reaches the assistant as written,
and nothing is logged. A database outage during a tool call is a `tool error`, and anywhere else it is an
`unhandled error`, so on `/mcp` before a tool runs (checking the token, say) the assistant gets the 500 and can retry.

A database failure while the server is writing never leaves a half-done change:

- **Consent.** The grant, the code and the deletion of the pending request are one transaction. If it fails, the
  person sees the error page, and pressing Allow again works.
- **Token exchange and refresh.** The code or refresh token is marked used in the same transaction that writes the
  new tokens. If it fails, the client gets `server_error`, and its retry with the same code or refresh token works
  rather than being taken for reuse.

The daily clean-up (`scheduled`) isn't caught: a failure shows as a failed cron run in the dashboard, and the next
day's run removes what this one didn't.

### Limits

- Stateless JSON responses only. There's no SSE stream, no server-to-client requests and no resumable sessions. Tools
  and results cover most uses of a remote server. Add a Durable Object if you need sessions.
- The `MCP-Protocol-Version` header is checked on every request, and an unknown version gets 400. JSON-RPC batches are
  accepted only for protocol versions before 2025-06-18, which removed them.
- Clients connect through dynamic client registration, or with a Client ID Metadata Document: a `client_id` that is
  an https URL whose document lists the client's redirect URIs (MCP 2025-11-25). Such a client must be public
  (`token_endpoint_auth_method` `none`); `private_key_jwt` isn't supported. A fetched document is used until its
  `Cache-Control: max-age` runs out (kept between one minute and one day, an hour when it says nothing), so a client's
  new redirect URIs work within that time. Tokens already issued keep working if the document is later removed, until
  the connection ends.
- A read-only connection that calls a write tool gets HTTP 403 with a `WWW-Authenticate` step-up challenge
  (`error="insufficient_scope"`, `scope="read write"`), and the tool doesn't run. Inside a batch (protocol
  versions before 2025-06-18) the refusal is a tool error instead, because one HTTP status can't answer for every
  message. Write tools are hidden from such connections anyway.
- Refresh-token reuse ends the connection with no grace period. That's strict rotation (RFC 9700 §4.14.2): a client that
  loses a refresh response has to connect again.
- Resources can't be subscribed to.
- The argument and result checker covers the part of JSON Schema tools usually need ([Adding tools](#adding-tools)).
  Other keywords, such as `oneOf`, are passed to clients but not checked.
- Registration is open to any client (that's how MCP clients connect), so the per-network limits are the main protection.
  Hosted assistants register from their providers' servers, so many of your users can share one "network". Raise
  `REGISTRATIONS_PER_HOUR` for a large rollout. Turn on `RATE_LIMITER`, or put Cloudflare WAF rate limiting in front, if
  you expect abuse.

## Related repositories

- [moraph-com/regulated-workflow-schemas](https://github.com/moraph-com/regulated-workflow-schemas) — open JSON Schema record formats for regulated workflows, with a validator that also runs in Cloudflare Workers.

## Security

Please report vulnerabilities privately: email **security@moraph.com** or use GitHub's [private vulnerability reporting](https://github.com/moraph-com/mcp-worker-kit/security/advisories/new). See [SECURITY.md](SECURITY.md) for the deployment hardening checklist and Moraph's [vulnerability reporting policy](https://trust.moraph.com/vulnerability-reporting).

## Licence and ownership

[Apache-2.0](LICENSE). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Security reports: see [SECURITY.md](SECURITY.md).

Copyright Moraph. See [NOTICE](NOTICE).
