# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- Security problems go to [SECURITY.md](SECURITY.md), not to public issues.

## Working on it

```sh
npm install
npm run check      # typecheck, lint, format check and tests
npm run format     # fix formatting with Prettier
```

CI runs `npm run check` on Node 22 and 24, and on Node 24 also bundles the Worker (`npx wrangler deploy --dry-run`)
and runs `npm run test:workerd`: the smoke check and the official MCP SDK client, signed out and through the OAuth
sign-in, against the Worker in Cloudflare's runtime with a fresh, fully migrated local database. Run that yourself
after changing a migration, a dependency or anything the Worker does at runtime. A separate CI job refuses commits
that carry an AI `Co-Authored-By` or "Generated with" line.

Add a line for your change under `## [Unreleased]` in `CHANGELOG.md`, and link the issue it closes with `Closes #n` in
the pull request, so merging moves the issue to Done.

Node 22.18 or later runs the TypeScript tests directly. No build step is needed. The README's TypeScript examples are
type-checked too (`test/readme.test.ts`), so update them when you rename something they use.

### Dependency updates

Dependabot opens grouped pull requests for development dependencies. It skips two kinds of major update on purpose,
set in `.github/dependabot.yml`:

- **TypeScript 7.** typescript-eslint, which the lint step needs, accepts only TypeScript below 6.1
  (`npm view typescript-eslint peerDependencies`). When its range includes 7, remove the `typescript` entry from the
  ignore list and let Dependabot propose the upgrade (#29).
- **`@types/node` majors.** The current major is kept and raised by hand, so a Dependabot update never changes which
  Node APIs the types allow without someone reading the release notes.

## What we look for

- **A test for every behaviour change.** Tests live in `test/` and run against an in-memory D1 stand-in. Security
  changes need a test showing what's now refused.
- **No new runtime dependencies** without a strong reason. The kit stays small enough to read in one sitting.
- **Comments that say why.** Each module opens with a header on its role and design decisions, and every export has
  TSDoc. Cite the RFC or MCP spec section a security rule comes from. Keep comments accurate: a wrong comment is worse
  than none.
- **The safety model stays as it is.** Read is the default, write is opt-in, and approvals, payments and access
  changes stay out of tools. Pull requests that weaken it won't be merged.

## Conduct

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licence

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
