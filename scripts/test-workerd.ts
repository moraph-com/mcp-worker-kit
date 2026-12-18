/**
 * @file `npm run test:workerd`: runs the smoke check (`scripts/smoke.ts`) and the official MCP SDK client
 * (`scripts/sdk-check.ts`) against the Worker in Cloudflare's own runtime (`wrangler dev`, which runs workerd), with a fresh local D1 database that has every migration applied.
 *
 * The unit tests run the Worker under Node with an in-memory D1 stand-in. This catches what they can't: a module that
 * doesn't bundle, an API workerd lacks or implements differently, a migration real D1 refuses. It takes a minute or so,
 * so it isn't part of `npm test`; run it before a release and after changing migrations or dependencies.
 */
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import nodeProcess from 'node:process';
import { sdkCheck } from './sdk-check.ts';
import { sdkOAuthCheck } from './sdk-oauth-check.ts';
import { smoke } from './smoke.ts';

/** The parts of Node's `process` used here (see smoke.ts for why it is typed by hand). */
const proc = nodeProcess as unknown as {
  env: Record<string, string | undefined>;
  exitCode?: number;
  stdout: { write(text: string): unknown };
  stderr: { write(text: string): unknown };
};
const root = new URL('..', import.meta.url).pathname;
const wrangler = join(root, 'node_modules', '.bin', 'wrangler');
/** How long wrangler dev may take to start on a busy machine. */
const START_MS = 180_000;

/** A port nothing is listening on right now. */
const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const s = createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as { port: number };
      s.close(() => resolve(port));
    });
  });

async function main(): Promise<number> {
  const state = mkdtempSync(join(tmpdir(), 'mcp-kit-workerd-'));
  try {
    const migrate = spawnSync(
      wrangler,
      ['d1', 'migrations', 'apply', 'mcp-worker-kit', '--local', '--persist-to', state],
      { cwd: root, encoding: 'utf8', env: { ...proc.env, CI: '1' } },
    );
    if (migrate.status !== 0) {
      proc.stderr.write(`Migrations failed to apply to a local D1:\n${migrate.stdout}${migrate.stderr}\n`);
      return 1;
    }
    const port = await freePort();
    const dev = spawn(
      wrangler, // DEV_LOGIN: the development sign-in (localhost only) lets sdk-oauth-check play the person at the consent screen.
      // --test-scheduled: /__scheduled runs the cron handler, so the daily clean-up runs here too.
      [
        'dev',
        '--port',
        String(port),
        '--ip',
        '127.0.0.1',
        '--persist-to',
        state,
        '--var',
        'DEV_LOGIN:1',
        '--test-scheduled',
      ],
      {
        cwd: root,
        env: { ...proc.env, CI: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let log = '';
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`wrangler dev didn't start within ${START_MS / 1000} s`)),
          START_MS,
        );
        const seen = (chunk: Buffer) => {
          log += String(chunk);
          if (log.includes('Ready on')) {
            clearTimeout(timer);
            resolve();
          }
        };
        dev.stdout.on('data', seen);
        dev.stderr.on('data', seen);
        dev.once('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`wrangler dev exited early (${code})`));
        });
      });
      const base = `http://127.0.0.1:${port}`;
      // The smoke check, then the official MCP SDK client using every feature, as a real assistant would.
      const checks = [...(await smoke(base)), ...(await sdkCheck(base)), ...(await sdkOAuthCheck(base))];
      // Last, after the checks have written grants, notes and audit rows: the daily clean-up (the cron handler), which
      // deletes across every table in one D1 batch, in the real runtime.
      try {
        const cron = await fetch(`${base}/__scheduled?cron=${encodeURIComponent('17 4 * * *')}`, {
          signal: AbortSignal.timeout(30_000),
        });
        const text = await cron.text();
        checks.push({
          name: 'Daily clean-up (cron)',
          ok: cron.status === 200 && !/error|exception/i.test(text),
          detail: `${cron.status}: ${text.trim().slice(0, 100)}`,
        });
      } catch (e) {
        checks.push({ name: 'Daily clean-up (cron)', ok: false, detail: String(e) });
      }
      for (const c of checks) proc.stdout.write(`${c.ok ? '✓' : '✗'} ${c.name}: ${c.detail}\n`);
      const failed = checks.filter((c) => !c.ok).length;
      proc.stdout.write(`\nworkerd: ${checks.length - failed} passed, ${failed} failed\n`);
      return failed ? 1 : 0;
    } catch (e) {
      proc.stderr.write(`${(e as Error).message}\n${log.slice(-2000)}\n`);
      return 1;
    } finally {
      dev.kill('SIGTERM');
      await new Promise((r) => (dev.exitCode === null ? dev.once('exit', r) : r(null)));
    }
  } finally {
    rmSync(state, { recursive: true, force: true });
  }
}

proc.exitCode = await main();
