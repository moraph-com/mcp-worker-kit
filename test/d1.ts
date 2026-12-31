/**
 * @file A small D1 stand-in over `node:sqlite`, enough for these tests: `prepare`/`bind`/`first`/`all`/`run`/`raw`,
 * and `batch` run in one transaction, as D1 runs it. D1 is SQLite, so the real migrations apply unchanged, from
 * `migrations/` in order. The tests therefore exercise the real schema, constraints and SQL.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

const norm = (v: unknown): SQLInputValue =>
  v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : (v as SQLInputValue);
const plain = <T>(r: unknown) => ({ ...(r as object) }) as T;

// latency: wait a macrotask before each query, as a network round trip to D1 would, so concurrent requests interleave.
const tick = (on: boolean) => (on ? new Promise((r) => setImmediate(r)) : Promise.resolve());

/**
 * Waited for at the start of every D1 call (`first`, `all`, `run`, `raw`, `batch`) when set: {@link roundTrips} uses
 * it to hold calls and count how many rounds of them a request makes.
 */
type Gate = { wait: (() => Promise<void>) | null };
const gated = (g: Gate) => (g.wait ? g.wait() : Promise.resolve());

/** A failure {@link createD1}'s `failNext` set up: the next statement whose SQL matches throws `error`. */
type Failure = { match: (sql: string) => boolean; error: Error };

/** Throws, and forgets, the first set-up failure that matches this SQL. */
function failIfAsked(failures: Failure[], sql: string) {
  const i = failures.findIndex((f) => f.match(sql));
  if (i >= 0) throw failures.splice(i, 1)[0]!.error;
}

class Statement {
  db: DatabaseSync;
  sql: string;
  args: SQLInputValue[];
  latency: boolean;
  failures: Failure[];
  gate: Gate;
  constructor(
    db: DatabaseSync,
    sql: string,
    args: SQLInputValue[] = [],
    latency = false,
    failures: Failure[] = [],
    gate: Gate = { wait: null },
  ) {
    this.db = db;
    this.sql = sql;
    this.args = args;
    this.latency = latency;
    this.failures = failures;
    this.gate = gate;
  }
  bind(...args: unknown[]) {
    return new Statement(this.db, this.sql, args.map(norm), this.latency, this.failures, this.gate);
  }
  async first<T>(col?: string): Promise<T | null> {
    await gated(this.gate);
    await tick(this.latency);
    failIfAsked(this.failures, this.sql);
    const r = this.db.prepare(this.sql).get(...this.args);
    if (!r) return null;
    return (col ? (r as Record<string, unknown>)[col] : plain(r)) as T;
  }
  async all<T>() {
    await gated(this.gate);
    await tick(this.latency);
    failIfAsked(this.failures, this.sql);
    return {
      success: true,
      results: this.db
        .prepare(this.sql)
        .all(...this.args)
        .map((r) => plain<T>(r)),
      meta: {},
    };
  }
  async run() {
    await gated(this.gate);
    await tick(this.latency);
    failIfAsked(this.failures, this.sql);
    const r = this.db.prepare(this.sql).run(...this.args);
    return { success: true, results: [], meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
  }
  async raw() {
    await gated(this.gate);
    failIfAsked(this.failures, this.sql);
    return this.db
      .prepare(this.sql)
      .all(...this.args)
      .map((r) => Object.values(r as object));
  }
  runSync() {
    failIfAsked(this.failures, this.sql);
    return this.db.prepare(this.sql).run(...this.args);
  }
}

/**
 * A fresh in-memory database with every migration applied. `latency` makes each call yield first (see `tick`).
 *
 * `failNext(match, error?)` makes the next statement whose SQL matches throw instead of running, then forgets it, so a
 * test can reach a database failure path (475b67ba). `match` is a RegExp tested against the SQL, or a function given
 * it. It applies to `first`, `all`, `run` and `raw`, and to each statement of a `batch`, where the throw happens inside
 * the batch's transaction, so the statements before it are rolled back, as D1 does. Each call sets up one failure;
 * call it again for more. The default error is `new Error('D1_ERROR: failure set up by the test')`.
 */
export function createD1(opts: { latency?: boolean } = {}) {
  const db = new DatabaseSync(':memory:');
  const dir = join(import.meta.dirname, '..', 'migrations');
  for (const f of readdirSync(dir)
    .filter((f) => f.endsWith('.sql'))
    .sort())
    db.exec(readFileSync(join(dir, f), 'utf8'));
  const failures: Failure[] = [];
  const gate: Gate = { wait: null };
  return {
    sqlite: db,
    gate,
    prepare: (sql: string) => new Statement(db, sql, [], !!opts.latency, failures, gate),
    failNext(
      match: RegExp | ((sql: string) => boolean),
      error: Error = new Error('D1_ERROR: failure set up by the test'),
    ) {
      failures.push({ match: typeof match === 'function' ? match : (sql) => match.test(sql), error });
    },
    async batch(stmts: Statement[]) {
      await gated(gate);
      await tick(!!opts.latency);
      db.exec('BEGIN');
      try {
        const out = stmts.map((s) => {
          const r = s.runSync() as { changes?: number | bigint };
          // (66e6e847) as D1's batch: each statement's changes, so a caller can tell a conditional write from none
          return { success: true, results: [], meta: { changes: Number(r?.changes ?? 0) } };
        });
        db.exec('COMMIT');
        return out;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
    async exec(sql: string) {
      db.exec(sql);
      return { count: 0, duration: 0 };
    },
  };
}
