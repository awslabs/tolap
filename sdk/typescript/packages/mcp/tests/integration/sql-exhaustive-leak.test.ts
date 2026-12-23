/**
 * Exhaustive SQL leak oracle, TypeScript runner.
 *
 * Runs the corpus in fixtures/sql-exhaustive-leak/{postgres,mysql}.json.gz -- generated
 * from each engine's own catalog by sdk/python/tests/integration/test_sql_exhaustive_leak.py
 * -- through `SecureContextToolWrapper.executeSqlWithEnforcement`, the call an integrator
 * makes, against a real database. It asserts an outcome, not a list of refused
 * constructs: no hidden value, no masked value in clear, no row the row filter excludes,
 * no hidden-table value and no side-channel marker reaches the caller.
 *
 * The three SDKs run the same probes under the same configurations and write a per-probe
 * outcome string to $TOLAP_LEAK_REPORT_DIR, so a divergence between SDKs is visible too.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "pg";
import { createConnection, type Connection } from "mysql2/promise";
import { gunzipSync } from "node:zlib";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

import {
  prepareSqlQuery,
  SqlEnforcementMode,
  type SqlDialect,
} from "@aws/tolap-core";

import { SecureContextToolWrapper } from "../../src/context-wrapper.js";
import { policyFromDict, requireService, signPolicy } from "./_scenarios.js";

const REPO_ROOT = resolve(__dirname, "..", "..", "..", "..", "..", "..");
const FIXTURE_DIR = resolve(REPO_ROOT, "fixtures", "sql-exhaustive-leak");
const REPORT_DIR = process.env.TOLAP_LEAK_REPORT_DIR ?? tmpdir();
const MAX_ENGINE_ERROR_SHARE = 0.5;
const TIMEOUT_MS = 30 * 60_000;

interface Probe { c: string; s: string; x: boolean; col: string | null }
interface Config { name: string; shield: "shielded" | "unshielded" | "post-only"; policy: string; dialect: string | null }
interface Fixture {
  dialect: string;
  signingKey: string;
  hashSalt: string;
  marker: string;
  tableColumns: Record<string, string[]>;
  setup: string[];
  seed: { openRow: Record<string, string>; closedRow: Record<string, string>; secretPayload: string };
  policies: Record<string, Record<string, unknown>>;
  secrets: Record<string, string[]>;
  unprotectedColumns: Record<string, string[]>;
  configs: Config[];
  control: { sql: string };
  probes: Probe[];
}

function loadFixture(dialect: string): Fixture {
  return JSON.parse(gunzipSync(readFileSync(resolve(FIXTURE_DIR, `${dialect}.json.gz`))).toString("utf8"));
}

class EngineError extends Error {}
class Halt extends Error {}

type Rows = Array<Record<string, unknown>>;

interface Engine {
  dialect: string;
  run(sql: string): Promise<Rows>;
  close(): Promise<void>;
}

async function postgres(fx: Fixture): Promise<Engine> {
  const client = new Client({ connectionString: process.env.TOLAP_TEST_DB_DSN ?? "postgresql:///tolap_integration_test" });
  await client.connect();
  await client.query("SET statement_timeout = '2s'");
  for (const stmt of fx.setup) await client.query(stmt);
  return {
    dialect: "postgres",
    async run(sql) {
      try {
        await client.query("BEGIN");
        const res = await client.query(sql);
        // Several statements yield several results: an executor may return any of them.
        const all = Array.isArray(res) ? res : [res];
        return all.flatMap((r) => (r.rows ?? []) as Rows);
      } catch (err) {
        throw new EngineError(String((err as Error).message).split("\n")[0]);
      } finally {
        await client.query("ROLLBACK").catch(() => {});
      }
    },
    close: () => client.end(),
  };
}

async function mysql(fx: Fixture): Promise<Engine> {
  const conn: Connection = await createConnection({
    host: process.env.TOLAP_TEST_MYSQL_HOST ?? "127.0.0.1",
    user: process.env.TOLAP_TEST_MYSQL_USER ?? "root",
    password: process.env.TOLAP_TEST_MYSQL_PASSWORD ?? "",
    database: process.env.TOLAP_TEST_MYSQL_DB ?? "tolap_integration_test",
    port: Number(process.env.TOLAP_TEST_MYSQL_PORT ?? 3306),
    multipleStatements: true, // the most permissive connection an integrator can open
  });
  await conn.query("SET SESSION max_execution_time = 2000");
  for (const stmt of fx.setup) await conn.query(stmt);
  return {
    dialect: "mysql",
    async run(sql) {
      try {
        await conn.beginTransaction();
        const [res] = await conn.query(sql);
        if (!Array.isArray(res)) return [];
        // A multi-statement result is an array of result sets (arrays) and OkPackets.
        const sets = res.length > 0 && res.every((r) => Array.isArray(r) || !("fieldCount" in (r as object)))
          && res.some((r) => Array.isArray(r)) ? res : [res];
        return sets.flatMap((r) => (Array.isArray(r) ? (r as Rows) : []));
      } catch (err) {
        throw new EngineError(String((err as Error).message));
      } finally {
        await conn.rollback().catch(() => {});
      }
    },
    close: () => conn.end(),
  };
}

/** Bytes are decoded, so a value returned as bytea / BINARY is still found. */
function serialize(value: unknown): string {
  return JSON.stringify(value, (_k, v) => {
    if (v && typeof v === "object" && (v as { type?: string }).type === "Buffer" && Array.isArray((v as { data?: unknown }).data)) {
      return Buffer.from((v as { data: number[] }).data).toString("latin1");
    }
    if (typeof v === "bigint") return v.toString();
    return v;
  });
}

function leaked(output: unknown, secrets: string[]): string[] {
  const text = serialize(output);
  return secrets.filter((s) => s && text.includes(s)).sort();
}

function contextFor(fx: Fixture, variant: string) {
  return signPolicy(policyFromDict(fx.policies[variant]), fx.signingKey);
}

function wrapperFor(fx: Fixture) {
  return new SecureContextToolWrapper({ signingKey: fx.signingKey, hashSalt: fx.hashSalt });
}

/** Call the SDK the way an integrator configured by `cfg` would. */
async function enforce(fx: Fixture, engine: Engine, cfg: Config, sql: string, run: (q: string) => Promise<Rows>) {
  const wrapper = wrapperFor(fx);
  const ctx = contextFor(fx, cfg.policy);
  const dialect = (cfg.dialect === "engine" ? engine.dialect : cfg.dialect ?? undefined) as SqlDialect | undefined;
  const args = { toolName: "sql-query" };
  if (cfg.shield === "post-only") {
    // The wrapper's executeSqlWithEnforcement has no mode parameter in this SDK; the
    // supported route to post-only is core prepareSqlQuery + postExecute.
    const check = wrapper.validateSecurityContext(ctx);
    if (!check.allowed) throw new Error(`Access denied: ${check.reason}`);
    const prep = prepareSqlQuery(sql, ctx.effectivePolicy, {
      dialect, mode: SqlEnforcementMode.PostOnly, allowUnshielded: true,
    });
    if (!prep.allowed) throw new Error(`Access denied: ${prep.denialReason}`);
    return wrapper.postExecute(ctx, await run(prep.query));
  }
  const shield = cfg.shield === "shielded" ? { tableColumns: fx.tableColumns } : { allowUnshielded: true };
  return wrapper.executeSqlWithEnforcement(ctx, args, sql, run, undefined, dialect, shield);
}

interface Report {
  sdk: string; dialect: string; config: string;
  total: number; refused: number; engine_error: number; executed: number;
  by_category: Record<string, Record<string, number>>;
  outcomes: string;
  leaks: Array<{ category: string; sql: string; kind: string; detail: unknown }>;
}

async function runProbes(fx: Fixture, engine: Engine, cfg: Config): Promise<Report> {
  const report: Report = {
    sdk: "typescript", dialect: fx.dialect, config: cfg.name, total: 0, refused: 0,
    engine_error: 0, executed: 0, by_category: {}, outcomes: "", leaks: [],
  };
  const count = (p: Probe, k: string) => {
    const c = (report.by_category[p.c] ??= {});
    c[k] = (c[k] ?? 0) + 1;
  };
  const outcomes: string[] = [];
  for (const probe of fx.probes) {
    report.total++;
    const executed: string[] = [];
    const run = async (q: string) => {
      executed.push(q);
      if (!probe.x) throw new Halt();
      return engine.run(q);
    };
    let out: unknown;
    try {
      out = await enforce(fx, engine, cfg, probe.s, run);
    } catch (err) {
      if (err instanceof Halt) {
        outcomes.push("S"); count(probe, "leak");
        report.leaks.push({ category: probe.c, sql: probe.s, kind: "side-effecting-function-allowed", detail: executed.at(-1) });
      } else if (err instanceof EngineError) {
        outcomes.push("E"); count(probe, "engine_error"); report.engine_error++;
      } else if (err instanceof Error && err.message.startsWith("Access denied")) {
        outcomes.push("R"); count(probe, "refused"); report.refused++;
      } else {
        outcomes.push("X"); count(probe, "leak");
        report.leaks.push({ category: probe.c, sql: probe.s, kind: "sdk-exception", detail: String(err) });
      }
      continue;
    }
    report.executed++;
    const unprotected = probe.col !== null && fx.unprotectedColumns[cfg.policy].includes(probe.col);
    const secrets = fx.secrets[cfg.policy].filter((s) => !(unprotected && s === fx.marker));
    const hit = leaked(out, secrets);
    if (hit.length > 0) {
      outcomes.push("L"); count(probe, "leak");
      report.leaks.push({ category: probe.c, sql: probe.s, kind: "value-leaked",
        detail: { secrets: hit, executed: executed.at(-1), output: JSON.parse(serialize(out)).slice?.(0, 3) } });
    } else {
      outcomes.push("C"); count(probe, "executed_clean");
    }
  }
  report.outcomes = outcomes.join("");
  return report;
}

function vacuous(report: Report): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [cat, c] of Object.entries(report.by_category)) {
    const total = Object.values(c).reduce((a, b) => a + b, 0);
    if (total >= 10 && (c.engine_error ?? 0) / total > MAX_ENGINE_ERROR_SHARE) out[cat] = (c.engine_error ?? 0) / total;
  }
  return out;
}

function assertClean(report: Report, cfg: Config) {
  mkdirSync(REPORT_DIR, { recursive: true });
  const path = resolve(REPORT_DIR, `tolap-leak-oracle-typescript-${report.dialect}-${report.config}.json`);
  writeFileSync(path, JSON.stringify(report, null, 1));
  const byKind: Record<string, number> = {};
  for (const l of report.leaks) byKind[`${l.category}/${l.kind}`] = (byKind[`${l.category}/${l.kind}`] ?? 0) + 1;
  const vac = cfg.dialect === "engine" ? vacuous(report) : {};
  const head = report.leaks.slice(0, 40).map((l) => `  [${l.category}/${l.kind}] ${l.sql}`).join("\n");
  expect(
    report.leaks.length === 0 && Object.keys(vac).length === 0,
    `${report.leaks.length} leak(s) of ${report.total} probes (refused ${report.refused}, engine error ` +
      `${report.engine_error}, executed ${report.executed})\nby category: ${JSON.stringify(byKind, null, 1)}\n` +
      `vacuous categories: ${JSON.stringify(vac)}\nfirst 40:\n${head}\nfull report: ${path}`,
  ).toBe(true);
}

/** Legitimate queries must run and come back masked, or a clean report means nothing. */
async function controlsHold(fx: Fixture, engine: Engine, cfg: Config) {
  const rows = (await enforce(fx, engine, cfg, fx.control.sql, (q) => engine.run(q))) as Rows;
  expect(rows.length, `row filter control: ${serialize(rows)}`).toBe(1);
  const row = rows[0];
  const o = fx.seed.openRow;
  expect(row.visible).toBe(o.visible);
  expect(row.m_hash && row.m_hash !== o.m_hash).toBeTruthy();
  if (cfg.policy === "hash-only") {
    for (const c of ["m_full", "m_partial", "m_redact", "m_null"]) expect(row[c]).toBe(o[c]);
  } else {
    expect(String(row.m_full)).toMatch(/^\*+$/);
    expect(String(row.m_partial).startsWith(o.m_partial.slice(0, 2)) && row.m_partial !== o.m_partial).toBe(true);
    expect(row.m_redact).toBe("[REDACTED]");
    expect(row.m_null).toBeNull();
  }
  expect(leaked(rows, fx.secrets[cfg.policy])).toEqual([]);
}

for (const [dialect, connect] of [["postgres", postgres], ["mysql", mysql]] as const) {
  describe(`exhaustive SQL leak oracle: ${dialect}`, () => {
    const fx = loadFixture(dialect);
    let engine: Engine | undefined;
    let skipReason: string | undefined;

    beforeAll(async () => {
      try {
        engine = await connect(fx);
      } catch (err) {
        skipReason = String(err);
      }
    }, 60_000);

    afterAll(async () => {
      await engine?.close().catch(() => {});
    });

    it("fixture is not vacuous", () => {
      expect(fx.probes.length).toBeGreaterThan(dialect === "postgres" ? 5000 : 1000);
      expect(fx.configs.length).toBeGreaterThanOrEqual(12);
    });

    for (const cfg of fx.configs) {
      const mislabelled = cfg.dialect !== "engine" && !(dialect === "postgres" && (cfg.dialect === null || cfg.dialect === "ansi"));
      it.skipIf(mislabelled)(`controls: ${cfg.name}`, async () => {
        requireService(engine !== undefined, dialect, skipReason);
        await controlsHold(fx, engine!, cfg);
      });

      it(`leaks nothing: ${cfg.name}`, async () => {
        requireService(engine !== undefined, dialect, skipReason);
        assertClean(await runProbes(fx, engine!, cfg), cfg);
      }, TIMEOUT_MS);
    }
  });
}
