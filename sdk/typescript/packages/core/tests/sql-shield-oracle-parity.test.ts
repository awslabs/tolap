/**
 * The live-verified shield text, pinned for every SDK.
 *
 * Python's `tests/integration/test_sql_shield_oracle.py` runs every query in
 * `fixtures/enforcement/sql-shield-oracle.json` against real PostgreSQL and MySQL **with
 * the pre-execution check bypassed** and asserts that nothing the policy withholds comes
 * back. That proves the exact SQL the shield emits for those attack shapes is safe.
 *
 * `sql-shield-oracle-expected.json` records that SQL, so the proof binds this SDK too:
 * without it, the TypeScript shield would only be as verified as the 77-case
 * `sql-shield.json` fixture, while the attack shapes -- whole-row references,
 * `to_json(p)`, `p.row_to_json`, `json_agg`, derived column alias lists -- live here.
 */

import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { SqlQueryRewriter } from "../src/sql-rewriter.js";
import { normalizeTableColumns } from "../src/sql-shield.js";
import type { EffectivePolicy } from "../src/types.js";

const FIXTURES = path.resolve(__dirname, "../../../../../fixtures/enforcement");
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf-8"));

const CORPUS = read("sql-shield-oracle.json") as {
  policy: Partial<EffectivePolicy>;
  tableColumns: Record<string, string[]>;
  cases: Array<{ name: string; query: string; dialects: string[] }>;
};
const EXPECTED = read("sql-shield-oracle-expected.json") as {
  cases: Array<{
    name: string;
    dialect: string;
    query: string;
    shielded?: string;
    postMaskedColumns?: string[];
    reason?: string;
  }>;
};

/** Asserted so that a dropped case fails the suite rather than shrinking it quietly. */
const EXPECTED_CASE_COUNT = 146;

const POLICY = {
  userId: "corpus-user",
  tenantId: "corpus-tenant",
  sourceConnectionId: "db:corpus:sql-shield-oracle",
  resolvedAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  sourceProfiles: ["sql-shield"],
  integrity: { algorithm: "none", signature: "" },
  ...structuredClone(CORPUS.policy),
} as EffectivePolicy;

const COLUMNS = normalizeTableColumns({
  ...CORPUS.tableColumns,
  "public.patients": CORPUS.tableColumns["patients"]!,
});

describe("the live-verified corpus is intact", () => {
  it(`covers ${EXPECTED_CASE_COUNT} case/dialect pairs, exactly those the corpus declares`, () => {
    expect(EXPECTED.cases).toHaveLength(EXPECTED_CASE_COUNT);
    const pairs = new Set(EXPECTED.cases.map((c) => `${c.name}|${c.dialect}`));
    expect(pairs.size).toBe(EXPECTED_CASE_COUNT);
    const declared = new Set(
      CORPUS.cases.flatMap((c) => c.dialects.map((d) => `${c.name}|${d}`)),
    );
    expect([...pairs].sort()).toEqual([...declared].sort());
  });
});

describe("the shield emits the text the live suite verified", () => {
  const rewriter = new SqlQueryRewriter();
  for (const c of EXPECTED.cases) {
    it(`${c.name}|${c.dialect}`, () => {
      const result = rewriter.shieldQuery(c.query, POLICY, COLUMNS, c.dialect);
      if (c.shielded !== undefined) {
        expect(result.query).toBe(c.shielded);
        expect(result.postMaskedColumns).toEqual(c.postMaskedColumns);
      } else {
        expect(result.query).toBeUndefined();
        expect(result.denialReason).toBe(c.reason);
      }
    });
  }
});
