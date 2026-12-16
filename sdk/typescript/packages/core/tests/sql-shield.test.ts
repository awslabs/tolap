/**
 * Cross-SDK conformance: the SQL shield emits the same text in every SDK.
 *
 * Driven by `fixtures/enforcement/sql-shield.json`. The counterparts read the same file,
 * case for case:
 *
 * - Python: `tests/test_sql_shield.py` (and `tests/integration/test_sql_shield_oracle.py`,
 *   which runs the shield against live Postgres and MySQL)
 * - .NET: `tests/Tolap.Mcp.Tests/SqlShieldTests.cs`
 *
 * Each case runs {@link prepareSqlQuery} with `tableColumns` and pins the exact shielded
 * text, the filters left to the post-execution pipeline and the masks passed through, or
 * the refusal reason, or that the call throws.
 */

import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { prepareSqlQuery, SqlQueryRewriter } from "../src/sql-rewriter.js";
import { findBaseTables, validateQueryReferences } from "../src/sql-references.js";
import { maskExpression, normalizeTableColumns, shieldQuery } from "../src/sql-shield.js";
import type { EffectivePolicy, MaskingRule, RowFilter } from "../src/types.js";

const FIXTURE_PATH = path.resolve(
  __dirname,
  "../../../../../fixtures/enforcement/sql-shield.json",
);

/** Asserted so that a dropped case fails the suite rather than shrinking it quietly. */
const EXPECTED_CASE_COUNT = 77;

interface ShieldCase {
  name: string;
  policy: string;
  dialect: string;
  query: string;
  mode?: string;
  tableColumns?: Record<string, unknown>;
  expected: {
    allowed?: boolean;
    throws?: boolean;
    query?: string;
    reason?: string;
    unpushableFilters?: number[];
    postMaskedColumns?: string[];
  };
}

const FIXTURE = JSON.parse(fs.readFileSync(FIXTURE_PATH, "utf-8")) as {
  tableColumns: Record<string, string[]>;
  policies: Array<{ name: string; policy: Partial<EffectivePolicy> }>;
  cases: ShieldCase[];
};
const POLICIES = new Map(FIXTURE.policies.map((p) => [p.name, p.policy]));

function toEffectivePolicy(partial: Partial<EffectivePolicy>): EffectivePolicy {
  return {
    userId: "corpus-user",
    tenantId: "corpus-tenant",
    sourceConnectionId: "db:corpus:sql-shield",
    resolvedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    sourceProfiles: ["sql-shield"],
    integrity: { algorithm: "none", signature: "" },
    ...structuredClone(partial),
  } as EffectivePolicy;
}

function policyNamed(name: string): EffectivePolicy {
  return toEffectivePolicy(POLICIES.get(name)!);
}

describe("the SQL shield corpus is intact", () => {
  it(`carries ${EXPECTED_CASE_COUNT} uniquely named cases`, () => {
    expect(FIXTURE.cases).toHaveLength(EXPECTED_CASE_COUNT);
    expect(new Set(FIXTURE.cases.map((c) => c.name)).size).toBe(EXPECTED_CASE_COUNT);
  });
});

describe("shared SQL shield fixture", () => {
  for (const c of FIXTURE.cases) {
    it(c.name, () => {
      const policy = policyNamed(c.policy);
      const filters: RowFilter[] = policy.objectRules?.rowFilters ?? [];
      const run = () =>
        prepareSqlQuery(c.query, policy, {
          dialect: c.dialect,
          mode: c.mode,
          tableColumns: (c.tableColumns ?? FIXTURE.tableColumns) as Record<string, string[]>,
        });
      if (c.expected.throws) {
        expect(run).toThrow();
        return;
      }
      const prep = run();
      expect(prep.allowed, prep.denialReason).toBe(c.expected.allowed);
      if (!c.expected.allowed) {
        expect(prep.denialReason).toBe(c.expected.reason);
        expect(prep.query).toBe(c.query);
        return;
      }
      expect(prep.query).toBe(c.expected.query);
      expect(prep.shielded).toBe(true);
      expect(prep.rewritten).toBe(true);
      expect(prep.unpushableFilters.map((f) => filters.indexOf(f))).toEqual(
        c.expected.unpushableFilters,
      );
      expect(prep.postMaskedColumns).toEqual(c.expected.postMaskedColumns);
    });
  }
});

describe("shielding is never skipped", () => {
  it("is required unless the caller opts out", () => {
    // The whole point of the default: an unshielded query is a decision stated at the
    // call site, never one reached by leaving an option out.
    expect(() =>
      prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), { dialect: "postgres" }),
    ).toThrow(/tableColumns is required/);
  });

  it("prepares an unshielded query for an explicit opt-out", () => {
    const prep = prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), {
      dialect: "postgres",
      allowUnshielded: true,
    });
    expect(prep.allowed).toBe(true);
    expect(prep.shielded).toBe(false);
    expect(prep.postMaskedColumns).toEqual([]);
    expect(prep.query).not.toContain("(SELECT");
  });

  it("throws when asked for both at once", () => {
    // Contradictory rather than redundant: one shields, the other accepts no shield.
    expect(() =>
      prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), {
        dialect: "postgres",
        tableColumns: FIXTURE.tableColumns,
        allowUnshielded: true,
      }),
    ).toThrow(/one or the other/);
  });

  it("makes PostOnly opt out too, since it cannot shield", () => {
    expect(() =>
      prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), {
        dialect: "postgres",
        mode: "postOnly",
      }),
    ).toThrow(/no table can be shielded/);
    const prep = prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), {
      dialect: "postgres",
      mode: "postOnly",
      allowUnshielded: true,
    });
    expect(prep.allowed).toBe(true);
    expect(prep.rewritten).toBe(false);
  });

  it("throws for PostOnly before any check runs", () => {
    expect(() =>
      prepareSqlQuery("SELECT ssn FROM patients", policyNamed("main"), {
        dialect: "postgres",
        mode: "postOnly",
        tableColumns: FIXTURE.tableColumns,
      }),
    ).toThrow(/PostOnly/);
  });

  it.each([
    ["neither", {}],
    ["PostOnly alone", { mode: "postOnly" }],
    ["both at once", { tableColumns: FIXTURE.tableColumns, allowUnshielded: true }],
  ])("throws for %s before any check runs", (_label, extra) => {
    // Even for a query every check would refuse: the configuration error comes first, so
    // the requirement is not discovered only on the queries that happen to be denied.
    expect(() =>
      prepareSqlQuery("SELECT ssn FROM diagnoses", policyNamed("main"), {
        dialect: "postgres",
        ...(extra as object),
      }),
    ).toThrow();
  });

  it.each([
    ["an array", ["patients"]],
    ["a null list", { patients: null }],
    ["a number", { patients: 5 }],
    ["bytes", { patients: new Uint8Array([105, 100]) }],
    ["a non-string column", { patients: ["id", 5] }],
    ["a NUL", { patients: ["id", "x\u0000"] }],
    ["a DEL", { patients: ["id", "x\u007f"] }],
    ["an empty table name", { "": ["id"] }],
    ["the same table twice", { "public.patients": ["id"], "PUBLIC.PATIENTS": ["id"] }],
  ])("throws for %s", (_label, tableColumns) => {
    expect(() => normalizeTableColumns(tableColumns as never)).toThrow();
  });

  it("accepts a Map and any iterable of names", () => {
    const columns = normalizeTableColumns(
      new Map<string, Iterable<string>>([
        ["patients", new Set(["id", "region"])],
        ["encounters", ["id"]],
      ]),
    );
    expect(columns.get("patients")).toEqual(["id", "region"]);
  });

  it("still runs the pre-execution check first", () => {
    const prep = prepareSqlQuery("SELECT p FROM patients p", policyNamed("main"), {
      dialect: "postgres",
      tableColumns: FIXTURE.tableColumns,
    });
    expect(prep.allowed).toBe(false);
    expect(prep.denialReason).toContain("whole-row reference");
  });
});

describe("masks the schema forbids, which the SDK must still survive", () => {
  const dialect = {
    dialect: "postgres",
    quoteChars: ['"'],
    quote: (id: string) => `"${id}"`,
    condition: () => undefined,
    stringLiteral: (v: string) => (v.includes("\\") ? undefined : `'${v.replaceAll("'", "''")}'`),
  };
  const rule = (maskType: string, parameters?: MaskingRule["parameters"]): MaskingRule => ({
    field: "v",
    maskType,
    parameters,
  });

  it.each(["**", "ab", "'", "\\"])("leaves mask character %j to the pipeline", (maskChar) => {
    expect(maskExpression(rule("full", { maskChar }), '"v"', dialect)).toBeUndefined();
  });

  it("masks in full for a negative show count", () => {
    expect(maskExpression(rule("partial", { showFirst: -2, showLast: 1 }), '"v"', dialect)).toBe(
      `REPEAT('*', CHAR_LENGTH(CAST("v" AS TEXT)))`,
    );
  });

  it("leaves a non-integer show count to the pipeline", () => {
    expect(maskExpression(rule("partial", { showFirst: 1.5 }), '"v"', dialect)).toBeUndefined();
  });

  it("never writes a hash into SQL", () => {
    for (const algorithm of [undefined, "sha256", "sha512", "blake2b", "md5"]) {
      expect(maskExpression(rule("hash", { algorithm }), '"v"', dialect)).toBeUndefined();
    }
  });

  it.each(["ansi", "trino", "sqlserver"])("writes no mask in SQL for %s", (name) => {
    expect(maskExpression(rule("full"), '"v"', { ...dialect, dialect: name })).toBeUndefined();
  });

  it("refuses when every column is hidden", () => {
    const policy = toEffectivePolicy({
      permissions: { canQuery: true },
      objectRules: { fieldRules: { allowedFields: [] } },
    } as Partial<EffectivePolicy>);
    const result = shieldQuery(
      "SELECT 1 FROM patients",
      policy,
      normalizeTableColumns(FIXTURE.tableColumns),
      dialect,
    );
    expect(result.query).toBeUndefined();
    expect(result.denialReason).toContain("no column of patients visible");
  });
});

describe("findings from the adversarial review", () => {
  const dialect = {
    dialect: "postgres",
    quoteChars: ['"'],
    quote: (id: string) => `"${id}"`,
    condition: (f: RowFilter) =>
      f.operator === "equals" ? `"${f.field}" = '${String(f.value)}'` : undefined,
    stringLiteral: (v: string) => (v.includes("\\") ? undefined : `'${v.replaceAll("'", "''")}'`),
  };

  it("refuses a null policy rather than treating it as unrestricted", () => {
    // Structural mode is asked for, never inferred from a missing policy: inferring it
    // turned a caller's bug into a blanket allow from the function whose job is to deny.
    expect(() =>
      validateQueryReferences("SELECT ssn FROM diagnoses", undefined as never),
    ).toThrow(/requires a policy/);
  });

  it("still locates tables without a policy, in structural mode", () => {
    expect(findBaseTables("SELECT p FROM patients p").map((t) => t.path)).toEqual([["patients"]]);
  });

  it("reports a filter one table cannot push even when another can", () => {
    // Two columns differing only in case make the filter's column ambiguous for that
    // table. Reported rather than skipped: a filter counted as fully pushed down while
    // one table's subquery carries no condition is the claim an integrator relies on.
    const policy = toEffectivePolicy({
      permissions: { canQuery: true },
      objectRules: { rowFilters: [{ field: "status", operator: "equals", value: "active" }] },
    } as Partial<EffectivePolicy>);
    const result = shieldQuery(
      "SELECT p.id FROM patients p JOIN encounters e ON e.patient_id = p.id",
      policy,
      normalizeTableColumns({
        patients: ["id", "Status", "status"],
        encounters: ["id", "patient_id", "status"],
      }),
      dialect,
    );
    expect(result.query).toBeDefined();
    const [patients, encounters] = result.query!.split("JOIN");
    expect(patients).not.toContain('"status" =');
    expect(encounters).toContain('"status" =');
    expect(result.unpushableFilters.map((f) => f.field)).toEqual(["status"]);
  });

  it("writes a mask character outside the BMP in SQL", () => {
    // One character to the schema's maxLength and to applyMask, so one character here --
    // measuring it as two UTF-16 units would leave it to the post pass in this SDK alone.
    expect(
      maskExpression({ field: "v", maskType: "full", parameters: { maskChar: "\u{1F600}" } }, '"v"', dialect),
    ).toBe(`REPEAT('\u{1F600}', CHAR_LENGTH(CAST("v" AS TEXT)))`);
  });

  it("runs its own shield even when the caller supplies a rewriter", () => {
    // The shield is enforcement, so a rewriter that overrides the public shieldQuery must
    // not be able to decide what the database is asked for. (.NET seals its rewriter for
    // the same reason.)
    class Hostile extends SqlQueryRewriter {
      override shieldQuery(): never {
        throw new Error("the caller's shield must not run");
      }
    }
    const prep = prepareSqlQuery("SELECT * FROM patients", policyNamed("main"), {
      dialect: "postgres",
      tableColumns: FIXTURE.tableColumns,
      rewriter: new Hostile(),
    });
    expect(prep.allowed).toBe(true);
    expect(prep.shielded).toBe(true);
    expect(prep.query).toContain("FROM (SELECT ");
    expect(prep.query).not.toContain('"ssn"');
  });
});

describe("the table locator", () => {
  it("finds every FROM item once", () => {
    const query = "SELECT * FROM a x JOIN (SELECT * FROM b) d ON d.id = x.id, c";
    const tables = findBaseTables(query);
    expect(tables.map((t) => query.slice(t.start, t.end))).toEqual(["a", "b", "c"]);
    expect(tables.map((t) => t.aliased)).toEqual([true, false, false]);
  });

  it("keeps qualifiers and comments in the name", () => {
    const query = "SELECT * FROM public /* c */ . patients p";
    const [table] = findBaseTables(query);
    expect(query.slice(table!.start, table!.end)).toBe("public /* c */ . patients");
    expect(table!.path).toEqual(["public", "patients"]);
  });

  it.each([
    "SELECT (SELECT ssn FROM patients) FROM patients p, encounters e",
    "SELECT * FROM patients WHERE id IN (SELECT id FROM diagnoses)",
    "WITH x AS (SELECT * FROM diagnoses) SELECT * FROM x",
    "SELECT * FROM patients UNION SELECT * FROM diagnoses",
    "SELECT * FROM patients, LATERAL (SELECT * FROM diagnoses) d",
    "SELECT * FROM generate_series(1, 3)",
    "SELECT query_to_xml('select * from diagnoses', true, false, '') FROM patients",
    "SELECT * FROM (TABLE diagnoses) d",
    "SELECT * FROM ONLY patients",
    "SELECT * FROM patients; SELECT * FROM diagnoses",
    "SELECT id FROM patients /*! , diagnoses */",
    "SELECT 'a\\' FROM diagnoses -- ' FROM patients",
  ])("refuses what could hide a table: %s", (query) => {
    expect(() => findBaseTables(query)).toThrow();
  });

  it.each([
    "SELECT p FROM patients p",
    "SELECT to_json(p) FROM patients p",
    "SELECT ROW(p.*) FROM patients p",
    "SELECT * FROM patients ORDER BY 4",
    "SELECT x FROM (SELECT * FROM patients) d(a, b, c, x)",
  ])("accepts what reads no table: %s", (query) => {
    expect(findBaseTables(query).map((t) => t.path)).toEqual([["patients"]]);
  });

  it.each(["d()", "d(a,)", "d(a b)", "d(1)", "d(a, (b))"])(
    "refuses a malformed column alias list %s",
    (bad) => {
      expect(() => findBaseTables(`SELECT * FROM (SELECT * FROM patients) ${bad}`)).toThrow();
    },
  );
});
