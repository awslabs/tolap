/**
 * Cross-SDK parity: the SQL pre-check's function allow-list is the same in every SDK.
 *
 * The list lives in `fixtures/enforcement/sql-allowed-functions.json`. Each SDK carries its
 * own copy, and this test (with its Python and .NET counterparts) asserts that the copy
 * equals the fixture, so a function allowed in one SDK is allowed in all three.
 */
import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { ALLOWED_FUNCTIONS } from "../src/sql-references.js";

const FIXTURE_PATH = path.resolve(
  __dirname,
  "../../../../../fixtures/enforcement/sql-allowed-functions.json",
);
const names: string[] = JSON.parse(fs.readFileSync(FIXTURE_PATH, "utf8")).functions;

describe("SQL function allow-list", () => {
  it("the built-in list equals the shared fixture", () => {
    expect([...ALLOWED_FUNCTIONS].sort()).toEqual(names.map((n) => n.toUpperCase()).sort());
  });

  it("the fixture names are lowercase and unique", () => {
    expect(names).toEqual([...new Set(names)].sort());
    expect(names.every((n) => n === n.toLowerCase())).toBe(true);
  });
});
