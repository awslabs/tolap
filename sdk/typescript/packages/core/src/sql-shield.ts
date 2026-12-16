/**
 * Wrap every table a query reads in a subquery that holds only what the policy allows.
 *
 * The counterpart to Python's `tolap_core.sql_shield` and .NET's `SqlQueryShield`; the
 * three emit the same text, pinned by `fixtures/enforcement/sql-shield.json`.
 *
 * The pre-execution check (`sql-references.ts`) refuses a query that could return a hidden
 * or masked column under a key the post-execution pipeline does not recognise. Every
 * bypass found so far was a construct that check did not yet model, and SQL has more
 * such constructs than any check can enumerate. The shield closes that class at the
 * source instead: given the columns each table has, every base table the query names is
 * replaced by a derived table that selects only the policy's visible columns, with masks
 * applied in SQL and the row filters applied to the table's own rows:
 *
 * ```sql
 * SELECT id, email FROM patients p
 * -- becomes
 * SELECT id, email
 * FROM (SELECT "id", "full_name",
 *              REPEAT('*', CHAR_LENGTH(CAST("email" AS TEXT))) AS "email", "region"
 *       FROM patients WHERE ("region" = 'us-east')) p
 * ```
 *
 * The alias in `SELECT email AS contact` is not what this enables: the pre-execution check
 * still refuses a masked column under an alias, since the post pass masks by key and would
 * not recognise `contact`. The shield's job is the constructs that check cannot model at
 * all.
 *
 * ```sql
 * ```
 *
 * **The shield adds to the other checks; it replaces none of them.** The pre-execution
 * check still runs first, and the post-execution pipeline still MUST run on the results
 * (spec §4). The table and function allow-lists remain what stop a query reading a table
 * outside the policy or calling `pg_read_file`.
 *
 * What has no SQL form is left to those checks and reported in
 * {@link ShieldResult.postMaskedColumns}: a `hash` mask (its salt must never be written
 * into a statement), a mask on a dialect other than PostgreSQL and MySQL, a mask whose
 * parameters have no safe literal form, and a mask on a column a row filter compares.
 *
 * Fails closed: a table with no column list, a column that cannot be quoted, a query whose
 * tables cannot be located the same way under every engine's lexical rules, or a rewritten
 * query whose tables are not exactly the shielded ones is refused, never run unshielded.
 */

import {
  allowedFieldMatches,
  fieldNameMatches,
  matchesAnyGlob,
  qualifiersConflict,
  validateAccess,
} from "./enforcement.js";
import { findBaseTables, sameObject, type TableSpan } from "./sql-references.js";
import {
  maskRestrictiveness,
  type EffectivePolicy,
  type MaskingRule,
  type RowFilter,
} from "./types.js";

/** Prefix of the reason given when a query is refused because it cannot be shielded. */
export const SHIELD_REASON_PREFIX = "query cannot be shielded: ";

/** The columns of each table a query may read, keyed by table name. */
export type TableColumns =
  | Readonly<Record<string, Iterable<string>>>
  | ReadonlyMap<string, Iterable<string>>;

/** The outcome of shielding a query. */
export interface ShieldResult {
  /** The shielded text, or undefined when {@link denialReason} says why it was refused. */
  query?: string;
  denialReason?: string;
  /** Row filters not applied inside every subquery they concern. */
  unpushableFilters: RowFilter[];
  /** Masked columns (`table.column`) the subqueries pass through unmasked. */
  postMaskedColumns: string[];
}

/** What the shield needs from the rewriter's dialect profile. */
export interface ShieldDialect {
  /** `postgres`, `mysql`, ... -- masks are written in SQL only for the first two. */
  readonly dialect: string;
  readonly quoteChars: readonly string[];
  quote(identifier: string): string;
  /** A filter as a SQL condition, or undefined when it cannot be pushed. */
  condition(filter: RowFilter): string | undefined;
  /** A string as a SQL literal, or undefined when it has no safe form. */
  stringLiteral(value: string): string | undefined;
}

const SQL_MASK_DIALECTS = new Set(["postgres", "mysql"]);

function denied(reason: string): ShieldResult {
  return {
    denialReason: SHIELD_REASON_PREFIX + reason,
    unpushableFilters: [],
    postMaskedColumns: [],
  };
}

function parts(name: string): string[] {
  return name.split(".").map((part) => part.toLowerCase());
}

function isIterable(value: unknown): value is Iterable<unknown> {
  return (
    value !== null &&
    value !== undefined &&
    typeof (value as { [Symbol.iterator]?: unknown })[Symbol.iterator] === "function"
  );
}

/**
 * Validate a table-to-columns map, throwing on a malformed one.
 *
 * A malformed map is the caller's configuration error, not a query to refuse, so it
 * throws rather than failing every query with the same reason. A string where a column
 * list belongs is refused rather than read as a list of one-letter columns.
 */
export function normalizeTableColumns(tableColumns: TableColumns): Map<string, string[]> {
  if (tableColumns === null || typeof tableColumns !== "object" || Array.isArray(tableColumns)) {
    throw new Error("tableColumns must map each table name to its column names");
  }
  const entries: Array<[unknown, unknown]> =
    tableColumns instanceof Map ? [...tableColumns.entries()] : Object.entries(tableColumns);
  const normalized = new Map<string, string[]>();
  for (const [table, columns] of entries) {
    if (typeof table !== "string" || table.trim() === "") {
      throw new Error("tableColumns has an empty or non-string table name");
    }
    if (typeof columns === "string" || columns instanceof Uint8Array || !isIterable(columns)) {
      throw new Error(`tableColumns['${table}'] must be a list of column names`);
    }
    const names = [...columns];
    if (names.length === 0) throw new Error(`tableColumns['${table}'] lists no columns`);
    const seen = new Set<string>();
    for (const name of names) {
      if (typeof name !== "string" || name === "") {
        throw new Error(`tableColumns['${table}'] has an empty or non-string column`);
      }
      for (const ch of name) {
        const code = ch.codePointAt(0)!;
        if (code < 0x20 || code === 0x7f) {
          throw new Error(`tableColumns['${table}'] has a column with a control character`);
        }
      }
      if (seen.has(name)) throw new Error(`tableColumns['${table}'] lists '${name}' twice`);
      seen.add(name);
    }
    const key = table.trim();
    const keyParts = parts(key).join(".");
    for (const other of normalized.keys()) {
      if (parts(other).join(".") === keyParts) {
        throw new Error(`tableColumns names '${key}' twice`);
      }
    }
    normalized.set(key, names as string[]);
  }
  return normalized;
}

/**
 * Settle the shield decision before any check runs, throwing when it is not made.
 *
 * Shielding is the default because the pre-execution check alone is a refusal list: it
 * refuses the constructs it models, and every bypass reported so far was one it did not.
 * An integrator therefore either supplies the column map or states, at the call site,
 * that it accepts the weaker guarantee -- what it may not do is get the weaker guarantee
 * by omission.
 *
 * @returns the normalized map, or undefined when the caller opted out.
 * @throws if neither choice was made, both were made at once, or the map is malformed --
 * each the caller's configuration error rather than a query to refuse.
 */
export function resolveTableColumns(
  tableColumns: TableColumns | undefined,
  options: { postOnly: boolean; allowUnshielded: boolean },
): Map<string, string[]> | undefined {
  if (tableColumns !== undefined && options.allowUnshielded) {
    throw new Error(
      "tableColumns shields the query and allowUnshielded accepts an unshielded one; " +
        "pass one or the other",
    );
  }
  if (tableColumns !== undefined) {
    if (options.postOnly) {
      throw new Error(
        "tableColumns shields the query by rewriting it, and PostOnly promises the query " +
          "untouched; use RewriteAndPost",
      );
    }
    return normalizeTableColumns(tableColumns);
  }
  if (!options.allowUnshielded) {
    throw new Error(
      options.postOnly
        ? "PostOnly runs your query untouched, so no table can be shielded; set " +
          "allowUnshielded: true to accept the pre-execution check alone"
        : "tableColumns is required so every table the query reads can be shielded; pass " +
          "the column map, or set allowUnshielded: true to accept the pre-execution check alone",
    );
  }
  return undefined;
}

/**
 * The column list for a table, by the most specific name that matches it; undefined when
 * none does or two equally specific names do.
 */
function columnsFor(span: TableSpan, tableColumns: Map<string, string[]>): string[] | undefined {
  const matches = [...tableColumns.keys()].filter((key) => sameObject(key, span.path));
  if (matches.length === 0) return undefined;
  const longest = Math.max(...matches.map((key) => parts(key).length));
  const best = matches.filter((key) => parts(key).length === longest);
  return best.length === 1 ? tableColumns.get(best[0]!) : undefined;
}

/** The most restrictive mask matching the column, qualified or bare. */
function maskRule(rules: MaskingRule[], qualified: string, column: string): MaskingRule | undefined {
  const matching = rules.filter((r) => fieldNameMatches(r.field, qualified));
  for (const r of rules) {
    if (!matching.includes(r) && fieldNameMatches(r.field, column)) matching.push(r);
  }
  let best: MaskingRule | undefined;
  for (const rule of matching) {
    if (best === undefined || maskRestrictiveness(rule.maskType) > maskRestrictiveness(best.maskType)) {
      best = rule;
    }
  }
  return best;
}

/**
 * The mask as a SQL expression over a quoted column, or undefined when it has no SQL form.
 *
 * Each expression returns exactly what `applyMask` returns for the column's text form,
 * NULL included, so the post-execution pipeline masking the result again changes nothing.
 */
export function maskExpression(
  rule: MaskingRule,
  column: string,
  dialect: ShieldDialect,
): string | undefined {
  if (!SQL_MASK_DIALECTS.has(dialect.dialect)) return undefined;
  const textType = dialect.dialect === "postgres" ? "TEXT" : "CHAR";
  const text = `CAST(${column} AS ${textType})`;
  const length = `CHAR_LENGTH(${text})`;
  const params = rule.parameters;

  if (rule.maskType === "full" || rule.maskType === "partial") {
    const maskChar = params?.maskChar ?? "*";
    // A longer mask string grows each time it is applied, and a quote is written doubled,
    // which the pre-execution lexer refuses when it reads the shielded query back.
    //
    // Counted in code points, as the schema's maxLength is and as `applyMask` repeats it:
    // an astral character such as an emoji is one character to both, and measuring it as
    // two UTF-16 units here would leave it to the post pass in this SDK alone, so the
    // three would stop emitting the same SQL for a policy the schema accepts.
    if ([...maskChar].length !== 1 || maskChar === "'") return undefined;
    const char = dialect.stringLiteral(maskChar);
    if (char === undefined) return undefined;
    const full = `REPEAT(${char}, ${length})`;
    if (rule.maskType === "full") return full;
    const first = params?.showFirst ?? 0;
    const last = params?.showLast ?? 0;
    if (!Number.isInteger(first) || !Number.isInteger(last)) return undefined;
    if (first < 0 || last < 0) return full;
    const shown = first + last;
    return (
      `CASE WHEN ${column} IS NULL THEN NULL` +
      ` WHEN ${length} <= ${shown} THEN ${full}` +
      ` ELSE CONCAT(LEFT(${text}, ${first}), REPEAT(${char}, ${length} - ${shown}),` +
      ` RIGHT(${text}, ${last})) END`
    );
  }
  if (rule.maskType === "redact") {
    return `CASE WHEN ${column} IS NULL THEN NULL ELSE '[REDACTED]' END`;
  }
  if (rule.maskType === "null") return `CAST(NULL AS ${textType})`;
  // hash: the salt is a deployment secret and must not be written into a statement.
  return undefined;
}

/** Whether a row filter concerns a table: unqualified, or qualified with its name. */
function filterApplies(filter: RowFilter, span: TableSpan): boolean {
  const name = filter.field.trim();
  const dot = name.lastIndexOf(".");
  return dot < 0 || sameObject(name.slice(0, dot), span.path);
}

function trimChars(value: string, chars: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && chars.includes(value[start]!)) start++;
  while (end > start && chars.includes(value[end - 1]!)) end--;
  return value.slice(start, end);
}

/** Lower-case the ASCII letters only, leaving every other character alone. */
function asciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/**
 * The table's column a filter compares, and whether the name was ambiguous.
 *
 * Matched case-insensitively, folding ASCII only: the same rule, and for the same reason,
 * as `objectQualifier` in `enforcement.ts` -- a full Unicode fold maps `I` with a dot
 * above to different strings in different runtimes, so the three SDKs would stop pushing
 * the same filters.
 *
 * Two columns differing only in case are a real possibility (the map is validated
 * case-sensitively), and then no single column is the one the filter means. The ambiguity
 * is reported rather than swallowed, so the caller is told the filter did not reach that
 * table.
 */
function filterColumn(
  filter: RowFilter,
  columns: readonly string[],
): { column?: string; ambiguous: boolean } {
  const field = filter.field.trim();
  const leaf = asciiLower(trimChars(field.slice(field.lastIndexOf(".") + 1), '"`[] '));
  const found = columns.filter((c) => asciiLower(c) === leaf);
  if (found.length === 1) return { column: found[0], ambiguous: false };
  return { ambiguous: found.length > 1 };
}

function comparedByFilter(filters: RowFilter[], qualified: string): boolean {
  return filters.some(
    (f) => fieldNameMatches(f.field, qualified) && !qualifiersConflict(f.field, qualified),
  );
}

interface Built {
  text: string;
  unpushed: RowFilter[];
  postMasked: string[];
}

function shieldTable(
  span: TableSpan,
  source: string,
  columns: readonly string[],
  policy: EffectivePolicy,
  filters: RowFilter[],
  dialect: ShieldDialect,
): Built | string {
  const rules = policy.objectRules?.fieldRules;
  const hidden = rules?.hiddenFields ?? [];
  const allowed = rules?.allowedFields;
  const masks = rules?.maskedFields ?? [];
  const table = span.path[span.path.length - 1]!;

  const select: string[] = [];
  const postMasked: string[] = [];
  for (const column of columns) {
    if (dialect.quoteChars.some((ch) => column.includes(ch))) {
      return `column '${column}' of ${table} contains this dialect's quote character`;
    }
    const qualified = `${table}.${column}`;
    if (hidden.some((h) => fieldNameMatches(h, qualified) || fieldNameMatches(h, column))) continue;
    if (allowed !== undefined && !allowed.some((a) => allowedFieldMatches(a, qualified))) continue;
    const quoted = dialect.quote(column);
    const rule = maskRule(masks, qualified, column);
    if (rule === undefined) {
      select.push(quoted);
      continue;
    }
    const expression = comparedByFilter(filters, qualified)
      ? undefined
      : maskExpression(rule, quoted, dialect);
    if (expression === undefined) {
      postMasked.push(qualified);
      select.push(quoted);
    } else {
      select.push(`${expression} AS ${quoted}`);
    }
  }
  if (select.length === 0) return `the policy leaves no column of ${table} visible`;

  const conditions: string[] = [];
  const unpushed: RowFilter[] = [];
  for (const filter of filters) {
    if (!filterApplies(filter, span)) continue;
    const { column, ambiguous } = filterColumn(filter, columns);
    if (column === undefined) {
      // Qualified with this table but naming no column of it, or naming one this table
      // holds under two spellings: either way the database cannot evaluate it here, and
      // the post-execution pipeline still enforces it. Reported in both cases -- a filter
      // one table pushed and another silently skipped would otherwise be counted as fully
      // pushed down while that table went unfiltered.
      if (ambiguous || filter.field.includes(".")) unpushed.push(filter);
      continue;
    }
    const condition = dialect.condition({ ...filter, field: column });
    if (condition === undefined) unpushed.push(filter);
    else conditions.push(condition);
  }

  let text = `(SELECT ${select.join(", ")} FROM ${source}`;
  if (conditions.length > 0) text += " WHERE " + conditions.map((c) => `(${c})`).join(" AND ");
  text += ")";
  if (!span.aliased) {
    if (span.leaf.includes(".")) return `table name ${span.leaf} holds a dot inside its quotes`;
    text += ` AS ${span.leaf}`;
  }
  return { text, unpushed, postMasked };
}

/**
 * Replace every base table `query` names with its shielding subquery.
 *
 * `tableColumns` must already be validated by {@link normalizeTableColumns}. Every table
 * the query names must be listed in it; one that is not refuses the query. The result is
 * located again afterwards, and refused unless its base tables are exactly the shielded
 * ones.
 */
export function shieldQuery(
  query: string,
  policy: EffectivePolicy,
  tableColumns: Map<string, string[]>,
  dialect: ShieldDialect,
): ShieldResult {
  let spans: TableSpan[];
  try {
    spans = findBaseTables(query);
  } catch (error) {
    return denied((error as Error).message);
  }

  const filters = [...(policy.objectRules?.rowFilters ?? [])];
  const hiddenObjects = policy.objectRules?.hiddenObjects ?? [];
  const pieces: string[] = [];
  const expected: Array<[number, readonly string[]]> = [];
  let cursor = 0;
  let length = 0;
  const unpushed: RowFilter[] = [];
  const postMasked: string[] = [];
  for (const span of spans) {
    // The pre-execution check has already done this; the shield repeats it so that on
    // its own it still never reads a table the policy hides.
    const access = validateAccess(span.path[span.path.length - 1]!, policy);
    if (!access.allowed) return denied(access.reason ?? "access denied");
    if (matchesAnyGlob([...hiddenObjects], span.path.join("."))) return denied("object is hidden");
    const columns = columnsFor(span, tableColumns);
    if (columns === undefined) {
      return denied(`no unambiguous column list for table ${span.path.join(".")}`);
    }
    const source = query.slice(span.start, span.end);
    const built = shieldTable(span, source, columns, policy, filters, dialect);
    if (typeof built === "string") return denied(built);
    const before = query.slice(cursor, span.start);
    pieces.push(before);
    length += before.length;
    expected.push([length + built.text.indexOf(" FROM ") + " FROM ".length, span.path]);
    pieces.push(built.text);
    length += built.text.length;
    cursor = span.end;
    for (const f of built.unpushed) if (!unpushed.includes(f)) unpushed.push(f);
    for (const c of built.postMasked) if (!postMasked.includes(c)) postMasked.push(c);
  }
  pieces.push(query.slice(cursor));
  const shielded = pieces.join("");

  let found: TableSpan[];
  try {
    found = findBaseTables(shielded);
  } catch (error) {
    return denied(`the shielded query does not parse (${(error as Error).message})`);
  }
  if (
    JSON.stringify(found.map((t) => [t.start, t.path])) !== JSON.stringify(expected)
  ) {
    return denied("the shielded query reads a table that is not shielded");
  }

  // A filter no table took reached no subquery, so it is the post-execution pipeline's alone.
  for (const filter of filters) {
    if (unpushed.includes(filter)) continue;
    const taken = spans.some(
      (span) =>
        filterApplies(filter, span) &&
        filterColumn(filter, columnsFor(span, tableColumns) ?? []).column !== undefined,
    );
    if (!taken) unpushed.push(filter);
  }
  return {
    query: shielded,
    unpushableFilters: filters.filter((f) => unpushed.includes(f)),
    postMaskedColumns: postMasked,
  };
}
