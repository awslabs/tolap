# TOLAP Connector Specification

**Status:** Normative. [`canonical-enforcement-spec.md`](canonical-enforcement-spec.md)
defines the mechanics that are identical everywhere — canonical signing, pipeline order,
fail-closed rules, merge semantics. **This** document defines what those mechanics *mean*
per data-source category, which policy fields are meaningful for each, and how writes are
governed.

**Why this document exists.** The policy schema is deliberately source-agnostic: one shape
covers databases, APIs, knowledge bases, and object storage. That is a strength, but
nothing said which fields apply to which source, what a "row" or "object" is per category,
or what an integrator must check before a call. The consequences were documented controls
with no implementation ("prefix allow/deny", "file type restrictions"), fields parsed and
merged but never enforced (`minSimilarityScore`, `maxObjectSizeBytes`), enforcement that
silently differed between a database wrapper and an HTTP wrapper, and a `readOnlyFields`
field nobody could implement because its meaning was never defined.

---

## 1. Source identity

Every data source has a connection identifier of exactly three colon-separated segments:

```
category:namespace:name
```

| Segment | Meaning | Constraints |
| --- | --- | --- |
| `category` | One of `db`, `api`, `kb`, `storage` | Fixed set. Adding one is a breaking change; see §10. |
| `namespace` | Deployment-defined grouping — environment, tenant, team, or account | Opaque to TOLAP |
| `name` | The specific source within that namespace | Opaque to TOLAP |

`sourcePatterns` matches this identifier with globs where `*` matches **within a segment
and never crosses a `:`** (enforcement spec §10). Consequences worth stating plainly:

| Pattern | `db:production:patients` | `db:production:patient_labs` | `api:internal:patients` |
| --- | :--: | :--: | :--: |
| `db:production:*` | match | match | no |
| `db:production:patient*` | match | match | no |
| `db:*` | **no** | **no** | no |
| `db:*:*` | match | match | no |
| `*:*:patients` | match | no | match |

`db:*` matching nothing is the most common authoring mistake: a two-segment pattern cannot
match a three-segment identifier. Use `db:*:*`.

## 2. Field applicability matrix

A field not marked applicable for a category is **inert** there: still parsed, still
merged, still carried in the signed policy — but no enforcement step reads it. Setting one
is not an error, and it is not protection.

| Policy field | `db` | `api` | `kb` | `storage` |
| --- | :--: | :--: | :--: | :--: |
| `permissions.canQuery` | ✅ | ✅ | ✅ | ✅ |
| `permissions.canInsert` | ✅ | ✅ | ✅ | ✅ |
| `permissions.canUpdate` | ✅ | ✅ | ✅ | ✅ |
| `permissions.canDelete` | ✅ | ✅ | ✅ | ✅ |
| `permissions.readOnly` | ✅ | ✅ | ✅ | ✅ |
| `objectRules.allowedObjects` | ✅ tables/views | ⚠️ resource names | ➖ | ✅ key prefixes |
| `objectRules.hiddenObjects` | ✅ tables/views | ⚠️ resource names | ➖ | ✅ key prefixes |
| `fieldRules.allowedFields` | ✅ columns | ✅ response fields | ➖ | ✅ metadata keys |
| `fieldRules.hiddenFields` | ✅ columns | ✅ response fields | ➖ | ✅ metadata keys |
| `fieldRules.maskedFields` | ✅ columns | ✅ response fields | ✅ chunk fields | ✅ metadata keys |
| `fieldRules.readOnlyFields` | ✅ writes (§4) | ✅ writes (§4) | ✅ writes (§4) | ✅ writes (§4) |
| `objectRules.rowFilters` | ✅ rows | ✅ collection items | ✅ chunk metadata | ✅ listing entries |
| `objectRules.tagRules` | ➖ | ➖ | ✅ classifications | ⚠️ object tags |
| `objectRules.endpointRules` | ➖ | ✅ paths + methods | ➖ | ➖ |
| `objectRules.toolRules` | ⚠️ MCP wrappers¹ | ➖ | ⚠️ MCP wrappers¹ | ⚠️ MCP wrappers¹ |
| `limits.maxResults` | ✅ | ✅ | ✅ | ✅ |
| `limits.minSimilarityScore` | ➖ | ➖ | ✅ | ➖ |
| `limits.maxObjectSizeBytes` | ➖ | ➖ | ➖ | ✅ |
| `purposeProfile.purposeId` | ✅ resolution | ✅ resolution | ✅ resolution | ✅ resolution |
| `purposeProfile.allowedActions` | ⚠️ tool map | ⚠️ method+path map | ⚠️ tool map | ⚠️ tool map |
| `purposeProfile.prohibitedActions` | ⚠️ tool map | ⚠️ method+path map | ⚠️ tool map | ⚠️ tool map |
| `purposeProfile.judge` | ⚠️ judge wired | ⚠️ judge wired | ⚠️ judge wired | ⚠️ judge wired |

✅ enforced · ⚠️ enforced only under a condition named in the category's section · ➖ not
applicable

¹ Enforced by the MCP wrappers, not the connector; see canonical-enforcement-spec.md §16. The
condition is that the call goes through an MCP wrapper, which knows the tool name. `api` is ➖
because the HTTP wrapper has no tool name; `endpointRules` gates it instead.

`purposeProfile` is category-independent, which is why every cell reads the same.
`purposeId` filters at **resolution** (canonical-enforcement-spec.md §15.1), before any
category-specific step runs, so it applies to every source type without a connector
having to do anything. The action lists and the judge are conditional on wiring the
wrapper: the action category comes from an administrator-supplied map — keyed by tool
name everywhere except `api`, where a request has a method and a path and no tool name
(§15.2) — and the judge on an `IJudge` being supplied. Unwired, a purpose that
constrains actions denies **every** call rather than permitting them, so the conditional
fails closed; see §15.2.

No cell means "parsed but ignored" — see §9. A ⚠️ is a *conditional*, not an advisory: the
field is enforced when the condition holds, and the condition is stated in the category's own
section (`api` object rules, §6; `storage` tag rules, §8), or, for `toolRules`, in footnote ¹.

## 3. Shared semantics

These apply to every category. They are specified here because per-category text below
depends on them and because each has a measured, non-obvious behavior.

### 3.1 Glob matching

Two different glob behaviors exist and the difference is load-bearing:

| Context | `*` behavior |
| --- | --- |
| `sourcePatterns` (resolution) | Stays **within** a `:` segment |
| Objects, fields, endpoints, prefixes (enforcement) | Crosses **all** separators, including `/` and `.` |

Measured consequences an author must anticipate:

```
allowedEndpoints: ["/api/v1/patients/*"]
  /api/v1/patients/123          -> allowed
  /api/v1/patients/123/labs     -> allowed     <-- nested resource, also granted
  /api/v1/patients              -> DENIED      <-- the collection itself is not

allowedObjects: ["exports/public/*"]
  exports/public/a.csv          -> allowed
  exports/public/sub/deep.csv   -> allowed     <-- descends arbitrarily
  exports/private/a.csv         -> denied
```

To grant a collection *and* its members, list both (`/api/v1/patients`,
`/api/v1/patients/*`). To restrict a prefix to one level, an SDK offers no mechanism —
use `hiddenObjects` to carve out what must not be reachable.

All enforcement matching is **case-insensitive** and platform-independent. An
implementation MUST NOT use a matcher whose case folding depends on the host OS
(`fnmatch.fnmatch` in Python applies `os.path.normcase`, which made
`hiddenObjects: ["Billing"]` deny on Windows and allow on Linux for the same signed
policy).

#### The complete set of metacharacters

`*` and `?` are the **only** metacharacters. Every other character in a pattern is
literal, and an implementation MUST NOT assign a special meaning to any of them:

| Construct | Meaning | Notes |
| --- | --- | --- |
| `*` | Any run of characters, including empty | Crosses every separator (above). `**` is an alias for `*`; runs of stars collapse to one |
| `?` | Exactly **one** character | Also crosses separators, so `/a?c` matches `/a/c` |
| `[abc]`, `[!a]`, `[a-z]` | **Literal characters** | NOT a character class. `[abc]` matches the four-character text `[abc]` |
| `.` `+` `^` `$` `(` `)` `{` `}` `\|` `\` | Literal | A pattern is a glob, never a regex |

Bracket expressions are literal because that is the fail-closed reading: a literal
`[abc]` matches strictly fewer names than a character class would, so an
`allowedObjects` entry cannot silently reach objects the administrator never spelled
out. An implementation MUST NOT use a matcher that treats them as classes —
`fnmatch`/`fnmatchcase` in Python does, and MUST therefore be escaped or replaced.

Since neither construct is a wildcard, a pattern that needs a literal `*` or `?`
cannot express it. That is a known limitation; use a broader pattern plus
`hiddenObjects`.

```
allowedObjects: ["report?"]
  reports              -> allowed     <-- ? matched the single trailing 's'
  report               -> denied      <-- ? requires exactly one character
  reports2             -> denied

allowedObjects: ["log[abc]"]
  log[abc]             -> allowed     <-- the brackets are literal text
  loga                 -> DENIED      <-- NOT a character class
```

`sourcePatterns` (resolution, §10) uses the same metacharacter set, with the single
difference already noted above: its `*` does not cross `:`.

### 3.2 Field-name matching

A policy field reference and a record key may each be bare (`ssn`) or qualified
(`patients.ssn`), and they need not agree. Matching succeeds in **both** directions,
case-insensitively, recursing into nested objects and arrays:

| Rule | Matches key |
| --- | --- |
| `patients.ssn` | `ssn`, `patients.ssn`, `PATIENTS.SSN` |
| `ssn` | `ssn`, `patients.ssn`, nested `{"patient": {"ssn": …}}` |
| `patients.*` | any key on a projected patients row |

### 3.3 Denial reasons

The reason string is part of the contract; integrators log and branch on it. These exact
values are produced:

| Reason | Cause |
| --- | --- |
| `query not permitted` | `canQuery` is false |
| `object is hidden` | Target matched `hiddenObjects` |
| `object not in allowed set` | `allowedObjects` specified and target did not match |
| `endpoint is hidden` | Path matched `hiddenEndpoints` |
| `endpoint not in allowed set` | `allowedEndpoints` specified and path did not match |
| `method not allowed` | Method not in `allowedMethods` (or its read-only default) |
| `method not allowed on a read-only policy` | A write method while `readOnly` is true |
| `query references fields you do not have permission to access` | A SQL query references a hidden or non-allowed column (§5) |
| `query uses a construct the pre-execution check cannot resolve: <construct>` | A SQL query uses a construct the pre-execution check does not resolve (§5) |
| `object name does not match the table the query reads` | A caller-supplied object name and the single table a SQL query reads differ (§5) |

| `invalid tool name` | The policy carries `toolRules` and the tool name does not match `^[A-Za-z0-9_.-]{1,128}$` |
| `tool is hidden` | Tool name matched `hiddenTools` (ASCII case-insensitive) |
| `tool not in allowed set` | `allowedTools` specified and the tool name is not in it (exact match) |
| `invalid tool rules` | TypeScript only: `toolRules` is structurally malformed (Python and .NET reject it when deserializing) |

**Precedence.** When a request fails more than one check, the reason is the first that
denies. For a call through a signed-context MCP wrapper, the tool checks come after the
wrapper's static allowlist (`tool not in allowed list`) and before `canQuery`: `invalid tool
rules` (TypeScript) → `invalid tool name` → `tool is hidden` → `tool not in allowed set` →
`query not permitted` → the purpose action check → the object, field and endpoint checks
(canonical-enforcement-spec.md §16; the store-resolving wrappers keep the same relative
order, except that the TypeScript store-resolving `SecureMcpToolWrapper` does not check
`canQuery` at all, so there only the tool-rule checks are ordered ahead of the purpose action
and the object, field and endpoint checks). For an HTTP request, the order is: `query not
permitted` → `endpoint is hidden` → `endpoint not in allowed set` → `method not allowed` →
`method not allowed on a read-only policy`. The order is contract, not just the set of
strings: an integrator branching on the reason sees exactly one, and which one is fixed. In
particular, because endpoint matching is case-insensitive (§3.1), a path that differs from an
`allowedEndpoints` entry only by case *matches* the allow-list and is then judged on its
method — so a denied method yields `method not allowed`, not `endpoint not in allowed set`.

Write denials add the reasons in §4.4. Reasons are deliberately coarse: they name the rule
that denied, not the data. A reason MUST NOT disclose a value, a row count, or whether a
hidden object exists beyond what the rule name implies.

### 3.4 Masking semantics

Mask types, most restrictive first: `null` > `redact` > `full` > `hash` > `partial`
(enforcement spec §6). Measured behavior for `partial` over `alice@example.com`:

| Parameters | Result |
| --- | --- |
| `showFirst: 1` | `a****************` |
| `showLast: 4` | `*************.com` |
| `showFirst: 2, showLast: 2` | `al*************om` |
| `showFirst: 100, showLast: 100` | `*****************` (degrades to full; never returns the original) |

`maskChar` defaults to `*`. `hash` honours `algorithm` (`sha256` default, `sha512`,
`blake2b`), lower-case hex truncated to 16 characters, identical across all SDKs — it is a
**pseudonymous join key**, not confidentiality, and is brute-forceable for low-entropy
values like SSNs.

## 4. Write operations

Reads filter what comes back. Writes must be validated **before** they reach the source,
because there is nothing to filter afterwards — the damage is already committed.

### 4.1 Permissions

| Permission | Governs | Merge |
| --- | --- | --- |
| `canQuery` | Reads: select, get, search, list | AND |
| `canInsert` | Creating new records or objects | AND |
| `canUpdate` | Modifying existing records or objects | AND |
| `canDelete` | Removing records or objects | AND |
| `readOnly` | Ceiling over all three write permissions | OR |

All three write permissions default to **`false`** when absent. This is deliberately the
opposite of `canQuery`, which defaults to `true`: a policy written before writes existed
must not silently grant them, and an author who omits a write permission has not asked for
write access.

`readOnly` is a **ceiling, not a peer**. When true, every write is denied regardless of
`canInsert`/`canUpdate`/`canDelete`. It is OR-folded on merge (any policy can impose it)
while the write permissions are AND-folded (every policy must grant them), so both
directions compose most-restrictively.

### 4.2 Required pre-write validation

Every write MUST pass all of these before the operation is issued. Order matters only in
that the cheapest checks come first; all must pass.

1. **Operation permission** — the matching `canInsert`/`canUpdate`/`canDelete`, then
   `readOnly`.
2. **Target object** — `allowedObjects`/`hiddenObjects` against the table, resource, or
   key being written. A hidden object is not writable.
3. **Every field in the payload** must be writable:
   - in `hiddenFields` → denied. A field the caller cannot read, it cannot write.
   - in `readOnlyFields` → denied. This is what that field means (see §4.3).
   - `allowedFields` specified and field absent from it → denied. An entry qualified with
     one object does not allow a field qualified with another (canonical enforcement spec §4,
     "`allowedFields` does not cross objects"). When the write names its target object, a
     bare payload key is checked as `object.key`, so under `patients.name` a `name` written to
     `encounters` is denied.
4. **Row filters must match the target row** for an update or delete. A caller MUST NOT be
   able to modify a row it could not have selected. Where the SDK cannot evaluate the
   filters against the target — because it has not read the row — the integrator MUST
   either read-then-verify or push the filters into the statement's `WHERE`. An
   unverifiable update MUST be refused.

### 4.3 `readOnlyFields`

`readOnlyFields` names fields that are **readable but not writable**. It has no effect on
reads: a field listed here is returned normally, subject to hidden/allowed/masking rules
like any other. It denies only on the write path.

This is the field's first specification. It has existed in the schema and all three
mergers since the beginning, was never read by any code, and its intended meaning was
undefined — two doc comments in the reference implementation contradicted each other. It
is specified now because writes make it meaningful.

Union on merge, like every other deny-list: any policy can make a field read-only.

### 4.4 Fail closed — reject the whole write

If any field in a payload is not writable, **the entire write is rejected**. An
implementation MUST NOT silently drop the offending fields and proceed.

This is the one place where filtering — the correct answer on the read path — is the wrong
answer. A caller that submits `{status, ssn}` and receives success has been told its write
applied. Silently persisting only `status` leaves the caller's model of the data wrong in a
way it cannot detect, and for a two-field update where the second field mattered, that is a
correctness failure the caller will act on. Denial is recoverable; silent partial success
is not.

Write denial reasons:

| Reason | Cause |
| --- | --- |
| `insert not permitted` | `canInsert` false |
| `update not permitted` | `canUpdate` false |
| `delete not permitted` | `canDelete` false |
| `read-only policy` | `readOnly` true and the operation is a write |
| `field is hidden: <field>` | Payload field in `hiddenFields` |
| `field is read-only: <field>` | Payload field in `readOnlyFields` |
| `field not in allowed set: <field>` | `allowedFields` specified, payload field absent |
| `target row not permitted` | Row filters do not match the update/delete target |
| `write target unverifiable` | Filters exist but could not be evaluated against the target |

Naming the field is intentional and safe: the caller supplied it, so the reason discloses
nothing it did not already know. Reasons for *row* denials MUST NOT name values.

Purpose-binding denial reasons (canonical-enforcement-spec.md §15). These apply to reads
and writes alike, since a purpose constrains what an operation *does* rather than which
direction it goes:

| Reason | Cause |
| --- | --- |
| `action '<c>' is prohibited under purpose '<p>'` | Category in `prohibitedActions` |
| `action '<c>' not in allowed actions for purpose '<p>'` | `allowedActions` specified, category absent |
| `action category not declared for tool` | No map entry classified the call, and the purpose constrains actions |
| `delegation hop <i> purpose '<child>' is not within parent scope '<parent>'` | A hop widened the purpose it was delegated |
| `delegation hop <i> scopes exceed parent delegation` | A hop's `scopeNarrowing` is not a subset of its parent's |
| `judge model mismatch` | The wired judge is not the model `judge.model` named |

The category and the purpose are both named, for the same reason a field is: the caller
supplied the call and an administrator wrote the policy, so neither discloses anything to
the party reading the message. The category is echoed **as supplied** rather than
normalized, so a log shows what was attempted rather than what it matched.
`action category not declared for tool` names a *configuration* fault deliberately — the
fix is to classify the tool, not to widen the policy.

### 4.5 Post-write results

A write that returns data — `INSERT … RETURNING`, a `201` body, an updated object's
metadata — is a **read of that data** and the full post-execution pipeline (enforcement
spec §4) applies to it. A masked field must come back masked even when the caller just
wrote it, and a hidden field must not appear in a write response.

## 5. `db` — relational and query-engine sources

**Covers** PostgreSQL, MySQL, SQL Server, Athena, BigQuery, Redshift, Snowflake — anything
addressed by a query language returning tabular rows.

| Concept | Maps to |
| --- | --- |
| Object | Table or view |
| Field | Column; `ssn` and `patients.ssn` are the same column (§3.2) |
| Record | One row, as a map of column name to value |
| Write | `INSERT` / `UPDATE` / `DELETE` |

### Read path

**Pre-execution (integrator MUST call):** `canQuery`; `validateAccess` for every table the
query touches; `validateFieldAccess` for every column it *references* — not merely those it
projects. A query naming a hidden column MUST be **refused, not filtered**: a `WHERE`,
`ORDER BY`, `GROUP BY`, or `HAVING` over a hidden column lets its values determine which
rows return even when the column never appears in the output.

The SDKs' SQL prepare paths perform these checks over every table the query references.
`FROM` and `JOIN` items, comma-joined tables and derived tables are resolved into an alias
map, and each base table is checked with `validateAccess`. Every column reference, including
one inside a function call, a join condition or a `WHERE`, `GROUP BY`, `HAVING` or `ORDER BY`,
is resolved through that map and checked against the field rules of the table it belongs to.
A bare column in a query over several tables is accepted only when an unqualified
`allowedFields` entry or `*` permits it. The check reads a common subset of `SELECT` and
refuses anything else rather than guessing (§3.3). The refused constructs include common table
expressions, set operations, subqueries outside `FROM`, `LATERAL`, table-valued functions and
statements other than `SELECT`. Identifier and literal forms the check does not model are
refused too: Unicode-escape forms (`U&"..."`, `U&'...'`), string literal prefixes other than
`N`, `E`, `X`, `B`, `R`, typed literals and character set introducers, triple-quoted literals,
identifiers containing a non-ASCII character, and identifiers that start with a digit. When the
caller supplies an object name, it is checked with `validateAccess` in addition to every table
the query reads, never instead of them; a single-table query whose table is not that object is
refused. Names are compared part by part from the right, ASCII case-insensitively, so
`patients` matches `public.patients` but `db1.patients` does not match `db2.patients`. It is a
lexical check, not a SQL engine. The database's own
grants for the connection remain the outer bound on what a query can read. The shared fixture
`fixtures/enforcement/sql-multi-table.json` pins the behaviour.

**Post-execution:** the full pipeline over returned rows. Always runs; this is the boundary.

**Optional rewriting:** row filters into `WHERE`, `maxResults` into `LIMIT`, hidden columns
out of `SELECT`. A resource optimization governed by enforcement spec §4 — never a
replacement for the post pass.

Selected with `SqlEnforcementMode`, which has two values in every SDK: `rewriteAndPost`
(the default) and `postOnly`, which returns the caller's query untouched. Both MUST return
identical results — the mode decides how much data the source produces, never what the
caller may see. `postOnly` skips the rewrite, not the pre-execution checks, and MUST report
every row filter as unpushed since none reached the source. There is no third value that
skips the post pass; see enforcement spec §4.

Because `postOnly` returns the query byte for byte, it cannot shield the tables the query
reads, so it is exposed to the same construct-coverage limit the shield closes
([enforcement spec §4](canonical-enforcement-spec.md#the-column-shield-tablecolumns)).
Selecting it therefore MUST require the caller to pass the shield opt-out
(`allow_unshielded`/`allowUnshielded`) explicitly, as preparing any query without a column
map does.

### Write path

- `readOnly` MUST block mutating **statements**, not merely mutating HTTP methods. A tool
  accepting arbitrary SQL MUST reject non-`SELECT` statements when `readOnly` is set. The
  SDK cannot see the statement text unless it is handed to a rewriter or validator.
- An `UPDATE`/`DELETE` MUST carry the policy's row filters in its `WHERE`, or the target
  row must be read and verified first. An unqualified `DELETE FROM patients` under a
  region-scoped policy MUST be refused, not executed and hoped over.
- Column names in the payload are matched with §3.2 semantics, so a `readOnlyFields` entry
  of `patients.created_at` blocks a payload key of `created_at`.

### Category requirements

- **No statement batching.** One statement per call. Batching defeats per-object
  validation: the first statement is checked and the rest ride along.
- **`maxResults` is per call, not a pagination budget.** N paginated calls return up to
  N × `maxResults`; an integrator paginating MUST track the total itself.
- **Introspection is governed.** `list tables` and `describe table` MUST be filtered through
  the same object and field rules. Returning a hidden table's name discloses its existence.

### 5.1 SQL dialects

There is no portable SQL. A rewriter that emits one dialect's syntax against another
engine produces a query that is wrong, and the failure is silent because the engine
accepts it.

**Measured example.** The rewriter emitted Postgres-style `WHERE "region" = 'us-east'`.
MySQL without `ANSI_QUOTES` reads `"region"` as a *string literal*, so it evaluated
`'region' = 'us-east'` — false for every row. Against a 6-row table the policy-filtered
query returned **0 rows**; with backticks it correctly returned 2. The engine reported no
error either way.

The direction of that failure is worth stating: it fails **closed**, so it is a
correctness and availability defect rather than a disclosure — the post-execution pass
remains the security boundary (enforcement spec §4). But an integrator sees empty results
and concludes the product is broken.

#### Dialect profiles

A rewriter MUST accept the dialect as an **explicit parameter**, supplied by the
integrator. The dialect is a property of their connection, which only they know — the
integrator already chose `psycopg` or `pymysql`. It MUST NOT be inferred, and it MUST NOT
be carried in the policy: a signed security artifact must not depend on deployment detail,
and `sourceConnectionId`'s `db` category deliberately does not distinguish engines.

| Profile | Identifier | Row limit | `\` escapes in strings |
| --- | --- | --- | :--: |
| `ansi` (default) | `"col"` | `LIMIT n` | no |
| `postgres` | `"col"` | `LIMIT n` | no |
| `trino` (Athena, Presto) | `"col"` | `LIMIT n` | no |
| `mysql` (MariaDB) | `` `col` `` | `LIMIT n` | **yes** |
| `sqlserver` | `[col]` | `TOP n` | no |

Rules:

1. **An omitted dialect selects `ansi`** — the strict intersection. It is not a guess at
   the engine; it is the subset most engines accept.
2. **An unrecognized dialect MUST NOT be rewritten.** Decline and report every filter as
   unpushable, leaving the post-execution pass to enforce them. Guessing a profile is how
   the MySQL defect above happened.
3. **A profile MUST NOT be approximated.** If `TOP n` cannot be placed correctly in a
   given statement shape, the limit is not pushed — it is not rendered as `LIMIT n` and
   hoped over.
4. **An identifier containing the profile's own quote character MUST be declined**, never
   escaped by doubling. Declining costs an optimization; mis-escaping emits attacker- or
   author-controlled text into the statement.
5. Values carrying a backslash are refused for **every** profile, not only `mysql`. The
   refusal is uniform so a policy behaves identically across engines, and because a single
   profile treating `\` as an escape is enough to make escaping unsafe to generalize.

#### What is unaffected by dialect

Only the *emitted text* is dialect-specific. The policy, the enforcement pipeline, the
fail-closed rules, and the set of pushable operators are identical everywhere — a filter
unpushable in one profile is unpushable in all of them, so enabling rewriting never
changes which rows a policy admits, only where the work happens.

## 6. `api` — HTTP and RPC services

**Covers** REST, GraphQL, SOAP, FHIR, gRPC-over-HTTP.

| Concept | Maps to |
| --- | --- |
| Endpoint | Request path, glob-matched (§3.1) |
| Field | A field in the request or response body, at any depth |
| Record | An item in a response collection, located by `collectionPath` |
| Write | `POST` / `PUT` / `PATCH` / `DELETE` |

### Read path

**Pre-request:** `canQuery`; `validateEndpoint` for path **and** method. The path MUST be
evaluated **without its query string**, so `?` parameters cannot smuggle a path past a
glob. Method matching is case-insensitive.

**Post-response:** the full pipeline over the body, walking nested structures.
`collectionPath` locates a wrapped collection so row filters, tag filters and the limit
apply to the items rather than the envelope.

`collectionPath` is **optional**, and every record-level control MUST behave consistently
when it is absent — enforcing on a discoverable collection, or refusing. None may return the
body unchanged. Unlike `db`, this category has no pushdown: an HTTP API returns what it
returns, so the post-response pipeline is the **only** line of defence rather than
defence-in-depth.

When `collectionPath` is omitted and the body is an envelope, an implementation MUST:

1. enforce on the single collection if exactly one member is a non-empty array of objects —
   the key is *discovered*, not assumed to be `results` (openFDA uses `results`,
   ClinicalTrials.gov `studies`), because recognising only one name reintroduces the bug
   below for every other API;
2. **refuse** — raising the unenforceable-result error of §4, which callers already treat as
   a denial — if two or more members qualify. Guessing is worse than refusing: enforcing a
   limit on the wrong array reads as success;
3. leave the body untouched only when no member is a record collection, since there is then
   nothing to enforce.

This is normative because it was violated. `limits.maxResults` returned the body unchanged in
all three SDKs, so `maxResults: 1` handed back every record the upstream sent, while
`allowedFields` returned an empty object and `rowFilters` withheld the body — both
fail-closed. Three controls, one missing argument, three answers, and only the unsafe one went
unnoticed: each had passing tests, and every one of those tests supplied `collectionPath`
because that is what the implementation wanted. Conformance suites SHOULD therefore test each
record-level control **with and without** the argument, and assert the controls agree with
each other; a per-control test cannot see that its siblings disagree.

### Write path

Method and permission MUST agree; both are checked:

| Method | Permission | Read method |
| --- | --- | :--: |
| `GET`, `HEAD`, `OPTIONS` | `canQuery` | yes |
| `POST` | `canInsert` | no |
| `PUT`, `PATCH` | `canUpdate` | no |
| `DELETE` | `canDelete` | no |

`readOnly` denies every non-read method. An absent `allowedMethods` defaults to the read
methods only (enforcement spec §9) — the sole exception to §3's null-means-unrestricted
rule, because a missing method list is far more likely an oversight than an intentional
grant of `DELETE`.

The **request body** is validated per §4.2 before the call: every field in the payload must
be writable. `PUT` semantics deserve care — a full-resource replace that omits a
`readOnlyFields` field is still attempting to overwrite it with absent, so an
implementation MUST treat a `PUT` payload as writing every field of the resource, not only
the keys present.

### Category requirements

- **Error bodies are enforced.** A 4xx/5xx payload carries the same fields as a success
  payload; a validation error echoing a rejected value is a common leak.
- **Headers are not fields.** Masking does not reach them. Strip sensitive headers
  explicitly.
- **Redirects are re-validated** against the endpoint rules before being followed, or not
  followed. A permitted endpoint that 302s to a denied one otherwise bypasses the check.
- `allowedObjects`/`hiddenObjects` are ⚠️ for this category: no wrapper currently derives a
  resource name from a path. An author MUST express API restrictions as `endpointRules`,
  and documentation MUST NOT imply object rules cover HTTP paths.

## 7. `kb` — knowledge bases and vector stores

**Covers** Bedrock Knowledge Bases, OpenSearch, Elasticsearch, Azure AI Search, Vertex AI
Search, pgvector — anything returning scored chunks.

| Concept | Maps to |
| --- | --- |
| Object | The index or knowledge base; normally governed by `sourcePatterns`, not `allowedObjects` |
| Record | One retrieved chunk: text, metadata, score |
| Tag | A classification or label on a chunk |
| Write | Ingesting, re-indexing, or deleting a document |

### Classification is expressed as tags

There is no `classificationRules` construct. A classification level **is** a tag: the
shipped example denies `classified`, `restricted`, `legal-hold`, `pii-raw` and allows
`public`, `internal`, `research`, `clinical-summary`. Documentation referring to
"classification restrictions" means exactly this mechanism and nothing more.

### Read path

**Pre-retrieval:** `canQuery`. Where the provider supports server-side metadata filtering,
an SDK SHOULD additionally emit a provider-native filter from `tagRules` so denied chunks
are never retrieved — an optimization on the same footing as SQL rewriting, never a
replacement for the post pass.

**Post-retrieval:** the full pipeline, including the relevance floor.

#### Provider-side filters — implemented, and deliberately weaker

All three SDKs build these (`buildKbFilter` / `build_kb_filter` / `KbFilter.Build`, then a
renderer per provider: Bedrock, OpenSearch, Elasticsearch, Azure AI Search, Vertex AI
Search, pgvector). Each renderer reports a **confidence**, because "looks right" is not the
same evidence as "observed to filter":

| Confidence | Providers | Meaning |
| --- | --- | --- |
| `verified` | Bedrock, OpenSearch, Elasticsearch, pgvector | Exercised against the live service |
| `fromGrammar` | Azure AI Search, Vertex AI Search | Written from published grammar; no service has accepted one |

A `fromGrammar` renderer MUST be read as unproven rather than probably-fine. Promoting
OpenSearch and Elasticsearch out of that state immediately exposed a fail-open that had
shipped in all three SDKs, and auditing the remaining three on documentation alone exposed a
second (see below). Neither was reachable by any unit test, because both filters were
well-formed documents that the fixtures — which we wrote — asserted exactly.

The pushdown is **structurally** weaker than the post pass, not merely redundant, and the
asymmetry is what makes it safe:

- Post-retrieval extraction reads tags from `tags`, `Tags`, `labels`, `classification` and
  `metadata.tags` — at any depth, matched with the §3.2 matcher. A provider filter cannot
  express that; it tests one indexed field.
- A filter that matches nothing is harmless **only in a positive clause**. The post pass is
  unconditional and still drops the chunk, so an allowlist that matches nothing merely costs
  efficiency.
- **In a negated clause it is a fail-open, and this is the trap.** `NOT (something that
  matches nothing)` excludes nothing, so a `deniedTags` pushdown returns every denied chunk.
  An earlier revision of this spec said a non-matching filter "costs efficiency and nothing
  else" without qualifying it by clause polarity; two shipped defects had exactly that shape.
  A renderer MUST therefore make a negated clause match under **every** field spelling or
  mapping the deployment might use, not just the conventional one.
- The failure to avoid in the other direction is a filter that excludes a chunk the policy
  *permits*. An implementation MUST NOT approximate a rule it cannot express exactly — it
  reports the rule as unpushed and leaves it to the post pass. A pushdown that is *stricter*
  than the post pass is as much a divergence as one that is looser.

#### Two defects this asymmetry produced, recorded so they are not reintroduced

- **OpenSearch / Elasticsearch emitted `key.keyword` unconditionally.** A field mapped `text`
  carries that sub-field by dynamic-mapping convention; a field mapped `keyword` directly does
  not, so the clause matched nothing. Under `must_not` that returned every denied document,
  while the allowlist arm of the same bug returned zero — failing closed. The engine accepted
  the query both times. Renderers now match the bare field **and** the `.keyword` sub-field.
- **Vertex AI Search emitted a multi-argument `NOT ANY()`.** Discovery Engine negates only a
  single-argument `ANY()`, so `NOT key: ANY("a", "b")` is not a valid expression. It is now
  split into one negated `ANY()` per value, ANDed. The positive form keeps its values in one
  `ANY()`, because there the multi-argument spelling is a disjunction — which is what an
  allowlist means; splitting it would require a chunk to carry every tag.

pgvector was audited in the same pass, found correct as written, and has since been verified
against real PostgreSQL 17 + pgvector 0.8.1 with a real ANN search. `?|` matches a text array
element or text scalar and yields false for a numeric or boolean value, which agrees with the
post pass — §7's tag extraction collects only strings, because stringifying a non-string differs
per language and a confidentiality decision MUST NOT depend on the host language's formatting.
Extending it to match numbers was tried and reverted for making the pushdown stricter than the
post pass.

The pgvector verification is worth noting for its corpus rather than its result: embeddings were
chosen so the **denied** chunks are the nearest neighbours, so an unfiltered top-*k* search
returns only denied content. A filter that matched nothing could not hide behind a plausible
result set — which is precisely how the OpenSearch fail-open survived. A conformance suite for a
`kb` pushdown SHOULD order its corpus that way.

Two consequences worth stating, because both invite a wrong implementation:

| Situation | Required behaviour |
| --- | --- |
| `allowedTags: []` (deny-all) | No portable metadata predicate means "match no document" — an empty `in` list is variously an error, a no-op, or match-nothing. An implementation MUST NOT render it as a no-op filter, which would fail open. It reports deny-all and the caller **skips retrieval**. |
| `allowedTags` with several candidate metadata keys | The post pass admits a chunk carrying an allowed tag under **any** key — a disjunction. ANDing a positive clause per key would demand it under *every* key and drop permitted chunks. Report unpushed instead. |

The metadata key a filter targets is **deployment configuration**, supplied per source, and
is not the same thing as the fixed tag-key set extraction uses. Extraction's set decides
what counts as security metadata and so must stay outside integrator control; a filter key
only names what the provider happens to index, and a wrong one yields no filter rather than
wrong access.

### Category requirements

- **Tag extraction MUST be robust.** Tags appear under differently-cased keys, nested in a
  metadata object, as a scalar rather than an array, or under provider-specific names. Tag
  matching MUST use the same bidirectional, case-insensitive, recursive matching as §3.2. A
  literal lower-case `tags` array lookup silently fails to enforce the control on most real
  providers — of five chunks tagged `secret` under `tags`, `Tags`, `metadata.tags`,
  `labels`, and a scalar `classification`, a naive lookup drops one.
- **Tag values compare case-insensitively.** `deniedTags: ["Secret"]` MUST drop `secret`.
- **An untagged chunk is dropped when `allowedTags` is specified**, kept under a
  denylist-only policy. Classification that cannot be established cannot be shown permitted.
- **`minSimilarityScore` is a confidentiality control**, not a relevance nicety — its
  purpose is stopping weak matches from surfacing sensitive content. Fails closed: an
  unscored chunk is dropped.
- **Masking cannot redact prose.** Chunk text is unstructured; masking a *field* will not
  remove a value appearing inside free text. An integrator relying on masking for PII in
  document bodies MUST be told it does not work — use `deniedTags` on the source documents.

### Write path

Ingestion is `canInsert`; re-indexing an existing document is `canUpdate`; removal is
`canDelete`. A document MUST NOT be ingested carrying tags the writer's own policy denies —
otherwise a restricted-tag document can be introduced by someone forbidden to read it, and
`deniedTags` becomes a read-side illusion.

## 8. `storage` — object stores

**Covers** S3, Azure Blob Storage, Google Cloud Storage, filesystem-backed stores.

| Concept | Maps to |
| --- | --- |
| Object | A key or key prefix — this is what "prefix allow/deny" means |
| Record | One listing entry, or one object's metadata |
| Field | A **metadata key**, never object content |
| Write | `PUT` / copy / delete of an object |

### Read path

**Pre-access:** `canQuery`, then `validateAccess` on the requested key or prefix. The
**caller's requested prefix** MUST be validated before the provider call, not only after —
otherwise an unauthorized `list` is issued and merely filtered on return, which is slower
and records the request in the provider's audit log as though it were authorized.

**Post-access:** the full pipeline over listing entries or metadata.

### Category requirements

- **Object bodies are not enforced.** TOLAP governs which objects are reachable and what
  metadata is visible. It does not inspect or redact object *contents* — a permitted object
  is returned whole. Field rules apply to metadata only.
- **`maxObjectSizeBytes` SHOULD be checked before transfer.** Applying it to a listing is
  correct but weak; where a metadata-only call (`HEAD`) exists, check size before issuing a
  download so the limit prevents the transfer rather than discarding it afterwards. Fails
  closed: an entry whose size cannot be established is dropped.
- **There are no file-type rules.** TOLAP has no `fileTypes` field. Restrict extensions with
  globs: `hiddenObjects: ["*.bak", "*.sql"]`.
- **`tagRules` enforcement depends on the listing carrying tags** — this is the condition
  behind its ⚠️ in the §2 matrix. Tag filtering reads the tags present on each entry handed
  to the pipeline, and most object stores do not return them from a list call: S3's
  `ListObjectsV2` omits tags entirely, and they require a separate `GetObjectTagging` per
  key. The consequence is asymmetric, and both halves are the fail-closed reading:

  | Policy | Untagged listing entry |
  | --- | --- |
  | `deniedTags` only | **kept** — it matches no denied tag, so dropping it would enforce a restriction the policy never stated |
  | `allowedTags` set | **dropped** — classification that cannot be established cannot be shown permitted (§7) |

  So an `allowedTags` policy over a bare listing hides **everything**, which is safe but
  useless. An implementation that means to enforce tags on `storage` MUST enrich entries with
  their tags before the pipeline runs; one that cannot MUST NOT present `allowedTags` as a
  working control for this category.
- **Prefix globs descend arbitrarily** (§3.1). `exports/public/*` reaches
  `exports/public/sub/deep.csv`.

### Write path

`canInsert` for a new key, `canUpdate` for overwriting an existing one, `canDelete` for
removal. An implementation that cannot distinguish create from overwrite MUST require
**both** `canInsert` and `canUpdate` — the safe intersection, since an unconditional `PUT`
may do either.

`maxObjectSizeBytes` applies to writes as well as reads: an object exceeding the ceiling
MUST NOT be uploaded.

## 9. No advisory fields

Every field the schema carries is enforced by at least one SDK (see the §2 matrix).
There are deliberately **no** parsed-but-unenforced fields, and a new one MUST NOT be
added: a field that is schema-validated, signed, and merged, and then read by no
enforcement step, reads as a control while being none. That is how an integrator comes to
rely on a guarantee the SDK never made.

So a proposed field must clear one bar before it enters the schema — **some SDK enforces
it.** A capability the SDK cannot reach is not a policy field. Two disqualifying shapes
in particular:

- **The concept has no meaning at the tool boundary.** If no SDK has an operation to
  gate, there is nothing for the field to deny.
- **The SDK does not own the resource.** Enforcement it cannot perform belongs to the
  layer that holds the connection, the process, or the credential — not to a field here
  that merely describes a wish.

Either case is an **integrator-layer concern**, documented as such, rather than a schema
field that looks like a control.

`fieldRules.readOnlyFields` is the worked precedent for the other direction: it sat
unenforced for a time, and was resolved by *gaining* enforcement (§4.3) rather than by
staying advisory.

## 10. Adding a connector category

The four categories are the complete set. Adding one is a schema change and a breaking
change, and requires all of the following **before any code**:

1. An entry in §2 — every existing policy field gets a verdict.
2. The concept mapping: object, field, record, write, plus any category-specific notion.
3. Pre- and post-execution enforcement points for both read and write paths.
4. Every fail-closed decision: what happens when a value a rule depends on is absent,
   malformed, or of an unexpected type.
5. Shared fixtures under `fixtures/` that all three SDKs validate against, including the
   fail-closed cases.
6. A section in this document, reviewed before implementation begins.

Implementing a connector before its specification existed is what produced the defects
described at the top of this document.
