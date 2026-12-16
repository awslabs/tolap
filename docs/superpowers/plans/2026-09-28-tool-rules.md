# Tool rules (per-identity MCP tool gating, driven by the policy alone) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a policy say which MCP tools an identity may call (`objectRules.toolRules`). Every MCP wrapper enforces it whenever the policy carries it, as an additional layer on top of MCP-host or gateway tool control. Enabling it needs no code change.

**Architecture:** `toolRules { allowedTools?, hiddenTools? }` goes next to `endpointRules` inside `objectRules`, so it reuses the existing plumbing for merge, serialization, signing and has-rules checks. Each SDK gets:

- a pure `validate_tool_access(tool_name, policy)`;
- a call to it in every MCP wrapper, after the static `allowed_tools` check and before `canQuery`;
- a `filter_tools` for `tools/list` handlers.

There is **no constructor option**. A policy without `toolRules` is decided exactly as today. Two shared fixtures hold the three SDKs to one behaviour: one for the pure check, one for the wrapper order.

**Tech Stack:** Python 3 (dataclasses, pytest) · TypeScript (vitest, tsc) · .NET (xUnit, FluentAssertions) · JSON Schema (Ajv on the server) · React console · hand-built SVG diagrams.

**Spec:** `docs/superpowers/specs/2026-09-28-tool-rules-design.md`

## Global Constraints

- **Schema:** stays at `"version": "1.0"`. `toolRules` is optional, with `additionalProperties: false`. Add it identically to **both** `schemas/policy-definition.schema.json` and `schemas/effective-policy.schema.json`.
- **No new wrapper, factory or store option in any SDK.** The option inventories (`test_mcp_wrapper.py`, `factory-parity.test.ts`, `SecureToolFactoryTests`) must stay unchanged.
- **Serialization:** `toolRules` is **omitted** when absent, so existing signatures and signing fixtures must not change. A policy without `toolRules` must be decided byte-for-byte as before in every wrapper.
- **Null vs empty (canonical spec §3):**
  - `allowedTools` absent = unrestricted; `[]` = deny every tool.
  - `hiddenTools: []` hides nothing, but merge retains it.
- **Merge:** `allowedTools` intersects; `hiddenTools` unions (retaining empty).
- **Matching:** `allowedTools` is exact and case-sensitive. `hiddenTools` is case-insensitive with an **ASCII-only** fold: Python `str.translate`, TS `[A-Z]` replace, .NET `StringComparer.OrdinalIgnoreCase`, which is exact once the grammar holds. Do not use `.lower()`, `toLowerCase` or `containsIgnoreCase`. No globs.
- **Grammar:** when `toolRules` is present, the tool name must match `^[A-Za-z0-9_.-]{1,128}$` (.NET uses `\z`), else `invalid tool name`. This is checked before hidden.
- **Tests:** every row of the Adversarial Test Matrix is mandatory. Happy-path-only coverage fails review.
- **Reason strings, exactly:** `"tool is hidden"` and `"tool not in allowed set"`. Never echo the tool name. The existing static reason `"tool not in allowed list"` stays.
- **Order in the context wrapper:** context validation → static allowed_tools → hiddenTools → allowedTools → canQuery → purpose action → object/fields/endpoint → judge.
- **Order in the store wrappers:** tool rules are the first policy check.
- **`filter_tools`:**
  - preserves input order;
  - returns `[]` on an invalid context;
  - applies only the static list, toolRules and the purpose action check;
  - never applies canQuery, object/field/endpoint rules, history or the judge.
- **Inclusive language** in all code and docs (allowlist/denylist; never whitelist/blacklist).
- **Commands:**
  - Python: `cd sdk/python && python -m pytest tests -q`
  - TS: `cd sdk/typescript/packages/<pkg> && npx vitest run && npx tsc --noEmit`
  - .NET: `dotnet build sdk/dotnet/Tolap.sln -warnaserror && dotnet test sdk/dotnet/Tolap.sln`

## Review Focus

1. **A policy with no `toolRules`.**
   - Expected: every wrapper decides exactly as today.
   - Pinned by: the `no-tool-rules-unchanged` row of `tool-gate-wrapper.json` and the untouched existing suites (Tasks 3, 5, 7).
2. **The store-resolving wrappers, with no option set.**
   - Expected: a policy with `hiddenTools` denies `"tool is hidden"`, ahead of the canQuery and action reasons. In .NET `Permissive` mode the denial is recorded and the call proceeds.
   - Pinned by: the per-SDK store-wrapper tests (Tasks 5, 7).
3. **The static `allowed_tools=[]` beside the policy `allowedTools: []`.**
   - Expected: the static empty list means unrestricted, and the policy empty list denies all.
   - Pinned by: the `static-empty-policy-empty` row, which must deny `"tool not in allowed set"` (Tasks 1, 3, 5, 7).
4. **Mis-cased tool names.**
   - Expected: `Export_Segment_CSV` against hidden `export_segment_csv` is denied as hidden. `Query_Patients` against allowed `query_patients` is denied as not in the allowed set.
   - Pinned by: `validate-tool-access.json` (Task 1).
5. **Merge edge cases and tampering.**
   - Merging a policy that has `toolRules` with one that doesn't keeps the rules. Disjoint allow-lists give `[]`, never absent.
   - A tampered `toolRules` fails `"invalid signature"`, and `filter_tools` then returns `[]`.
   - Pinned by: the merge fixture (Tasks 2, 4, 6) and the per-SDK tamper tests (Tasks 3, 5, 7).

---

## Adversarial Test Matrix (mandatory)

Happy-path tests are not enough. **Every row below is a required test.** A task isn't done until each row its column names passes, and its reviewer must check the rows off one by one. Rows marked **[pure]**, **[wrapper]**, **[filter]** or **[merge]** go into the shared fixtures (Task 1), so all three SDKs run them. Rows marked **[py] [ts] [net]** are hand-written in every SDK's wrapper or core test file. Unless stated otherwise, every policy below has `permissions.canQuery: true`.

In every table:
- **T** means `objectRules.toolRules`.
- **allowed** and **deny "x"** give the exact expected `AccessResult`.

### A. Tool-name grammar and folding — [pure] `validate-tool-access.json`

The grammar is `^[A-Za-z0-9_.-]{1,128}$`. It applies **only when T is present**, including `T = {}`.

| # | toolName | T | Expected |
|---|---|---|---|
| A1 | `""` | `{hiddenTools:["x"]}` | deny "invalid tool name" |
| A2 | `"export_segment_csv "` (trailing space) | `{hiddenTools:["export_segment_csv"]}` | deny "invalid tool name" |
| A3 | `" export_segment_csv"` (leading space) | same | deny "invalid tool name" |
| A4 | `"export_segment_csv\n"` | same | deny "invalid tool name" (.NET must use `\z`, not `$`) |
| A5 | `"export_segment_csv\u0000"` | same | deny "invalid tool name" |
| A6 | `"\u212Aill_switch"` (U+212A KELVIN SIGN; write the JSON escape in the fixture) | `{hiddenTools:["kill_switch"]}` | deny "invalid tool name" (this row is why the grammar exists) |
| A7 | `"expört"` | `{allowedTools:["expört"]}` | deny "invalid tool name" |
| A8 | `"export/segment"` | `{}` | deny "invalid tool name" |
| A9 | `"a"` × 128 | `{allowedTools:["a"×128]}` | allowed (boundary) |
| A10 | `"a"` × 129 | `{}` | deny "invalid tool name" (boundary) |
| A11 | `"tools.query-v2_x"` | `{allowedTools:["tools.query-v2_x"]}` | allowed (every permitted punctuation character) |
| A12 | `"export_segment_csv "` | **absent** | allowed (no T, so no grammar: unchanged behaviour) |
| A13 | `"EXPORT_SEGMENT_CSV"` | `{hiddenTools:["export_segment_csv"]}` | deny "tool is hidden" |
| A14 | `"export_segment_csv"` | `{hiddenTools:["EXPORT_SEGMENT_CSV"]}` | deny "tool is hidden" |
| A15 | `"query_patients"` | `{allowedTools:["QUERY_PATIENTS"]}` | deny "tool not in allowed set" |
| A16 | `"export_segment_csv"` | `{hiddenTools:["export"]}` | allowed (not a prefix match) |
| A17 | `"query_patients"` | `{allowedTools:["query"]}` | deny "tool not in allowed set" (not a prefix match) |
| A18 | `"query_patients"` | `{allowedTools:["query_*"]}` | deny "tool not in allowed set" (no globbing, even if a bad entry reaches the SDK) |
| A19 | `"query_patients"` | `{allowedTools:null}` (explicit JSON null) | allowed (null = absent, §3) |
| A20 | `"query_patients"` | `{hiddenTools:null}` | allowed |
| A21 | `"query_patients"` | `{allowedTools:[], hiddenTools:[]}` | deny "tool not in allowed set" |
| A22 | `"export_segment_csv"` | `{allowedTools:["query_patients"], hiddenTools:["export_segment_csv"]}` | deny "tool is hidden" (hidden before allowed, even when both deny) |
| A23 | `"query_patients"` | `{allowedTools:["query_patients","query_patients"]}` | allowed (duplicates tolerated by the SDK; the schema rejects them, see E) |
| A24 | `"kill_switch"` | `{hiddenTools:["\u212Aill_switch"]}` (invalid entry that reached the SDK) | allowed (the ASCII fold does not map U+212A to `k`; this pins the fold against a Unicode `.lower()`/`toLowerCase()` mutation in every SDK) |

### B. Wrapper order and context — [wrapper] `tool-gate-wrapper.json` cases, plus [py] [ts] [net] where a fixture can't express it

| # | Setup | Expected |
|---|---|---|
| B1 | Expired context, T hides the tool | deny with the existing expiry reason, not "tool is hidden" (context validation runs first) |
| B2 | Context signed with a different key, T hides the tool | deny "invalid signature" |
| B3 | Static `allowed_tools:["a"]`, T `{allowedTools:["a"]}`, tool `"b"` | deny "tool not in allowed list" (static list first) |
| B4 | Static `["export_segment_csv"]`, T hides it | deny "tool is hidden" (passing the static list is not a pass for T) |
| B5 | T allows the tool; purpose prohibits its action category | deny with the purpose reason (T passed, purpose still runs) |
| B6 | T hides the tool; purpose prohibits it too | deny "tool is hidden" |
| B7 | T allows the tool, `canQuery:false` | deny "query not permitted" |
| B8 | T allows the tool; object rules deny the object passed in args | deny with the object reason (data layer still runs) |
| B9 | Tools-only policy (T, no data rules), allowed tool with object and fields args | allowed |
| B10 | Invalid name (A2) through the wrapper, T present | deny "invalid tool name" |
| B11 | Invalid name (A2) through the wrapper, no T | same decision as on `main` today |
| B12 | **[py] [ts] [net]** A judge is configured and T hides the tool: call the async/judge path | deny "tool is hidden"; the judge stub records **zero** invocations |
| B13 | **[py] [ts] [net]** `tool_call_history` is configured and T hides the tool | the denied call **is** recorded, matching how existing denials are recorded (the judge must see refused attempts) |
| B14 | **[ts] [net]** store wrapper, T hides, `canQuery:false` | deny "tool is hidden" |
| B15 | **[net]** store wrapper in `Permissive` mode, T hides | the call proceeds, and the denial is recorded exactly like other Permissive denials |
| B16 | **[ts] [net]** store wrapper, policy without T | byte-for-byte the decision it makes today |
| B17 | **[py] [ts] [net]** the factory with default options, T hides | deny "tool is hidden" |
| B18 | **[py] [ts] [net]** 50 concurrent `pre_execute` calls on one wrapper with alternating allowed and hidden tools | every result matches its own tool (the gate holds no per-call state) |

### C. `filter_tools` — [filter] `filterCases`, plus [py] [ts] [net]

| # | Setup | Expected |
|---|---|---|
| C1 | Empty input | `[]` |
| C2 | Input `["a","a","b"]`, nothing restricted | `["a","a","b"]` (no dedupe, no reorder) |
| C3 | Input contains `"export_segment_csv "` and T is present | that name is dropped |
| C4 | `allowedTools: []` | `[]` |
| C5 | Expired context | `[]` |
| C6 | Wrong-key context | `[]` |
| C7 | **[py] [ts] [net]** the input list is not mutated (compare to a copy after the call) | unchanged |
| C8 | **[py] [ts] [net]** history is configured | history length is unchanged after `filter_tools` |
| C9 | **[py] [ts] [net]** a judge is configured | the judge stub records zero invocations |
| C10 | **[py] [ts] [net]** for every name `filter_tools` drops, `pre_execute` denies it; for every name it keeps, `pre_execute` does **not** deny with a tool-name reason | holds across every `filterCases` row (a property check over the fixture) |

### D. Merge — [merge] new files in `fixtures/merge-scenarios/`, run by every SDK's existing merge runner

| # | Inputs | Expected merged T |
|---|---|---|
| D1 | the existing `tool-rules-intersect-and-union.json` | as written |
| D2 | `tool-rules-order-independent.json`: the D1 inputs in reverse priority order | the same T as D1 (merge is commutative for T) |
| D3 | `tool-rules-absent-everywhere.json`: two policies, neither with T | **no `toolRules` key** in the output (not `{}`, not nulls) |
| D4 | `tool-rules-absent-and-empty.json`: one policy with `allowedTools` absent, one with `[]` | `allowedTools: []` |
| D5 | `tool-rules-case-variants.json`: `allowedTools ["Query"]` ∩ `["query"]`, `hiddenTools ["A"]` ∪ `["a"]` | `allowedTools: []` (exact), and `hiddenTools` contains both `"A"` and `"a"` (union is exact; matching folds later) |
| D6 | `tool-rules-three-way.json`: three policies, allow-lists `[a,b,c]`, `[b,c]`, `[c,d]` | `allowedTools: ["c"]` |

### E. Malformed input — [py] [ts] [net] core tests, plus server (Task 8)

| # | Input | Expected |
|---|---|---|
| E1 | `allowedTools: "query_patients"` (a string) | SDK deserialization **raises**. It must not iterate the characters (the Python risk is `list("query_patients")`). Server: 400 |
| E2 | `allowedTools: [1]` | SDK raises; server 400 |
| E3 | `toolRules: {"allowedTool": ["x"]}` (typo) | server 400 (`additionalProperties:false`); both schemas reject it (Task 1 schema test) |
| E4 | `toolRules: []` (array, not object) | SDK raises; server 400 |
| E5 | `allowedTools: ["query_patients","query_patients"]` | server 400 (`uniqueItems`) |
| E6 | `hiddenTools: ["export segment"]` (space) | server 400 (pattern) |
| E7 | `hiddenTools: [""]` | server 400 (pattern) |
| E8 | `toolRules: null` | SDKs treat it as absent; the server returns 400 (the schema requires an object) |

### F. Integrity — [py] [ts] [net]

| # | Setup | Expected |
|---|---|---|
| F1 | Sign with T, then set `hiddenTools = []` | "invalid signature" |
| F2 | Sign with T, then remove T entirely | "invalid signature" |
| F3 | Sign with T, then append a tool to `allowedTools` | "invalid signature" |
| F4 | Sign without T, then add T | "invalid signature" (even a narrowing edit breaks the seal) |
| F5 | `fixtures/signing/hmac-sha256-tool-rules.json` (Task 1): the canonical bytes match, both signatures match, and verification succeeds | exact match in all three SDKs |
| F6 | The three existing signing fixtures | unchanged and still passing (T is omitted when absent) |

### G. Server, console and end to end — Task 8

| # | Setup | Expected |
|---|---|---|
| G1 | Store round-trip of `{allowedTools:[], hiddenTools:[]}` | both come back as `[]` |
| G2 | Every E row POSTed to the policy API | 400, with no row written (check with a follow-up GET) |
| G3 | Console: `patchToolRules({allowedTools: undefined})` when `hiddenTools` is also undefined | the draft has **no** `toolRules` key |
| G4 | Console: editing `hiddenTools` keeps `allowedTools` | preserved |
| G5 | Console: open and save a policy without T, unchanged | the saved body has no `toolRules` key |
| G6 | Console: the Tool rules fieldset renders for **every** source category | present for db, kb, storage and api |
| G7 | End to end ([ts], in `server/tests`): two assignments for one user, one hiding `export_segment_csv` and one allowing `[query_patients, export_segment_csv]`. Resolve, sign, and call a `SecureContextToolWrapper` | `export_segment_csv` → "tool is hidden"; `query_patients` → allowed; `filterTools` → `["query_patients"]` |

### H. Prove the tests bite — Task 11

Each of these mutations must make at least one test fail in **every** SDK:

- remove the gate line;
- swap the hidden and allowed checks;
- fold with Unicode lowercase instead of ASCII;
- drop the grammar check;
- run the gate after `canQuery`;
- have `filter_tools` skip tool rules;
- have `filter_tools` apply `canQuery`;
- collapse a merged `[]` to absent;
- emit `toolRules` when absent.

---

## File Structure

| File | Responsibility | Task |
|---|---|---|
| `schemas/policy-definition.schema.json`, `schemas/effective-policy.schema.json` | `toolRules` definition | 1 |
| `fixtures/enforcement/validate-tool-access.json` (new) | Pure-check table | 1 |
| `fixtures/enforcement/tool-gate-wrapper.json` (new) | Wrapper order and `filterCases` | 1 |
| `fixtures/merge-scenarios/tool-rules-intersect-and-union.json` (new) | Merge semantics | 1 |
| `sdk/python/tests/test_schema_fixture_validation.py`, `server/tests/console-policy-shapes.test.ts` | Schema agreement, server shapes | 1 |
| `sdk/python/tolap-core/tolap_core/{models,serialization,merger,enforcement,__init__}.py`, `sdk/python/tests/test_tool_rules.py` (new) | Python core | 2 |
| `sdk/python/tolap-mcp/tolap_mcp/wrapper.py`, `options.py` (docstring only), `sdk/python/tests/test_tool_gate_wrapper.py` (new) | Python gate, `filter_tools` | 3 |
| `sdk/typescript/packages/core/src/{types,merger,enforcement,index}.ts`, `core/tests/tool-rules.test.ts` (new) | TS core | 4 |
| `sdk/typescript/packages/mcp/src/{context-wrapper,wrapper}.ts`, `mcp/tests/tool-gate-wrapper.test.ts` (new) | TS gate, `filterTools` | 5 |
| `sdk/dotnet/src/Tolap.Core/{Models,PolicyMerger,EnforcementEngine}.cs`, `Tolap.Core.Tests/ToolRulesTests.cs` (new) | .NET core | 6 |
| `sdk/dotnet/src/Tolap.Mcp/{SecureContextToolWrapper,SecureMcpToolWrapper}.cs`, `Tolap.Mcp.Tests/ToolGateWrapperTests.cs` (new) | .NET gate, `FilterTools` | 7 |
| `server/tests/store-null-vs-empty.test.ts`, `console/src/api.ts`, `console/src/pages/PoliciesPage.tsx` | Stored `[]`, console editor | 8 |
| `docs/canonical-enforcement-spec.md`, `docs/connector-spec.md`, guides, `docs/policy-server.md`, `docs/security/threat-model.md`, `CHANGELOG.md` | Reference docs | 9 |
| `README.md`, `assets/diagrams/tool-access-{light,dark}.svg` (drafted, already in the tree) | README section and diagram | 10 |

---

### Task 1: Schema and shared fixtures

**Files:**
- Modify: `schemas/policy-definition.schema.json` and `schemas/effective-policy.schema.json`. Add a `toolRules` property to the `objectRules` definition next to `endpointRules`.
- Create: `fixtures/enforcement/validate-tool-access.json`
- Create: `fixtures/enforcement/tool-gate-wrapper.json`
- Create: `fixtures/merge-scenarios/tool-rules-intersect-and-union.json`
- Create: `fixtures/merge-scenarios/tool-rules-order-independent.json`, `tool-rules-absent-everywhere.json`, `tool-rules-absent-and-empty.json`, `tool-rules-case-variants.json`, `tool-rules-three-way.json` (matrix D2–D6)
- Create: `fixtures/signing/hmac-sha256-tool-rules.json` (matrix F5)
- Test: `sdk/python/tests/test_schema_fixture_validation.py`
- Test: `server/tests/console-policy-shapes.test.ts`

**Interfaces:**
- Produces:
  - JSON shape `objectRules.toolRules: { allowedTools?: string[], hiddenTools?: string[] }`.
  - Fixture `validate-tool-access.json` → `{description, cases: [{toolName, policy, expected: {allowed, reason?}}]}`.
  - Fixture `tool-gate-wrapper.json` → `{description, cases: [{name, staticAllowedTools, toolName, policy, expected: {allowed, reason?}}], filterCases: [{name, staticAllowedTools, toolActionCategories?, toolNames, policy, expected: string[]}]}`.
  - Wrapper-fixture policies are **fragments** (`permissions`, `objectRules`, `purposeProfile`). Each SDK's wrapper test fills in identity and timestamps, then signs.

- [ ] **Step 1: Write the failing schema test**

Append to `sdk/python/tests/test_schema_fixture_validation.py`, reusing the module's existing schema loaders and validator construction. Mirror the helper the enum-agreement tests near line 562 use for both schemas.

```python
class TestToolRulesSchema:
    """toolRules is accepted identically by both documents, and nothing else is."""

    VALID = {"allowedTools": ["query_patients"], "hiddenTools": ["export_segment_csv"]}

    @pytest.mark.parametrize("schema_name", ["policy-definition", "effective-policy"])
    def test_tool_rules_definitions_agree(self, schema_name: str) -> None:
        schema = _load_schema(schema_name)
        rules = schema["$defs"]["objectRules"]["properties"]["toolRules"]
        assert rules["additionalProperties"] is False
        assert set(rules["properties"]) == {"allowedTools", "hiddenTools"}
        for key in ("allowedTools", "hiddenTools"):
            assert rules["properties"][key] == {
                "type": "array",
                "items": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$"},
                "uniqueItems": True,
            }

    def test_both_schemas_carry_the_same_tool_rules(self) -> None:
        a = _load_schema("policy-definition")["$defs"]["objectRules"]["properties"]["toolRules"]
        b = _load_schema("effective-policy")["$defs"]["objectRules"]["properties"]["toolRules"]
        assert a == b
```

If the module names its loader or `$defs` path differently (for example `definitions` or `_schema(...)`), use the existing names. The assertions stay as written.

- [ ] **Step 2: Run it to verify it fails**

Run: `cd sdk/python && python -m pytest tests/test_schema_fixture_validation.py -q -k ToolRules`
Expected: FAIL with `KeyError: 'toolRules'`.

- [ ] **Step 3: Add `toolRules` to both schemas**

In each schema's `objectRules` definition `properties`, directly after `endpointRules`:

```json
"toolRules": {
  "type": "object",
  "description": "Per-identity MCP tool gating. Enforced by every MCP wrapper whenever present. Tool names must match ^[A-Za-z0-9_.-]{1,128}$ (else \"invalid tool name\"); hiddenTools folds ASCII case only. allowedTools absent = unrestricted, [] = deny every tool; exact, case-sensitive. hiddenTools matched case-insensitively.",
  "additionalProperties": false,
  "properties": {
    "allowedTools": { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$" }, "uniqueItems": true },
    "hiddenTools":  { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$" }, "uniqueItems": true }
  }
}
```

If the existing `endpointRules` arrays in that file don't use `minLength`/`uniqueItems`, match whatever `allowedEndpoints` uses, and update the Step 1 assertion to match. The two schemas must still agree.

- [ ] **Step 4: Create `fixtures/enforcement/validate-tool-access.json`**

```json
{
  "description": "validateToolAccess(toolName, policy): objectRules.toolRules only. Hidden before allowed; allowedTools exact and case-sensitive, hiddenTools case-insensitive (both directions deny a mis-cased name). Absent = unrestricted, allowedTools [] = deny every tool, hiddenTools [] hides nothing. canQuery is NOT consulted here -- the wrapper checks it after.",
  "cases": [
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true } }, "expected": { "allowed": true } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "allowedObjects": ["patients"] } }, "expected": { "allowed": true } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": {} } }, "expected": { "allowed": true } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients", "count_patients"] } } }, "expected": { "allowed": true } },
    { "toolName": "export_segment_csv", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } }, "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": [] } } }, "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "toolName": "Query_Patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } }, "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "toolName": "export_segment_csv", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } }, "expected": { "allowed": false, "reason": "tool is hidden" } },
    { "toolName": "Export_Segment_CSV", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } }, "expected": { "allowed": false, "reason": "tool is hidden" } },
    { "toolName": "export_segment_csv", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["export_segment_csv"], "hiddenTools": ["EXPORT_SEGMENT_CSV"] } } }, "expected": { "allowed": false, "reason": "tool is hidden" } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": [] } } }, "expected": { "allowed": true } },
    { "toolName": "query_patients", "policy": { "permissions": { "canQuery": false }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } }, "expected": { "allowed": true } }
  ]
}
```

- [ ] **Step 5: Create `fixtures/enforcement/tool-gate-wrapper.json`**

```json
{
  "description": "Wrapper-level order for tool rules. There is no option: every MCP wrapper evaluates objectRules.toolRules whenever the policy carries it. Each SDK builds a signed context from the policy fragment, constructs the signed-context wrapper with allowed_tools = staticAllowedTools, and calls pre_execute(context, toolName) with no object, fields or endpoint. filterCases drive filter_tools(context, toolNames).",
  "cases": [
    { "name": "no-tool-rules-unchanged", "staticAllowedTools": [], "toolName": "export_segment_csv",
      "policy": { "permissions": { "canQuery": true } },
      "expected": { "allowed": true } },
    { "name": "hidden", "staticAllowedTools": [], "toolName": "export_segment_csv",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
      "expected": { "allowed": false, "reason": "tool is hidden" } },
    { "name": "not-in-allowed-set", "staticAllowedTools": [], "toolName": "export_segment_csv",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
      "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "name": "allowed", "staticAllowedTools": [], "toolName": "query_patients",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
      "expected": { "allowed": true } },
    { "name": "tools-only-policy", "staticAllowedTools": [], "toolName": "query_patients",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
      "expected": { "allowed": true } },
    { "name": "static-list-wins-first", "staticAllowedTools": ["query_patients"], "toolName": "export_segment_csv",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
      "expected": { "allowed": false, "reason": "tool not in allowed list" } },
    { "name": "static-empty-policy-empty", "staticAllowedTools": [], "toolName": "query_patients",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": [] } } },
      "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "name": "static-and-policy-intersect", "staticAllowedTools": ["query_patients", "count_patients"], "toolName": "count_patients",
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
      "expected": { "allowed": false, "reason": "tool not in allowed set" } },
    { "name": "tool-rules-before-can-query", "staticAllowedTools": [], "toolName": "export_segment_csv",
      "policy": { "permissions": { "canQuery": false }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
      "expected": { "allowed": false, "reason": "tool is hidden" } },
    { "name": "allowed-tool-still-needs-can-query", "staticAllowedTools": [], "toolName": "query_patients",
      "policy": { "permissions": { "canQuery": false }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
      "expected": { "allowed": false, "reason": "query not permitted" } }
  ],
  "filterCases": [
    { "name": "filter-tool-rules", "staticAllowedTools": [],
      "toolNames": ["query_patients", "export_segment_csv", "count_patients", "admin_reset"],
      "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients", "count_patients", "export_segment_csv"], "hiddenTools": ["Export_Segment_CSV"] } } },
      "expected": ["query_patients", "count_patients"] },
    { "name": "filter-no-tool-rules-lists-everything", "staticAllowedTools": [],
      "toolNames": ["query_patients", "export_segment_csv"],
      "policy": { "permissions": { "canQuery": true } },
      "expected": ["query_patients", "export_segment_csv"] },
    { "name": "filter-static-list-applies", "staticAllowedTools": ["export_segment_csv"],
      "toolNames": ["query_patients", "export_segment_csv"],
      "policy": { "permissions": { "canQuery": true } },
      "expected": ["export_segment_csv"] },
    { "name": "filter-ignores-can-query", "staticAllowedTools": [],
      "toolNames": ["write_note"],
      "policy": { "permissions": { "canQuery": false }, "objectRules": { "toolRules": { "allowedTools": ["write_note"] } } },
      "expected": ["write_note"] },
    { "name": "filter-purpose-action-applies", "staticAllowedTools": [],
      "toolActionCategories": { "segment_overlap": "aggregate_overlap", "export_csv": "export_pii" },
      "toolNames": ["segment_overlap", "export_csv"],
      "policy": { "permissions": { "canQuery": true }, "purposeProfile": { "purposeId": "campaign-x-overlap", "allowedActions": ["aggregate_overlap"], "prohibitedActions": ["export_pii"] } },
      "expected": ["segment_overlap"] }
  ]
}
```

Before relying on `filter-purpose-action-applies`, read `fixtures/enforcement/validate-action.json` and `sdk/python/tolap-core/tolap_core/purpose_action.py`, and confirm how a tool name maps to a category. The case must deny `export_csv` (prohibited) and allow `segment_overlap`. If the declared purpose on the signed context must equal `purposeId`, every SDK's wrapper test passes `purposeProfile.purposeId` as the declared purpose when building the context, as the purpose-wrapper tests already do.

- [ ] **Step 5b: Encode every Adversarial Test Matrix row that belongs to a fixture**

**Pure fixture.** Append one case to `validate-tool-access.json` for **each** row A1–A24:
- Give it `"name": "A<n>"`.
- Set its policy to `{"permissions":{"canQuery":true},"objectRules":{"toolRules":<T>}}`, omitting `objectRules` where T is absent. `same` in the matrix means the row above's T.
- Copy the expected result verbatim.

Escapes and literals:
- A4: write `\n`.
- A5: write `\u0000`.
- A6: write `\u212A`.
- A9 and A10: write out 128 and 129 literal `a` characters, not generated at test time.
- A19 and A20: use JSON `null`.

**Wrapper fixture.** Append cases B1–B11 to `tool-gate-wrapper.json` `cases`, named `"B<n>"`. Each is a normal case object (`name`, `staticAllowedTools`, `toolName`, `policy`, `expected`) plus these optional fields, which every SDK's wrapper runner must honour:

| Field | Type | Meaning |
|---|---|---|
| `contextOverride` | `"expired"` \| `"wrongKey"` | `"expired"`: build the context with `expiresAt` one hour in the past. `"wrongKey"`: sign with the fixed second key `"tolap-fixture-wrong-key-000000000000"` while the wrapper verifies with the normal test key. |
| `toolActionCategories` | object | As in `filter-purpose-action-applies`. |
| `object` | string | Passed to `pre_execute` as the object argument. |
| `fields` | string[] | Passed to `pre_execute` as the fields argument. |

Use these exact rows:

```json
{ "name": "B1", "staticAllowedTools": [], "toolName": "export_segment_csv", "contextOverride": "expired",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
  "expected": { "allowed": false, "reasonFamily": "expired" } },
{ "name": "B2", "staticAllowedTools": [], "toolName": "export_segment_csv", "contextOverride": "wrongKey",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
  "expected": { "allowed": false, "reasonFamily": "signature" } },
{ "name": "B3", "staticAllowedTools": ["a"], "toolName": "b",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["a"] } } },
  "expected": { "allowed": false, "reason": "tool not in allowed list" } },
{ "name": "B4", "staticAllowedTools": ["export_segment_csv"], "toolName": "export_segment_csv",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
  "expected": { "allowed": false, "reason": "tool is hidden" } },
{ "name": "B5", "staticAllowedTools": [], "toolName": "export_csv",
  "toolActionCategories": { "segment_overlap": "aggregate_overlap", "export_csv": "export_pii" },
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["export_csv"] } }, "purposeProfile": { "purposeId": "campaign-x-overlap", "allowedActions": ["aggregate_overlap"], "prohibitedActions": ["export_pii"] } },
  "expected": { "allowed": false, "reasonFamily": "purpose" } },
{ "name": "B6", "staticAllowedTools": [], "toolName": "export_csv",
  "toolActionCategories": { "segment_overlap": "aggregate_overlap", "export_csv": "export_pii" },
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_csv"] } }, "purposeProfile": { "purposeId": "campaign-x-overlap", "allowedActions": ["aggregate_overlap"], "prohibitedActions": ["export_pii"] } },
  "expected": { "allowed": false, "reason": "tool is hidden" } },
{ "name": "B7", "staticAllowedTools": [], "toolName": "query_patients",
  "policy": { "permissions": { "canQuery": false }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
  "expected": { "allowed": false, "reason": "query not permitted" } },
{ "name": "B8", "staticAllowedTools": [], "toolName": "query_patients", "object": "billing",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "allowedObjects": ["patients"], "toolRules": { "allowedTools": ["query_patients"] } } },
  "expected": { "allowed": false, "reasonFamily": "object" } },
{ "name": "B9", "staticAllowedTools": [], "toolName": "query_patients", "object": "patients", "fields": ["name"],
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": ["query_patients"] } } },
  "expected": { "allowed": true } },
{ "name": "B10", "staticAllowedTools": [], "toolName": "export_segment_csv ",
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["export_segment_csv"] } } },
  "expected": { "allowed": false, "reason": "invalid tool name" } },
{ "name": "B11", "staticAllowedTools": [], "toolName": "export_segment_csv ",
  "policy": { "permissions": { "canQuery": true } },
  "expected": { "allowed": true } }
```

`reasonFamily` is for existing reasons whose exact text differs between SDKs. Before writing these rows, read each SDK's wrapper and fill a top-level `"reasonFamilies"` map in the fixture, keyed by family and then by SDK:

```json
"reasonFamilies": {
  "expired":   { "python": "...", "typescript": "...", "dotnet": "..." },
  "signature": { "python": "...", "typescript": "...", "dotnet": "..." },
  "purpose":   { "python": "...", "typescript": "...", "dotnet": "..." },
  "object":    { "python": "...", "typescript": "...", "dotnet": "..." }
}
```

Each value is the exact reason string that SDK returns today (grep for it). If one family's string is identical across SDKs, use a plain `reason` instead and drop that family. Runners assert `reason == reasonFamilies[family][sdk]`. The B8 `"object"` argument name must match `pre_execute`'s object parameter in each SDK. The runner maps it, so the fixture stays SDK-neutral.

**Filter cases.** Append these to `filterCases`, using the same `contextOverride` field:

```json
{ "name": "C1", "staticAllowedTools": [], "toolNames": [],
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["x"] } } }, "expected": [] },
{ "name": "C2", "staticAllowedTools": [], "toolNames": ["a", "a", "b"],
  "policy": { "permissions": { "canQuery": true } }, "expected": ["a", "a", "b"] },
{ "name": "C3", "staticAllowedTools": [], "toolNames": ["query_patients", "export_segment_csv "],
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "hiddenTools": ["admin_reset"] } } }, "expected": ["query_patients"] },
{ "name": "C4", "staticAllowedTools": [], "toolNames": ["query_patients", "count_patients"],
  "policy": { "permissions": { "canQuery": true }, "objectRules": { "toolRules": { "allowedTools": [] } } }, "expected": [] },
{ "name": "C5", "staticAllowedTools": [], "toolNames": ["query_patients"], "contextOverride": "expired",
  "policy": { "permissions": { "canQuery": true } }, "expected": [] },
{ "name": "C6", "staticAllowedTools": [], "toolNames": ["query_patients"], "contextOverride": "wrongKey",
  "policy": { "permissions": { "canQuery": true } }, "expected": [] }
```

**Verify:**
- `python3 -c "import json,sys;[json.load(open(f)) for f in sys.argv[1:]]" fixtures/enforcement/validate-tool-access.json fixtures/enforcement/tool-gate-wrapper.json` must exit 0.
- `grep -o '"name": "[ABC][0-9]*"' fixtures/enforcement/validate-tool-access.json fixtures/enforcement/tool-gate-wrapper.json | sort -u | wc -l` must print 40.

- [ ] **Step 5c: Create `fixtures/signing/hmac-sha256-tool-rules.json`**

This was computed independently from `hmac-sha256-known-answer.json`, with `toolRules` added to the policy. Commit it byte for byte. Do **not** regenerate it with an SDK: the SDKs must reproduce it. A mismatch in an SDK is an SDK bug, not a fixture bug.

```json
{
  "description": "HMAC-SHA256 over a context whose policy carries objectRules.toolRules, with a non-empty allowedTools and an EMPTY hiddenTools. Pins that toolRules sits inside the signed policies[] bytes, that its keys sort like every other object, and that hiddenTools [] is signed as [] -- not dropped, not null. All languages must produce identical bytes and signatures.",
  "algorithm": "hmac-sha256",
  "secretKey": "tolap-test-signing-key-2026",
  "payload": {
    "version": "1.0",
    "userId": "user-001",
    "tenantId": "tenant-midwest-health",
    "sourceConnectionId": "ds-postgres-healthcare",
    "resolvedAt": "2026-01-15T10:00:00Z",
    "expiresAt": "2026-01-15T11:00:00Z",
    "sourceProfiles": [
      "healthcare-analyst-db"
    ],
    "permissions": {
      "canQuery": true,
      "readOnly": true
    },
    "objectRules": {
      "allowedObjects": [
        "patients"
      ],
      "toolRules": {
        "allowedTools": [
          "query_patients",
          "count_patients"
        ],
        "hiddenTools": []
      }
    }
  },
  "canonicalPayload": "{\"expiresAt\":\"2026-01-15T11:00:00Z\",\"issuedAt\":\"2026-01-15T10:00:00Z\",\"policies\":[{\"expiresAt\":\"2026-01-15T11:00:00Z\",\"objectRules\":{\"allowedObjects\":[\"patients\"],\"toolRules\":{\"allowedTools\":[\"query_patients\",\"count_patients\"],\"hiddenTools\":[]}},\"permissions\":{\"canQuery\":true,\"readOnly\":true},\"resolvedAt\":\"2026-01-15T10:00:00Z\",\"sourceConnectionId\":\"ds-postgres-healthcare\",\"sourceProfiles\":[\"healthcare-analyst-db\"],\"tenantId\":\"tenant-midwest-health\",\"userId\":\"user-001\",\"version\":\"1.0\"}],\"tenantId\":\"tenant-midwest-health\",\"userId\":\"user-001\",\"version\":\"1.0\"}",
  "expectedSignature": "5e03btrOvmw9B7bh4EyMcWPW37kHOFbU83akZnKtJy4=",
  "expectedSignatureSha512": "3VFZJTH0d/jO1toQAosmZNoNjMsqRqFYHl+j2LzapRg5vmc2XiFiESh3SjxM9DnhGFl6TnXnr5bTlFbfS8EhGw==",
  "notes": "Generated from hmac-sha256-known-answer.json by adding objectRules to the policy; every other byte is identical, so a diff against that fixture's canonicalPayload shows only the objectRules member. The expected values were computed with a sorted-key compact JSON encoder and HMAC outside every SDK, so they are an independent oracle, not a recording of one SDK's output. allowedTools order is preserved (arrays are never sorted)."
}
```

- [ ] **Step 6: Create `fixtures/merge-scenarios/tool-rules-intersect-and-union.json`**

Use the format of `union-of-empty-lists-stays-empty.json` (`description`, `inputs[]` as PolicyDefinitions, `expected` as merge output fields):

```json
{
  "description": "objectRules.toolRules merges like endpointRules: allowedTools intersects (absent contributes no restriction; disjoint lists give [] = deny every tool, never absent), hiddenTools unions and retains [] (canonical spec section 3). The third input carries no toolRules at all and must not erase the others' rules.",
  "inputs": [
    { "version": "1.0", "name": "tools-a", "priority": 10,
      "permissions": { "canQuery": true, "readOnly": true },
      "objectRules": { "toolRules": { "allowedTools": ["query_patients", "count_patients"], "hiddenTools": [] } } },
    { "version": "1.0", "name": "tools-b", "priority": 20,
      "permissions": { "canQuery": true, "readOnly": true },
      "objectRules": { "toolRules": { "allowedTools": ["export_segment_csv"], "hiddenTools": ["admin_reset"] } } },
    { "version": "1.0", "name": "no-tools", "priority": 30,
      "permissions": { "canQuery": true, "readOnly": true },
      "objectRules": { "allowedObjects": ["patients"] } }
  ],
  "expected": {
    "sourceProfiles": ["tools-a", "tools-b", "no-tools"],
    "permissions": { "canQuery": true, "readOnly": true },
    "objectRules": {
      "allowedObjects": ["patients"],
      "toolRules": { "allowedTools": [], "hiddenTools": ["admin_reset"] }
    }
  }
}
```

Check `sourceProfiles` order and the `allowedObjects` intersection-with-absent behaviour against `single-policy-passthrough.json` and `intersection-allowed-fields.json`. If the merger orders `sourceProfiles` by priority differently, fix `expected` to match the existing convention rather than the code.

- [ ] **Step 6b: Create the D2–D6 merge fixtures**

Use the same format as Step 6. Every input has `version: "1.0"`, a distinct `name`, a `priority` of 10/20/30, and `permissions: {canQuery: true, readOnly: true}`.

| File | Inputs' `objectRules` (in priority order) | `expected.objectRules` |
|---|---|---|
| `tool-rules-order-independent.json` | D1's three inputs with priorities reversed (no-tools=10, tools-b=20, tools-a=30) | identical to D1's, except that `sourceProfiles` follows the merger's convention |
| `tool-rules-absent-everywhere.json` | `{allowedObjects:["patients"]}`, `{allowedObjects:["patients"]}` | `{allowedObjects:["patients"]}`, with **no** `toolRules` key |
| `tool-rules-absent-and-empty.json` | `{toolRules:{hiddenTools:["x"]}}`, `{toolRules:{allowedTools:[]}}` | `{toolRules:{allowedTools:[], hiddenTools:["x"]}}` |
| `tool-rules-case-variants.json` | `{toolRules:{allowedTools:["Query"],hiddenTools:["A"]}}`, `{toolRules:{allowedTools:["query"],hiddenTools:["a"]}}` | `{toolRules:{allowedTools:[], hiddenTools:["A","a"]}}` |
| `tool-rules-three-way.json` | `{toolRules:{allowedTools:["a","b","c"]}}`, `{toolRules:{allowedTools:["b","c"]}}`, `{toolRules:{allowedTools:["c","d"]}}` | `{toolRules:{allowedTools:["c"]}}` |

Check `sourceProfiles` order, the D5 union order and the "no hidden key when all absent" behaviour against the existing endpoint merge fixtures and `sdk/python/tolap-core/tolap_core/merger.py`. Match the existing convention, and say in the report which one you matched. Every SDK's merge runner has an "every fixture is named" guard, so Tasks 2, 4 and 6 must name all six files.

- [ ] **Step 7: Add server shape cases**

In `server/tests/console-policy-shapes.test.ts`, extend the `CASES` table next to the endpoint cases (≈ lines 77–83) with the same `base()` helper:

```ts
  ["toolRules allow + hide", { ...base(), objectRules: { toolRules: { allowedTools: ["query_patients"], hiddenTools: ["export_segment_csv"] } } }, true],
  ["toolRules empty allow (deny all)", { ...base(), objectRules: { toolRules: { allowedTools: [] } } }, true],
  ["toolRules unknown key", { ...base(), objectRules: { toolRules: { allowedTool: ["x"] } } }, false],
  ["toolRules non-string entry", { ...base(), objectRules: { toolRules: { hiddenTools: [42] } } }, false],
  ["toolRules string not array", { ...base(), objectRules: { toolRules: { allowedTools: "query_patients" } } }, false],
  ["toolRules as array", { ...base(), objectRules: { toolRules: [] } }, false],
  ["toolRules duplicate entries", { ...base(), objectRules: { toolRules: { allowedTools: ["a", "a"] } } }, false],
  ["toolRules name with space", { ...base(), objectRules: { toolRules: { hiddenTools: ["export segment"] } } }, false],
  ["toolRules empty-string name", { ...base(), objectRules: { toolRules: { hiddenTools: [""] } } }, false],
  ["toolRules non-ASCII name", { ...base(), objectRules: { toolRules: { hiddenTools: ["\u212Aill_switch"] } } }, false],
  ["toolRules 129-char name", { ...base(), objectRules: { toolRules: { hiddenTools: ["a".repeat(129)] } } }, false],
  ["toolRules 128-char name", { ...base(), objectRules: { toolRules: { hiddenTools: ["a".repeat(128)] } } }, true],
  ["toolRules trailing newline", { ...base(), objectRules: { toolRules: { hiddenTools: ["x\n"] } } }, false],
```

Match the tuple shape the table actually uses (name, body, expected-accept). If it uses objects, convert.

- [ ] **Step 8: Run all Task 1 tests**

Run:
- `cd sdk/python && python -m pytest tests/test_schema_fixture_validation.py -q`
- `cd server && npx vitest run tests/console-policy-shapes.test.ts`

Expected: PASS. The existing embedded-policy walk now also validates the two new enforcement fixtures and the merge fixture. If `len(EXAMPLE_PATHS) == 6` fails, don't change it: no example files were added. If the walk asserts a fixture count, update that count by exactly 3.

Python `test_merger.py::...unnamed` will now FAIL, because `tool-rules-intersect-and-union` is not named anywhere yet. That's expected, and Task 2 fixes it. Don't commit with `test_merger.py` red unless Task 2 follows in the same session. Otherwise run Task 2 Step 1 before committing.

- [ ] **Step 9: Commit**

```bash
git add schemas fixtures/enforcement/validate-tool-access.json fixtures/enforcement/tool-gate-wrapper.json fixtures/merge-scenarios/tool-rules-*.json fixtures/signing/hmac-sha256-tool-rules.json sdk/python/tests/test_schema_fixture_validation.py server/tests/console-policy-shapes.test.ts
git commit -m "feat(schema): add objectRules.toolRules and the shared tool-gating fixtures"
```

---

### Task 2: Python core (model, deser, merge, `validate_tool_access`)

**Files:**
- Modify: `sdk/python/tolap-core/tolap_core/models.py`. Add `ToolRules` and the `ObjectRules.tool_rules` field.
- Modify: `sdk/python/tolap-core/tolap_core/serialization.py` (≈190). Add `_deser_tool_rules`, wired into `_deser_object_rules`.
- Modify: `sdk/python/tolap-core/tolap_core/merger.py`. Add `_merge_tool_rules` and `_has_tool_rules`, wired into `_merge_object_rules` (195–211) and `_has_object_rules`.
- Modify: `sdk/python/tolap-core/tolap_core/enforcement.py`. Add `validate_tool_access` after `validate_endpoint` (≈1013).
- Modify: `sdk/python/tolap-core/tolap_core/__init__.py`. Export `ToolRules` and `validate_tool_access`, in both the import list and `__all__`, next to `EndpointRules` and `validate_endpoint`.
- Create: `sdk/python/tests/test_tool_rules.py`

**Interfaces:**
- Consumes: the Task 1 fixtures.
- Produces:
  - `ToolRules(allowed_tools: list[str] | None = None, hidden_tools: list[str] | None = None)`
  - `ObjectRules.tool_rules: ToolRules | None = None`
  - `validate_tool_access(tool_name: str, policy: EffectivePolicy) -> AccessResult`

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- A1–A24 through the shared fixture. The `_case_id` helper must use `case.get("name")` when present.
- D1–D6: one test per merge fixture, each asserting the exact merged `ToolRules`, including `None` versus `[]`. D2 asserts equality with D1's result. D3 asserts that `serialize(result)` contains no `toolRules`.
- E1, E2, E4: `pytest.raises(ValueError)` from `deserialize_effective_policy`.
- E8: `toolRules: null` gives `tool_rules is None`.
- Also check that E1 does **not** yield `allowed_tools == list("query_patients")`.
- F5: load `fixtures/signing/hmac-sha256-tool-rules.json` and follow the pattern in `tests/test_purpose_signing.py`, or whichever test consumes `hmac-sha256-known-answer.json`. Canonical bytes, the SHA-256 signature and the SHA-512 signature must equal the fixture, and verification must succeed.
- F6: the existing signing tests pass unchanged. Run them explicitly.

- [ ] **Step 1: Write the failing tests**

`sdk/python/tests/test_tool_rules.py`:

```python
"""objectRules.toolRules: the pure check, the merge, and the model's null-versus-empty.

Driven from fixtures/enforcement/validate-tool-access.json and
fixtures/merge-scenarios/tool-rules-intersect-and-union.json so the three SDKs are held to
one table. Wrapper order and filtering are tested in test_tool_gate_wrapper.py.
"""

from __future__ import annotations

import pytest
from conftest import load_all_fixtures, load_fixture

from tolap_core import ToolRules, validate_tool_access
from tolap_core.merger import merge
from tolap_core.serialization import (
    deserialize_effective_policy,
    deserialize_policy_definition,
    serialize,
)
from test_enforcement import _build_effective_policy

FIXTURE = "enforcement/validate-tool-access.json"
CASES = load_fixture(FIXTURE)["cases"]


def _case_id(index: int) -> str:
    case = CASES[index]
    outcome = "allow" if case["expected"]["allowed"] else "deny"
    return f"{index}-{outcome}-{case['toolName']}"


class TestTheSharedFixture:
    def test_the_fixture_exercises_both_outcomes(self) -> None:
        outcomes = {c["expected"]["allowed"] for c in CASES}
        assert outcomes == {True, False}

    @pytest.mark.parametrize("index", range(len(CASES)), ids=_case_id)
    def test_validate_tool_access_matches_the_shared_fixture(self, index: int) -> None:
        case = CASES[index]
        policy = _build_effective_policy(case["policy"])
        result = validate_tool_access(case["toolName"], policy)
        assert result.allowed is case["expected"]["allowed"]
        assert result.reason == case["expected"].get("reason")


class TestNullVersusEmpty:
    def test_absent_allowed_tools_is_unrestricted_and_empty_denies(self) -> None:
        assert ToolRules().allowed_tools is None
        assert ToolRules(allowed_tools=[]).allowed_tools == []

    def test_deserialization_keeps_empty_distinct_from_absent(self) -> None:
        policy = _build_effective_policy(
            {"permissions": {"canQuery": True}, "objectRules": {"toolRules": {"allowedTools": []}}}
        )
        assert policy.object_rules is not None
        assert policy.object_rules.tool_rules is not None
        assert policy.object_rules.tool_rules.allowed_tools == []
        assert policy.object_rules.tool_rules.hidden_tools is None

    def test_absent_tool_rules_is_omitted_on_serialization(self) -> None:
        policy = _build_effective_policy(
            {"permissions": {"canQuery": True}, "objectRules": {"allowedObjects": ["patients"]}}
        )
        assert "toolRules" not in serialize(policy)

    def test_reasons_do_not_echo_the_tool_name(self) -> None:
        policy = _build_effective_policy(
            {"permissions": {"canQuery": True},
             "objectRules": {"toolRules": {"hiddenTools": ["secret_tool"]}}}
        )
        result = validate_tool_access("secret_tool", policy)
        assert result.reason == "tool is hidden"
        assert "secret_tool" not in (result.reason or "")


class TestMerge:
    def test_tool_rules_intersect_and_union(self) -> None:
        _, data = next(
            (name, d) for name, d in load_all_fixtures("merge-scenarios")
            if name == "tool-rules-intersect-and-union"
        )
        result = merge([deserialize_policy_definition(p) for p in data["inputs"]])
        rules = result.object_rules
        assert rules is not None and rules.tool_rules is not None
        # Disjoint allow-lists: present and empty (deny every tool), never collapsed to None.
        assert rules.tool_rules.allowed_tools is not None
        assert rules.tool_rules.allowed_tools == []
        assert rules.tool_rules.hidden_tools == ["admin_reset"]
        assert rules.allowed_objects == ["patients"]
```

`serialize` is the name `test_merger.py` imports. If `serialize(policy)` returns a dict rather than a string, change the assertion to walk `["objectRules"]`. If `_build_effective_policy` can't be imported from `test_enforcement` (the module may not be importable as a sibling), copy its body into this file as a private helper. Don't import from `conftest` a helper that isn't there.

- [ ] **Step 2: Run to verify failure**

Run: `cd sdk/python && python -m pytest tests/test_tool_rules.py -q`
Expected: FAIL with `ImportError: cannot import name 'ToolRules'`.

- [ ] **Step 3: Model**

In `models.py`, directly after `EndpointRules`:

```python
@dataclass
class ToolRules:
    """Per-identity MCP tool gating (canonical-enforcement-spec.md section 16).

    Evaluated by every MCP wrapper whenever present.
    ``allowed_tools`` absent is unrestricted; ``[]`` denies every tool. Allowed names match
    exactly; hidden names match case-insensitively, so a mis-cased name is denied either way.
    """

    allowed_tools: list[str] | None = None
    hidden_tools: list[str] | None = None
```

Add `tool_rules: ToolRules | None = None` as the **last** field of `ObjectRules`, after `endpoint_rules`.

- [ ] **Step 4: Deserialization**

In `serialization.py`, after `_deser_endpoint_rules`:

```python
def _deser_tool_name_list(value: Any, key: str) -> list[str] | None:
    # A bare string must not be iterated into characters, and a non-string entry must not
    # reach the matcher. JSON null is absent (section 3).
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"toolRules.{key} must be an array of strings")
    return list(value)


def _deser_tool_rules(data: Any) -> ToolRules | None:
    if data is None:
        return None
    if not isinstance(data, dict):
        raise ValueError("toolRules must be an object")
    d = _convert_keys_to_snake(data)
    return ToolRules(
        allowed_tools=_deser_tool_name_list(d.get("allowed_tools"), "allowedTools"),
        hidden_tools=_deser_tool_name_list(d.get("hidden_tools"), "hiddenTools"),
    )
```

`ValueError` matches how this module already rejects malformed input (lines 134, 156, 278).

In `_deser_object_rules`, add `tool_rules=_deser_tool_rules(d.get("tool_rules")),`. Before relying on `d.get("tool_rules")`, confirm that `_convert_keys_to_snake` is shallow. If it recurses, `d["tool_rules"]` is already snake-cased, and `_deser_endpoint_rules` shows how the existing code copes. Follow it. Import `ToolRules` with the other models.

- [ ] **Step 5: Merge**

In `merger.py`, after `_merge_endpoint_rules`:

```python
def _merge_tool_rules(policies: list[PolicyDefinition]) -> ToolRules | None:
    allowed = _intersect_optional_lists([
        p.object_rules.tool_rules.allowed_tools
        if p.object_rules and p.object_rules.tool_rules else None
        for p in policies
    ])
    hidden = _union_optional_lists([
        p.object_rules.tool_rules.hidden_tools
        if p.object_rules and p.object_rules.tool_rules else None
        for p in policies
    ])
    return ToolRules(allowed_tools=allowed, hidden_tools=hidden)
```

After `_has_endpoint_rules`:

```python
def _has_tool_rules(rules: ToolRules | None) -> bool:
    if rules is None:
        return False
    return rules.allowed_tools is not None or rules.hidden_tools is not None
```

In `_merge_object_rules`:
- Add `tool_rules = _merge_tool_rules(policies)` next to `endpoint_rules`.
- Pass `tool_rules=tool_rules if _has_tool_rules(tool_rules) else None` to `ObjectRules(...)`.
- Include `_has_tool_rules(tool_rules)` in whatever emptiness check decides whether to return `None`.
- Add a `tool_rules` term to `_has_object_rules` the same way `endpoint_rules` is handled there.

- [ ] **Step 6: The check**

In `enforcement.py`, after `validate_endpoint`:

```python
# MCP's recommended tool-name characters, 1-128 long. Enforced only when a policy carries
# toolRules, so a policy without them is decided exactly as before.
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,128}")


def _ascii_lower(value: str) -> str:
    return value.translate(_ASCII_LOWER)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def validate_tool_access(tool_name: str, policy: EffectivePolicy) -> AccessResult:
    """Tool gating by ``objectRules.toolRules`` (canonical-enforcement-spec.md section 16).

    Hidden before allowed, as for objects and endpoints. The hide is case-insensitive and
    the allow exact: both deny a mis-cased name, which is the direction that matters when
    the MCP server dispatches case-insensitively. ``can_query`` is deliberately not
    consulted -- the wrapper checks it after this, so "you may not call this tool" is the
    answer when both would deny. Reasons do not echo the name.
    """
    rules = policy.object_rules.tool_rules if policy.object_rules else None
    if rules is None:
        return AccessResult(allowed=True)
    # Grammar first: with only [A-Za-z0-9_.-] left, an ASCII fold is exact in all three
    # SDKs. Unicode folds are not (U+212A KELVIN SIGN folds to "k" in Python and JS but not
    # under .NET OrdinalIgnoreCase), and whitespace would slip past a hide.
    if not _TOOL_NAME.fullmatch(tool_name):
        return AccessResult(allowed=False, reason="invalid tool name")
    if rules.hidden_tools is not None:
        folded = _ascii_lower(tool_name)
        if any(_ascii_lower(hidden) == folded for hidden in rules.hidden_tools):
            return AccessResult(allowed=False, reason="tool is hidden")
    if rules.allowed_tools is not None and tool_name not in rules.allowed_tools:
        return AccessResult(allowed=False, reason="tool not in allowed set")
    return AccessResult(allowed=True)
```

Export `ToolRules` and `validate_tool_access` from `__init__.py`, both in the imports and in `__all__`.

- [ ] **Step 7: Run the tests**

Run: `cd sdk/python && python -m pytest tests -q`
Expected: all PASS, including `test_merger.py`'s unnamed-fixture guard, now that `"tool-rules-intersect-and-union"` is quoted in `test_tool_rules.py`. Existing signing fixtures must still pass unchanged. If one fails, `tool_rules` is being emitted when absent. Fix the serializer, not the fixture.

- [ ] **Step 8: Commit**

```bash
git add sdk/python/tolap-core sdk/python/tests/test_tool_rules.py
git commit -m "feat(python): model, merge and validate objectRules.toolRules"
```

---

### Task 3: Python wrapper (gate and `filter_tools`)

**Files:**
- Modify: `sdk/python/tolap-mcp/tolap_mcp/wrapper.py`: `_pre_execute_deterministic` (186–222), plus a new `filter_tools`
- Modify: `sdk/python/tolap-mcp/tolap_mcp/options.py`: the `allowed_tools` docstring only (no new field)
- Create: `sdk/python/tests/test_tool_gate_wrapper.py`

**Interfaces:**
- Consumes: `validate_tool_access` and `ToolRules` (Task 2); `tool-gate-wrapper.json` (Task 1).
- Produces: `SecureMcpToolWrapper.filter_tools(context: SecurityContext, tool_names: list[str]) -> list[str]`. No new option.

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- B1–B11 and C1–C6 through the shared fixture. The runner must honour `contextOverride`, `object`, `fields` and `toolActionCategories`.
- B12: a judge stub that counts invocations and asserts zero on a hidden tool.
- B13: history records the denied call.
- B17: `SecureToolFactory` with default options.
- B18: 50 concurrent calls via `asyncio.gather`, or a thread pool if `pre_execute` is sync.
- C7–C10.
- F1–F4: tamper after signing, using the same helper the existing tamper tests use.

- [ ] **Step 1: Write the failing tests**

`sdk/python/tests/test_tool_gate_wrapper.py`:

```python
"""objectRules.toolRules on the signed-context MCP wrapper.

Driven from fixtures/enforcement/tool-gate-wrapper.json so all three SDKs agree on order
and filtering. There is no option to set: the policy alone decides. The tamper and factory
cases are hand-written because they are about signing and wiring, which a table can't say.
"""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from conftest import load_fixture

from tolap_core.context import build_security_context, sign_context
from tolap_core.models import SecurityContext
from tolap_mcp.options import SecureMcpServerOptions
from tolap_mcp.wrapper import SecureMcpToolWrapper
from test_enforcement import _build_effective_policy

KEY = "tool-gate-key"
FIXTURE = load_fixture("enforcement/tool-gate-wrapper.json")
HIDDEN_EXPORT = {"permissions": {"canQuery": True},
                 "objectRules": {"toolRules": {"hiddenTools": ["export_segment_csv"]}}}


def _signed(fragment: dict) -> SecurityContext:
    policy = _build_effective_policy(fragment)
    return sign_context(
        build_security_context(
            "tool-user",
            "tool-tenant",
            [policy],
            ttl=timedelta(hours=1),
            declared_purpose=(
                policy.purpose_profile.purpose_id if policy.purpose_profile else None
            ),
        ),
        KEY,
    )


def _wrapper(case: dict) -> SecureMcpToolWrapper:
    return SecureMcpToolWrapper(
        SecureMcpServerOptions(
            signing_key=KEY,
            allowed_tools=case["staticAllowedTools"],
            tool_action_categories=case.get("toolActionCategories"),
        )
    )


class TestTheSharedFixture:
    @pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
    def test_pre_execute(self, case: dict) -> None:
        result = _wrapper(case).pre_execute(_signed(case["policy"]), case["toolName"])
        assert result.allowed is case["expected"]["allowed"]
        assert result.reason == case["expected"].get("reason")

    @pytest.mark.parametrize("case", FIXTURE["filterCases"], ids=lambda c: c["name"])
    def test_filter_tools(self, case: dict) -> None:
        wrapper = _wrapper(case)
        assert wrapper.filter_tools(_signed(case["policy"]), case["toolNames"]) == case["expected"]


class TestTamper:
    def _tampered(self) -> SecurityContext:
        context = _signed(HIDDEN_EXPORT)
        context.effective_policy.object_rules.tool_rules.hidden_tools = []
        return context

    def test_tampering_with_tool_rules_invalidates_the_context(self) -> None:
        wrapper = SecureMcpToolWrapper(SecureMcpServerOptions(signing_key=KEY))
        result = wrapper.pre_execute(self._tampered(), "export_segment_csv")
        assert result.allowed is False
        assert result.reason == "invalid signature"

    def test_filter_tools_lists_nothing_for_an_invalid_context(self) -> None:
        wrapper = SecureMcpToolWrapper(SecureMcpServerOptions(signing_key=KEY))
        assert wrapper.filter_tools(self._tampered(), ["query_patients"]) == []


def test_filter_tools_preserves_input_order() -> None:
    wrapper = SecureMcpToolWrapper(SecureMcpServerOptions(signing_key=KEY))
    names = ["zeta", "alpha", "mid"]
    assert wrapper.filter_tools(_signed({"permissions": {"canQuery": True}}), names) == names


def test_no_option_was_added() -> None:
    names = {f.name for f in dataclasses.fields(SecureMcpServerOptions)}
    assert not any("tool_rules" in n for n in names)


def test_the_factory_enforces_tool_rules_with_default_options() -> None:
    from tolap_mcp.factory import SecureToolFactory

    factory = SecureToolFactory(SecureMcpServerOptions(signing_key=KEY))
    result = factory._wrapper.pre_execute(_signed(HIDDEN_EXPORT), "export_segment_csv")
    assert result.reason == "tool is hidden"
```

Two things to check against the real code before running:

- **Tampering.** Check how `SecurityContext` exposes its policy. The wrapper reads `context.effective_policy`. If that is a property over a list, mutate `effective_policies[0]` instead. If the models are frozen, build the tampered copy with `dataclasses.replace`. The point is to change `toolRules` after signing, without re-signing.
- **Factory.** Read `SecureToolFactory.__init__` for its real path to the wrapper; `factory._wrapper` is a guess. If the factory exposes a public call method, drive the call through that method instead.

- [ ] **Step 2: Run to verify failure**

Run: `cd sdk/python && python -m pytest tests/test_tool_gate_wrapper.py -q`
Expected: FAIL. The `hidden` case is allowed, and `filter_tools` raises `AttributeError`.

- [ ] **Step 3: The gate**

In `wrapper.py`, import `validate_tool_access` in the `from tolap_core.enforcement import (...)` block.

In `_pre_execute_deterministic`, insert this between the static `allowed_tools` check and `# Check query permission`:

```python
        # Per-identity tool gating (section 16), whenever the policy carries it. Before
        # can_query: "you may not call this tool" is the more specific answer when both would
        # deny, and a gate after the read gate would never be reached under a write-only policy.
        tool_result = validate_tool_access(tool_name, policy)
        if not tool_result.allowed:
            return tool_result
```

- [ ] **Step 4: `filter_tools`**

Add after `pre_execute`:

```python
    def filter_tools(self, context: SecurityContext, tool_names: list[str]) -> list[str]:
        """The names from ``tool_names``, in order, that ``pre_execute`` would not refuse by name.

        For a ``tools/list`` handler: an agent that never sees a tool is not steered into
        trying it. Applies the static ``allowed_tools`` list, the policy's ``toolRules`` and
        the purpose action check -- the checks that depend on the tool name alone. It does not
        apply ``can_query`` or object, field or endpoint rules (they depend on call arguments),
        record history or consult the judge: listing is not a call, and listing a tool is not
        permission to call it -- ``pre_execute`` re-checks every call.

        An invalid context lists nothing.
        """
        if not self.validate_security_context(context).allowed:
            return []
        policy = context.effective_policy
        allowed: list[str] = []
        for name in tool_names:
            if self._options.allowed_tools and name not in self._options.allowed_tools:
                continue
            if not validate_tool_access(name, policy).allowed:
                continue
            if not validate_tool_action(
                policy, name, self._options.tool_action_categories
            ).allowed:
                continue
            allowed.append(name)
        return allowed
```

- [ ] **Step 5: Document the static-list contrast**

In `options.py`, extend the `allowed_tools` docstring with:

```python
    Empty means *unrestricted* -- the opposite of a policy's ``toolRules.allowedTools: []``,
    which denies every tool. Both apply; the effective set is their intersection.
```

- [ ] **Step 6: Run all Python tests**

Run: `cd sdk/python && python -m pytest tests -q`
Expected: all PASS, including `test_mcp_wrapper.py`'s options inventory **unchanged**.

- [ ] **Step 7: Commit**

```bash
git add sdk/python/tolap-mcp sdk/python/tests/test_tool_gate_wrapper.py
git commit -m "feat(python): enforce objectRules.toolRules on the MCP wrapper; add filter_tools"
```

---

### Task 4: TypeScript core

**Files:**
- Modify: `sdk/typescript/packages/core/src/types.ts` (162–175). Add `ToolRules` and `ObjectRules.toolRules?`.
- Modify: `sdk/typescript/packages/core/src/merger.ts`. Add `mergeToolRules` after `mergeEndpointRules` (199–225), wired into `mergeObjectRules` (242–284).
- Modify: `sdk/typescript/packages/core/src/enforcement.ts`. Add `validateToolAccess` after `validateEndpoint` (≈1412).
- Modify: `sdk/typescript/packages/core/src/index.ts` (134–156). Export `validateToolAccess` and the `ToolRules` type.
- Create: `sdk/typescript/packages/core/tests/tool-rules.test.ts`

**Interfaces:**
- Consumes: the Task 1 fixtures.
- Produces:
  - `interface ToolRules { allowedTools?: string[]; hiddenTools?: string[] }`
  - `validateToolAccess(toolName: string, policy: EffectivePolicy): AccessResult`

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- A1–A24 via the fixture, with test names taken from `case.name`.
- D1–D6: every merge fixture, named in the TS merge runner's name guard.
- E1, E2, E4: TS has no deserializer, so the check itself must fail closed. If `toolRules` is not a plain object, or either list is present, non-null and not an array of strings, `validateToolAccess` returns `{allowed:false, reason:"invalid tool rules"}`. Add that guard at the top of the Step 5 check and test all three.
- E8: `toolRules: null` is allowed.
- F5 and F6: in `purpose-signing-parity.test.ts`, or a new sibling modelled on it.

- [ ] **Step 1: Write the failing tests**

`sdk/typescript/packages/core/tests/tool-rules.test.ts`:

```ts
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { merge } from "../src/merger.js";
import { validateToolAccess } from "../src/index.js";
import type { EffectivePolicy, PolicyDefinition } from "../src/index.js";

const fixturesRoot = path.resolve(__dirname, "../../../../../fixtures");

function load(rel: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(path.join(fixturesRoot, rel), "utf-8")) as Record<string, unknown>;
}

function toEffectivePolicy(partial: Record<string, unknown>): EffectivePolicy {
  return {
    version: "1.0",
    userId: "test-user",
    tenantId: "test-tenant",
    sourceConnectionId: "test:conn",
    resolvedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    sourceProfiles: ["test"],
    ...partial,
  } as EffectivePolicy;
}

describe("validateToolAccess (fixtures/enforcement/validate-tool-access.json)", () => {
  const cases = load("enforcement/validate-tool-access.json")["cases"] as Array<{
    toolName: string;
    policy: Record<string, unknown>;
    expected: { allowed: boolean; reason?: string };
  }>;

  it("exercises both outcomes", () => {
    expect(new Set(cases.map((c) => c.expected.allowed))).toEqual(new Set([true, false]));
  });

  cases.forEach((tc, i) => {
    it(`${i} ${tc.toolName}: ${tc.expected.allowed ? "allowed" : "denied"}`, () => {
      const result = validateToolAccess(tc.toolName, toEffectivePolicy(tc.policy));
      expect(result.allowed).toBe(tc.expected.allowed);
      expect(result.reason).toBe(tc.expected.reason);
    });
  });
});

describe("tool-rules-intersect-and-union", () => {
  it("intersects allowedTools to [] (never absent) and unions hiddenTools", () => {
    const fixture = load("merge-scenarios/tool-rules-intersect-and-union.json") as {
      inputs: PolicyDefinition[];
    };
    const result = merge(fixture.inputs);
    const rules = result.objectRules?.toolRules;
    expect(rules, "toolRules collapsed").toBeDefined();
    expect(rules!.allowedTools, "allowedTools collapsed to absent").toBeDefined();
    expect(rules!.allowedTools).toEqual([]);
    expect(rules!.hiddenTools).toEqual(["admin_reset"]);
    expect(result.objectRules?.allowedObjects).toEqual(["patients"]);
  });
});
```

Copy the exact `toEffectivePolicy` body from `core/tests/enforcement.test.ts:24` so the required fields match. The version above is a sketch of that function, so replace it with the real one. If `merge` returns `{ policy, ... }` rather than a policy, read `MergeResult` in `index.ts` and dereference accordingly. Check the existing `union-of-empty-lists-stays-empty` test at `merger.test.ts:225` for how it reads `result`.

- [ ] **Step 2: Run to verify failure**

Run: `cd sdk/typescript/packages/core && npx vitest run tests/tool-rules.test.ts`
Expected: FAIL. `validateToolAccess` is not exported.

- [ ] **Step 3: Types**

In `types.ts`, after `EndpointRules`:

```ts
/**
 * Per-identity MCP tool gating (canonical-enforcement-spec.md §16). Evaluated by every MCP
 * wrapper whenever present. `allowedTools` absent is unrestricted;
 * `[]` denies every tool. Allowed names match exactly; hidden names case-insensitively.
 */
export interface ToolRules {
  allowedTools?: string[];
  hiddenTools?: string[];
}
```

Add `toolRules?: ToolRules;` as the last member of `ObjectRules`.

- [ ] **Step 4: Merge**

In `merger.ts`, after `mergeEndpointRules`:

```ts
function mergeToolRules(
  allToolRules: Array<ToolRules | undefined>,
): ToolRules | undefined {
  const defined = allToolRules.filter((tr): tr is ToolRules => tr !== undefined);
  if (defined.length === 0) return undefined;

  const result: ToolRules = {};

  const allowedTools = intersectOptional(defined.map((tr) => tr.allowedTools));
  if (allowedTools !== undefined) result.allowedTools = allowedTools;

  const hiddenTools = unionArrays(defined.map((tr) => tr.hiddenTools));
  if (hiddenTools !== undefined) result.hiddenTools = hiddenTools;

  return Object.keys(result).length > 0 ? result : undefined;
}
```

In `mergeObjectRules`, mirror exactly how `endpointRules` is computed and attached:
- compute `mergeToolRules(... .map((or) => or?.toolRules))`
- set `result.toolRules` only when it is defined
- include it in whatever emptiness check returns `undefined`

Import `ToolRules`.

- [ ] **Step 5: The check**

In `enforcement.ts`, after `validateEndpoint`:

```ts
/** MCP's recommended tool-name characters, 1-128 long; enforced only when toolRules is present. */
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
/** ASCII-only fold, identical across the three SDKs (unlike `toLowerCase`). */
const asciiLower = (v: string): string => v.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

/**
 * Tool gating by `objectRules.toolRules` (canonical-enforcement-spec.md §16).
 *
 * Hidden before allowed. The hide is case-insensitive and the allow exact, so both deny a
 * mis-cased name. `canQuery` is deliberately not consulted — the wrapper checks it after.
 * Reasons do not echo the name.
 */
const isNameList = (v: unknown): boolean =>
  v === undefined || v === null || (Array.isArray(v) && v.every((x) => typeof x === "string"));
const isToolRulesShape = (r: unknown): boolean =>
  typeof r === "object" && r !== null && !Array.isArray(r) &&
  isNameList((r as ToolRules).allowedTools) && isNameList((r as ToolRules).hiddenTools);

export function validateToolAccess(toolName: string, policy: EffectivePolicy): AccessResult {
  const rules = policy.objectRules?.toolRules;
  if (rules === undefined || rules === null) return { allowed: true };
  // TS has no deserializer, so malformed rules are refused here rather than half-applied: a
  // bare string would otherwise be searched by substring via `includes`.
  if (!isToolRulesShape(rules)) return { allowed: false, reason: "invalid tool rules" };
  // Grammar first: with only [A-Za-z0-9_.-] left, an ASCII fold is exact in all three SDKs.
  if (!TOOL_NAME.test(toolName)) return { allowed: false, reason: "invalid tool name" };
  const folded = asciiLower(toolName);
  if (rules.hiddenTools != null && rules.hiddenTools.some((h) => asciiLower(h) === folded)) {
    return { allowed: false, reason: "tool is hidden" };
  }
  if (rules.allowedTools != null && !rules.allowedTools.includes(toolName)) {
    return { allowed: false, reason: "tool not in allowed set" };
  }
  return { allowed: true };
}
```

Do **not** use `containsIgnoreCase` here: it uses `toLowerCase`, which is not the ASCII fold. Export `validateToolAccess` from `index.ts` next to `validateEndpoint`, and export `ToolRules` next to `EndpointRules`.

- [ ] **Step 6: Run the core suite and type-check**

Run: `cd sdk/typescript/packages/core && npx vitest run && npx tsc --noEmit`
Expected: all PASS, including existing signing tests, unchanged.

- [ ] **Step 7: Commit**

```bash
git add sdk/typescript/packages/core
git commit -m "feat(ts): model, merge and validate objectRules.toolRules"
```

---

### Task 5: TypeScript wrappers (context and store)

**Files:**
- Modify: `sdk/typescript/packages/mcp/src/context-wrapper.ts`:
  - options interface ≈45 (`allowedTools`: TSDoc only)
  - `preExecute` at 217
  - new `filterTools`
- Modify: `sdk/typescript/packages/mcp/src/wrapper.ts`: `enforcePreExecution` at 193
- Create: `sdk/typescript/packages/mcp/tests/tool-gate-wrapper.test.ts`

No option is added to any options interface, and `factory.ts` and `factory-parity.test.ts` stay unchanged: the factory builds a `SecureContextToolWrapper`, so it inherits the gate.

**Interfaces:**
- Consumes: `validateToolAccess`, `ToolRules` from `@aws/tolap-core` (Task 4), and `tool-gate-wrapper.json`.
- Produces: `SecureContextToolWrapper.filterTools(context: SecurityContext, toolNames: string[]): string[]`.

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- B1–B11 and C1–C6 via the fixture, honouring `contextOverride`, `object`, `fields` and `toolActionCategories`.
- B12, B13, B14, B16, B17.
- B18: `Promise.all` over 50 calls.
- C7–C10.
- F1–F4.

- [ ] **Step 1: Write the failing tests**

`sdk/typescript/packages/mcp/tests/tool-gate-wrapper.test.ts`:

```ts
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { buildSecurityContext, signContext } from "@aws/tolap-core";
import type { EffectivePolicy, SecurityContext } from "@aws/tolap-core";
import { SecureContextToolWrapper } from "../src/context-wrapper.js";

const KEY = "tool-gate-key";
const fixture = JSON.parse(
  fs.readFileSync(
    path.resolve(__dirname, "../../../../../fixtures/enforcement/tool-gate-wrapper.json"),
    "utf-8",
  ),
) as {
  cases: Array<{
    name: string; staticAllowedTools: string[]; toolName: string;
    policy: Record<string, unknown>; expected: { allowed: boolean; reason?: string };
  }>;
  filterCases: Array<{
    name: string; staticAllowedTools: string[];
    toolActionCategories?: Record<string, string>; toolNames: string[];
    policy: Record<string, unknown>; expected: string[];
  }>;
};

const HIDDEN_EXPORT = { permissions: { canQuery: true },
  objectRules: { toolRules: { hiddenTools: ["export_segment_csv"] } } };

function policyFrom(fragment: Record<string, unknown>): EffectivePolicy {
  const now = Date.now();
  return {
    version: "1.0",
    userId: "tool-user",
    tenantId: "tool-tenant",
    sourceConnectionId: "api:tool:test",
    resolvedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    sourceProfiles: ["tool-gate"],
    ...fragment,
  } as EffectivePolicy;
}

function signed(fragment: Record<string, unknown>): SecurityContext {
  const policy = policyFrom(fragment);
  return signContext(
    buildSecurityContext(policy.userId, policy.tenantId, policy, 3_600_000, undefined,
      policy.purposeProfile?.purposeId),
    KEY,
  );
}

function wrapper(c: { staticAllowedTools: string[];
  toolActionCategories?: Record<string, string> }): SecureContextToolWrapper {
  return new SecureContextToolWrapper({
    signingKey: KEY,
    allowedTools: c.staticAllowedTools,
    ...(c.toolActionCategories ? { toolActionCategories: c.toolActionCategories } : {}),
  });
}

describe("tool-gate-wrapper.json: preExecute", () => {
  for (const c of fixture.cases) {
    it(c.name, () => {
      const result = wrapper(c).preExecute(signed(c.policy), { toolName: c.toolName });
      expect(result.allowed).toBe(c.expected.allowed);
      expect(result.reason).toBe(c.expected.reason);
    });
  }
});

describe("tool-gate-wrapper.json: filterTools", () => {
  for (const c of fixture.filterCases) {
    it(c.name, () => {
      expect(wrapper(c).filterTools(signed(c.policy), c.toolNames)).toEqual(c.expected);
    });
  }
});

describe("tamper", () => {
  function tampered(): SecurityContext {
    const ctx = signed(HIDDEN_EXPORT);
    ctx.effectivePolicy.objectRules!.toolRules!.hiddenTools = [];
    return ctx;
  }

  it("tampering with toolRules invalidates the context", () => {
    const w = new SecureContextToolWrapper({ signingKey: KEY });
    expect(w.preExecute(tampered(), { toolName: "export_segment_csv" }))
      .toEqual({ allowed: false, reason: "invalid signature" });
  });

  it("filterTools lists nothing for an invalid context", () => {
    const w = new SecureContextToolWrapper({ signingKey: KEY });
    expect(w.filterTools(tampered(), ["query_patients"])).toEqual([]);
  });
});

it("filterTools preserves input order", () => {
  const w = new SecureContextToolWrapper({ signingKey: KEY });
  expect(w.filterTools(signed({ permissions: { canQuery: true } }), ["zeta", "alpha", "mid"]))
    .toEqual(["zeta", "alpha", "mid"]);
});
```

Match the helper fields to `purpose-wrapper.test.ts`'s `policyWith` (≈line 60–80) if `EffectivePolicy` requires more.

Also add in the same file:

- **A factory case.** Build a `SecureToolFactory` with only `signingKey` set, the way `factory-parity.test.ts` builds one. Create a context tool named `export_segment_csv`, call it with `signed(HIDDEN_EXPORT)`, and assert the denial reason is `"tool is hidden"`.
- **Store-wrapper cases.** Build a `SecureMcpToolWrapper` the way `wrapper-branches.test.ts:829–909` does, with **no new option**. Use a stub policy store returning `policyFrom({ permissions: { canQuery: false }, objectRules: { toolRules: { hiddenTools: ["export_segment_csv"] } } })`, and assert:
  - (a) calling `export_segment_csv` is denied with reason `"tool is hidden"`, not the canQuery or action reason;
  - (b) with a stub returning the same policy minus `toolRules`, the decision is the canQuery denial it is today.

Copy that file's store stub and its call and assert idiom verbatim. Don't invent a new harness.

- [ ] **Step 2: Run to verify failure**

Run: `cd sdk/typescript/packages/mcp && npx vitest run tests/tool-gate-wrapper.test.ts`
Expected: FAIL. The `hidden` case is allowed, and `filterTools` is not a function.

- [ ] **Step 3: Context wrapper**

In `SecureContextWrapperOptions` (≈45), add TSDoc to `allowedTools` (no new field):

```ts
  /**
   * Static tool allowlist for this wrapper instance. Empty or absent means unrestricted —
   * the opposite of a policy's `toolRules.allowedTools: []`, which denies every tool. Both
   * apply; the effective set is their intersection.
   */
  allowedTools?: string[];
```

In `preExecute`, between the static check and `if (!policy.permissions.canQuery)`:

```ts
    // Per-identity tool gating (§16), whenever the policy carries it. Before canQuery: the
    // more specific answer when both would deny, and reachable under a write-only policy.
    const toolResult = validateToolAccess(args.toolName, policy);
    if (!toolResult.allowed) return toolResult;
```

Add after `preExecute`:

```ts
  /**
   * The names from `toolNames`, in order, that `preExecute` would not refuse by name — for a
   * `tools/list` handler. Applies the static list, the policy's `toolRules` and the purpose
   * action check; not `canQuery`, object/field/endpoint rules, history or the judge. Listing
   * is not permission: `preExecute` re-checks every call. An invalid context lists nothing.
   */
  filterTools(context: SecurityContext, toolNames: string[]): string[] {
    if (!this.validateSecurityContext(context).allowed) return [];
    const policy = context.effectivePolicy;
    const allowedTools = this.options.allowedTools;
    return toolNames.filter((name) => {
      if (allowedTools && allowedTools.length > 0 && !allowedTools.includes(name)) return false;
      if (!validateToolAccess(name, policy).allowed) return false;
      return validateToolAction(policy, name, this.options.toolActionCategories).allowed;
    });
  }
```

Import `validateToolAccess` from `@aws/tolap-core`. Confirm that `preExecuteAsync` (279) calls `preExecute` and so inherits the gate. It does, at line 284.

- [ ] **Step 4: Store wrapper**

In `wrapper.ts`, at the very top of `enforcePreExecution`, before `validateToolAction`:

```ts
    // Per-identity tool gating (§16). First among the policy checks, as in the context
    // wrapper, so both families report "tool is hidden" when more than one rule would deny.
    const toolResult = validateToolAccess(tool.name, policy);
    if (!toolResult.allowed) return toolResult;
```

Leave `listTools()` (105) unchanged. It's out of scope per the spec.

- [ ] **Step 5: Run the mcp suite and type-check**

Run: `cd sdk/typescript/packages/mcp && npx vitest run && npx tsc --noEmit`
Expected: all PASS, with `factory-parity.test.ts` **unchanged**. If it fails, the change added a key it shouldn't have.

- [ ] **Step 6: Commit**

```bash
git add sdk/typescript/packages/mcp
git commit -m "feat(ts): enforce objectRules.toolRules on the MCP wrappers; add filterTools"
```

---

### Task 6: .NET core

**Files:**
- Modify: `sdk/dotnet/src/Tolap.Core/Models.cs`. Add `ToolRules` after `EndpointRules` (48–51). Append `ToolRules? ToolRules = null` as the last `ObjectRules` parameter (64–70).
- Modify: `sdk/dotnet/src/Tolap.Core/PolicyMerger.cs`:
  - add `MergeToolRules` after `MergeEndpointRules` (286–308)
  - wire it into `MergeObjectRules` (176–205)
  - update the doc-comment rule list (17–18)
- Modify: `sdk/dotnet/src/Tolap.Core/EnforcementEngine.cs`. Add `ValidateToolAccess` after `ValidateEndpoint` (≈1038).
- Create: `sdk/dotnet/tests/Tolap.Core.Tests/ToolRulesTests.cs`

**Interfaces:**
- Consumes: the Task 1 fixtures.
- Produces:
  - `public sealed record ToolRules(string[]? AllowedTools = null, string[]? HiddenTools = null)`
  - `ObjectRules.ToolRules`
  - `EnforcementEngine.ValidateToolAccess(string toolName, EffectivePolicy policy) : AccessResult`

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- A1–A24 via the fixture, each an xUnit `[Theory]` row named by `name`.
- D1–D6: every merge fixture, named in the .NET merge runner's guard.
- E1, E2, E4: `JsonSerializer.Deserialize<EffectivePolicy>` throws `JsonException`. Assert it; don't add a custom converter unless it doesn't throw.
- E8.
- F5 and F6: in `SigningConformanceTests.cs`.
- A4 specifically: the regex must use `\z`. Add a direct unit test that `"x\n"` is rejected, because .NET `$` matches before a trailing newline.

- [ ] **Step 1: Write the failing tests**

`sdk/dotnet/tests/Tolap.Core.Tests/ToolRulesTests.cs`:

```csharp
using System.Linq;
using FluentAssertions;
using Tolap.Core;
using Xunit;

namespace Tolap.Core.Tests;

/// <summary>
/// objectRules.toolRules: the pure check and the merge, driven from the shared fixtures so the
/// three SDKs are held to one table.
/// </summary>
public class ToolRulesTests
{
    private const string Fixture = "enforcement/validate-tool-access.json";

    public static TheoryData<int> FixtureCases()
    {
        var cases = FixtureHelper.ReadFixtureAsJson(Fixture).GetProperty("cases");
        var data = new TheoryData<int>();
        for (var i = 0; i < cases.GetArrayLength(); i++)
            data.Add(i);
        return data;
    }

    [Theory]
    [MemberData(nameof(FixtureCases))]
    public void ValidateToolAccess_MatchesTheSharedFixture(int index)
    {
        var testCase = FixtureHelper.ReadFixtureAsJson(Fixture).GetProperty("cases")[index];
        var toolName = testCase.GetProperty("toolName").GetString()!;
        var policy = TolapJsonOptions.Deserialize<EffectivePolicy>(
            testCase.GetProperty("policy").GetRawText());
        var expected = testCase.GetProperty("expected");

        var result = EnforcementEngine.ValidateToolAccess(toolName, policy);

        result.Allowed.Should().Be(expected.GetProperty("allowed").GetBoolean(), "case {0}", index);
        var expectedReason = expected.TryGetProperty("reason", out var r) ? r.GetString() : null;
        result.Reason.Should().Be(expectedReason, "case {0}", index);
    }

    [Fact]
    public void TheFixtureExercisesBothOutcomes()
    {
        var outcomes = FixtureHelper.ReadFixtureAsJson(Fixture).GetProperty("cases")
            .EnumerateArray()
            .Select(c => c.GetProperty("expected").GetProperty("allowed").GetBoolean())
            .Distinct()
            .ToList();
        outcomes.Should().BeEquivalentTo(new[] { true, false });
    }

    [Fact]
    public void Merge_ToolRulesIntersectAndUnion()
    {
        var fixture = FixtureHelper.ReadFixtureAsJson(
            "merge-scenarios/tool-rules-intersect-and-union.json");
        var inputs = fixture.GetProperty("inputs").EnumerateArray()
            .Select(p => TolapJsonOptions.Deserialize<PolicyDefinition>(p.GetRawText()))
            .ToList();

        var rules = PolicyMerger.Merge(inputs).ObjectRules!;

        // NotBeNull is the half that matters: disjoint allow-lists deny every tool, and a
        // collapse to null would silently mean unrestricted.
        rules.ToolRules.Should().NotBeNull();
        rules.ToolRules!.AllowedTools.Should().NotBeNull().And.BeEmpty();
        rules.ToolRules.HiddenTools.Should().Equal("admin_reset");
        rules.AllowedObjects.Should().Equal("patients");

        CanonicalJson.Serialize(rules).Should().Contain("\"allowedTools\":[]");
    }

    [Fact]
    public void AbsentToolRules_IsOmittedFromCanonicalJson()
    {
        var rules = new ObjectRules(AllowedObjects: new[] { "patients" });
        CanonicalJson.Serialize(rules).Should().NotContain("toolRules");
    }
}
```

Check the `using` namespaces against `ActionValidationTests.cs`. `FixtureHelper`, `TolapJsonOptions` and `CanonicalJson` may live in different namespaces. If `TolapJsonOptions.Deserialize<EffectivePolicy>` rejects a partial policy (it works for `validate-action.json`, which is also partial), follow what `ActionValidationTests` does.

- [ ] **Step 2: Run to verify failure**

Run: `dotnet test sdk/dotnet/tests/Tolap.Core.Tests --filter FullyQualifiedName~ToolRulesTests`
Expected: build FAILS. `EnforcementEngine.ValidateToolAccess` doesn't exist.

- [ ] **Step 3: Model**

In `Models.cs`, after `EndpointRules`:

```csharp
/// <summary>
/// Per-identity MCP tool gating (canonical-enforcement-spec.md section 16). Evaluated by every
/// MCP wrapper whenever present. <c>AllowedTools</c> null is
/// unrestricted; empty denies every tool. Allowed names match exactly (ordinal); hidden names
/// match <see cref="System.StringComparer.OrdinalIgnoreCase"/>.
/// </summary>
public sealed record ToolRules(
    string[]? AllowedTools = null,
    string[]? HiddenTools = null);
```

Append `ToolRules? ToolRules = null` as the last `ObjectRules` parameter. Appending keeps positional callers source-compatible.

- [ ] **Step 4: Merge**

After `MergeEndpointRules`:

```csharp
    private static ToolRules? MergeToolRules(IReadOnlyList<PolicyDefinition> policies)
    {
        var hasAnyToolRules = policies.Any(p => p.ObjectRules?.ToolRules is not null);
        if (!hasAnyToolRules)
            return null;

        var allowedTools = IntersectNullable(policies
            .Select(p => p.ObjectRules?.ToolRules?.AllowedTools));

        var hiddenTools = UnionNullable(policies
            .Select(p => p.ObjectRules?.ToolRules?.HiddenTools));

        if (allowedTools is null && hiddenTools is null)
            return null;

        return new ToolRules(AllowedTools: allowedTools, HiddenTools: hiddenTools);
    }
```

Make these changes in `MergeObjectRules`:
- Add `var toolRules = MergeToolRules(policies);`.
- Add `&& toolRules is null` to the all-null check.
- Add `ToolRules: toolRules` to the constructor call.
- In the class doc comment's merge-rule list (17–18), add `toolRules.allowedTools intersect, toolRules.hiddenTools union`, in that list's style.

- [ ] **Step 5: The check**

In `EnforcementEngine.cs`, after `ValidateEndpoint`:

```csharp
    // MCP's recommended tool-name characters, 1-128 long; enforced only when toolRules is
    // present. \z, not $, so a trailing newline cannot match.
    private static readonly Regex ToolNamePattern =
        new(@"^[A-Za-z0-9_.\-]{1,128}\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// Tool gating by <c>objectRules.toolRules</c> (spec section 16). Hidden before allowed; the
    /// hide is case-insensitive and the allow exact, so both deny a mis-cased name.
    /// <c>CanQuery</c> is deliberately not consulted -- the wrapper checks it after. Reasons do
    /// not echo the name.
    /// </summary>
    public static AccessResult ValidateToolAccess(string toolName, EffectivePolicy policy)
    {
        var rules = policy.ObjectRules?.ToolRules;
        if (rules is null)
            return new AccessResult(true);

        // Grammar first: with only [A-Za-z0-9_.-] left, OrdinalIgnoreCase is an exact ASCII
        // fold and agrees with Python and TS. Unicode folds do not (U+212A KELVIN SIGN).
        if (!ToolNamePattern.IsMatch(toolName))
            return new AccessResult(false, "invalid tool name");

        if (rules.HiddenTools is not null
            && rules.HiddenTools.Contains(toolName, StringComparer.OrdinalIgnoreCase))
            return new AccessResult(false, "tool is hidden");

        if (rules.AllowedTools is not null
            && !rules.AllowedTools.Contains(toolName, StringComparer.Ordinal))
            return new AccessResult(false, "tool not in allowed set");

        return new AccessResult(true);
    }
```

Add `using System.Text.RegularExpressions;` to the top of `EnforcementEngine.cs` if it isn't already there.

- [ ] **Step 6: Build and test**

Run: `dotnet build sdk/dotnet/Tolap.sln -warnaserror && dotnet test sdk/dotnet/Tolap.sln`
Expected: all PASS, including the signing conformance tests, unchanged. If the source-generated JSON context emits nulls, confirm that `toolRules` is omitted the same way `endpointRules` is. The `AbsentToolRules_IsOmittedFromCanonicalJson` test pins this.

- [ ] **Step 7: Commit**

```bash
git add sdk/dotnet/src/Tolap.Core sdk/dotnet/tests/Tolap.Core.Tests/ToolRulesTests.cs
git commit -m "feat(dotnet): model, merge and validate objectRules.toolRules"
```

---

### Task 7: .NET wrappers

**Files:**
- Modify: `sdk/dotnet/src/Tolap.Mcp/SecureContextToolWrapper.cs`: the `AllowedTools` `<param>` doc on the options record (72–82), `PreExecute` (156), and a new `FilterTools`
- Modify: `sdk/dotnet/src/Tolap.Mcp/SecureMcpToolWrapper.cs`: insert the gate before the `CanQuery` check (≈96)
- Create: `sdk/dotnet/tests/Tolap.Mcp.Tests/ToolGateWrapperTests.cs`

No record gains a parameter. `SecureToolFactory.cs`, `SecureToolFactoryTests.EveryWrapperOptionHasAFactoryCounterpart` and `SecureContextWrapperOptions_DefaultsEnforceEverything` stay unchanged.

**Interfaces:**
- Consumes: `EnforcementEngine.ValidateToolAccess`, `ToolRules` (Task 6), and `tool-gate-wrapper.json`.
- Produces: `SecureContextToolWrapper.FilterTools(SecurityContext context, IEnumerable<string> toolNames) : IReadOnlyList<string>`.

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- B1–B11 and C1–C6 via the fixture, honouring `contextOverride`, `object`, `fields` and `toolActionCategories`.
- B12, B13, B14, B15, B16, B17.
- B18: `Task.WhenAll` over 50 calls.
- C7–C10.
- F1–F4.

- [ ] **Step 1: Write the failing tests**

`sdk/dotnet/tests/Tolap.Mcp.Tests/ToolGateWrapperTests.cs`:

```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using FluentAssertions;
using Tolap.Core;
using Tolap.Mcp;
using Xunit;

namespace Tolap.Mcp.Tests;

/// <summary>
/// objectRules.toolRules on the MCP wrappers, driven from
/// fixtures/enforcement/tool-gate-wrapper.json so all three SDKs agree on order and filtering.
/// There is no option to set: the policy alone decides. Tamper is hand-written.
/// </summary>
public class ToolGateWrapperTests
{
    private const string Key = "tool-gate-key";
    private const string Fixture = "enforcement/tool-gate-wrapper.json";

    private static EffectivePolicy PolicyFrom(JsonElement fragment)
    {
        var partial = TolapJsonOptions.Deserialize<EffectivePolicy>(fragment.GetRawText());
        var now = DateTimeOffset.UtcNow;
        return partial with
        {
            Version = "1.0",
            UserId = "tool-user",
            TenantId = "tool-tenant",
            SourceConnectionId = "api:tool:test",
            ResolvedAt = now,
            ExpiresAt = now.AddHours(1),
            SourceProfiles = new[] { "tool-gate" },
        };
    }

    private static SecurityContext Signed(EffectivePolicy policy) =>
        SecurityContextSigner.Sign(
            SecurityContextBuilder.Build(
                "tool-user", "tool-tenant", new[] { policy },
                declaredPurpose: policy.PurposeProfile?.PurposeId),
            Key);

    private static SecureContextToolWrapper Wrapper(JsonElement c)
    {
        var staticTools = c.GetProperty("staticAllowedTools").EnumerateArray()
            .Select(e => e.GetString()!).ToArray();
        Dictionary<string, string>? categories = null;
        if (c.TryGetProperty("toolActionCategories", out var cats))
            categories = cats.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        return new SecureContextToolWrapper(new SecureContextWrapperOptions(
            SigningKey: Key,
            AllowedTools: staticTools,
            ToolActionCategories: categories));
    }

    public static TheoryData<string> Cases() => Names("cases");
    public static TheoryData<string> FilterCases() => Names("filterCases");

    private static TheoryData<string> Names(string key)
    {
        var data = new TheoryData<string>();
        foreach (var c in FixtureHelper.ReadFixtureAsJson(Fixture).GetProperty(key).EnumerateArray())
            data.Add(c.GetProperty("name").GetString()!);
        return data;
    }

    private static JsonElement Case(string key, string name) =>
        FixtureHelper.ReadFixtureAsJson(Fixture).GetProperty(key).EnumerateArray()
            .Single(c => c.GetProperty("name").GetString() == name);

    [Theory]
    [MemberData(nameof(Cases))]
    public void PreExecute_MatchesTheSharedFixture(string name)
    {
        var c = Case("cases", name);
        var result = Wrapper(c).PreExecute(
            Signed(PolicyFrom(c.GetProperty("policy"))),
            new PreExecuteArgs(c.GetProperty("toolName").GetString()!));

        var expected = c.GetProperty("expected");
        result.Allowed.Should().Be(expected.GetProperty("allowed").GetBoolean());
        result.Reason.Should().Be(
            expected.TryGetProperty("reason", out var r) ? r.GetString() : null);
    }

    [Theory]
    [MemberData(nameof(FilterCases))]
    public void FilterTools_MatchesTheSharedFixture(string name)
    {
        var c = Case("filterCases", name);
        var names = c.GetProperty("toolNames").EnumerateArray().Select(e => e.GetString()!);
        var expected = c.GetProperty("expected").EnumerateArray().Select(e => e.GetString()!);

        Wrapper(c).FilterTools(Signed(PolicyFrom(c.GetProperty("policy"))), names)
            .Should().Equal(expected);
    }

    private static EffectivePolicy HiddenExport() => PolicyFrom(JsonDocument.Parse(
        "{\"permissions\":{\"canQuery\":true},\"objectRules\":{\"toolRules\":{\"hiddenTools\":[\"export_segment_csv\"]}}}")
        .RootElement);

    [Fact]
    public void TamperedToolRules_InvalidateTheContext_AndListNothing()
    {
        var ctx = Signed(HiddenExport());
        var original = ctx.Policies[0];
        var tampered = ctx with
        {
            Policies = new[]
            {
                original with
                {
                    ObjectRules = original.ObjectRules! with
                    {
                        ToolRules = new ToolRules(HiddenTools: Array.Empty<string>()),
                    },
                },
            },
        };
        var wrapper = new SecureContextToolWrapper(new SecureContextWrapperOptions(SigningKey: Key));

        wrapper.PreExecute(tampered, new PreExecuteArgs("export_segment_csv"))
            .Should().Be(new AccessResult(false, "invalid signature"));
        wrapper.FilterTools(tampered, new[] { "query_patients" }).Should().BeEmpty();
    }

    [Fact]
    public void FilterTools_PreservesInputOrder()
    {
        var wrapper = new SecureContextToolWrapper(new SecureContextWrapperOptions(SigningKey: Key));
        var ctx = Signed(PolicyFrom(JsonDocument.Parse("{\"permissions\":{\"canQuery\":true}}").RootElement));
        wrapper.FilterTools(ctx, new[] { "zeta", "alpha", "mid" })
            .Should().Equal("zeta", "alpha", "mid");
    }
}
```

Adjust these to the real types:
- `ctx.Policies` may be an `IReadOnlyList<EffectivePolicy>` or an array. Match the `with` expression to its type.
- If `SecurityContext` isn't a record, follow how existing .NET tamper tests mutate a context. Search `Tolap.Mcp.Tests` for `"invalid signature"`.

Also add, in the same file:

- **A factory test.** Build a `SecureToolFactory` with only the signing key set, the way `SecureToolFactoryTests` does. Create a record tool named `export_segment_csv`, call it with `Signed(HiddenExport())`, and assert the denial reason is `"tool is hidden"`.
- **Store-wrapper tests.** Build `SecureMcpToolWrapper` the way `WrapperBranchCoverageTests` does, with **no new option**. Have the policy store return `CanQuery: false` plus `hiddenTools: ["export_segment_csv"]`, and assert:
  - the denial reason is `"tool is hidden"` (via `HandleDenial`), not `"query permission denied"`;
  - in `Permissive` mode the call proceeds and the denial is recorded, exactly as the existing Permissive tests assert for other denials.

- [ ] **Step 2: Run to verify failure**

Run: `dotnet test sdk/dotnet/tests/Tolap.Mcp.Tests --filter FullyQualifiedName~ToolGateWrapperTests`
Expected: build FAILS. `FilterTools` doesn't exist.

- [ ] **Step 3: Context wrapper**

Extend the `AllowedTools` `<param>` doc on `SecureContextWrapperOptions`, in the record's existing style:

> Empty means unrestricted -- the opposite of a policy's <c>toolRules.allowedTools: []</c>, which denies every tool. Both apply; the effective set is their intersection.

In `PreExecute`, **after** the `policy is null` check (it needs the policy) and **before** `if (!policy.Permissions.CanQuery)`:

```csharp
        // Per-identity tool gating (section 16), whenever the policy carries it. Before
        // CanQuery: the more specific answer when both would deny, and reachable under a
        // write-only policy.
        var toolResult = EnforcementEngine.ValidateToolAccess(args.ToolName, policy);
        if (!toolResult.Allowed) return toolResult;
```

Add after `PreExecute`:

```csharp
    /// <summary>
    /// The names from <paramref name="toolNames"/>, in order, that <see cref="PreExecute"/>
    /// would not refuse by name -- for a <c>tools/list</c> handler. Applies the static
    /// <c>AllowedTools</c>, the policy's tool rules and the purpose action check; not
    /// <c>CanQuery</c>, object/field/endpoint rules, history or the judge. Listing is not
    /// permission: <see cref="PreExecute"/> re-checks every call. An invalid context lists
    /// nothing.
    /// </summary>
    public IReadOnlyList<string> FilterTools(SecurityContext context, IEnumerable<string> toolNames)
    {
        if (!ValidateSecurityContext(context).Allowed) return Array.Empty<string>();
        var policy = context.Policies.FirstOrDefault();
        if (policy is null) return Array.Empty<string>();

        var allowed = new List<string>();
        foreach (var name in toolNames)
        {
            if (_options.AllowedTools is { Length: > 0 } && !_options.AllowedTools.Contains(name))
                continue;
            if (!EnforcementEngine.ValidateToolAccess(name, policy).Allowed)
                continue;
            if (!PurposeActionResolver.ValidateTool(policy, name, _options.ToolActionCategories).Allowed)
                continue;
            allowed.Add(name);
        }
        return allowed;
    }
```

- [ ] **Step 4: Store wrapper**

Before `// Pre-execution: validate query permission` (≈95):

```csharp
        // Pre-execution: per-identity tool gating (section 16). Before the read gate, matching
        // SecureContextToolWrapper, and through HandleDenial so Permissive mode applies.
        var toolResult = EnforcementEngine.ValidateToolAccess(toolName, policy);
        if (!toolResult.Allowed)
            return HandleDenial(toolResult.Reason ?? "tool denied");
```

- [ ] **Step 5: Build and test**

Run: `dotnet build sdk/dotnet/Tolap.sln -warnaserror && dotnet test sdk/dotnet/Tolap.sln`
Expected: all PASS, with the option-inventory tests in `SecureToolFactoryTests` **unchanged**.

- [ ] **Step 6: Commit**

```bash
git add sdk/dotnet/src/Tolap.Mcp sdk/dotnet/tests/Tolap.Mcp.Tests
git commit -m "feat(dotnet): enforce objectRules.toolRules on the MCP wrappers; add FilterTools"
```

---

### Task 8: Policy server and console

**Files:**
- Modify: `server/tests/store-null-vs-empty.test.ts` (111–135)
- Modify: `console/src/api.ts` (211–215)
- Modify: `console/src/pages/PoliciesPage.tsx`: a patch helper next to `patchEndpointRules` (214–230), plus a fieldset near 674–713

**Interfaces:**
- Consumes: the schema from Task 1. The server validates with Ajv against the repo schemas, so no server source change is needed.
- Produces: the console type `toolRules?: { allowedTools?: string[]; hiddenTools?: string[] }`.

**Matrix rows owned (write each as a test in Step 1, next to the ones shown; the reviewer checks them off one by one):**
- E1–E8 against the POST policy route.
- G1–G7. For G2, a follow-up GET must show no row was written.
- G6 iterates every category the editor supports. Read them from the same constant the editor uses, not from a hard-coded list.
- G7 lives in `server/tests/tool-rules-e2e.test.ts` and imports the TS SDK the way other server tests do. If no server test imports the SDK, put G7 in `sdk/typescript/packages/mcp/tests/tool-rules-e2e.test.ts`, using the core merger and signer directly.

- [ ] **Step 1: Write the failing store test**

In `store-null-vs-empty.test.ts`, extend the existing round-trip policy literal (111–135) with:

```ts
toolRules: { allowedTools: [], hiddenTools: [] },
```

inside its `objectRules`, and add, next to the existing `endpointRules` assertions:

```ts
expect(stored.objectRules?.toolRules?.allowedTools, "allowedTools [] collapsed").toEqual([]);
expect(stored.objectRules?.toolRules?.hiddenTools, "hiddenTools [] collapsed").toEqual([]);
```

Use the variable name that file uses for the read-back policy.

- [ ] **Step 2: Run it**

Run: `cd server && npx vitest run tests/store-null-vs-empty.test.ts`
Expected: PASS if the store round-trips JSON opaquely, or skipped if the DB gate is off. If it is skipped locally, say so in the commit body. CI runs it. If it FAILS, the store is reshaping `objectRules`. Fix the store's mapping so `toolRules` passes through, mirroring `endpointRules`.

- [ ] **Step 3: Console type**

In `console/src/api.ts`, inside the `objectRules` type next to `endpointRules`:

```ts
    toolRules?: { allowedTools?: string[]; hiddenTools?: string[] };
```

- [ ] **Step 4: Console editor**

In `PoliciesPage.tsx`, add a patch helper next to `patchEndpointRules`, mirroring it exactly (same state setter, same "drop the object when every key is undefined" rule):

```tsx
  const patchToolRules = (patch: Partial<NonNullable<ObjectRulesDraft["toolRules"]>>) =>
    setDraft((d) => {
      const next = { ...(d.objectRules?.toolRules ?? {}), ...patch };
      const empty = Object.values(next).every((v) => v === undefined);
      return { ...d, objectRules: { ...d.objectRules, toolRules: empty ? undefined : next } };
    });
```

Use the file's real draft type name and setter. Copy `patchEndpointRules`'s body shape.

Add a fieldset rendered for **all** source categories, after the category-gated fieldsets (≈713). Reuse whatever free-text list picker the page uses for endpoints; don't write a new component if one exists.

```tsx
<fieldset>
  <legend>Tool rules</legend>
  <p className="hint">
    Enforced by every MCP wrapper as soon as it's saved; no code change. Leave "Allowed tools"
    empty for no restriction; add names to restrict to exactly those. Hidden tools match
    case-insensitively.
  </p>
  <StringListPicker
    label="Allowed tools"
    value={draft.objectRules?.toolRules?.allowedTools}
    onChange={(v) => patchToolRules({ allowedTools: v })}
  />
  <StringListPicker
    label="Hidden tools"
    value={draft.objectRules?.toolRules?.hiddenTools}
    onChange={(v) => patchToolRules({ hiddenTools: v })}
  />
</fieldset>
```

`StringListPicker` stands for the page's existing endpoint list picker, so substitute its real name and props. The existing pickers collapse `[]` to `undefined`, so the console **cannot author** `allowedTools: []` (deny all), and that's consistent with the other editors. Leave it that way and document it in the hint only if the endpoint editor documents its own equivalent.

- [ ] **Step 5: Type-check and test the console**

Run: `cd console && npx tsc --noEmit && npx vitest run`
Expected: PASS. If a console test snapshots the fieldset list per category, update the snapshot and check that the diff shows only the new "Tool rules" fieldset.

- [ ] **Step 6: Commit**

```bash
git add server/tests/store-null-vs-empty.test.ts console/src/api.ts console/src/pages/PoliciesPage.tsx
git commit -m "feat(console): edit objectRules.toolRules; pin stored [] through the policy server"
```

---

### Task 9: Documentation (specs, guides, threat model, changelog)

**Files:**
- Modify: `docs/canonical-enforcement-spec.md` (new §16; §3 deny-list names ≈203–205)
- Modify: `docs/connector-spec.md` (matrix row; §3.3 reasons and precedence ≈181–208)
- Modify: the three implementation guides. Locate them with `ls docs | grep -i guide`.
- Modify: `docs/policy-server.md` (≈578–663)
- Modify: `docs/security/threat-model.md` (new R-9)
- Modify: `CHANGELOG.md`

README.md and the diagram are Task 10.

- [ ] **Step 1: Canonical spec §16**

Append a new section to `docs/canonical-enforcement-spec.md`, continuing its heading numbering:

````markdown
## 16. Tool rules

`objectRules.toolRules` gates which MCP tools an identity may call.

```json
"toolRules": { "allowedTools": ["query_patients"], "hiddenTools": ["export_segment_csv"] }
```

**The policy alone decides.** Every MCP wrapper that knows the tool name evaluates `toolRules`
whenever the policy carries it; there is no constructor option. A policy without `toolRules`
is decided exactly as before, so tool gating stays with the MCP host or gateway until a policy
author adds it. It is an additional layer on top of that control and only narrows.

| Field | Absent | `[]` | Match |
|---|---|---|---|
| `allowedTools` | unrestricted | deny every tool | exact, case-sensitive |
| `hiddenTools` | nothing hidden | nothing hidden (retained by merge) | case-insensitive |

**Tool-name grammar:** when a policy carries `toolRules`, the tool name must match
`^[A-Za-z0-9_.-]{1,128}$` (end of string, no trailing newline), or the call is denied with
`invalid tool name`. A policy without `toolRules` applies no grammar. With the name restricted
to ASCII, the `hiddenTools` fold is ASCII-only and identical in every SDK. A Unicode fold is
not: U+212A KELVIN SIGN folds to `k` in Python and JavaScript but not under .NET
`OrdinalIgnoreCase`. Without the grammar, whitespace would also slip past a hide.

Hidden is checked before allowed. Reasons: `invalid tool name`, `tool is hidden`,
`tool not in allowed set`. The TypeScript SDK, which has no deserializer, also denies
structurally malformed `toolRules` with `invalid tool rules`. Python and .NET reject them when
deserializing. No reason echoes the name.

**Order in the signed-context wrapper:**

1. context validation
2. static `allowed_tools` (`tool not in allowed list`)
3. tool-name grammar (only when `toolRules` is present)
4. `hiddenTools`
5. `allowedTools`
6. `canQuery`
7. purpose action (§15.2)
8. object, fields, endpoint
9. judge (never reached after a tool denial; the denied call is still recorded in the tool-call history)

The store-resolving wrappers check tool rules first among the policy checks. In .NET the denial
goes through `HandleDenial`, so `Permissive` mode applies.

**Merge:** `allowedTools` intersects and `hiddenTools` unions (§3). Disjoint allow-lists give
`[]`.

**The static list:** the wrapper's static `allowed_tools` predates §3. There, empty means
*unrestricted*. The policy field follows §3, where empty means *deny every tool*. Both apply,
and the effective set is their intersection.

**Listing:** `filter_tools` / `filterTools` / `FilterTools` returns the names a
`tools/list` handler should expose, in input order. It applies:

- the static list
- tool rules
- the purpose action check

It does not apply `canQuery` or object, field or endpoint rules. An invalid context lists
nothing. Listing is not permission to call.

**Version skew:** SDKs older than this change drop `toolRules` on deserialization and do not
enforce it. Upgrade the wrappers before authoring `toolRules` (threat model R-9).

Pinned by:

- `fixtures/enforcement/validate-tool-access.json`
- `fixtures/enforcement/tool-gate-wrapper.json`
- `fixtures/merge-scenarios/tool-rules-intersect-and-union.json`
````

In §3 (≈203–205), add `toolRules.hiddenTools` to the list of deny-lists that union and retain `[]`, and `toolRules.allowedTools` to the allow-lists that intersect.

- [ ] **Step 2: Connector spec**

In the `docs/connector-spec.md` capability matrix, add a row `toolRules` with:

- ⚠️ for db, kb and storage, with a footnote: "enforced by the MCP wrappers, not the connector; see canonical spec §16"
- ➖ for api (the HTTP wrapper has no tool name)

In §3.3 (≈181–208), add `invalid tool name`, `tool is hidden`, `tool not in allowed set` and (TypeScript only) `invalid tool rules` to the reason table. Update the precedence list so tool rules, grammar first, sit after the static list and before `canQuery`.

- [ ] **Step 3: Implementation guides**

In each of the three guides, next to where `allowed_tools` / `allowedTools` / `AllowedTools` is documented, add a short "Tool rules" subsection with:

- one sentence: no code change is needed to enforce `toolRules` — the wrapper you already construct enforces them whenever the policy carries them;
- a `tools/list` example calling `filter_tools`;
- the empty-means-opposite contrast in one sentence;
- the upgrade-before-authoring note (R-9).

Python example:

```python
# No new option: the wrapper enforces the caller's toolRules on every call.
wrapper = SecureMcpToolWrapper(SecureMcpServerOptions(signing_key=key))

@server.list_tools()
async def list_tools(ctx):
    names = [t.name for t in ALL_TOOLS]
    visible = set(wrapper.filter_tools(ctx.security_context, names))
    return [t for t in ALL_TOOLS if t.name in visible]
```

Write the TS and .NET equivalents with `filterTools` and `FilterTools`, in each guide's existing example style (its server framework, its context-retrieval idiom).

- [ ] **Step 4: Policy-server doc, threat model, CHANGELOG**

- **docs/policy-server.md** (≈578–663): add `toolRules` to the `objectRules` field reference, in the same format as `endpointRules`, with the note "enforced by every MCP wrapper whenever present (canonical spec §16)".
- **docs/security/threat-model.md:** add R-9, following R-6's format:
  - **Risk:** a policy author writes `toolRules`, but some wrappers run an SDK older than this change. Those wrappers drop the field on deserialization, so the rules are silently not enforced there.
  - **Mitigation:** an older policy server rejects `toolRules` at write time (`additionalProperties: false`), and the docs state the minimum SDK version that enforces it.
  - **Residual:** a new policy server in front of an older wrapper fleet. That is a deployment-ordering problem: upgrade the wrappers before authoring `toolRules`.
  - **Tests:** the `no-tool-rules-unchanged` row of `tool-gate-wrapper.json` pins the other direction (no rules → unchanged decisions); skew itself is operational and has no test.
- **CHANGELOG.md:** under a new `## [Unreleased]` section above 1.1.0, following Keep a Changelog:

```markdown
### Added
- `objectRules.toolRules` (`allowedTools`, `hiddenTools`): per-identity MCP tool gating,
  enforced by every MCP wrapper whenever a policy carries it. No code change is needed to
  adopt it; a policy without `toolRules` is decided exactly as before. Merged like
  `endpointRules` and covered by the context signature. Upgrade wrappers before authoring
  `toolRules`: older SDKs ignore the field.
- `filter_tools` / `filterTools` / `FilterTools` on the signed-context MCP wrappers, for
  `tools/list` handlers.
- Console editor for tool rules.
```

- [ ] **Step 5: Verify the docs**

Run: `grep -rn "whitelist\|blacklist" docs CHANGELOG.md` and expect no new hits. Run `grep -rn "enforce_tool_rules\|enforceToolRules\|EnforceToolRules" docs CHANGELOG.md sdk` and expect **no** hits. If the repo has a docs link checker (for example in `package.json` scripts or CI), run it.

- [ ] **Step 6: Commit**

```bash
git add docs CHANGELOG.md
git commit -m "docs: tool rules (canonical spec section 16), threat model R-9, guides and changelog"
```

---

### Task 10: README and the tool-access diagram

**Files:**
- Modify: `README.md`: line ≈96 (the IAM/OAuth sentence), "What it comes down to" (≈104–116), a new "Tool Access" section before "Purpose Binding" (≈117), the merge table (≈601–617), and the "not an MCP server" paragraph (≈721–725)
- Add: `assets/diagrams/tool-access-light.svg`, `assets/diagrams/tool-access-dark.svg` (already drafted in the working tree; commit them here, unchanged unless the review below finds a defect)

**Interfaces:**
- Consumes: the behaviour shipped in Tasks 1–9. Every README claim must be true of the code on this branch.
- Produces: nothing code depends on.

- [ ] **Step 1: Check the diagrams**

Open both SVGs in a browser (or render with `rsvg-convert -w 1440 X.svg -o /tmp/X.png` if installed) and confirm:
- the text matches the shipped behaviour: layer 1 labelled "when the policy sets it", reasons "tool is hidden / not allowed", three combination cards (Data only, Tools + data, Tools only), and the caption "One policy, any combination — no code change to switch";
- the dark variant has no light-on-light or dark-on-dark text;
- no toggle or constructor wording appears: `grep -i "toggle\|constructor\|enforce_tool" assets/diagrams/tool-access-*.svg` returns nothing.

- [ ] **Step 2: Reword the IAM/OAuth sentence (≈96)**

Replace:

```markdown
Notice what both paths have in common: the IAM/OAuth check passes either way. It's answering a
different question, namely *may this agent call this tool at all?* Neither RBAC at the identity
```

with:

```markdown
Notice what both paths have in common: the IAM/OAuth check passes either way. It's answering a
different question, namely *may this agent call this tool at all?*, and it gives the same answer
for every user behind the agent. (TOLAP can narrow that per identity too; see
[Tool Access](#tool-access).) Neither RBAC at the identity
```

Keep the rest of the paragraph as it is.

- [ ] **Step 3: "What it comes down to"**

After the "Work at the object level." paragraph, add:

```markdown
**Gate the tool, too, if you want.** The same signed policy can say which tools this identity may
call at all. Leave it out and tool gating stays with your MCP host or gateway, exactly as before.
```

- [ ] **Step 4: New "Tool Access" section**

Insert immediately before `## Purpose Binding`:

````markdown
## Tool Access

Your MCP host or gateway already decides whether an agent may reach a server. It decides once, for
everyone behind that agent. A policy can add a second answer, per identity:

```json
"objectRules": {
  "toolRules": {
    "allowedTools": ["query_patients", "count_patients"],
    "hiddenTools": ["export_segment_csv"]
  }
}
```

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/tool-access-dark.svg">
  <img src="assets/diagrams/tool-access-light.svg" alt="Tool access and data access. Every call first clears the host or gateway check, which gives the same answer for every user. Inside the TOLAP wrapper, layer 1, tool access, applies when the signed policy carries objectRules.toolRules and decides whether this identity may call this tool at all. Layer 2, data access, decides what the call may return. The policy alone picks the combination, with no code change: data only, tools and data, or tools only." width="760">
</picture>

</div>

There's no switch in your code. Every MCP wrapper enforces `toolRules` whenever the policy
carries them, so the policy alone picks the combination:

| Policy carries | You get |
|---|---|
| no `toolRules` | Data access only. Tool gating stays with the host, exactly as today. |
| `toolRules` and data rules | Both layers narrow. |
| `toolRules`, no data rules | Tool access only. |

A few rules worth knowing:

- `allowedTools` absent means unrestricted; `allowedTools: []` denies every tool. That's the
  opposite of the wrapper's static `allowed_tools` option, where empty means unrestricted. When
  both are set, a tool must pass both.
- `allowedTools` matches exactly. `hiddenTools` matches case-insensitively, so a mis-cased name
  can't slip past a hide.
- Once a policy has `toolRules`, tool names must be plain ASCII (`A–Z a–z 0–9 _ . -`, at most 128
  characters). Anything else is refused as `invalid tool name`, so look-alike Unicode or stray
  whitespace can't dodge a hide.
- Tool rules run before `canQuery` and every data check, so a denied tool is refused before any
  query is built.
- For your `tools/list` handler, `filter_tools` / `filterTools` / `FilterTools` returns the tools
  this identity may see. Listing isn't permission: every call is re-checked.
- Upgrade your wrappers before you write `toolRules`. SDKs older than this release ignore the
  field.

The full rules are in [§16 of the canonical spec](docs/canonical-enforcement-spec.md#16-tool-rules).
````

Check the anchor: GitHub slugs `## 16. Tool rules` to `#16-tool-rules`. Confirm against the heading Task 9 wrote.

- [ ] **Step 5: Merge table**

After the `purposeProfile.prohibitedActions` row (≈613), add:

```markdown
| `toolRules.allowedTools` | Intersection | Disjoint lists yield `[]`, which denies every tool |
| `toolRules.hiddenTools` | Union | Any policy can hide a tool |
```

- [ ] **Step 6: The "not an MCP server" paragraph (≈721)**

After the sentence ending "and not one package declares an MCP dependency.", add:

```markdown
(`filter_tools` is a plain function you call from your own `tools/list` handler; it takes names
and returns names.)
```

- [ ] **Step 7: Verify**

- `grep -n "tool-access" README.md` shows both SVG paths, and `ls assets/diagrams/tool-access-*.svg` lists both files.
- `grep -in "toggle\|enforce_tool_rules\|enforceToolRules\|EnforceToolRules" README.md` returns nothing.
- `grep -n "whitelist\|blacklist" README.md` returns nothing new.
- Preview the README (e.g. `gh markdown-preview` if installed, or push the branch and view it on GitHub) in light and dark mode; the diagram should switch with the theme.

- [ ] **Step 8: Full verification across the repo**

Run each command and expect all to PASS:

- `cd sdk/python && python -m pytest tests -q`
- `cd sdk/typescript/packages/core && npx vitest run && npx tsc --noEmit`
- `cd sdk/typescript/packages/mcp && npx vitest run && npx tsc --noEmit`
- `dotnet build sdk/dotnet/Tolap.sln -warnaserror && dotnet test sdk/dotnet/Tolap.sln`
- `cd server && npx vitest run`
- `cd console && npx tsc --noEmit && npx vitest run`

- [ ] **Step 9: Commit**

```bash
git add README.md assets/diagrams/tool-access-light.svg assets/diagrams/tool-access-dark.svg
git commit -m "docs(readme): tool access section and diagram; per-identity tool gating via toolRules"
```

---

### Task 11: Prove the tests bite (mutation and branch coverage)

**Files:** none committed except, optionally, `docs/superpowers/plans/2026-09-28-tool-rules-mutation-log.md`. Every mutation is reverted.

**Interfaces:**
- Consumes: everything from Tasks 1–10.
- Produces: a mutation log showing, for each mutation and SDK, the first failing test.

- [ ] **Step 1: Run the mutations**

Apply each mutation from matrix section H, one at a time, in each SDK: Python (`enforcement.py` and `wrapper.py`), TS (`core/src/enforcement.ts`, and the `mcp` package's context and store wrappers), and .NET (`EnforcementEngine.cs`, and both wrappers).

| Mutation | Concrete edit |
|---|---|
| H1 remove gate | Delete the `validate_tool_access` / `validateToolAccess` / `ValidateToolAccess` call from the wrapper. In TS and .NET, do this in the context wrapper and the store wrapper separately. |
| H2 swap order | Move the `allowedTools` check above the `hiddenTools` check. |
| H3 Unicode fold | Python: `.lower()`. TS: `.toLowerCase()`. .NET: remove the grammar and keep `OrdinalIgnoreCase`. |
| H4 drop grammar | Delete the grammar `if`. |
| H5 after canQuery | Move the gate call below the `canQuery` check. |
| H6 filter skips rules | Remove the tool-rules call from `filter_tools`. |
| H7 filter applies canQuery | Add `if not can_query: drop` to `filter_tools`. |
| H8 merged `[]` → absent | In `_merge_tool_rules` / the TS and .NET equivalents, return `None`/`undefined`/`null` when the intersection is empty. |
| H9 emit when absent | Make `ObjectRules` serialization always emit `toolRules: {}`. |

For each mutation:
1. Apply it.
2. Run that SDK's full test command from Task 10 Step 8.
3. Record the first failing test name.
4. Revert with `git checkout -- <file>`.

A mutation that leaves every suite green is a **test gap**. Add the missing test in the task file it belongs to, commit it as `test: close mutation gap <H#> in <sdk>`, and re-run the mutation.

- [ ] **Step 2: Branch coverage**

- Python: `cd sdk/python && python -m pytest tests -q --cov=tolap_core --cov=tolap_mcp --cov-branch --cov-report=term-missing`. `validate_tool_access`, `_deser_tool_rules`, `_deser_tool_name_list`, `_merge_tool_rules`, `_has_tool_rules` and `filter_tools` must show no missing lines or partial branches.
- TS: `npx vitest run --coverage` in `core` and in `mcp`. `validateToolAccess`, `isToolRulesShape`, the toolRules merge and `filterTools` must have 100% branch coverage.
- .NET: `dotnet test sdk/dotnet/Tolap.sln --collect:"XPlat Code Coverage"`, then read the Cobertura XML for `ValidateToolAccess`, `FilterTools` and the merge helper. The branch rate must be 1.0. If the collector isn't installed, report that; don't skip silently.

Any uncovered branch is either a missing matrix row (add it) or dead code (delete it).

- [ ] **Step 3: Verify the tree is clean and green**

- `git status` shows no leftover mutations.
- Re-run Task 10 Step 8. Expected: all PASS.

- [ ] **Step 4: Commit (only if gap-closing tests were added)**

```bash
git add -A sdk server console fixtures
git commit -m "test: close tool-rules mutation gaps"
```
