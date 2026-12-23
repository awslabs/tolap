/**
 * Context-driven secure tool wrapper.
 *
 * Direct counterpart to Python's SecureMcpToolWrapper.execute_with_enforcement.
 * The MCP-flavored SecureMcpToolWrapper in wrapper.ts handles tool discovery
 * and identity extraction; this class is for callers who already hold a signed
 * SecurityContext and want pre/post enforcement around an arbitrary tool function.
 *
 * Used by the cross-SDK integration tests so all three SDKs share the same
 * surface area: pre-execute checks, run, post-execute filter+mask+limit.
 */

import {
  EnforcedResult,
  applyIdempotentResultSteps,
  applyResultPipeline,
  classifyResultShape,
  containsEnforcedResult,
  isBoundTo,
  isExactEnforcedResult,
  unwrapEnforcedResults,
  describeResultShape,
  validateAccess,
  validateDelegationChain,
  evaluateJudge,
  JudgeDisposition,
  type Judge,
  type JudgeOutcome,
  type ToolCallHistory,
  validateContext,
  validateEndpoint,
  validateExpiry,
  validateFieldAccess,
  validateToolAccess,
  validateToolAction,
  validateWrite,
  validateQueryReferences,
  qualifiedNamesUnverifiable,
  SqlQueryRewriter,
  resolveTableColumns,
  type TableColumns,
  SqlDialect,
  type AccessResult,
  type ActionCategoryMap,
  type RowFilter,
  type SecurityContext,
  type ValidateWriteOptions,
  type WriteOperation,
} from "@aws/tolap-core";
import { renderToolCall } from "./tool-call.js";

export interface SecureContextWrapperOptions {
  signingKey: string;
  enforceSignatures?: boolean;
  enforceExpiry?: boolean;
  /**
   * Static tool allowlist for this wrapper instance. Empty or absent means unrestricted —
   * the opposite of a policy's `toolRules.allowedTools: []`, which denies every tool. Both
   * apply; the effective set is their intersection.
   */
  allowedTools?: string[];
  /**
   * Pass through tool results the policy cannot be applied to.
   *
   * Off by default: a scalar, null, or an arbitrary object is denied rather than
   * returned unfiltered (canonical spec §5). Integrators mid-migration may opt
   * in per wrapper, which is logged every time it lets a result through.
   */
  /**
   * Secret salt for `hash` masking, turning the digest into a keyed HMAC.
   *
   * Unset by default, which preserves the plain-digest pseudonym (and so existing
   * join keys). Set it and `hash` becomes a confidentiality control: an unsalted
   * digest of a low-entropy value — an SSN, a date of birth, a small enumeration —
   * is recoverable by brute force or a rainbow table, because the input space is
   * small enough to enumerate.
   *
   * Treat it as a secret on a par with `signingKey`: store it in a secrets manager
   * or KMS, never in the policy JSON (policies are visible to every admin and
   * auditor who can read them). The same salt must be configured everywhere the
   * pseudonym is joined, since changing it changes every masked value.
   */
  hashSalt?: string | Buffer;
  allowUnenforceableShapes?: boolean;
  /**
   * Tool name to semantic action category, for purpose-bound action validation
   * (canonical spec §15.2).
   *
   * Set this alongside {@link allowedTools} whenever any policy the wrapper may
   * resolve carries a `purposeProfile` that constrains actions.
   *
   * Configuration rather than a caller argument, deliberately: an agent that can name
   * its own action category can name a permitted one, which reduces the check to a
   * formality. Unset, a purpose-agnostic policy behaves exactly as before — and a
   * purpose-bound one that constrains actions denies every call, because a tool the
   * map does not classify cannot be shown to serve the purpose.
   */
  toolActionCategories?: ActionCategoryMap;
  /**
   * The semantic judge, enabling {@link SecureContextToolWrapper.preExecuteAsync} to apply a
   * policy's `purposeProfile.judge` block (§15.4).
   *
   * Unset, `preExecuteAsync` behaves exactly as `preExecute` — a policy that asks for a judge
   * with none configured is **not** an error, because the deterministic checks have already
   * run and the judge can only subtract. Set it and the policy's `model`, `historyWindow`,
   * thresholds and `maxLatencyMs` take effect without any glue of yours; a mismatch between the
   * policy's model and {@link Judge.modelId} escalates before the call is issued.
   */
  judge?: Judge;
  /**
   * The trajectory the judge reasons over.
   *
   * **You** own the instance, and therefore its retention: tool calls can carry the arguments a
   * caller passed, so how long they live and where they are stored is a decision the wrapper
   * must not make for you. Trimmed to the policy's `historyWindow` on each call regardless of
   * how large it grows.
   *
   * Unset, the judge sees only the current call — enough for an obviously off-purpose request,
   * and not enough for drift, where each step is individually defensible and the sequence is
   * not.
   */
  toolCallHistory?: ToolCallHistory;
  /**
   * Where an ambiguous verdict goes for review. Returns whether the call may proceed.
   *
   * Unset, `escalate` is a **denial**. That is the point of the disposition: if escalation
   * defaulted to permitting, "escalate to human review" would silently mean "allow" in every
   * deployment that never built a review path — a fail-open on exactly the cases the judge
   * exists to surface.
   */
  escalationHandler?: (outcome: JudgeOutcome) => boolean | Promise<boolean>;
}

export interface PreExecuteArgs {
  toolName: string;
  objectName?: string;
  fields?: string[];
  endpointPath?: string;
  endpointMethod?: string;
}

/**
 * Optional arguments to {@link SecureContextToolWrapper.preWrite} and
 * {@link SecureContextToolWrapper.executeWriteWithEnforcement}: the write options, plus the
 * MCP tool the write is made for.
 */
export interface PreWriteOptions extends ValidateWriteOptions {
  /**
   * The MCP tool the write is made for. When given, the tool gate `preExecute` uses runs
   * first, after the context check and before any write check: the static `allowedTools`
   * list, then the policy's `toolRules` (§16), with the same denial reasons. It does not
   * require `canQuery`, so it works under a write-only policy. When omitted, no tool-name
   * check runs and the behaviour is unchanged — which also means a `hiddenTools` entry is
   * not enforced on that call, so pass it for every write tool.
   */
  toolName?: string;
}

/**
 * The outcome of preparing a SQL query for execution under a policy.
 *
 * Mirrors .NET's `SqlQueryPreparation` so an integrator reads the same fields in
 * either SDK.
 */
export interface SqlQueryPreparation {
  /**
   * Whether the query may be executed at all. When false, {@link query} is the
   * caller's original text and MUST NOT be executed.
   */
  allowed: boolean;
  /** Why the query was refused, or undefined when it was allowed. */
  denialReason?: string;
  /**
   * The query to execute: rewritten to carry the policy's field restrictions, row
   * filters, and result limit. Identical to the caller's query when nothing could be
   * pushed down.
   */
  query: string;
  /** Whether {@link query} differs from the caller's original. */
  rewritten: boolean;
  /**
   * Row filters that could not be expressed in portable SQL and are therefore
   * enforced only by the post-execution pipeline. Non-empty means the database will
   * return rows that {@link SecureContextToolWrapper.postExecute} still has to
   * discard.
   */
  unpushableFilters: RowFilter[];
  /**
   * Whether every row filter in the policy reached the database.
   *
   * Useful as an assertion for an integrator whose result sets are large enough that
   * post-fetch filtering is not an acceptable fallback.
   */
  fullyPushedDown: boolean;
  /**
   * Whether every table the query reads was replaced by a shielding subquery. True only
   * when `tableColumns` was supplied.
   */
  shielded: boolean;
  /**
   * The masked columns (`table.column`) a shielding subquery passes through unmasked,
   * left to the pre-execution check and the post-execution pipeline.
   */
  postMaskedColumns: string[];
}

export class SecureContextToolWrapper {
  private options: Required<
    Pick<
      SecureContextWrapperOptions,
      "enforceSignatures" | "enforceExpiry" | "allowUnenforceableShapes"
    >
  > &
    SecureContextWrapperOptions;

  constructor(options: SecureContextWrapperOptions) {
    this.options = {
      enforceSignatures: true,
      enforceExpiry: true,
      allowUnenforceableShapes: false,
      ...options,
    };
  }

  /**
   * Validate signature then expiry.
   *
   * Signature first: a tampered context must report a signature failure rather
   * than reveal whether a valid context had merely expired. A missing or
   * unparseable expiry is a denial, never a skipped check.
   */
  validateSecurityContext(context: SecurityContext): AccessResult {
    if (this.options.enforceSignatures) {
      if (!validateContext(context, this.options.signingKey)) {
        return { allowed: false, reason: "invalid signature" };
      }
    }
    if (this.options.enforceExpiry) {
      const expiryReason = validateExpiry(context);
      if (expiryReason !== undefined) {
        return { allowed: false, reason: expiryReason };
      }
    }
        // The delegation chain, if the context carries one (§15.3).
    //
    // Validated here rather than in `buildSecurityContext`: a builder that validated would
    // have to either throw — making issuing brittle — or drop the chain, which emits a
    // context that looks delegated and is not. And the check is only meaningful *after* the
    // signature, since the signature proves the chain was not modified in transit rather than
    // that it is valid, and an unsigned chain can be rewritten by the principal it
    // constrains.
    //
    // Backward compatible: an absent chain, or a single hop, is allowed.
    const chainResult = validateDelegationChain(context.delegationChain);
    if (!chainResult.allowed) return chainResult;

    return { allowed: true };
  }

  preExecute(context: SecurityContext, args: PreExecuteArgs): AccessResult {
    const ctxResult = this.validateSecurityContext(context);
    if (!ctxResult.allowed) return ctxResult;

    const policy = context.effectivePolicy;
    // The static list, then per-identity tool gating (§16). Before canQuery: the more
    // specific answer when both would deny, and reachable under a write-only policy.
    const toolResult = this.toolGate(policy, args.toolName);
    if (!toolResult.allowed) return toolResult;
    if (!policy.permissions.canQuery) {
      return { allowed: false, reason: "query not permitted" };
    }

    // Purpose-bound action validation, after the read gate and before the object
    // rules. The ordering matters in both directions: after `canQuery`, because a
    // policy that grants no reads should say so rather than complain about a category;
    // before the object rules, because "this action does not serve the declared
    // purpose" is the more specific answer when both would deny, and it is the one
    // that tells an operator what actually went wrong.
    const actionResult = validateToolAction(
      policy,
      args.toolName,
      this.options.toolActionCategories,
    );
    if (!actionResult.allowed) return actionResult;

    if (args.objectName) {
      const r = validateAccess(args.objectName, policy);
      if (!r.allowed) return r;
    }
    if (args.fields && args.fields.length > 0) {
      const r = validateFieldAccess(args.fields, policy, args.objectName);
      if (r.denied.length > 0) {
        return { allowed: false, reason: `denied fields: ${r.denied.join(", ")}` };
      }
    }
    if (args.endpointPath) {
      const method = args.endpointMethod ?? "GET";
      const r = validateEndpoint(args.endpointPath, method, policy);
      if (!r.allowed) return r;
    }
    return { allowed: true };
  }

  /**
   * The checks that depend on the tool name alone: the static list, then `toolRules`. Shared by
   * `preExecute` and `preWrite` so both give the same denial reasons. Consults no permission
   * flag — in particular not `canQuery`, so a write-only policy can pass it.
   */
  private toolGate(policy: SecurityContext["effectivePolicy"], toolName: string): AccessResult {
    const allowedTools = this.options.allowedTools;
    if (allowedTools && allowedTools.length > 0 && !allowedTools.includes(toolName)) {
      return { allowed: false, reason: "tool not in allowed list" };
    }
    return validateToolAccess(toolName, policy);
  }

  /**
   * The names from `toolNames`, in order, that `preExecute` would not refuse by name — for a
   * `tools/list` handler. Applies the static list, the policy's `toolRules` and the purpose
   * action check; not `canQuery`, object/field/endpoint rules, history or the judge. Listing
   * is not permission: `preExecute` re-checks every call. An invalid context lists nothing, and
   * so does a policy that grants none of `canQuery`, `canInsert`, `canUpdate` and `canDelete`.
   * Null and non-string entries are dropped. The input is not modified; the result is always a
   * new array.
   */
  filterTools(context: SecurityContext, toolNames: string[]): string[] {
    if (!this.validateSecurityContext(context).allowed) return [];
    const policy = context.effectivePolicy;
    // A policy that grants no operation makes every tool uncallable, so it lists nothing. Any
    // one grant is enough: canQuery is not required, so a write-only policy lists its tools.
    const p = policy.permissions;
    if (
      p?.canQuery !== true &&
      p?.canInsert !== true &&
      p?.canUpdate !== true &&
      p?.canDelete !== true
    ) {
      return [];
    }
    const allowedTools = this.options.allowedTools;
    return toolNames.filter((name) => {
      // Never a tool name, whether or not the policy carries toolRules.
      if (typeof name !== "string") return false;
      if (allowedTools && allowedTools.length > 0 && !allowedTools.includes(name)) return false;
      if (!validateToolAccess(name, policy).allowed) return false;
      return validateToolAction(policy, name, this.options.toolActionCategories).allowed;
    });
  }

  /**
   * The deterministic checks, then the semantic judge (§15.1–§15.4).
   *
   * Separate from {@link preExecute} rather than replacing it, because a judge makes a network
   * call and `preExecute` is synchronous. Both are supported: a deployment with no judge keeps
   * the synchronous path and pays nothing.
   *
   * Order is not negotiable. The deterministic checks run first and the judge is consulted only
   * if they *allowed* the call, so the judge can only ever withdraw an allowance — it is never
   * asked to permit something the rules refused. This is what makes prompt injection through
   * the tool call survivable rather than critical: the worst a manipulated verdict achieves is
   * an allow that was already granted.
   *
   * The call is recorded in {@link SecureContextWrapperOptions.toolCallHistory} whether or not
   * it is permitted. A refused call is part of the trajectory — an agent probing for what it can
   * reach is precisely the pattern the judge is meant to notice, and a history that kept only
   * successes would hide it.
   */
  async preExecuteAsync(
    context: SecurityContext,
    args: PreExecuteArgs,
    signal?: AbortSignal,
  ): Promise<AccessResult> {
    const deterministic = this.preExecute(context, args);

    const rendered = renderToolCall(args);
    this.options.toolCallHistory?.record(rendered);

    if (!deterministic.allowed) return deterministic;
    const judge = this.options.judge;
    if (judge === undefined) return deterministic;

    const outcome = await evaluateJudge(
      context.effectivePolicy,
      judge,
      rendered,
      this.options.toolCallHistory,
      signal,
    );

    if (outcome.disposition === JudgeDisposition.Allow) return { allowed: true };

    // A review path exists, so the ambiguous case is its decision rather than a flat denial.
    // Only `escalate` is routed there: sending a confident block to a review handler would let
    // a deployment approve away the judge's clearest refusals.
    if (
      outcome.disposition === JudgeDisposition.Escalate &&
      this.options.escalationHandler !== undefined
    ) {
      if (await this.options.escalationHandler(outcome)) return { allowed: true };
    }

    return { allowed: false, reason: outcome.reason };
  }

  /**
   * Validate a write before it is issued (connector spec §4).
   *
   * The write counterpart to {@link preExecute}. Validates the context, then runs
   * the four required pre-write checks: the operation's permission and the
   * `readOnly` ceiling, the target object, every field in the payload, and the
   * policy's row filters against `options.targetRow`.
   *
   * Fails closed on the whole write: one unwritable field denies the operation
   * rather than being stripped so the rest can proceed (§4.4).
   *
   * Omitting `options.targetRow` on an update or delete while the policy carries row
   * filters yields `write target unverifiable`, never an allow — read the row first
   * and pass it here, or push the filters into the statement's `WHERE`.
   *
   * A permitted write that returns data is a *read* of that data: pass the response
   * through {@link postExecute} (§4.5).
   *
   * `options.toolName`, when given, runs the tool gate {@link preExecute} uses first; see
   * {@link PreWriteOptions.toolName}.
   */
  preWrite(
    context: SecurityContext,
    operation: WriteOperation | string,
    objectName?: string,
    payload?: unknown,
    options: PreWriteOptions = {},
  ): AccessResult {
    const ctxResult = this.validateSecurityContext(context);
    if (!ctxResult.allowed) return ctxResult;

    const { toolName, ...writeOptions } = options;
    if (toolName !== undefined) {
      const toolResult = this.toolGate(context.effectivePolicy, toolName);
      if (!toolResult.allowed) return toolResult;
    }

    return validateWrite(
      operation,
      objectName,
      payload,
      context.effectivePolicy,
      writeOptions,
    );
  }

  /**
   * Validate a write, issue it, and enforce the policy on anything it returns.
   *
   * Throws before `writeFn` is called if the write is denied, so a refused write
   * never reaches the source.
   *
   * Whatever the write returns is treated as a read of that data and goes through
   * the full post-execution pipeline (§4.5) — a masked field comes back masked even
   * though the caller just wrote it, and a hidden field does not appear at all. A
   * write that returns nothing (`undefined` or `null`) is passed through as-is rather
   * than denied as an unenforceable shape: there is no data to enforce a policy over.
   */
  async executeWriteWithEnforcement(
    context: SecurityContext,
    operation: WriteOperation | string,
    writeFn: () => Promise<unknown> | unknown,
    objectName?: string,
    payload?: unknown,
    options: PreWriteOptions = {},
  ): Promise<unknown> {
    const pre = this.preWrite(context, operation, objectName, payload, options);
    if (!pre.allowed) {
      throw new Error(`Access denied: ${pre.reason}`);
    }

    const result = await writeFn();
    if (result === undefined || result === null) return result;
    return this.postExecute(context, result);
  }

  /**
   * Post-execution enforcement over a tool result.
   *
   * Applies the canonical pipeline in order (spec §4): row filters -> tag
   * filters -> hidden fields -> allowed fields -> masking -> result limit.
   *
   * Accepts a single record or an array of records; a single record runs the
   * identical pipeline. Any other shape is denied unless the wrapper was
   * configured with `allowUnenforceableShapes`.
   *
   * Never honours an {@link EnforcedResult}: a marker is unwrapped and its data
   * runs the full pipeline. Only {@link executeWithEnforcement} honours one, since
   * only there does the wrapper itself run the tool it came from. The SQL and write
   * paths come through here too.
   */
  postExecute(
    context: SecurityContext,
    results: Array<Record<string, unknown>>,
  ): Array<Record<string, unknown>>;
  postExecute(context: SecurityContext, results: unknown): unknown;
  postExecute(context: SecurityContext, results: unknown): unknown {
    return this.enforceResult(context, results, false);
  }

  /**
   * The result pipeline, honouring a top-level marker only when `honourMarker` is
   * set (by {@link executeWithEnforcement}) and the binding verifies (see
   * {@link honoursEnforcedResult}). An honoured marker's data gets the steps that
   * are no-ops over already-enforced output; see `applyIdempotentResultSteps`.
   */
  private enforceResult(
    context: SecurityContext,
    results: unknown,
    honourMarker: boolean,
  ): unknown {
    if (results instanceof EnforcedResult) {
      if (!honourMarker) {
        console.warn(
          "TOLAP: an EnforcedResult is honoured only by executeWithEnforcement; " +
            "applying the full result pipeline.",
        );
      } else if (this.honoursEnforcedResult(context, results)) {
        return this.postExecuteAlreadyEnforced(context, results.data);
      } else {
        // Never names the signatures: they are credentials.
        console.warn(
          "TOLAP: the tool returned an EnforcedResult that is not bound to this " +
            "call's verified context signature; applying the full result pipeline.",
        );
      }
    }
    results = unwrapEnforcedResults(results);

    if (
      classifyResultShape(results) === undefined &&
      this.options.allowUnenforceableShapes
    ) {
      console.warn(
        "TOLAP enforcement bypassed: allowUnenforceableShapes is enabled and " +
          `the tool returned ${describeResultShape(results)}, which is passed ` +
          "through unfiltered.",
      );
      return results;
    }
    return applyResultPipeline(
      results,
      context.effectivePolicy,
      this.options.hashSalt,
    );
  }

  /**
   * Whether `marker` may skip the non-idempotent pipeline steps.
   *
   * Every condition must hold; each failure falls back to the full pipeline, which
   * is always safe for data that is genuinely already enforced (at worst a hash is
   * hashed again), whereas honouring a bad marker would return data nothing
   * enforced.
   *
   * - exact class, constructed by this copy of the package (the private brand): a
   *   subclass could override `data` with a getter, and a Proxy or an
   *   `Object.create(prototype)` object never ran the constructor;
   * - signatures enforced, and the context signature verifies under the signing
   *   key. Without that the signature field is whatever the sender wrote. Checked
   *   again after the tool ran, since the tool could have changed the context;
   * - the marker names that exact signature, compared in constant time. The
   *   signature covers the whole envelope (policy, expiry, jti, purpose,
   *   delegation chain), so a marker bound to another context does not match. A
   *   marker bound to this context matches every call made with it until it
   *   expires: the binding is to the context, not to one call;
   * - no marker nested inside: an inner marker's binding is not what was checked.
   */
  private honoursEnforcedResult(
    context: SecurityContext,
    marker: EnforcedResult,
  ): boolean {
    if (!isExactEnforcedResult(marker)) return false;
    if (!this.options.enforceSignatures || !context.signature) return false;
    if (!validateContext(context, this.options.signingKey)) return false;
    if (!isBoundTo(marker, context)) return false;
    return !containsEnforcedResult(marker.data);
  }

  /**
   * The idempotent pipeline steps over data a verified marker carried.
   *
   * `null`/`undefined` is returned as `null`: it is what the pipeline itself
   * yields for a single record it dropped, and it carries no data to enforce.
   */
  private postExecuteAlreadyEnforced(context: SecurityContext, data: unknown): unknown {
    if (data === null || data === undefined) return null;
    if (
      classifyResultShape(data) === undefined &&
      this.options.allowUnenforceableShapes
    ) {
      console.warn(
        "TOLAP enforcement bypassed: allowUnenforceableShapes is enabled and " +
          `the tool returned ${describeResultShape(data)}, which is passed ` +
          "through unfiltered.",
      );
      return data;
    }
    return applyIdempotentResultSteps(data, context.effectivePolicy);
  }

  /**
   * Check a SQL query against the policy and push what can be pushed into it.
   *
   * ```ts
   * const prep = wrapper.prepareSqlQuery(
   *   ctx, { toolName: "pg-query" }, sql, undefined, SqlDialect.Postgres,
   * );
   * if (!prep.allowed) throw new Error(`Access denied: ${prep.denialReason}`);
   * const rows = await db.query(prep.query);
   * return wrapper.postExecute(ctx, rows);   // STILL REQUIRED
   * ```
   *
   * The rewrite is a resource optimization; {@link postExecute} remains the
   * enforcement boundary and is never optional (canonical spec §4). This method
   * deliberately does NOT execute or post-process, so the two halves stay visible at
   * the call site — see {@link executeSqlWithEnforcement} for the combined form.
   *
   * @param dialect
   * The engine `sql` will run against (connector spec §5.1) — yours to supply, since
   * only you know which connection this is for. Omitted selects the `rewriter`'s own
   * dialect, or `ansi` if it has none. An unrecognized value rewrites nothing and
   * reports every filter in {@link SqlQueryPreparation.unpushableFilters}; the
   * pre-execution checks below still run either way, so declining to rewrite never
   * relaxes a denial.
   *
   * @param shield
   * How the query is shielded. `tableColumns` maps each table the query may read to its
   * columns and turns the shield on: every table is replaced by a subquery holding only
   * the policy's visible columns, masked and row-filtered in SQL (see `prepareSqlQuery`
   * in `@aws/tolap-core`). A query naming an unlisted table is refused.
   *
   * **One of the two is required.** Omitting both throws rather than quietly preparing an
   * unshielded query, because the pre-execution check alone is a refusal list: it refuses
   * the constructs it models, and every bypass reported so far was one it did not. A
   * caller that cannot supply the map passes `allowUnshielded: true`, stating at the call
   * site that the pre-execution check and the post-execution pass are the only
   * protection. Passing both throws: they ask for opposite things.
   */
  prepareSqlQuery(
    context: SecurityContext,
    args: PreExecuteArgs,
    sql: string,
    rewriter: SqlQueryRewriter = new SqlQueryRewriter(),
    dialect?: SqlDialect | string,
    shield: { tableColumns?: TableColumns; allowUnshielded?: boolean } = {},
  ): SqlQueryPreparation {
    // Before any check: an unshielded query is a decision the caller states, never one
    // it reaches by leaving an option out.
    const columns = resolveTableColumns(shield.tableColumns, {
      postOnly: false,
      allowUnshielded: shield.allowUnshielded === true,
    });
    const denied = (reason: string): SqlQueryPreparation => ({
      allowed: false,
      denialReason: reason,
      query: sql,
      rewritten: false,
      unpushableFilters: [],
      fullyPushedDown: false,
      shielded: false,
      postMaskedColumns: [],
    });

    if (typeof sql !== "string" || sql.trim() === "") {
      return denied("query is empty");
    }

    // Resolve the object from the query itself when the caller did not name one: an
    // allowedObjects rule must apply to the table being READ, not to a declaration
    // the query is free to contradict.
    const effectiveArgs: PreExecuteArgs =
      args.objectName === undefined
        ? { ...args, objectName: rewriter.extractTableName(sql) }
        : args;

    const pre = this.preExecute(context, effectiveArgs);
    if (!pre.allowed) {
      /* c8 ignore next -- every denial preExecute returns carries a reason; the
         fallback exists so a future denial path that forgets one still produces an
         actionable message rather than "undefined". */
      return denied(pre.reason ?? "access denied");
    }

    const policy = context.effectivePolicy;

    // Every table the query reads, and every column through the table it belongs to.
    const references = validateQueryReferences(sql, policy, {
      objectName: args.objectName,
      tableColumns: columns,
      // This path always rewrites (no PostOnly), so the row filters reach the database.
      unfiltered: false,
      unverifiableQualified: qualifiedNamesUnverifiable(columns, policy, dialect),
    });
    if (!references.allowed) return denied(references.reason ?? "access denied");

    // Refuse rather than silently narrow: an agent that asked for a field it cannot
    // read should be told, not handed a result that quietly omits the column.
    if (!rewriter.validateQuery(sql, policy)) {
      return denied("query references fields you do not have permission to access");
    }

    if (columns !== undefined) {
      const shielded = rewriter.shieldQuery(sql, policy, columns, dialect);
      if (shielded.query === undefined) return denied(shielded.denialReason ?? "access denied");
      return {
        allowed: true,
        query: shielded.query,
        rewritten: true,
        unpushableFilters: shielded.unpushableFilters,
        fullyPushedDown: shielded.unpushableFilters.length === 0,
        shielded: true,
        postMaskedColumns: shielded.postMaskedColumns,
      };
    }

    const result = rewriter.rewriteQuery(sql, policy, dialect);

    return {
      allowed: true,
      query: result.query,
      rewritten: result.rewritten,
      unpushableFilters: result.unpushableFilters,
      fullyPushedDown: result.unpushableFilters.length === 0,
      shielded: false,
      postMaskedColumns: [],
    };
  }

  /**
   * Prepare a SQL query, execute it, and apply the post-execution pipeline.
   *
   * Both halves of enforcement in one call. The callback receives the REWRITTEN
   * query; the pipeline still runs over whatever it returns, so a filter that could
   * not be pushed down is still enforced.
   *
   * @throws when the query is refused. The callback is not invoked in that case.
   *
   * @param dialect
   * The engine the callback will run `sql` against (connector spec §5.1). Omitted
   * selects the `rewriter`'s dialect, or `ansi`.
   *
   * @param shield
   * How the query is shielded; see {@link prepareSqlQuery}. One of `tableColumns` or
   * `allowUnshielded` is required.
   */
  async executeSqlWithEnforcement(
    context: SecurityContext,
    args: PreExecuteArgs,
    sql: string,
    run: (
      query: string,
    ) => Promise<Array<Record<string, unknown>>> | Array<Record<string, unknown>>,
    rewriter?: SqlQueryRewriter,
    dialect?: SqlDialect | string,
    shield: { tableColumns?: TableColumns; allowUnshielded?: boolean } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const prep = this.prepareSqlQuery(context, args, sql, rewriter, dialect, shield);
    if (!prep.allowed) {
      throw new Error(`Access denied: ${prep.denialReason}`);
    }
    return this.postExecute(context, await run(prep.query));
  }

  /**
   * Pre-execute, run the tool, post-execute.
   *
   * A tool that enforces at its data layer returns
   * `EnforcedResult.forContext(data, context)`. This is the only path that honours
   * such a marker, and only when it is bound to this call's verified context. The
   * marker is the tool code's claim, not proof: an honoured marker skips masking,
   * so a tool that returns one without having run the pipeline returns masked
   * fields raw. Pre-execution checks run either way.
   */
  async executeWithEnforcement(
    context: SecurityContext,
    args: PreExecuteArgs,
    toolFn: () => Promise<Array<Record<string, unknown>>> | Array<Record<string, unknown>>,
  ): Promise<Array<Record<string, unknown>>>;
  async executeWithEnforcement(
    context: SecurityContext,
    args: PreExecuteArgs,
    toolFn: () => Promise<unknown> | unknown,
  ): Promise<unknown>;
  async executeWithEnforcement(
    context: SecurityContext,
    args: PreExecuteArgs,
    toolFn: () => Promise<unknown> | unknown,
  ): Promise<unknown> {
    const pre = this.preExecute(context, args);
    if (!pre.allowed) {
      /* c8 ignore next 3 -- the `?? "unknown reason"` fallback is unreachable:
         every denial preExecute can return carries a reason (either a literal here
         or one from validateContext/validateExpiry/validateAccess/
         validateFieldAccess/validateEndpoint). Retained so a future denial path
         that forgets a reason still produces an actionable message rather than
         "Access denied: undefined". */
      throw new Error(`Access denied: ${pre.reason ?? "unknown reason"}`);
    }
    const raw = await toolFn();
    return this.enforceResult(context, raw, true);
  }
}
