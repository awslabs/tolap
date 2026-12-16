using Tolap.Core;

namespace Tolap.Mcp;

/// <summary>
/// The outcome of preparing a SQL query for execution under a policy.
/// </summary>
/// <param name="Allowed">
/// Whether the query may be executed at all. When false, <see cref="Query"/> is the caller's
/// original text and must not be executed.
/// </param>
/// <param name="DenialReason">Why the query was refused, or null when it was allowed.</param>
/// <param name="Query">
/// The query to execute: rewritten to carry the policy's field restrictions, row filters, and
/// result limit. Identical to the caller's query when nothing could be pushed down.
/// </param>
/// <param name="Rewritten">Whether <see cref="Query"/> differs from the caller's original.</param>
/// <param name="UnpushableFilters">
/// Row filters that could not be expressed in portable SQL and are therefore enforced only by
/// the post-execution pipeline. Non-empty means the database will return rows that
/// <see cref="EnforcementEngine.ApplyRecordPipeline"/> still has to discard.
/// </param>
public sealed record SqlQueryPreparation(
    bool Allowed,
    string? DenialReason,
    string Query,
    bool Rewritten,
    IReadOnlyList<RowFilter> UnpushableFilters)
{
    /// <summary>
    /// Whether every row filter in the policy reached the database.
    /// </summary>
    /// <remarks>
    /// Useful as an assertion for an integrator whose result sets are large enough that
    /// post-fetch filtering is not an acceptable fallback.
    /// </remarks>
    public bool FullyPushedDown => UnpushableFilters.Count == 0;

    /// <summary>
    /// Whether every table the query reads was replaced by a shielding subquery (see
    /// <see cref="SqlQueryShield"/>). True only when a table-to-columns map was supplied.
    /// </summary>
    public bool Shielded { get; init; }

    /// <summary>
    /// The masked columns (<c>table.column</c>) a shielding subquery passes through unmasked,
    /// left to the pre-execution check and the post-execution pipeline: a <c>hash</c> mask, a
    /// mask on a dialect other than PostgreSQL and MySQL, a mask whose parameters have no safe
    /// SQL form, and a mask on a column a row filter compares. Empty when not shielded.
    /// </summary>
    public IReadOnlyList<string> PostMaskedColumns { get; init; } = [];

    // Validates the map and the mode together, before any check runs: a malformed map, or a
    // map with PostOnly (which promises the caller's query byte for byte), is a configuration
    // error rather than a query to refuse.
    internal static IReadOnlyDictionary<string, IReadOnlyList<string>>? ResolveTableColumns(
        IReadOnlyDictionary<string, IReadOnlyList<string>>? tableColumns,
        SqlEnforcementMode mode,
        bool allowUnshielded)
    {
        var postOnly = mode == SqlEnforcementMode.PostOnly;
        if (tableColumns is not null && allowUnshielded)
        {
            throw new ArgumentException(
                "tableColumns shields the query and allowUnshielded accepts an unshielded one;"
                + " pass one or the other",
                nameof(tableColumns));
        }
        if (tableColumns is not null)
        {
            if (postOnly)
            {
                throw new ArgumentException(
                    "tableColumns shields the query by rewriting it, and PostOnly promises the"
                    + " query untouched; use RewriteAndPost",
                    nameof(tableColumns));
            }
            return SqlQueryShield.NormalizeTableColumns(tableColumns);
        }
        if (!allowUnshielded)
        {
            throw new ArgumentException(
                postOnly
                    ? "PostOnly runs your query untouched, so no table can be shielded; set"
                      + " allowUnshielded: true to accept the pre-execution check alone"
                    : "tableColumns is required so every table the query reads can be shielded;"
                      + " pass the column map, or set allowUnshielded: true to accept the"
                      + " pre-execution check alone",
                nameof(tableColumns));
        }
        return null;
    }

    // The shielded query, or a refusal. A custom rewriter rewrites only the unshielded path:
    // the shield is enforcement, so it always runs the SDK's own implementation.
    internal static SqlQueryPreparation Shield(
        string sql,
        EffectivePolicy policy,
        IReadOnlyDictionary<string, IReadOnlyList<string>> tableColumns,
        ISqlQueryRewriter rewriter,
        SqlDialect? dialect)
    {
        var shielder = rewriter as SqlQueryRewriter ?? new SqlQueryRewriter();
        var result = shielder.ShieldQuery(sql, policy, tableColumns, dialect);
        if (result.Query is null)
        {
            return Denied(result.DenialReason ?? "access denied", sql);
        }
        return new SqlQueryPreparation(true, null, result.Query, Rewritten: true, result.UnpushableFilters)
        {
            Shielded = true,
            PostMaskedColumns = result.PostMaskedColumns,
        };
    }

    internal static SqlQueryPreparation Denied(string reason, string query)
        => new(false, reason, query, Rewritten: false, Array.Empty<RowFilter>());
}
