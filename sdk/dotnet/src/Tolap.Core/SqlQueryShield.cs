namespace Tolap.Core;

/// <summary>
/// The outcome of shielding a query.
/// </summary>
/// <param name="Query">The shielded text, or null when <paramref name="DenialReason"/> says why it was refused.</param>
/// <param name="DenialReason">Why the query was refused, or null when it was shielded.</param>
/// <param name="UnpushableFilters">Row filters not applied inside every subquery they concern.</param>
/// <param name="PostMaskedColumns">
/// Masked columns (<c>table.column</c>) the subqueries pass through unmasked, left to the
/// pre-execution check and the post-execution pipeline.
/// </param>
public sealed record SqlShieldResult(
    string? Query,
    string? DenialReason,
    IReadOnlyList<RowFilter> UnpushableFilters,
    IReadOnlyList<string> PostMaskedColumns);

/// <summary>
/// Wraps every table a query reads in a subquery that holds only what the policy allows.
/// </summary>
/// <remarks>
/// <para>
/// The counterpart to Python's <c>tolap_core.sql_shield</c> and TypeScript's
/// <c>sql-shield.ts</c>; the three emit the same text, pinned by
/// <c>fixtures/enforcement/sql-shield.json</c>.
/// </para>
/// <para>
/// The pre-execution check (<see cref="SqlQueryReferences"/>) refuses a query that could return
/// a hidden or masked column under a key the post-execution pipeline does not recognise. Every
/// bypass found so far was a construct that check did not yet model, and SQL has more such
/// constructs than any check can enumerate. The shield closes that class at the source: given
/// the columns each table has, every base table the query names is replaced by a derived table
/// that selects only the policy's visible columns, with masks applied in SQL and the row
/// filters applied to the table's own rows. A hidden column is then not in the subquery, so no
/// syntax in the outer query can reach it, and a masked column is masked before the outer query
/// sees it.
/// </para>
/// <para>
/// <b>The shield adds to the other checks; it replaces none of them.</b> The pre-execution
/// check still runs first, and the post-execution pipeline still must run on the results
/// (spec section 4). The table and function allow-lists remain what stop a query reading a
/// table outside the policy or calling <c>pg_read_file</c>.
/// </para>
/// <para>
/// What has no SQL form is left to those checks and reported in
/// <see cref="SqlShieldResult.PostMaskedColumns"/>: a <c>hash</c> mask (its salt must never be
/// written into a statement), a mask on a dialect other than PostgreSQL and MySQL, a mask whose
/// parameters have no safe literal form, and a mask on a column a row filter compares.
/// </para>
/// <para>
/// Fails closed: a table with no column list, a column that cannot be quoted, a query whose
/// tables cannot be located the same way under every engine's lexical rules, or a rewritten
/// query whose tables are not exactly the shielded ones is refused, never run unshielded.
/// </para>
/// </remarks>
public static class SqlQueryShield
{
    /// <summary>Prefix of the reason given when a query is refused because it cannot be shielded.</summary>
    public const string ShieldReasonPrefix = "query cannot be shielded: ";

    /// <summary>
    /// Validates a table-to-columns map, throwing on a malformed one.
    /// </summary>
    /// <remarks>
    /// A malformed map is the caller's configuration error, not a query to refuse, so it
    /// throws rather than failing every query with the same reason.
    /// </remarks>
    /// <exception cref="ArgumentException">The map is malformed.</exception>
    public static IReadOnlyDictionary<string, IReadOnlyList<string>> NormalizeTableColumns(
        IReadOnlyDictionary<string, IReadOnlyList<string>> tableColumns)
    {
        ArgumentNullException.ThrowIfNull(tableColumns);
        var normalized = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var (table, columns) in tableColumns)
        {
            if (string.IsNullOrWhiteSpace(table))
            {
                throw new ArgumentException("tableColumns has an empty table name", nameof(tableColumns));
            }
            if (columns is null)
            {
                throw new ArgumentException($"tableColumns['{table}'] must be a list of column names", nameof(tableColumns));
            }
            if (columns.Count == 0)
            {
                throw new ArgumentException($"tableColumns['{table}'] lists no columns", nameof(tableColumns));
            }
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var name in columns)
            {
                if (string.IsNullOrEmpty(name))
                {
                    throw new ArgumentException($"tableColumns['{table}'] has an empty column", nameof(tableColumns));
                }
                if (name.Any(ch => ch < ' ' || ch == '\u007f'))
                {
                    throw new ArgumentException($"tableColumns['{table}'] has a column with a control character", nameof(tableColumns));
                }
                if (!seen.Add(name))
                {
                    throw new ArgumentException($"tableColumns['{table}'] lists '{name}' twice", nameof(tableColumns));
                }
            }
            var key = table.Trim();
            if (normalized.Keys.Any(other => SameParts(other, key)))
            {
                throw new ArgumentException($"tableColumns names '{key}' twice", nameof(tableColumns));
            }
            normalized[key] = columns.ToArray();
        }
        return normalized;
    }

    private static string[] Parts(string name) =>
        name.Split('.').Select(p => p.ToLowerInvariant()).ToArray();

    private static bool SameParts(string a, string b) => Parts(a).SequenceEqual(Parts(b), StringComparer.Ordinal);

    // The column list for a table, by the most specific name that matches it; null when none
    // does or two equally specific names do.
    private static IReadOnlyList<string>? ColumnsFor(
        SqlQueryReferences.TableSpan span, IReadOnlyDictionary<string, IReadOnlyList<string>> tableColumns)
    {
        var matches = tableColumns.Keys.Where(key => SqlQueryReferences.SameObject(key, span.Path)).ToList();
        if (matches.Count == 0)
        {
            return null;
        }
        var longest = matches.Max(key => Parts(key).Length);
        var best = matches.Where(key => Parts(key).Length == longest).ToList();
        return best.Count == 1 ? tableColumns[best[0]] : null;
    }

    // The most restrictive mask matching the column, qualified or bare.
    private static MaskingRule? MaskRule(IReadOnlyList<MaskingRule> rules, string qualified, string column)
    {
        var matching = rules.Where(r => EnforcementEngine.FieldNameMatches(r.Field, qualified)).ToList();
        foreach (var r in rules)
        {
            if (!matching.Contains(r) && EnforcementEngine.FieldNameMatches(r.Field, column))
            {
                matching.Add(r);
            }
        }
        MaskingRule? best = null;
        foreach (var rule in matching)
        {
            if (best is null || rule.MaskType.Restrictiveness() > best.MaskType.Restrictiveness())
            {
                best = rule;
            }
        }
        return best;
    }

    /// <summary>
    /// The mask as a SQL expression over a quoted column, or null when it has no SQL form.
    /// </summary>
    /// <remarks>
    /// Each expression returns exactly what the post-execution mask returns for the column's
    /// text form, so the pipeline masking the result again changes nothing.
    /// </remarks>
    /// <param name="rule">The masking rule.</param>
    /// <param name="column">The column, already quoted for the dialect.</param>
    /// <param name="dialect">The engine the expression is for.</param>
    /// <param name="stringLiteral">Renders a string as a SQL literal, or null when it has no safe form.</param>
    public static string? MaskExpression(
        MaskingRule rule, string column, SqlDialect dialect, Func<string, string?> stringLiteral)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(stringLiteral);
        if (dialect is not (SqlDialect.Postgres or SqlDialect.MySql))
        {
            return null;
        }
        var textType = dialect == SqlDialect.Postgres ? "TEXT" : "CHAR";
        var text = $"CAST({column} AS {textType})";
        var length = $"CHAR_LENGTH({text})";
        var parameters = rule.Parameters;

        switch (rule.MaskType)
        {
            case MaskType.Full:
            case MaskType.Partial:
            {
                var maskChar = parameters?.MaskChar ?? '*';
                // A quote would be written doubled, which the pre-execution lexer refuses as a
                // triple-quoted literal when it reads the shielded query back.
                if (maskChar == '\'')
                {
                    return null;
                }
                var ch = stringLiteral(maskChar.ToString());
                if (ch is null)
                {
                    return null;
                }
                var full = $"REPEAT({ch}, {length})";
                if (rule.MaskType == MaskType.Full)
                {
                    return full;
                }
                var first = parameters?.ShowFirst ?? 0;
                var last = parameters?.ShowLast ?? 0;
                if (first < 0 || last < 0)
                {
                    return full;
                }
                var shown = first + last;
                return $"CASE WHEN {column} IS NULL THEN NULL"
                    + $" WHEN {length} <= {shown} THEN {full}"
                    + $" ELSE CONCAT(LEFT({text}, {first}), REPEAT({ch}, {length} - {shown}),"
                    + $" RIGHT({text}, {last})) END";
            }
            case MaskType.Redact:
                return $"CASE WHEN {column} IS NULL THEN NULL ELSE '[REDACTED]' END";
            case MaskType.Null:
                return $"CAST(NULL AS {textType})";
            default:
                // Hash: the salt is a deployment secret and must not be written into a statement.
                return null;
        }
    }

    // Whether a row filter concerns a table: unqualified, or qualified with its name.
    private static bool FilterApplies(RowFilter filter, SqlQueryReferences.TableSpan span)
    {
        var name = filter.Field.Trim();
        var dot = name.LastIndexOf('.');
        return dot < 0 || SqlQueryReferences.SameObject(name[..dot], span.Path);
    }

    // Lower-cases the ASCII letters only, leaving every other character alone.
    private static string AsciiLower(string value)
        => string.Create(value.Length, value, (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                var c = source[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
            }
        });

    // The table's column a filter compares, and whether the name was ambiguous. Matched
    // case-insensitively, folding ASCII only: the same rule, and for the same reason, as
    // EnforcementEngine's object qualifier -- a full Unicode fold maps 'I' with a dot above to
    // different strings in different runtimes, so the three SDKs would stop pushing the same
    // filters.
    //
    // Two columns differing only in case are a real possibility (the map is validated
    // case-sensitively), and then no single column is the one the filter means. The ambiguity
    // is reported rather than swallowed, so the caller is told the filter did not reach that
    // table.
    private static (string? Column, bool Ambiguous) FilterColumn(
        RowFilter filter, IReadOnlyList<string> columns)
    {
        var field = filter.Field.Trim();
        var leaf = AsciiLower(field[(field.LastIndexOf('.') + 1)..].Trim('"', '`', '[', ']', ' '));
        var found = columns.Where(c => string.Equals(AsciiLower(c), leaf, StringComparison.Ordinal)).ToList();
        return found.Count == 1 ? (found[0], false) : (null, found.Count > 1);
    }

    private static bool ComparedByFilter(IReadOnlyList<RowFilter> filters, string qualified) =>
        filters.Any(f => EnforcementEngine.FieldNameMatches(f.Field, qualified)
            && !EnforcementEngine.QualifiersConflict(f.Field, qualified));

    private sealed record Built(string Text, List<RowFilter> Unpushed, List<string> PostMasked);

    private static object ShieldTable(
        SqlQueryReferences.TableSpan span,
        string source,
        IReadOnlyList<string> columns,
        EffectivePolicy policy,
        IReadOnlyList<RowFilter> filters,
        DialectProfile profile,
        Func<RowFilter, string?> condition,
        Func<string, string?> stringLiteral)
    {
        var rules = policy.ObjectRules?.FieldRules;
        var hidden = rules?.HiddenFields ?? [];
        var allowed = rules?.AllowedFields;
        var masks = rules?.MaskedFields ?? [];
        var table = span.Path[^1];

        var select = new List<string>();
        var postMasked = new List<string>();
        foreach (var column in columns)
        {
            if (profile.QuoteChars.Any(column.Contains))
            {
                return $"column '{column}' of {table} contains this dialect's quote character";
            }
            var qualified = $"{table}.{column}";
            if (hidden.Any(h => EnforcementEngine.FieldNameMatches(h, qualified) || EnforcementEngine.FieldNameMatches(h, column)))
            {
                continue;
            }
            if (allowed is not null && !allowed.Any(a => EnforcementEngine.AllowedFieldMatches(a, qualified)))
            {
                continue;
            }
            var quoted = $"{profile.QuoteOpen}{column}{profile.QuoteClose}";
            var rule = MaskRule(masks, qualified, column);
            if (rule is null)
            {
                select.Add(quoted);
                continue;
            }
            var expression = ComparedByFilter(filters, qualified)
                ? null
                : MaskExpression(rule, quoted, profile.Dialect, stringLiteral);
            if (expression is null)
            {
                postMasked.Add(qualified);
                select.Add(quoted);
            }
            else
            {
                select.Add($"{expression} AS {quoted}");
            }
        }
        if (select.Count == 0)
        {
            return $"the policy leaves no column of {table} visible";
        }

        var conditions = new List<string>();
        var unpushed = new List<RowFilter>();
        foreach (var filter in filters)
        {
            if (!FilterApplies(filter, span))
            {
                continue;
            }
            var (column, ambiguous) = FilterColumn(filter, columns);
            if (column is null)
            {
                // Qualified with this table but naming no column of it, or naming one this
                // table holds under two spellings: either way the database cannot evaluate it
                // here, and the post-execution pipeline still enforces it. Reported in both
                // cases -- a filter one table pushed and another silently skipped would
                // otherwise be counted as fully pushed down while that table went unfiltered.
                if (ambiguous || filter.Field.Contains('.'))
                {
                    unpushed.Add(filter);
                }
                continue;
            }
            var built = condition(filter with { Field = column });
            if (built is null)
            {
                unpushed.Add(filter);
            }
            else
            {
                conditions.Add(built);
            }
        }

        var text = $"(SELECT {string.Join(", ", select)} FROM {source}";
        if (conditions.Count > 0)
        {
            text += " WHERE " + string.Join(" AND ", conditions.Select(c => $"({c})"));
        }
        text += ")";
        if (!span.Aliased)
        {
            if (span.Leaf.Contains('.'))
            {
                return $"table name {span.Leaf} holds a dot inside its quotes";
            }
            text += $" AS {span.Leaf}";
        }
        return new Built(text, unpushed, postMasked);
    }

    internal static SqlShieldResult Shield(
        string query,
        EffectivePolicy policy,
        IReadOnlyDictionary<string, IReadOnlyList<string>> tableColumns,
        DialectProfile profile,
        Func<RowFilter, string?> condition,
        Func<string, string?> stringLiteral)
    {
        IReadOnlyList<SqlQueryReferences.TableSpan> spans;
        try
        {
            spans = SqlQueryReferences.FindBaseTables(query);
        }
        catch (ArgumentException error)
        {
            return Denied(Message(error));
        }

        var filters = policy.ObjectRules?.RowFilters ?? [];
        var hiddenObjects = policy.ObjectRules?.HiddenObjects ?? [];
        var pieces = new System.Text.StringBuilder();
        var expected = new List<(int Start, IReadOnlyList<string> Path)>();
        var cursor = 0;
        var unpushed = new List<RowFilter>();
        var postMasked = new List<string>();
        foreach (var span in spans)
        {
            // The pre-execution check has already done this; the shield repeats it so that on
            // its own it still never reads a table the policy hides.
            var access = EnforcementEngine.ValidateAccess(span.Path[^1], policy);
            if (!access.Allowed)
            {
                return Denied(access.Reason ?? "access denied");
            }
            if (hiddenObjects.Any(p => EnforcementEngine.GlobMatch(p, string.Join(".", span.Path))))
            {
                return Denied("object is hidden");
            }
            var columns = ColumnsFor(span, tableColumns);
            if (columns is null)
            {
                return Denied($"no unambiguous column list for table {string.Join(".", span.Path)}");
            }
            var source = query[span.Start..span.End];
            var result = ShieldTable(span, source, columns, policy, filters, profile, condition, stringLiteral);
            if (result is string reason)
            {
                return Denied(reason);
            }
            var built = (Built)result;
            pieces.Append(query, cursor, span.Start - cursor);
            expected.Add((pieces.Length + built.Text.IndexOf(" FROM ", StringComparison.Ordinal) + " FROM ".Length, span.Path));
            pieces.Append(built.Text);
            cursor = span.End;
            foreach (var f in built.Unpushed)
            {
                if (!unpushed.Contains(f))
                {
                    unpushed.Add(f);
                }
            }
            foreach (var c in built.PostMasked)
            {
                if (!postMasked.Contains(c))
                {
                    postMasked.Add(c);
                }
            }
        }
        pieces.Append(query, cursor, query.Length - cursor);
        var shielded = pieces.ToString();

        IReadOnlyList<SqlQueryReferences.TableSpan> found;
        try
        {
            found = SqlQueryReferences.FindBaseTables(shielded);
        }
        catch (ArgumentException error)
        {
            return Denied($"the shielded query does not parse ({Message(error)})");
        }
        if (found.Count != expected.Count
            || found.Zip(expected).Any(p => p.First.Start != p.Second.Start
                || !p.First.Path.SequenceEqual(p.Second.Path, StringComparer.Ordinal)))
        {
            return Denied("the shielded query reads a table that is not shielded");
        }

        // A filter no table took reached no subquery, so it is the post-execution pipeline's alone.
        foreach (var filter in filters)
        {
            if (unpushed.Contains(filter))
            {
                continue;
            }
            var taken = spans.Any(span => FilterApplies(filter, span)
                && FilterColumn(filter, ColumnsFor(span, tableColumns) ?? []).Column is not null);
            if (!taken)
            {
                unpushed.Add(filter);
            }
        }
        return new SqlShieldResult(
            shielded, null, filters.Where(unpushed.Contains).ToArray(), postMasked);
    }

    private static SqlShieldResult Denied(string reason) =>
        new(null, ShieldReasonPrefix + reason, [], []);

    // ArgumentException appends " (Parameter 'sql')" to its message; the reason is the part
    // before it.
    private static string Message(ArgumentException error)
    {
        var message = error.Message;
        var suffix = $" (Parameter '{error.ParamName}')";
        return error.ParamName is not null && message.EndsWith(suffix, StringComparison.Ordinal)
            ? message[..^suffix.Length]
            : message;
    }
}
