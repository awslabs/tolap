using System.Text.Json;
using FluentAssertions;
using Tolap.Core;
using Tolap.Store;
using Xunit;

namespace Tolap.Mcp.Tests;

/// <summary>
/// Cross-SDK conformance: the SQL shield emits the same text in every SDK.
/// </summary>
/// <remarks>
/// Driven by <c>fixtures/enforcement/sql-shield.json</c>, which the Python runner
/// (<c>tests/test_sql_shield.py</c>, with the live-database counterpart
/// <c>tests/integration/test_sql_shield_oracle.py</c>) and the TypeScript runner
/// (<c>packages/core/tests/sql-shield.test.ts</c>) also read. Every case runs through both
/// wrappers, and pins the exact shielded text, the filters left to the post-execution pipeline
/// and the masks passed through, or the refusal reason, or that the call throws.
/// </remarks>
public class SqlShieldTests
{
    private const string FixtureRelativePath = "enforcement/sql-shield.json";
    private const string SigningKey = "sql-shield-signing-key";

    /// <summary>Asserted so that a dropped case fails the suite rather than shrinking it quietly.</summary>
    private const int ExpectedCaseCount = 77;

    private static readonly Lazy<JsonElement> s_fixture = new(LoadFixture);

    private static JsonElement LoadFixture()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "fixtures", FixtureRelativePath)))
            dir = dir.Parent;
        if (dir is null)
            throw new FileNotFoundException($"Fixture not found: {FixtureRelativePath}");
        return JsonDocument.Parse(File.ReadAllText(Path.Combine(dir.FullName, "fixtures", FixtureRelativePath)))
            .RootElement;
    }

    private static IEnumerable<JsonElement> Cases => s_fixture.Value.GetProperty("cases").EnumerateArray();

    public static IEnumerable<object[]> CaseNames()
        => Cases.Select(c => new object[] { c.GetProperty("name").GetString()! });

    private static JsonElement Case(string name) => Cases.Single(c => c.GetProperty("name").GetString() == name);

    private static JsonElement PolicyJson(string name)
        => s_fixture.Value.GetProperty("policies").EnumerateArray()
            .Single(p => p.GetProperty("name").GetString() == name).GetProperty("policy");

    private static T? Part<T>(JsonElement policy, string property) where T : class
        => policy.TryGetProperty(property, out var value) ? TolapJsonOptions.Deserialize<T>(value.GetRawText()) : null;

    private static EffectivePolicy Policy(string name)
    {
        var json = PolicyJson(name);
        return new EffectivePolicy(
            Version: "1.0",
            UserId: "user-001",
            TenantId: "tenant-001",
            SourceConnectionId: "db:corpus:sql-shield",
            ResolvedAt: DateTimeOffset.UtcNow,
            ExpiresAt: DateTimeOffset.UtcNow.AddHours(1),
            SourceProfiles: ["sql-shield"],
            Permissions: Part<PolicyPermissions>(json, "permissions")!,
            ObjectRules: Part<ObjectRules>(json, "objectRules"),
            Limits: Part<PolicyLimits>(json, "limits"));
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> Columns(JsonElement? element = null)
    {
        var source = element ?? s_fixture.Value.GetProperty("tableColumns");
        return source.EnumerateObject().ToDictionary(
            p => p.Name,
            p => (IReadOnlyList<string>)p.Value.EnumerateArray().Select(v => v.GetString()!).ToArray());
    }

    private static SqlDialect DialectOf(string name) => name switch
    {
        "ansi" => SqlDialect.Ansi,
        "postgres" => SqlDialect.Postgres,
        "trino" => SqlDialect.Trino,
        "mysql" => SqlDialect.MySql,
        "sqlserver" => SqlDialect.SqlServer,
        _ => (SqlDialect)99,
    };

    private static SqlEnforcementMode? ModeOf(JsonElement testCase)
        => testCase.TryGetProperty("mode", out var mode)
            ? mode.GetString() switch
            {
                "postOnly" => SqlEnforcementMode.PostOnly,
                "rewriteAndPost" => SqlEnforcementMode.RewriteAndPost,
                var other => throw new InvalidOperationException($"unknown mode {other}"),
            }
            : null;

    // The case's own map, when it carries one the .NET type can hold, else the shared one. A
    // map whose shape .NET's type cannot express (a string, a number, a null list) is still a
    // malformed map, and these cases expect a throw either way.
    private static IReadOnlyDictionary<string, IReadOnlyList<string>> ColumnsOf(JsonElement testCase)
    {
        if (!testCase.TryGetProperty("tableColumns", out var own))
            return Columns();
        var map = new Dictionary<string, IReadOnlyList<string>>();
        foreach (var table in own.EnumerateObject())
        {
            if (table.Value.ValueKind != JsonValueKind.Array)
                throw new ArgumentException($"tableColumns['{table.Name}'] must be a list of column names");
            var names = new List<string>();
            foreach (var column in table.Value.EnumerateArray())
            {
                if (column.ValueKind != JsonValueKind.String)
                    throw new ArgumentException($"tableColumns['{table.Name}'] has a non-string column");
                names.Add(column.GetString()!);
            }
            map[table.Name] = names;
        }
        return map;
    }

    private static void AssertMatches(JsonElement testCase, EffectivePolicy policy, Func<SqlQueryPreparation> run)
    {
        var name = testCase.GetProperty("name").GetString();
        var expected = testCase.GetProperty("expected");
        if (expected.TryGetProperty("throws", out var throws) && throws.GetBoolean())
        {
            run.Should().Throw<ArgumentException>($"case {name}");
            return;
        }
        var prep = run();
        prep.Allowed.Should().Be(expected.GetProperty("allowed").GetBoolean(), $"case {name}: {prep.DenialReason}");
        if (!prep.Allowed)
        {
            prep.DenialReason.Should().Be(expected.GetProperty("reason").GetString(), $"case {name}");
            prep.Query.Should().Be(testCase.GetProperty("query").GetString(), $"case {name}");
            prep.Shielded.Should().BeFalse();
            return;
        }
        prep.Query.Should().Be(expected.GetProperty("query").GetString(), $"case {name}");
        prep.Shielded.Should().BeTrue();
        prep.Rewritten.Should().BeTrue();
        // By serialized form: a filter resolved through the policy store is an equal value, not
        // the same instance, and record equality compares a list value by reference.
        var filters = (policy.ObjectRules?.RowFilters ?? []).Select(f => JsonSerializer.Serialize(f)).ToList();
        prep.UnpushableFilters.Select(f => filters.IndexOf(JsonSerializer.Serialize(f))).Should().Equal(
            expected.GetProperty("unpushableFilters").EnumerateArray().Select(i => i.GetInt32()), $"case {name}");
        prep.PostMaskedColumns.Should().Equal(
            expected.GetProperty("postMaskedColumns").EnumerateArray().Select(c => c.GetString()), $"case {name}");
    }

    private static SecurityContext ContextFor(EffectivePolicy policy)
        => SecurityContextSigner.Sign(SecurityContextBuilder.Build("user-001", "tenant-001", [policy]), SigningKey);

    private static SecureContextToolWrapper ContextWrapper() => new(new SecureContextWrapperOptions(SigningKey));

    private static SqlQueryPreparation PrepareInContext(
        string sql,
        EffectivePolicy policy,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? tableColumns,
        SqlDialect? dialect = SqlDialect.Postgres,
        SqlEnforcementMode? mode = null,
        ISqlQueryRewriter? rewriter = null,
        bool allowUnshielded = false)
        => ContextWrapper().PrepareSqlQuery(
            ContextFor(policy), new PreExecuteArgs("sql-query"), sql, rewriter, dialect, mode,
            tableColumns, allowUnshielded);

    private static async Task<SecureMcpToolWrapper> McpWrapperFor(string policyName, EnforcementMode? enforcement = null)
    {
        var json = PolicyJson(policyName);
        var store = new InMemoryPolicyStore();
        await store.CreatePolicyAsync(new PolicyDefinition(
            Version: "1.0",
            Name: "sql-policy",
            Permissions: Part<PolicyPermissions>(json, "permissions")!,
            Priority: 10,
            AppliesToAll: true,
            ObjectRules: Part<ObjectRules>(json, "objectRules"),
            Limits: Part<PolicyLimits>(json, "limits")));
        await store.AssignPolicyAsync(new PolicyAssignment(
            Version: "1.0",
            PolicyName: "sql-policy",
            Assignee: new Assignee(AssigneeType.User, "user-001"),
            Scope: new AssignmentScope(TenantId: "tenant-001"),
            Active: true,
            Audit: new AuditInfo("admin", DateTimeOffset.UtcNow, "Test")));
        var options = new SecureMcpServerOptions(
            PolicyStore: store,
            IdentityResolver: new StaticIdentityResolver(),
            IdentityExtractor: new HeaderIdentityExtractor(),
            SigningKey: SigningKey);
        if (enforcement is not null)
            options = options with { EnforcementMode = enforcement.Value };
        return new SecureMcpToolWrapper(options);
    }

    private static readonly Dictionary<string, string> s_headers = new()
    {
        ["X-Tolap-User-Id"] = "user-001",
        ["X-Tolap-Tenant-Id"] = "tenant-001",
    };

    // -- the shared corpus ----------------------------------------------------------------

    [Fact]
    public void Corpus_CarriesTheExpectedCaseCount_WithUniqueNames()
    {
        var names = Cases.Select(c => c.GetProperty("name").GetString()).ToList();
        names.Should().HaveCount(ExpectedCaseCount);
        names.Should().OnlyHaveUniqueItems();
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void ContextWrapper_MatchesTheCorpus(string name)
    {
        var testCase = Case(name);
        var policy = Policy(testCase.GetProperty("policy").GetString()!);
        AssertMatches(testCase, policy, () => PrepareInContext(
            testCase.GetProperty("query").GetString()!,
            policy,
            ColumnsOf(testCase),
            DialectOf(testCase.GetProperty("dialect").GetString()!),
            ModeOf(testCase)));
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public async Task McpWrapper_MatchesTheCorpus(string name)
    {
        var testCase = Case(name);
        var policyName = testCase.GetProperty("policy").GetString()!;
        var wrapper = await McpWrapperFor(policyName);
        // The resolved policy carries the fixture's rules; filter indices are taken against it.
        var policy = Policy(policyName);
        AssertMatches(testCase, policy, () => wrapper.PrepareSqlQueryAsync(
            s_headers,
            "db:corpus:sql-shield",
            testCase.GetProperty("query").GetString()!,
            rewriter: null,
            dialect: DialectOf(testCase.GetProperty("dialect").GetString()!),
            mode: ModeOf(testCase),
            tableColumns: ColumnsOf(testCase)).GetAwaiter().GetResult());
    }

    // -- shielding is never skipped -------------------------------------------------------

    [Fact]
    public void TheShield_IsRequiredUnlessTheCallerOptsOut()
    {
        // The whole point of the default: an unshielded query is a decision stated at the
        // call site, never one reached by leaving an argument out.
        var run = () => PrepareInContext("SELECT * FROM patients", Policy("main"), tableColumns: null);
        run.Should().Throw<ArgumentException>().WithMessage("tableColumns is required*");
    }

    [Fact]
    public void AnExplicitOptOut_PreparesAnUnshieldedQuery()
    {
        var prep = PrepareInContext(
            "SELECT * FROM patients", Policy("main"), tableColumns: null, allowUnshielded: true);
        prep.Allowed.Should().BeTrue();
        prep.Shielded.Should().BeFalse();
        prep.PostMaskedColumns.Should().BeEmpty();
        prep.Query.Should().NotContain("(SELECT");
    }

    [Fact]
    public void AskingForBothAtOnce_Throws()
    {
        // Contradictory rather than redundant: one shields, the other accepts no shield.
        var run = () => PrepareInContext(
            "SELECT * FROM patients", Policy("main"), Columns(), allowUnshielded: true);
        run.Should().Throw<ArgumentException>().WithMessage("*one or the other*");
    }

    [Fact]
    public void PostOnly_CannotShield_SoItMustOptOutToo()
    {
        // PostOnly is exposed to the same leak class the shield closes, so it says so rather
        // than inheriting the weaker guarantee silently.
        var run = () => PrepareInContext(
            "SELECT * FROM patients", Policy("main"), tableColumns: null,
            mode: SqlEnforcementMode.PostOnly);
        run.Should().Throw<ArgumentException>().WithMessage("*no table can be shielded*");

        var prep = PrepareInContext(
            "SELECT * FROM patients", Policy("main"), tableColumns: null,
            mode: SqlEnforcementMode.PostOnly, allowUnshielded: true);
        prep.Allowed.Should().BeTrue();
        prep.Shielded.Should().BeFalse();
        prep.Rewritten.Should().BeFalse();
    }

    [Fact]
    public async Task TheGate_AppliesToTheMcpWrapperToo()
    {
        var wrapper = await McpWrapperFor("main");
        var run = () => wrapper.PrepareSqlQueryAsync(
            s_headers, "db:corpus:sql-shield", "SELECT * FROM patients", dialect: SqlDialect.Postgres);
        await run.Should().ThrowAsync<ArgumentException>().WithMessage("tableColumns is required*");
    }

    [Fact]
    public void PostOnly_WithTableColumns_ThrowsBeforeAnyCheck()
    {
        // Even for a query the checks would refuse: the configuration error comes first.
        var run = () => PrepareInContext(
            "SELECT ssn FROM patients", Policy("main"), Columns(), mode: SqlEnforcementMode.PostOnly);
        run.Should().Throw<ArgumentException>().WithMessage("*PostOnly*");
    }

    [Fact]
    public void ThePreCheck_StillRunsFirst()
    {
        // The shield would neutralise this, but the pre-execution check refuses it first.
        var prep = PrepareInContext("SELECT p FROM patients p", Policy("main"), Columns());
        prep.Allowed.Should().BeFalse();
        prep.DenialReason.Should().Contain("whole-row reference");
    }

    [Fact]
    public void ARefusedQuery_IsReturnedUntouched()
    {
        var policy = Policy("unrestricted") with { ObjectRules = null };
        const string query = "SELECT * FROM orders";
        var prep = PrepareInContext(query, policy, Columns());
        prep.Allowed.Should().BeFalse();
        prep.DenialReason.Should().StartWith(SqlQueryShield.ShieldReasonPrefix);
        prep.Query.Should().Be(query);
    }

    [Fact]
    public void ACustomRewriter_DoesNotSwitchTheShieldOff()
    {
        var prep = PrepareInContext("SELECT * FROM patients", Policy("main"), Columns(), rewriter: new PassThroughRewriter());
        prep.Shielded.Should().BeTrue();
        prep.Query.Should().Contain("FROM patients WHERE").And.NotContain("\"ssn\"");
    }

    [Fact]
    public async Task PermissiveMode_AllowsAShieldRefusal_ButRunsTheQueryUnrewritten()
    {
        var wrapper = await McpWrapperFor("unrestricted", EnforcementMode.Permissive);
        const string query = "SELECT * FROM encounters";
        var prep = await wrapper.PrepareSqlQueryAsync(
            s_headers, "db:corpus:sql-shield", query, dialect: SqlDialect.Postgres,
            tableColumns: new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id"] });
        prep.Allowed.Should().BeTrue();
        prep.DenialReason.Should().StartWith("[permissive] " + SqlQueryShield.ShieldReasonPrefix);
        prep.Query.Should().Be(query);
        prep.Shielded.Should().BeFalse();
    }

    [Fact]
    public async Task ExecuteSqlWithEnforcement_RunsTheShieldedQuery()
    {
        var policy = Policy("main");
        string? ran = null;
        await ContextWrapper().ExecuteSqlWithEnforcementAsync(
            ContextFor(policy),
            new PreExecuteArgs("sql-query"),
            "SELECT * FROM patients",
            sql =>
            {
                ran = sql;
                return Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>([]);
            },
            dialect: SqlDialect.Postgres,
            tableColumns: Columns());
        ran.Should().StartWith("SELECT * FROM (SELECT ");
    }

    [Fact]
    public async Task ExecuteSqlWithEnforcement_DoesNotRunARefusedQuery()
    {
        var invoked = false;
        var run = () => ContextWrapper().ExecuteSqlWithEnforcementAsync(
            ContextFor(Policy("main")),
            new PreExecuteArgs("sql-query"),
            "SELECT * FROM encounters",
            _ =>
            {
                invoked = true;
                return Task.FromResult<IReadOnlyList<Dictionary<string, object?>>>([]);
            },
            dialect: SqlDialect.Postgres,
            tableColumns: new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id"] });
        await run.Should().ThrowAsync<UnauthorizedAccessException>();
        invoked.Should().BeFalse();
    }

    [Fact]
    public void AnUnknownDialect_RefusesRatherThanRunningUnshielded()
    {
        var result = new SqlQueryRewriter().ShieldQuery(
            "SELECT * FROM patients", Policy("main"), SqlQueryShield.NormalizeTableColumns(Columns()), (SqlDialect)99);
        result.Query.Should().BeNull();
        result.DenialReason.Should().Be(SqlQueryShield.ShieldReasonPrefix + "the dialect is not recognized");
    }

    public static IEnumerable<object[]> MalformedMaps()
    {
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = null! }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = [] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", null!] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", ""] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", "x\0"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", "x\u007f"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", "x\ny"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", "id"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { [""] = ["id"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["  "] = ["id"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["public.patients"] = ["id"], ["PUBLIC.PATIENTS"] = ["id"] }];
        yield return [new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id"], [" patients "] = ["id"] }];
    }

    [Theory]
    [MemberData(nameof(MalformedMaps))]
    public async Task AMalformedMap_ThrowsInBothWrappers(Dictionary<string, IReadOnlyList<string>> map)
    {
        var inContext = () => PrepareInContext("SELECT * FROM patients", Policy("main"), map);
        inContext.Should().Throw<ArgumentException>();

        var wrapper = await McpWrapperFor("main");
        var viaMcp = () => wrapper.PrepareSqlQueryAsync(
            s_headers, "db:corpus:sql-shield", "SELECT * FROM patients", dialect: SqlDialect.Postgres, tableColumns: map);
        await viaMcp.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void NormalizeTableColumns_CopiesTheLists()
    {
        var columns = new List<string> { "id", "region" };
        var normalized = SqlQueryShield.NormalizeTableColumns(
            new Dictionary<string, IReadOnlyList<string>> { [" patients "] = columns });
        columns.Add("ssn");
        normalized["patients"].Should().Equal("id", "region");
    }

    // -- masks, including ones the schema forbids ------------------------------------------

    private static string? Literal(string value) => value.Contains('\\') ? null : $"'{value.Replace("'", "''")}'";

    private static MaskingRule Rule(MaskType type, MaskingParameters? parameters = null) => new("v", type, parameters);

    [Theory]
    [InlineData('\'')]
    [InlineData('\\')]
    public void AMaskCharacterWithNoSafeSqlForm_IsLeftToThePipeline(char maskChar)
    {
        SqlQueryShield.MaskExpression(Rule(MaskType.Full, new MaskingParameters(MaskChar: maskChar)), "\"v\"", SqlDialect.Postgres, Literal)
            .Should().BeNull();
    }

    [Theory]
    [InlineData(-2, 1)]
    [InlineData(1, -1)]
    public void ANegativeShowCount_MasksInFull(int first, int last)
    {
        SqlQueryShield.MaskExpression(
                Rule(MaskType.Partial, new MaskingParameters(ShowFirst: first, ShowLast: last)), "\"v\"", SqlDialect.Postgres, Literal)
            .Should().Be("REPEAT('*', CHAR_LENGTH(CAST(\"v\" AS TEXT)))");
    }

    [Theory]
    [InlineData(SqlDialect.Postgres)]
    [InlineData(SqlDialect.MySql)]
    [InlineData(SqlDialect.Ansi)]
    [InlineData(SqlDialect.Trino)]
    [InlineData(SqlDialect.SqlServer)]
    public void AHash_IsNeverWrittenIntoSql(SqlDialect dialect)
    {
        foreach (var algorithm in new string?[] { null, "sha256", "sha512", "blake2b", "md5" })
        {
            SqlQueryShield.MaskExpression(Rule(MaskType.Hash, new MaskingParameters(Algorithm: algorithm)), "\"v\"", dialect, Literal)
                .Should().BeNull();
        }
    }

    [Theory]
    [InlineData(SqlDialect.Ansi)]
    [InlineData(SqlDialect.Trino)]
    [InlineData(SqlDialect.SqlServer)]
    [InlineData((SqlDialect)99)]
    public void MasksAreWrittenInSql_OnlyForPostgresAndMySql(SqlDialect dialect)
    {
        foreach (var type in new[] { MaskType.Full, MaskType.Partial, MaskType.Redact, MaskType.Null })
            SqlQueryShield.MaskExpression(Rule(type), "\"v\"", dialect, Literal).Should().BeNull();
    }

    [Fact]
    public void MySql_CastsToChar()
    {
        SqlQueryShield.MaskExpression(Rule(MaskType.Full), "`v`", SqlDialect.MySql, Literal)
            .Should().Be("REPEAT('*', CHAR_LENGTH(CAST(`v` AS CHAR)))");
        SqlQueryShield.MaskExpression(Rule(MaskType.Null), "`v`", SqlDialect.MySql, Literal)
            .Should().Be("CAST(NULL AS CHAR)");
    }

    [Fact]
    public void APartialMask_KeepsNullAndShortValuesMasked()
    {
        SqlQueryShield.MaskExpression(
                Rule(MaskType.Partial, new MaskingParameters(ShowFirst: 2, ShowLast: 1, MaskChar: '#')), "\"v\"", SqlDialect.Postgres, Literal)
            .Should().Be(
                "CASE WHEN \"v\" IS NULL THEN NULL WHEN CHAR_LENGTH(CAST(\"v\" AS TEXT)) <= 3 THEN REPEAT('#', CHAR_LENGTH(CAST(\"v\" AS TEXT)))"
                + " ELSE CONCAT(LEFT(CAST(\"v\" AS TEXT), 2), REPEAT('#', CHAR_LENGTH(CAST(\"v\" AS TEXT)) - 3), RIGHT(CAST(\"v\" AS TEXT), 1)) END");
    }

    private static SqlShieldResult Shield(EffectivePolicy policy, string query, IReadOnlyDictionary<string, IReadOnlyList<string>>? columns = null)
        => new SqlQueryRewriter().ShieldQuery(query, policy, SqlQueryShield.NormalizeTableColumns(columns ?? Columns()), SqlDialect.Postgres);

    private static EffectivePolicy WithRules(FieldRules fieldRules, RowFilter[]? filters = null, string[]? hiddenObjects = null)
        => Policy("unrestricted") with
        {
            ObjectRules = new ObjectRules(HiddenObjects: hiddenObjects, FieldRules: fieldRules, RowFilters: filters),
        };

    [Fact]
    public void Hidden_WinsOverMasked()
    {
        var result = Shield(
            WithRules(new FieldRules(HiddenFields: ["email"], MaskedFields: [new MaskingRule("email", MaskType.Full)])),
            "SELECT id FROM patients");
        result.Query.Should().NotBeNull().And.NotContain("email");
        result.PostMaskedColumns.Should().BeEmpty();
    }

    [Fact]
    public void AMaskedColumnAFilterCompares_StaysUnmaskedForThePipeline()
    {
        var result = Shield(
            WithRules(
                new FieldRules(MaskedFields: [new MaskingRule("email", MaskType.Full)]),
                [new RowFilter("patients.email", FilterOperator.IsNotNull)]),
            "SELECT id, email FROM patients");
        result.PostMaskedColumns.Should().Equal("patients.email");
        result.Query.Should().Contain("WHERE (\"email\" IS NOT NULL)");
    }

    [Fact]
    public void AFilterQualifiedWithAnotherTable_NeitherMasksNorFiltersThisOne()
    {
        var result = Shield(
            WithRules(
                new FieldRules(MaskedFields: [new MaskingRule("email", MaskType.Full)]),
                [new RowFilter("encounters.email", FilterOperator.IsNotNull)]),
            "SELECT id FROM patients");
        result.PostMaskedColumns.Should().BeEmpty();
        result.Query.Should().NotContain("WHERE");
    }

    [Fact]
    public void EveryColumnHidden_Refuses()
    {
        var result = Shield(WithRules(new FieldRules(AllowedFields: [])), "SELECT 1 FROM patients");
        result.Query.Should().BeNull();
        result.DenialReason.Should().Contain("no column of patients visible");
    }

    [Fact]
    public void TheShieldAlone_RefusesAHiddenTableByQualifiedName()
    {
        var result = Shield(
            WithRules(new FieldRules(), hiddenObjects: ["public.diagnoses"]) with { ObjectRules = new ObjectRules(HiddenObjects: ["public.diagnoses"]) },
            "SELECT * FROM public.diagnoses",
            new Dictionary<string, IReadOnlyList<string>> { ["public.diagnoses"] = ["id"] });
        result.Query.Should().BeNull();
        result.DenialReason.Should().EndWith("object is hidden");
    }

    [Fact]
    public void AnUnaliasedQuotedNameHoldingADot_Refuses()
    {
        var result = Shield(
            Policy("unrestricted") with { ObjectRules = null },
            "SELECT * FROM \"public.patients\"",
            new Dictionary<string, IReadOnlyList<string>> { ["public.patients"] = ["id"] });
        result.Query.Should().BeNull();
    }

    [Fact]
    public void AColumnHoldingTheQuoteCharacter_Refuses()
    {
        var result = Shield(
            Policy("unrestricted") with { ObjectRules = null },
            "SELECT * FROM patients",
            new Dictionary<string, IReadOnlyList<string>> { ["patients"] = ["id", "a\"b"] });
        result.Query.Should().BeNull();
        result.DenialReason.Should().Contain("quote character");
    }

    [Fact]
    public void TwoEquallySpecificColumnLists_Refuse()
    {
        var result = Shield(
            Policy("unrestricted") with { ObjectRules = null },
            "SELECT * FROM patients",
            new Dictionary<string, IReadOnlyList<string>> { ["a.patients"] = ["id"], ["b.patients"] = ["id"] });
        result.Query.Should().BeNull();
        result.DenialReason.Should().Contain("no unambiguous column list");
    }

    // -- findings from the adversarial review ---------------------------------------------

    [Fact]
    public void ANullPolicy_IsRefusedRatherThanTreatedAsUnrestricted()
    {
        // This SDK already guarded it; asserted so the guard cannot be dropped to match a
        // sibling SDK, where inferring structural mode from a missing policy turned a
        // caller's bug into a blanket allow.
        var run = () => SqlQueryReferences.Validate("SELECT ssn FROM diagnoses", null!, null);
        run.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void AFilterOneTableCannotPush_IsReportedEvenWhenAnotherCan()
    {
        // Two columns differing only in case make the filter's column ambiguous for that
        // table. Reported rather than skipped: a filter counted as fully pushed down while
        // one table's subquery carries no condition is the claim an integrator relies on.
        var policy = Policy("unrestricted") with
        {
            ObjectRules = new ObjectRules(
                RowFilters: [new RowFilter("status", FilterOperator.Equals, "active")]),
        };
        var result = new SqlQueryRewriter().ShieldQuery(
            "SELECT p.id FROM patients p JOIN encounters e ON e.patient_id = p.id",
            policy,
            SqlQueryShield.NormalizeTableColumns(new Dictionary<string, IReadOnlyList<string>>
            {
                ["patients"] = ["id", "Status", "status"],
                ["encounters"] = ["id", "patient_id", "status"],
            }),
            SqlDialect.Postgres);

        result.Query.Should().NotBeNull();
        var halves = result.Query!.Split("JOIN");
        halves[0].Should().NotContain("\"status\" =");
        halves[1].Should().Contain("\"status\" =");
        result.UnpushableFilters.Select(f => f.Field).Should().Equal("status");
    }

    [Fact]
    public void AMaskCharacterOutsideTheBmp_CannotBeExpressedAsAChar()
    {
        // MaskChar is a char here, so an astral mask character cannot reach this SDK at
        // all -- the divergence the review found between the other two does not arise.
        // Asserted so that widening the type later does not silently reintroduce it.
        typeof(MaskingParameters).GetProperty(nameof(MaskingParameters.MaskChar))!
            .PropertyType.Should().Be(typeof(char));
    }

    // -- the table locator ----------------------------------------------------------------

    [Fact]
    public void TheLocator_FindsEveryFromItemOnce()
    {
        const string query = "SELECT * FROM a x JOIN (SELECT * FROM b) d ON d.id = x.id, c";
        var tables = SqlQueryReferences.FindBaseTables(query);
        tables.Select(t => query[t.Start..t.End]).Should().Equal("a", "b", "c");
        tables.Select(t => t.Aliased).Should().Equal(true, false, false);
    }

    [Fact]
    public void TheLocator_KeepsQualifiersAndCommentsInTheName()
    {
        const string query = "SELECT * FROM public /* c */ . patients p";
        var table = SqlQueryReferences.FindBaseTables(query).Single();
        query[table.Start..table.End].Should().Be("public /* c */ . patients");
        table.Path.Should().Equal("public", "patients");
    }

    [Theory]
    [InlineData("SELECT (SELECT ssn FROM patients) FROM patients p, encounters e")]
    [InlineData("SELECT * FROM patients WHERE id IN (SELECT id FROM diagnoses)")]
    [InlineData("WITH x AS (SELECT * FROM diagnoses) SELECT * FROM x")]
    [InlineData("SELECT * FROM patients UNION SELECT * FROM diagnoses")]
    [InlineData("SELECT * FROM patients, LATERAL (SELECT * FROM diagnoses) d")]
    [InlineData("SELECT * FROM generate_series(1, 3)")]
    [InlineData("SELECT query_to_xml('select * from diagnoses', true, false, '') FROM patients")]
    [InlineData("SELECT * FROM (TABLE diagnoses) d")]
    [InlineData("SELECT * FROM ONLY patients")]
    [InlineData("SELECT * FROM patients TABLESAMPLE SYSTEM (100)")]
    [InlineData("SELECT * FROM patients; SELECT * FROM diagnoses")]
    [InlineData("INSERT INTO patients SELECT * FROM diagnoses")]
    [InlineData("SELECT id FROM patients /*! , diagnoses */")]
    [InlineData("SELECT 'a\\' FROM diagnoses -- ' FROM patients")]
    public void TheLocator_RefusesWhatCouldHideATable(string query)
    {
        var run = () => SqlQueryReferences.FindBaseTables(query);
        run.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("SELECT p FROM patients p")]
    [InlineData("SELECT to_json(p) FROM patients p")]
    [InlineData("SELECT ROW(p.*) FROM patients p")]
    [InlineData("SELECT * FROM patients ORDER BY 4")]
    [InlineData("SELECT x FROM (SELECT * FROM patients) d(a, b, c, x)")]
    public void TheLocator_AcceptsWhatReadsNoTable(string query)
    {
        // Refused by the pre-execution check for what they return, these read no further
        // table, so the shield can neutralise them.
        SqlQueryReferences.FindBaseTables(query).Select(t => string.Join(".", t.Path)).Should().Equal("patients");
    }

    [Theory]
    [InlineData("d()")]
    [InlineData("d(a,)")]
    [InlineData("d(a b)")]
    [InlineData("d(1)")]
    [InlineData("d(a, (b))")]
    public void AMalformedColumnAliasList_IsRefused(string bad)
    {
        var run = () => SqlQueryReferences.FindBaseTables($"SELECT * FROM (SELECT * FROM patients) {bad}");
        run.Should().Throw<ArgumentException>();
    }

    private sealed class PassThroughRewriter : ISqlQueryRewriter
    {
        private readonly SqlQueryRewriter _inner = new();

        public string RewriteQuery(string originalQuery, EffectivePolicy policy, SqlDialect? dialect = null) => originalQuery;

        public bool ValidateQuery(string query, EffectivePolicy policy) => _inner.ValidateQuery(query, policy);

        public string? ExtractTableName(string query) => _inner.ExtractTableName(query);

        public string BuildWhereClause(IEnumerable<RowFilter> filters, SqlDialect? dialect = null)
            => _inner.BuildWhereClause(filters, dialect);

        public IReadOnlyList<RowFilter> UnpushableFilters(EffectivePolicy policy, SqlDialect? dialect = null)
            => _inner.UnpushableFilters(policy, dialect);
    }
}
