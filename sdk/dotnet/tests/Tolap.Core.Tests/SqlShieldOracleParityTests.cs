using System.Text.Json;
using FluentAssertions;
using Tolap.Core;
using Xunit;

namespace Tolap.Core.Tests;

/// <summary>
/// The live-verified shield text, pinned for this SDK.
/// </summary>
/// <remarks>
/// <para>
/// Python's <c>tests/integration/test_sql_shield_oracle.py</c> runs every query in
/// <c>fixtures/enforcement/sql-shield-oracle.json</c> against real PostgreSQL and MySQL
/// <b>with the pre-execution check bypassed</b> and asserts that nothing the policy withholds
/// comes back. That proves the exact SQL the shield emits for those attack shapes is safe.
/// </para>
/// <para>
/// <c>sql-shield-oracle-expected.json</c> records that SQL, so the proof binds this SDK too.
/// It matters most here: there is no live-database shield suite for .NET, so without this the
/// .NET shield would only be as verified as the 77-case <c>sql-shield.json</c> fixture, while
/// the attack shapes -- whole-row references, <c>to_json(p)</c>, <c>p.row_to_json</c>,
/// <c>json_agg</c>, derived column alias lists -- live in this corpus.
/// </para>
/// </remarks>
public class SqlShieldOracleParityTests
{
    /// <summary>Asserted so that a dropped case fails the suite rather than shrinking it quietly.</summary>
    private const int ExpectedCaseCount = 146;

    private static readonly Lazy<(JsonElement Corpus, JsonElement Expected)> s_fixtures = new(Load);

    private static (JsonElement, JsonElement) Load()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null
               && !File.Exists(Path.Combine(dir.FullName, "fixtures", "enforcement", "sql-shield-oracle.json")))
            dir = dir.Parent;
        if (dir is null)
            throw new FileNotFoundException("Fixture not found: enforcement/sql-shield-oracle.json");
        var root = Path.Combine(dir.FullName, "fixtures", "enforcement");
        return (
            JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "sql-shield-oracle.json"))).RootElement,
            JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "sql-shield-oracle-expected.json"))).RootElement);
    }

    private static JsonElement Corpus => s_fixtures.Value.Corpus;

    private static JsonElement Expected => s_fixtures.Value.Expected;

    private static IEnumerable<JsonElement> Cases => Expected.GetProperty("cases").EnumerateArray();

    public static IEnumerable<object[]> CaseKeys()
        => Cases.Select(c => new object[]
        {
            $"{c.GetProperty("name").GetString()}|{c.GetProperty("dialect").GetString()}",
        });

    private static JsonElement Case(string key)
        => Cases.Single(c => $"{c.GetProperty("name").GetString()}|{c.GetProperty("dialect").GetString()}" == key);

    private static T? Part<T>(JsonElement element, string property) where T : class
        => element.TryGetProperty(property, out var value)
            ? TolapJsonOptions.Deserialize<T>(value.GetRawText())
            : null;

    private static readonly Lazy<EffectivePolicy> s_policy = new(() =>
    {
        var json = Corpus.GetProperty("policy");
        return new EffectivePolicy(
            Version: "1.0",
            UserId: "corpus-user",
            TenantId: "corpus-tenant",
            SourceConnectionId: "db:corpus:sql-shield-oracle",
            ResolvedAt: DateTimeOffset.UtcNow,
            ExpiresAt: DateTimeOffset.UtcNow.AddHours(1),
            SourceProfiles: ["sql-shield"],
            Permissions: Part<PolicyPermissions>(json, "permissions") ?? new PolicyPermissions(CanQuery: true),
            ObjectRules: Part<ObjectRules>(json, "objectRules"),
            Limits: Part<PolicyLimits>(json, "limits"));
    });

    private static readonly Lazy<IReadOnlyDictionary<string, IReadOnlyList<string>>> s_columns = new(() =>
    {
        var declared = Corpus.GetProperty("tableColumns");
        var map = declared.EnumerateObject().ToDictionary(
            p => p.Name,
            p => (IReadOnlyList<string>)p.Value.EnumerateArray().Select(v => v.GetString()!).ToArray());
        map["public.patients"] = map["patients"];
        return SqlQueryShield.NormalizeTableColumns(map);
    });

    private static SqlDialect DialectOf(string name) => name switch
    {
        "postgres" => SqlDialect.Postgres,
        "mysql" => SqlDialect.MySql,
        "ansi" => SqlDialect.Ansi,
        "trino" => SqlDialect.Trino,
        "sqlserver" => SqlDialect.SqlServer,
        _ => throw new InvalidOperationException($"unknown dialect {name}"),
    };

    [Fact]
    public void TheLiveVerifiedCorpus_CoversExactlyTheDeclaredCaseDialectPairs()
    {
        var pinned = Cases
            .Select(c => $"{c.GetProperty("name").GetString()}|{c.GetProperty("dialect").GetString()}")
            .ToList();
        pinned.Should().HaveCount(ExpectedCaseCount);
        pinned.Should().OnlyHaveUniqueItems();

        var declared = Corpus.GetProperty("cases").EnumerateArray()
            .SelectMany(c => c.GetProperty("dialects").EnumerateArray()
                .Select(d => $"{c.GetProperty("name").GetString()}|{d.GetString()}"))
            .ToList();
        pinned.Should().BeEquivalentTo(declared);
    }

    [Theory]
    [MemberData(nameof(CaseKeys))]
    public void TheShield_EmitsTheTextTheLiveSuiteVerified(string key)
    {
        var testCase = Case(key);
        var result = new SqlQueryRewriter().ShieldQuery(
            testCase.GetProperty("query").GetString()!,
            s_policy.Value,
            s_columns.Value,
            DialectOf(testCase.GetProperty("dialect").GetString()!));

        if (testCase.TryGetProperty("shielded", out var shielded))
        {
            result.Query.Should().Be(shielded.GetString(), $"case {key}");
            result.PostMaskedColumns.Should().Equal(
                testCase.GetProperty("postMaskedColumns").EnumerateArray().Select(c => c.GetString()),
                $"case {key}");
        }
        else
        {
            result.Query.Should().BeNull($"case {key}");
            result.DenialReason.Should().Be(testCase.GetProperty("reason").GetString(), $"case {key}");
        }
    }
}
