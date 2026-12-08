using System.Text.Json;
using FluentAssertions;
using Tolap.Core;
using Xunit;

namespace Tolap.Core.Tests;

/// <summary>
/// Cross-SDK parity: the SQL pre-check's function allow-list is the same in every SDK.
/// The list lives in <c>fixtures/enforcement/sql-allowed-functions.json</c>. Each SDK carries
/// its own copy, and this test (with its Python and TypeScript counterparts) asserts that the
/// copy equals the fixture, so a function allowed in one SDK is allowed in all three.
/// </summary>
public class SqlFunctionAllowlistTests
{
    private static List<string> FixtureNames()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        const string relative = "fixtures/enforcement/sql-allowed-functions.json";
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, relative)))
            dir = dir.Parent;
        if (dir is null)
            throw new FileNotFoundException($"Fixture not found: {relative}");
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir.FullName, relative)));
        return doc.RootElement.GetProperty("functions").EnumerateArray().Select(e => e.GetString()!).ToList();
    }

    [Fact]
    public void TheBuiltInList_EqualsTheSharedFixture()
    {
        SqlQueryReferences.AllowedFunctions.Should()
            .BeEquivalentTo(FixtureNames().Select(n => n.ToUpperInvariant()));
    }

    [Fact]
    public void TheFixtureNames_AreLowercaseAndUnique()
    {
        var names = FixtureNames();
        names.Should().Equal(names.Distinct().OrderBy(n => n, StringComparer.Ordinal));
        names.Should().OnlyContain(n => n == n.ToLowerInvariant());
    }
}
