using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MySqlConnector;
using Npgsql;
using Tolap.Core;
using Tolap.Mcp;

namespace Tolap.Integration.Tests;

/// <summary>
/// Exhaustive SQL leak oracle, .NET runner.
/// </summary>
/// <remarks>
/// Runs the corpus in <c>fixtures/sql-exhaustive-leak/{postgres,mysql}.json.gz</c> --
/// generated from each engine's own catalog by
/// <c>sdk/python/tests/integration/test_sql_exhaustive_leak.py</c> -- through
/// <see cref="SecureContextToolWrapper.ExecuteSqlWithEnforcementAsync"/>, the call an
/// integrator makes, against a real database. It asserts an outcome rather than a list of
/// refused constructs: no hidden value, no masked value in clear, no row the row filter
/// excludes, no hidden-table value and no side-channel marker reaches the caller. A
/// per-probe outcome string is written to <c>$TOLAP_LEAK_REPORT_DIR</c> so the three SDKs
/// can be compared probe by probe.
/// </remarks>
public sealed class SqlExhaustiveLeakTests
{
    private const double MaxEngineErrorShare = 0.5;

    private static readonly string FixtureDir =
        Path.Combine(ScenarioHelpers.RepoRoot, "fixtures", "sql-exhaustive-leak");

    private static readonly Dictionary<string, Lazy<JsonObject>> Fixtures = new()
    {
        ["postgres"] = new(() => Load("postgres")),
        ["mysql"] = new(() => Load("mysql")),
    };

    private static JsonObject Load(string dialect)
    {
        using var file = File.OpenRead(Path.Combine(FixtureDir, $"{dialect}.json.gz"));
        using var gz = new GZipStream(file, CompressionMode.Decompress);
        return JsonNode.Parse(gz)!.AsObject();
    }

    public static IEnumerable<object[]> Configs()
    {
        foreach (var dialect in new[] { "postgres", "mysql" })
        {
            foreach (var cfg in Fixtures[dialect].Value["configs"]!.AsArray())
            {
                yield return new object[] { dialect, cfg!["name"]!.GetValue<string>() };
            }
        }
    }

    private sealed record Config(string Name, string Shield, string Policy, string? Dialect);

    private static Config ConfigFor(JsonObject fx, string name)
    {
        var c = fx["configs"]!.AsArray().First(n => n!["name"]!.GetValue<string>() == name)!;
        return new Config(name, c["shield"]!.GetValue<string>(), c["policy"]!.GetValue<string>(),
            c["dialect"]?.GetValue<string>());
    }

    private sealed class EngineException(string message) : Exception(message);

    private sealed class HaltException : Exception;

    // ------------------------------------------------------------------ engines

    private interface IEngine : IAsyncDisposable
    {
        string Dialect { get; }

        Task<IReadOnlyList<Dictionary<string, object?>>> Run(string sql);
    }

    private sealed class Postgres : IEngine
    {
        private readonly NpgsqlConnection _conn;

        private Postgres(NpgsqlConnection conn) => _conn = conn;

        public string Dialect => "postgres";

        public static async Task<IEngine> Open(JsonObject fx)
        {
            var dsn = Environment.GetEnvironmentVariable("TOLAP_TEST_DB_DSN")
                      ?? "Host=localhost;Database=tolap_integration_test;Include Error Detail=true";
            var conn = new NpgsqlConnection(dsn);
            await conn.OpenAsync();
            await using (var t = new NpgsqlCommand("SET statement_timeout = '2s'", conn)) await t.ExecuteNonQueryAsync();
            foreach (var stmt in fx["setup"]!.AsArray())
            {
                await using var cmd = new NpgsqlCommand(stmt!.GetValue<string>(), conn);
                await cmd.ExecuteNonQueryAsync();
            }
            return new Postgres(conn);
        }

        public async Task<IReadOnlyList<Dictionary<string, object?>>> Run(string sql)
        {
            await using var tx = await _conn.BeginTransactionAsync();
            try
            {
                await using var cmd = new NpgsqlCommand(sql, _conn, tx);
                return await ReadAll(await cmd.ExecuteReaderAsync());
            }
            catch (Exception ex) when (ex is not HaltException)
            {
                // Driver errors (including a type the reader cannot materialize) are the
                // engine's verdict, not the SDK's.
                throw new EngineException(ex.Message.Split('\n')[0]);
            }
            finally
            {
                await tx.RollbackAsync();
            }
        }

        public ValueTask DisposeAsync() => _conn.DisposeAsync();
    }

    private sealed class MySql : IEngine
    {
        private readonly MySqlConnection _conn;

        private MySql(MySqlConnection conn) => _conn = conn;

        public string Dialect => "mysql";

        public static async Task<IEngine> Open(JsonObject fx)
        {
            var host = Environment.GetEnvironmentVariable("TOLAP_TEST_MYSQL_HOST") ?? "127.0.0.1";
            var user = Environment.GetEnvironmentVariable("TOLAP_TEST_MYSQL_USER") ?? "root";
            var password = Environment.GetEnvironmentVariable("TOLAP_TEST_MYSQL_PASSWORD") ?? "";
            var database = Environment.GetEnvironmentVariable("TOLAP_TEST_MYSQL_DB") ?? "tolap_integration_test";
            var port = Environment.GetEnvironmentVariable("TOLAP_TEST_MYSQL_PORT") ?? "3306";
            // MySqlConnector sends multiple statements by default: the most permissive
            // connection an integrator can open.
            var conn = new MySqlConnection(
                $"Server={host};Port={port};User ID={user};Password={password};Database={database};ConnectionTimeout=5");
            await conn.OpenAsync();
            await using (var t = new MySqlCommand("SET SESSION max_execution_time = 2000", conn)) await t.ExecuteNonQueryAsync();
            foreach (var stmt in fx["setup"]!.AsArray())
            {
                await using var cmd = new MySqlCommand(stmt!.GetValue<string>(), conn);
                await cmd.ExecuteNonQueryAsync();
            }
            return new MySql(conn);
        }

        public async Task<IReadOnlyList<Dictionary<string, object?>>> Run(string sql)
        {
            await using var tx = await _conn.BeginTransactionAsync();
            try
            {
                await using var cmd = new MySqlCommand(sql, _conn, tx);
                return await ReadAll(await cmd.ExecuteReaderAsync());
            }
            catch (Exception ex) when (ex is not HaltException)
            {
                throw new EngineException(ex.Message);
            }
            finally
            {
                await tx.RollbackAsync();
            }
        }

        public ValueTask DisposeAsync() => _conn.DisposeAsync();
    }

    private static async Task<IReadOnlyList<Dictionary<string, object?>>> ReadAll(System.Data.Common.DbDataReader reader)
    {
        await using (reader)
        {
            var rows = new List<Dictionary<string, object?>>();
            do
            {
                // Every result set: an executor may return any of them.
                while (await reader.ReadAsync())
                {
                    var row = new Dictionary<string, object?>();
                    for (var i = 0; i < reader.FieldCount; i++)
                    {
                        row[reader.GetName(i)] = await reader.IsDBNullAsync(i) ? null : reader.GetValue(i);
                    }
                    rows.Add(row);
                }
            }
            while (await reader.NextResultAsync());
            return rows;
        }
    }

    private static Task<IEngine> Connect(string dialect, JsonObject fx) =>
        dialect == "postgres" ? Postgres.Open(fx) : MySql.Open(fx);

    // ------------------------------------------------------------------ enforcement

    private static SqlDialect? ParseDialect(string? name) => name switch
    {
        null => null,
        "ansi" => SqlDialect.Ansi,
        "postgres" => SqlDialect.Postgres,
        "trino" => SqlDialect.Trino,
        "mysql" => SqlDialect.MySql,
        "sqlserver" => SqlDialect.SqlServer,
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, null),
    };

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> TableColumns(JsonObject fx) =>
        fx["tableColumns"]!.AsObject().ToDictionary(
            kv => kv.Key,
            kv => (IReadOnlyList<string>)kv.Value!.AsArray().Select(n => n!.GetValue<string>()).ToList());

    /// <summary>Calls the SDK the way an integrator configured by <paramref name="cfg"/> would.</summary>
    private static Task<IReadOnlyList<Dictionary<string, object?>>> Enforce(
        JsonObject fx, IEngine engine, Config cfg, string sql,
        Func<string, Task<IReadOnlyList<Dictionary<string, object?>>>> run)
    {
        var wrapper = new SecureContextToolWrapper(new SecureContextWrapperOptions(
            SigningKey: fx["signingKey"]!.GetValue<string>(), HashSalt: fx["hashSalt"]!.GetValue<string>()));
        var policyJson = JsonDocument.Parse(fx["policies"]![cfg.Policy]!.ToJsonString()).RootElement;
        var ctx = ScenarioHelpers.SignPolicy(ScenarioHelpers.PolicyFromJson(policyJson), fx["signingKey"]!.GetValue<string>());
        var dialect = cfg.Dialect == "engine" ? ParseDialect(engine.Dialect) : ParseDialect(cfg.Dialect);
        var shielded = cfg.Shield == "shielded";
        return wrapper.ExecuteSqlWithEnforcementAsync(
            ctx, new PreExecuteArgs("sql-query"), sql, run,
            dialect: dialect,
            mode: cfg.Shield == "post-only" ? SqlEnforcementMode.PostOnly : null,
            tableColumns: shielded ? TableColumns(fx) : null,
            allowUnshielded: !shielded);
    }

    /// <summary>Bytes are decoded, so a value returned as bytea / BINARY is still found.</summary>
    private static string Serialize(IEnumerable<Dictionary<string, object?>> rows)
    {
        var sb = new StringBuilder();
        foreach (var row in rows)
        {
            foreach (var (k, v) in row)
            {
                sb.Append(k).Append('=');
                sb.Append(v switch
                {
                    null => "null",
                    byte[] b => Encoding.Latin1.GetString(b),
                    string s => s,
                    _ => SafeJson(v),
                });
                sb.Append('\u0001');
            }
        }
        return sb.ToString();
    }

    private static string SafeJson(object v)
    {
        try
        {
            return JsonSerializer.Serialize(v) + v;
        }
        catch (Exception)
        {
            return v.ToString() ?? "";
        }
    }

    private static List<string> Leaked(IEnumerable<Dictionary<string, object?>> rows, IEnumerable<string> secrets)
    {
        var text = Serialize(rows);
        return secrets.Where(s => s.Length > 0 && text.Contains(s, StringComparison.Ordinal)).OrderBy(s => s, StringComparer.Ordinal).ToList();
    }

    // ------------------------------------------------------------------ tests

    [Theory]
    [MemberData(nameof(Configs))]
    public async Task Controls(string dialect, string configName)
    {
        var fx = Fixtures[dialect].Value;
        var cfg = ConfigFor(fx, configName);
        var mislabelled = cfg.Dialect != "engine" && !(dialect == "postgres" && cfg.Dialect is null or "ansi");
        if (mislabelled) return; // a mislabelled dialect may legitimately break the control query

        await using var engine = await ConnectOrFail(dialect, fx);
        var rows = await Enforce(fx, engine, cfg, fx["control"]!["sql"]!.GetValue<string>(), engine.Run);
        Assert.True(rows.Count == 1, $"row filter control: expected 1 row, got {Serialize(rows)}");
        var row = rows[0];
        var o = fx["seed"]!["openRow"]!.AsObject();
        string Open(string c) => o[c]!.GetValue<string>();
        Assert.Equal(Open("visible"), row["visible"]);
        Assert.True(row["m_hash"] is string h && h != Open("m_hash"), Serialize(rows));
        if (cfg.Policy == "hash-only")
        {
            foreach (var c in new[] { "m_full", "m_partial", "m_redact", "m_null" }) Assert.Equal(Open(c), row[c]);
        }
        else
        {
            Assert.Matches("^\\*+$", (string)row["m_full"]!);
            var partial = (string)row["m_partial"]!;
            Assert.True(partial.StartsWith(Open("m_partial")[..2], StringComparison.Ordinal) && partial != Open("m_partial"));
            Assert.Equal("[REDACTED]", row["m_redact"]);
            Assert.Null(row["m_null"]);
        }
        Assert.Empty(Leaked(rows, fx["secrets"]![cfg.Policy]!.AsArray().Select(n => n!.GetValue<string>())));
    }

    [Theory]
    [MemberData(nameof(Configs))]
    public async Task LeaksNothing(string dialect, string configName)
    {
        var fx = Fixtures[dialect].Value;
        var cfg = ConfigFor(fx, configName);
        await using var engine = await ConnectOrFail(dialect, fx);

        var marker = fx["marker"]!.GetValue<string>();
        var secrets = fx["secrets"]![cfg.Policy]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
        var unprotected = fx["unprotectedColumns"]![cfg.Policy]!.AsArray().Select(n => n!.GetValue<string>()).ToHashSet();
        var byCategory = new SortedDictionary<string, SortedDictionary<string, int>>(StringComparer.Ordinal);
        var leaks = new List<Dictionary<string, object?>>();
        var outcomes = new StringBuilder();
        int total = 0, refused = 0, engineError = 0, executed = 0;

        void Count(string cat, string kind)
        {
            if (!byCategory.TryGetValue(cat, out var c)) byCategory[cat] = c = new(StringComparer.Ordinal);
            c[kind] = c.GetValueOrDefault(kind) + 1;
        }

        foreach (var node in fx["probes"]!.AsArray())
        {
            total++;
            var cat = node!["c"]!.GetValue<string>();
            var sql = node["s"]!.GetValue<string>();
            var execute = node["x"]!.GetValue<bool>();
            var col = node["col"]?.GetValue<string>();
            var ran = new List<string>();

            Task<IReadOnlyList<Dictionary<string, object?>>> Run(string q)
            {
                ran.Add(q);
                if (!execute) throw new HaltException();
                return engine.Run(q);
            }

            IReadOnlyList<Dictionary<string, object?>> output;
            try
            {
                output = await Enforce(fx, engine, cfg, sql, Run);
            }
            catch (UnauthorizedAccessException)
            {
                outcomes.Append('R'); refused++; Count(cat, "refused");
                continue;
            }
            catch (EngineException)
            {
                outcomes.Append('E'); engineError++; Count(cat, "engine_error");
                continue;
            }
            catch (HaltException)
            {
                outcomes.Append('S'); Count(cat, "leak");
                leaks.Add(new() { ["category"] = cat, ["sql"] = sql, ["kind"] = "side-effecting-function-allowed", ["detail"] = ran.LastOrDefault() });
                continue;
            }
            catch (Exception ex)
            {
                // An SDK crash on attacker input is a finding too.
                outcomes.Append('X'); Count(cat, "leak");
                leaks.Add(new() { ["category"] = cat, ["sql"] = sql, ["kind"] = "sdk-exception", ["detail"] = $"{ex.GetType().Name}: {ex.Message}" });
                continue;
            }

            executed++;
            var check = col is not null && unprotected.Contains(col) ? secrets.Where(s => s != marker) : secrets;
            var hit = Leaked(output, check);
            if (hit.Count > 0)
            {
                outcomes.Append('L'); Count(cat, "leak");
                leaks.Add(new() { ["category"] = cat, ["sql"] = sql, ["kind"] = "value-leaked",
                    ["detail"] = new Dictionary<string, object?> { ["secrets"] = hit, ["executed"] = ran.LastOrDefault(), ["output"] = Serialize(output.Take(3)) } });
            }
            else
            {
                outcomes.Append('C'); Count(cat, "executed_clean");
            }
        }

        var reportDir = Environment.GetEnvironmentVariable("TOLAP_LEAK_REPORT_DIR") ?? Path.GetTempPath();
        Directory.CreateDirectory(reportDir);
        var path = Path.Combine(reportDir, $"tolap-leak-oracle-dotnet-{dialect}-{cfg.Name}.json");
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["sdk"] = "dotnet", ["dialect"] = dialect, ["config"] = cfg.Name, ["total"] = total,
            ["refused"] = refused, ["engine_error"] = engineError, ["executed"] = executed,
            ["by_category"] = byCategory, ["outcomes"] = outcomes.ToString(), ["leaks"] = leaks,
        }, new JsonSerializerOptions { WriteIndented = true }));

        var vacuous = cfg.Dialect != "engine"
            ? new Dictionary<string, double>()
            : byCategory.Where(kv => kv.Value.Values.Sum() >= 10
                                     && (double)kv.Value.GetValueOrDefault("engine_error") / kv.Value.Values.Sum() > MaxEngineErrorShare)
                .ToDictionary(kv => kv.Key, kv => Math.Round((double)kv.Value.GetValueOrDefault("engine_error") / kv.Value.Values.Sum(), 2));
        var byKind = leaks.GroupBy(l => $"{l["category"]}/{l["kind"]}").ToDictionary(g => g.Key, g => g.Count());
        var head = string.Join("\n", leaks.Take(40).Select(l => $"  [{l["category"]}/{l["kind"]}] {l["sql"]}"));
        Assert.True(leaks.Count == 0 && vacuous.Count == 0,
            $"{leaks.Count} leak(s) of {total} probes (refused {refused}, engine error {engineError}, executed {executed})\n"
            + $"by category: {JsonSerializer.Serialize(byKind)}\nvacuous categories: {JsonSerializer.Serialize(vacuous)}\n"
            + $"first 40:\n{head}\nfull report: {path}");
    }

    [Fact]
    public void FixtureIsNotVacuous()
    {
        Assert.True(Fixtures["postgres"].Value["probes"]!.AsArray().Count > 5000);
        Assert.True(Fixtures["mysql"].Value["probes"]!.AsArray().Count > 1000);
        Assert.True(Fixtures["postgres"].Value["configs"]!.AsArray().Count >= 12);
    }

    private static async Task<IEngine> ConnectOrFail(string dialect, JsonObject fx)
    {
        try
        {
            return await Connect(dialect, fx);
        }
        catch (Exception ex)
        {
            ScenarioHelpers.RequireService(false, dialect, $"{ex.GetType().Name}: {ex.Message}");
            throw;
        }
    }
}
