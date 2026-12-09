using Npgsql;

namespace Tamp.Findings.Integration.Tests;

/// <summary>
/// Holds a page's load open on purpose, so "what if something happens WHILE it loads" is a
/// deterministic test rather than a 1-in-909 one (TFND-286).
///
/// <see cref="LockAsync"/> takes ACCESS EXCLUSIVE on a table from a connection of its own; a
/// page query that reads the table is sent and then waits server-side. The page's own
/// connections carry an application name (<see cref="Tag"/>), so <see cref="WaitAsync"/> can
/// ask pg_stat_activity for exactly them, not the fixture host's background workers, which
/// read the same tables on their own schedules.
/// </summary>
internal static class ParkedQuery
{
    public static string NewApp() => $"tfnd286-{Guid.NewGuid():N}"[..20];

    public static string Tag(string connectionString, string app) =>
        new NpgsqlConnectionStringBuilder(connectionString) { ApplicationName = app }.ConnectionString;

    // Every connection of the helper's own is unpooled: disposing it is a physical close, so
    // nothing it opened is left idle in a pool holding one of CI's 100 server slots, and the
    // lock cannot outlive a failed test inside a pooled connector.
    private static string Unpooled(string connectionString) =>
        new NpgsqlConnectionStringBuilder(connectionString) { Pooling = false }.ConnectionString;

    /// <summary>Released by disposing the returned connection.</summary>
    public static async Task<NpgsqlConnection> LockAsync(string connectionString, string table)
    {
        var c = new NpgsqlConnection(Unpooled(connectionString));
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"BEGIN; LOCK TABLE \"{table}\" IN ACCESS EXCLUSIVE MODE;", c);
        await cmd.ExecuteNonQueryAsync();
        return c;
    }

    /// <summary>Wait until <paramref name="count"/> of the tagged connections are parked on a lock.</summary>
    public static async Task WaitAsync(string connectionString, string app, int count = 1)
    {
        await using var c = new NpgsqlConnection(Unpooled(connectionString));
        await c.OpenAsync();
        // Generous: the first test in a run pays for host start-up and a cold pool.
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (DateTime.UtcNow < deadline)
        {
            if (await CountAsync(c, app, "wait_event_type = 'Lock'") >= count) return;
            await Task.Delay(25);
        }
        Assert.Fail($"Fewer than {count} of the page's queries reached the locked table. Its sessions: {await DescribeAsync(c, app)}");
    }

    private static async Task<string> DescribeAsync(NpgsqlConnection c, string app)
    {
        await using var cmd = new NpgsqlCommand(
            "SELECT string_agg(coalesce(state,'?') || '/' || coalesce(wait_event_type,'-') || ': ' || left(query, 80), ' | ') " +
            "FROM pg_stat_activity WHERE application_name = @app", c);
        cmd.Parameters.AddWithValue("app", app);
        return (await cmd.ExecuteScalarAsync()) as string ?? "none";
    }

    /// <summary>Wait until none of the tagged connections is still running a statement.</summary>
    public static Task<long> SettleAsync(string connectionString, string app) =>
        WaitForNoneAsync(connectionString, app, "state = 'active'");

    /// <summary>
    /// Wait until the tagged connections are gone altogether — the page's pool closed, not
    /// merely idle. An idle pooled connection still holds one of the server's slots.
    /// </summary>
    public static Task<long> ClosedAsync(string connectionString, string app) =>
        WaitForNoneAsync(connectionString, app, "true");

    private static async Task<long> WaitForNoneAsync(string connectionString, string app, string where)
    {
        await using var c = new NpgsqlConnection(Unpooled(connectionString));
        await c.OpenAsync();
        var deadline = DateTime.UtcNow.AddSeconds(10);
        long n;
        do
        {
            n = await CountAsync(c, app, where);
            if (n == 0) break;
            await Task.Delay(50);
        } while (DateTime.UtcNow < deadline);
        return n;
    }

    private static async Task<long> CountAsync(NpgsqlConnection c, string app, string where)
    {
        await using var cmd = new NpgsqlCommand(
            $"SELECT count(*) FROM pg_stat_activity WHERE application_name = @app AND {where}", c);
        cmd.Parameters.AddWithValue("app", app);
        return (long)(await cmd.ExecuteScalarAsync())!;
    }
}
