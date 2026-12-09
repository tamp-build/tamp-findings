using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace Tamp.Findings.Api.Tests;

/// <summary>
/// TFND-281: the host used to fall back to a hard-coded localhost:5544 database when no connection string
/// was configured, so a typo'd env var or an unmounted secret started the API against a developer's test
/// database. It must now refuse to start, and say which setting is missing.
/// </summary>
public class DatabaseConfigurationTests
{
    [Fact]
    public void Host_without_a_connection_string_fails_fast_naming_the_setting()
    {
        using var factory = new UnconfiguredDatabaseFactory();

        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());

        var cause = ex;
        while (cause is not InvalidOperationException && cause.InnerException is not null)
            cause = cause.InnerException;
        Assert.IsType<InvalidOperationException>(cause);
        Assert.Contains("ConnectionStrings:Findings is not set", cause.Message, StringComparison.Ordinal);
        Assert.Contains("ConnectionStrings__Findings", cause.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Development_config_still_supplies_the_local_dev_database()
    {
        // The dev value moved from code to appsettings.Development.json; dotnet run and dotnet ef (both
        // Development) depend on it being there.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Tamp.Findings.slnx")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        var path = Path.Combine(dir.FullName, "src", "Tamp.Findings.Api", "appsettings.Development.json");
        var config = new ConfigurationBuilder().AddJsonFile(path).Build();

        Assert.Contains("Port=5544", config["ConnectionStrings:Findings"], StringComparison.Ordinal);
    }

    /// <summary>
    /// Production environment (so appsettings.Development.json does not load) with both accepted settings
    /// blanked HOST-LOCALLY — a developer's or CI runner's TAMP_FINDINGS_DB must not leak in and make the
    /// host start.
    /// </summary>
    private sealed class UnconfiguredDatabaseFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("ConnectionStrings:Findings", "");
            builder.UseSetting("TAMP_FINDINGS_DB", "");
        }
    }
}
