using Microsoft.Extensions.Configuration;
using Tamp.Findings.Application.Feeds;

namespace Tamp.Findings.Api.Tests;

// TFND-310: the "Feeds" section binds the way Program.cs reads it — including the empty URL that puts a
// feed into offline-import mode, which is how an air-gapped operator turns the outbound call off.
public class FeedOptionsBindingTests
{
    private static FeedOptions Bind(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build()
            .GetSection(FeedOptions.Section).Get<FeedOptions>() ?? new FeedOptions();

    [Fact]
    public void Nothing_set_keeps_every_default()
    {
        var o = Bind([]);
        Assert.Equal(KevFeedOptions.DefaultUrl, o.Kev.Url);
        Assert.Equal(MaliciousPackageFeedOptions.DefaultBaseUrl, o.MaliciousPackages.BaseUrl);
        Assert.Equal(RegistryEnrichmentOptions.DefaultNpmRegistryUrl, o.Enrichment.NpmRegistryUrl);
    }

    [Fact]
    public void A_partial_section_overrides_only_what_it_names()
    {
        var o = Bind(new()
        {
            ["Feeds:Kev:Url"] = "https://mirror.internal/kev.json",
            ["Feeds:Kev:MaxAgeDays"] = "60",
            ["Feeds:MaliciousPackages:Enabled"] = "false",
            ["Feeds:Enrichment:NuGetSearchUrl"] = "https://nuget.internal/query",
        });
        Assert.Equal("https://mirror.internal/kev.json", o.Kev.Url);
        Assert.Equal(60, o.Kev.MaxAgeDays);
        Assert.True(o.Kev.Enabled);
        Assert.False(o.MaliciousPackages.Enabled);
        Assert.Equal(MaliciousPackageFeedOptions.DefaultBaseUrl, o.MaliciousPackages.BaseUrl);
        Assert.Equal("https://nuget.internal/query", o.Enrichment.NuGetSearchUrl);
        Assert.Equal(RegistryEnrichmentOptions.DefaultNuGetRegistrationUrl, o.Enrichment.NuGetRegistrationUrl);
    }

    [Fact]
    public void An_empty_url_binds_as_empty_so_the_feed_is_import_only()
    {
        var o = Bind(new() { ["Feeds:Kev:Url"] = "", ["Feeds:MaliciousPackages:BaseUrl"] = "" });
        Assert.True(string.IsNullOrEmpty(o.Kev.Url));
        Assert.Null(o.MaliciousPackages.ArchiveUrl("npm"));
    }
}
