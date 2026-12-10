using System.Security.Cryptography;
using System.Text;
using Tamp.Findings.Application.Feeds;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.Tests;

// TFND-310: when a feed counts as current, and the pieces of the offline import that need no database.
public class FeedRulesTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void A_feed_synced_recently_is_current()
    {
        Assert.Equal(FeedReading.Ok, FeedStatusService.Evaluate("KEV feed", true, Now.AddHours(-20), 30, Now));
    }

    [Fact]
    public void A_disabled_feed_is_not_current_however_fresh_its_data()
    {
        var r = FeedStatusService.Evaluate("KEV feed", false, Now, 30, Now);
        Assert.False(r.Current);
        Assert.Equal("the KEV feed is turned off on this instance", r.Reason);
    }

    [Fact]
    public void A_feed_that_never_synced_is_not_current()
    {
        var r = FeedStatusService.Evaluate("KEV feed", true, null, 30, Now);
        Assert.False(r.Current);
        Assert.Equal("the KEV feed has never synced or been imported", r.Reason);
    }

    [Fact]
    public void A_feed_older_than_its_limit_is_not_current_and_says_how_old()
    {
        var r = FeedStatusService.Evaluate("KEV feed", true, Now.AddDays(-41), 30, Now);
        Assert.False(r.Current);
        Assert.Equal("the KEV feed was last updated 41 days ago, past the 30-day limit", r.Reason);
        // Exactly at the limit is still current.
        Assert.True(FeedStatusService.Evaluate("KEV feed", true, Now.AddDays(-30), 30, Now).Current);
    }

    [Fact]
    public void A_max_age_of_zero_turns_the_age_rule_off()
    {
        Assert.True(FeedStatusService.Evaluate("KEV feed", true, Now.AddDays(-4000), 0, Now).Current);
    }

    [Fact]
    public void A_multi_part_feed_is_as_current_as_its_least_current_part()
    {
        var fresh = new FeedPartStatus("NuGet", Now.AddDays(-1));
        Assert.True(FeedStatusService.EvaluateParts("malicious-package feed", true, [fresh, new("npm", Now)], 30, Now).Current);

        var never = FeedStatusService.EvaluateParts("malicious-package feed", true, [fresh, new("npm", null)], 30, Now);
        Assert.Equal("the malicious-package feed for npm has never synced or been imported", never.Reason);

        var old = FeedStatusService.EvaluateParts("malicious-package feed", true, [new("NuGet", Now.AddDays(-50)), new("npm", Now)], 30, Now);
        Assert.Contains("for NuGet was last updated 50 days ago", old.Reason);

        Assert.Contains("turned off", FeedStatusService.EvaluateParts("malicious-package feed", false, [fresh], 30, Now).Reason);
    }

    [Fact]
    public void Defaults_are_the_urls_the_code_used_before_they_were_configurable()
    {
        var o = new FeedOptions();
        Assert.True(o.Kev.Enabled && o.MaliciousPackages.Enabled && o.Enrichment.Enabled);
        Assert.Equal("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", o.Kev.Url);
        Assert.Equal("https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", o.MaliciousPackages.ArchiveUrl("npm"));
        Assert.Equal("https://azuresearch-usnc.nuget.org/query", o.Enrichment.NuGetSearchUrl);
        Assert.Equal("https://api.nuget.org/v3/registration5-semver1", o.Enrichment.NuGetRegistrationUrl);
        Assert.Equal("https://registry.npmjs.org", o.Enrichment.NpmRegistryUrl);
        Assert.Equal(30, o.Kev.MaxAgeDays);
        Assert.Equal(30, o.MaliciousPackages.MaxAgeDays);
    }

    [Theory]
    [InlineData("https://mirror.internal/osv/", "https://mirror.internal/osv/NuGet/all.zip")]
    [InlineData("http://mirror.internal/osv", "http://mirror.internal/osv/NuGet/all.zip")]
    [InlineData("", null)]
    [InlineData("  ", null)]
    [InlineData(null, null)]
    public void The_archive_url_follows_the_osv_bucket_layout_and_empty_means_offline(string? baseUrl, string? expected)
    {
        Assert.Equal(expected, new MaliciousPackageFeedOptions { BaseUrl = baseUrl }.ArchiveUrl("NuGet"));
    }

    [Fact]
    public void The_readings_cache_expires_and_can_be_dropped()
    {
        var cache = new FeedReadingsCache();
        var r = new FeedReadings(FeedReading.Ok, FeedReading.Ok, Now);
        Assert.Null(cache.Get(Now));
        cache.Set(r);
        Assert.Same(r, cache.Get(Now.AddSeconds(30)));
        Assert.Null(cache.Get(Now + FeedReadingsCache.Lifetime));
        cache.Set(r);
        cache.Invalidate();
        Assert.Null(cache.Get(Now));
    }

    [Fact]
    public async Task Staging_copies_the_stream_hashes_it_and_deletes_on_dispose()
    {
        var bytes = Encoding.UTF8.GetBytes("""{"vulnerabilities":[]}""");
        string path;
        using (var file = await StagedFeedFile.StageAsync(new MemoryStream(bytes), 1024, "test", CancellationToken.None))
        {
            path = file.Path;
            Assert.Equal(bytes.Length, file.Length);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), file.Sha256);
            Assert.Equal(bytes, await File.ReadAllBytesAsync(path));
        }
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task Staging_refuses_a_stream_over_the_cap_and_leaves_nothing_behind()
    {
        var before = Directory.GetFiles(Path.GetTempPath(), "captest-*").Length;
        var ex = await Assert.ThrowsAsync<FeedFileTooLargeException>(() =>
            StagedFeedFile.StageAsync(new MemoryStream(new byte[300_000]), 200_000, "captest", CancellationToken.None));
        Assert.Equal(200_000, ex.MaxBytes);
        Assert.Equal(before, Directory.GetFiles(Path.GetTempPath(), "captest-*").Length);
    }

    [Fact]
    public void Audit_subjects_fit_the_column()
    {
        Assert.Equal("feed:kev", FeedAudit.Subject(FeedKeys.Kev));
        Assert.Equal("feed:osv-malicious:npm", FeedAudit.Subject(FeedKeys.MaliciousPackages, "npm"));
        Assert.All(FeedKeys.MaliciousEcosystems, e => Assert.True(FeedAudit.Subject(FeedKeys.MaliciousPackages, e).Length <= 60));
    }
}
