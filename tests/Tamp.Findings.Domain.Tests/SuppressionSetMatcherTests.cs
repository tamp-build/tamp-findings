using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Tests;

/// <summary>
/// Suppression sets in the matcher (TFND-314, ADR 0021): coverage, tenancy, the hard exclusions,
/// the review lifecycle and detachment — all through the one entry point every caller uses.
/// </summary>
public class SuppressionSetMatcherTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid ClientA = Guid.NewGuid();
    private static readonly Guid ProjectA1 = Guid.NewGuid();
    private static readonly Guid ProjectA2 = Guid.NewGuid();
    private static readonly Guid ClientB = Guid.NewGuid();
    private static readonly Guid ProjectB1 = Guid.NewGuid();

    private static readonly SuppressionTarget AtA1 = new(ClientA, ProjectA1);
    private static readonly SuppressionTarget AtA2 = new(ClientA, ProjectA2);
    private static readonly SuppressionTarget AtB1 = new(ClientB, ProjectB1);

    private static FindingFacts Facts(
        string rule = "typescript:S2245", string? path = "renderer/src/celebration.ts",
        Severity severity = Severity.Medium, ScannerKind scanner = ScannerKind.SonarQube, string? sub = null) =>
        new(Guid.NewGuid(), scanner, rule, path, severity, sub);

    private static SuppressionSet Set(
        string name = "Cosmetic randomness",
        DateTimeOffset? reviewBy = null,
        ScannerKind? scanner = null,
        string glob = "**/celebration.ts",
        params SuppressionSetAttachment[] attachments)
    {
        var set = new SuppressionSet { Name = name, Justification = "outcomes are dealt server-side", ReviewBy = reviewBy };
        set.Entries.Add(new SuppressionSetEntry
        {
            SetId = set.Id, RuleIds = ["typescript:S2245", "javascript:S2245"], PathGlob = glob, Scanner = scanner,
        });
        set.Entries.Add(new SuppressionSetEntry
        {
            SetId = set.Id, RuleIds = ["typescript:S2245"], PathGlob = "cardfx/src/{sounds,ticks}.ts",
        });
        foreach (var a in attachments) { a.SetId = set.Id; set.Attachments.Add(a); }
        return set;
    }

    private static SuppressionSetAttachment ToClient(Guid client, DateTimeOffset? detached = null) =>
        new() { ClientId = client, Reason = "r", AttachedByLogin = "x", DetachedAt = detached };

    private static SuppressionSetAttachment ToProject(Guid client, Guid project) =>
        new() { ClientId = client, ProjectId = project, Reason = "r", AttachedByLogin = "x" };

    private static SuppressionPool Pool(SuppressionSet set, params string[] kev) => new([], [set], kev);

    // ---- coverage ------------------------------------------------------------------------------

    [Fact]
    public void An_entry_matching_rule_and_path_covers_and_names_itself()
    {
        var set = Set(attachments: ToClient(ClientA));
        var by = SuppressionMatcher.Explain(Pool(set), AtA1, Facts(), Now);

        Assert.NotNull(by);
        Assert.Same(set, by!.Set);
        Assert.Equal("**/celebration.ts", by.Entry!.PathGlob);
        Assert.Equal("suppression set \"Cosmetic randomness\" (typescript:S2245, javascript:S2245 in **/celebration.ts)", by.Describe());
    }

    [Theory]
    [InlineData("javascript:S2245", "renderer/src/celebration.ts", true)]   // any of the entry's rule ids
    [InlineData("typescript:S2245", "cardfx/src/ticks.ts", true)]          // the second entry
    [InlineData("javascript:S2245", "cardfx/src/ticks.ts", false)]         // second entry names only typescript
    [InlineData("typescript:S2068", "renderer/src/celebration.ts", false)] // another rule in the same file
    [InlineData("typescript:s2245", "renderer/src/celebration.ts", false)] // rule ids are exact
    [InlineData("typescript:S2245", "renderer/src/game.ts", false)]        // the same rule elsewhere
    [InlineData("typescript:S2245", null, false)]                           // no path, nothing to match
    public void Rule_and_path_must_both_match(string rule, string? path, bool covered)
    {
        var pool = Pool(Set(attachments: ToClient(ClientA)));
        Assert.Equal(covered, SuppressionMatcher.AnyCovers(pool, AtA1, Facts(rule, path), Now));
    }

    [Fact]
    public void An_entry_with_a_scanner_matches_only_that_scanner()
    {
        var pool = Pool(Set(scanner: ScannerKind.SonarQube, attachments: ToClient(ClientA)));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(scanner: ScannerKind.SonarQube), Now));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(scanner: ScannerKind.ESLint), Now));
    }

    [Fact]
    public void A_stored_glob_that_no_longer_validates_matches_nothing()
    {
        var pool = Pool(Set(glob: "**/*", attachments: ToClient(ClientA)));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(path: "anything/celebration.ts"), Now));
    }

    // ---- tenancy -------------------------------------------------------------------------------

    [Fact]
    public void A_client_attachment_reaches_every_project_of_that_client_and_nothing_else()
    {
        var pool = Pool(Set(attachments: ToClient(ClientA)));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(), Now));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA2, Facts(), Now));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtB1, Facts(), Now));
    }

    [Fact]
    public void A_project_attachment_does_not_reach_a_sibling_project()
    {
        var pool = Pool(Set(attachments: ToProject(ClientA, ProjectA1)));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(), Now));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA2, Facts(), Now));
    }

    [Fact]
    public void A_project_attachment_naming_a_foreign_project_under_the_right_client_reaches_nothing()
    {
        // The attachment's client is checked, not just its project id.
        var pool = Pool(Set(attachments: ToProject(ClientB, ProjectA1)));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(), Now));
    }

    [Fact]
    public void A_set_attached_nowhere_covers_nothing() =>
        Assert.False(SuppressionMatcher.AnyCovers(Pool(Set()), AtA1, Facts(), Now));

    // ---- the review lifecycle and detachment ---------------------------------------------------

    [Fact]
    public void A_set_past_its_review_date_stops_applying()
    {
        var lapsed = Pool(Set(reviewBy: Now.AddDays(-1), attachments: ToClient(ClientA)));
        var live = Pool(Set(reviewBy: Now.AddDays(1), attachments: ToClient(ClientA)));
        var atTheInstant = Pool(Set(reviewBy: Now, attachments: ToClient(ClientA)));

        Assert.False(SuppressionMatcher.AnyCovers(lapsed, AtA1, Facts(), Now));
        Assert.True(SuppressionMatcher.AnyCovers(live, AtA1, Facts(), Now));
        Assert.False(SuppressionMatcher.AnyCovers(atTheInstant, AtA1, Facts(), Now));
    }

    [Fact]
    public void A_detached_attachment_stops_applying_while_another_still_does()
    {
        var detached = Pool(Set(attachments: ToClient(ClientA, detached: Now.AddMinutes(-5))));
        Assert.False(SuppressionMatcher.AnyCovers(detached, AtA1, Facts(), Now));

        var both = Pool(Set(attachments: [ToClient(ClientA, detached: Now.AddMinutes(-5)), ToProject(ClientA, ProjectA1)]));
        Assert.True(SuppressionMatcher.AnyCovers(both, AtA1, Facts(), Now));
        Assert.False(SuppressionMatcher.AnyCovers(both, AtA2, Facts(), Now));
    }

    [Fact]
    public void IgnoreLifecycle_still_finds_the_entry_of_a_lapsed_or_detached_set()
    {
        var set = Set(reviewBy: Now.AddDays(-1), attachments: ToClient(ClientA, detached: Now.AddDays(-2)));
        Assert.Null(SuppressionMatcher.SetEntryCovering(set, AtA1, Facts(), new HashSet<string>(), Now));
        Assert.NotNull(SuppressionMatcher.SetEntryCovering(set, AtA1, Facts(), new HashSet<string>(), Now, ignoreLifecycle: true));
    }

    // ---- the hard exclusions -------------------------------------------------------------------

    [Fact]
    public void A_set_never_dismisses_anything_critical()
    {
        var pool = Pool(Set(attachments: ToClient(ClientA)));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(severity: Severity.Critical), Now));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, Facts(severity: Severity.High), Now));
        Assert.Equal("Critical severity", SuppressionMatcher.SetExclusion(Facts(severity: Severity.Critical), new HashSet<string>()));
    }

    [Theory]
    [InlineData(ScannerKind.TruffleHog, null)]
    [InlineData(ScannerKind.Trivy, "secret")]
    public void A_set_never_dismisses_a_verified_secret(ScannerKind scanner, string? sub)
    {
        var set = new SuppressionSet { Name = "secrets", Justification = "j" };
        set.Entries.Add(new SuppressionSetEntry { RuleIds = ["AWS"], PathGlob = "tests/fixtures/**" });
        set.Attachments.Add(ToClient(ClientA));
        var pool = new SuppressionPool([], [set]);

        var verified = Facts("AWS", "tests/fixtures/keys.txt", Severity.Critical, scanner, sub);
        var unverified = Facts("AWS", "tests/fixtures/keys.txt", Severity.High, scanner, sub);

        Assert.True(SuppressionMatcher.IsVerifiedSecret(verified));
        Assert.Equal("a verified (live) secret", SuppressionMatcher.SetExclusion(verified, new HashSet<string>()));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, verified, Now));
        // A pattern match the scanner could not verify is ordinary noise a set may explain.
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, unverified, Now));
    }

    [Fact]
    public void A_set_never_dismisses_a_kev_listed_vulnerability_whatever_its_case()
    {
        var set = new SuppressionSet { Name = "cves", Justification = "j" };
        set.Entries.Add(new SuppressionSetEntry { RuleIds = ["CVE-2021-44228", "cve-2099-0001", "CVE-2020-1234"], PathGlob = "**/package-lock.json" });
        set.Attachments.Add(ToClient(ClientA));
        var pool = new SuppressionPool([], [set], ["CVE-2021-44228", "CVE-2099-0001"]);

        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts("CVE-2021-44228", "web/package-lock.json", Severity.High, ScannerKind.OsvScanner), Now));
        Assert.False(SuppressionMatcher.AnyCovers(pool, AtA1, Facts("cve-2099-0001", "web/package-lock.json", Severity.Low, ScannerKind.OsvScanner), Now));
        Assert.True(SuppressionMatcher.AnyCovers(pool, AtA1, Facts("CVE-2020-1234", "web/package-lock.json", Severity.High, ScannerKind.OsvScanner), Now));
        Assert.Equal("KEV-listed", SuppressionMatcher.SetExclusion(Facts("CVE-2021-44228"), pool.KevListed));
    }

    [Fact]
    public void The_exclusions_bind_sets_only_a_person_can_still_suppress_a_critical_finding()
    {
        // A SingleFinding suppression is a named person's decision about this finding: the
        // exclusions exist so that stays the ONLY way, not to make it impossible.
        var findingId = Guid.NewGuid();
        var person = new Suppression
        {
            Scope = SuppressionScope.SingleFinding, FindingId = findingId, ClientId = ClientA, ProjectId = ProjectA1,
            CreatedByUserId = Guid.NewGuid(), Reason = "risk owner signed it", ExpiresAt = Now.AddDays(30),
        };
        var pool = new SuppressionPool([person], [Set(attachments: ToClient(ClientA))]);
        var critical = new FindingFacts(findingId, ScannerKind.SonarQube, "typescript:S2245", "renderer/src/celebration.ts", Severity.Critical, null);

        var by = SuppressionMatcher.Explain(pool, AtA1, critical, Now);
        Assert.Same(person, by!.Suppression);
        Assert.Equal("SingleFinding suppression", by.Describe());
    }

    // ---- order and stability -------------------------------------------------------------------

    [Fact]
    public void Plain_suppressions_are_consulted_before_sets_and_sets_in_name_order()
    {
        var b = Set(name: "B set", attachments: ToClient(ClientA));
        var a = Set(name: "A set", attachments: ToClient(ClientA));
        var pool = new SuppressionPool([], [b, a]);
        Assert.Equal("A set", SuppressionMatcher.Explain(pool, AtA1, Facts(), Now)!.Set!.Name);

        Assert.Null(SuppressionMatcher.Explain(SuppressionPool.Empty, AtA1, Facts(), Now));
    }

    [Fact]
    public void Entry_describe_names_the_scanner_when_it_has_one()
    {
        var e = new SuppressionSetEntry { RuleIds = ["r1", "r2"], PathGlob = "src/**", Scanner = ScannerKind.Roslyn };
        Assert.Equal("r1, r2 in src/** (Roslyn)", e.Describe());
        Assert.True(new SuppressionSet { Name = "n", Justification = "j" }.IsLive(Now));
    }

    [Fact]
    public void FindingFacts_of_a_finding_carries_what_the_exclusions_read()
    {
        var f = new Finding
        {
            Hash = "h", RuleId = "r", Title = "t", Scanner = ScannerKind.Trivy, Severity = Severity.Critical,
            SubCategory = "secret", FilePath = "a/b",
        };
        var facts = FindingFacts.Of(f);
        Assert.Equal(f.Id, facts.FindingId);
        Assert.True(SuppressionMatcher.IsVerifiedSecret(facts));
    }
}
