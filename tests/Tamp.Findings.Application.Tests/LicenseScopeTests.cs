using Tamp.Findings.Application.Licensing;
using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Tests;

// TFND-275: which SBOM components are licence obligations. The purls below are the
// exact shapes Syft emitted for tamp-findings build be159b0.
public class LicenseScopeTests
{
    private const string Project = "tamp-findings";

    [Theory]
    [InlineData("pkg:nuget/tamp.findings.api", "tamp.findings.api")]
    [InlineData("pkg:nuget/tamp-findings-gate", "tamp-findings-gate")]
    [InlineData("pkg:nuget/TampFindings.Web", "TampFindings.Web")]
    [InlineData("pkg:nuget/Tamp.Findings", "Tamp.Findings")]
    public void Versionless_project_references_under_the_project_name_are_first_party(string purl, string name) =>
        Assert.Equal(LicenseScopeKind.FirstParty, LicenseScope.Classify(purl, name, declaredDev: false, Project));

    [Theory]
    // Versioned: a registry package, whatever it is called.
    [InlineData("pkg:nuget/Tamp.Findings.Client@1.2.0", "Tamp.Findings.Client")]
    // Versionless but not ours: an unpinned requirements.txt line is third-party.
    [InlineData("pkg:pypi/requests", "requests")]
    // Prefix without a separator boundary is a different name.
    [InlineData("pkg:nuget/tampfindingsx", "tampfindingsx")]
    public void Either_signal_alone_does_not_make_a_component_first_party(string purl, string name) =>
        Assert.Equal(LicenseScopeKind.Shipped, LicenseScope.Classify(purl, name, declaredDev: false, Project));

    [Fact]
    public void A_project_name_too_short_to_mean_anything_claims_nothing() =>
        Assert.Equal(LicenseScopeKind.Shipped, LicenseScope.Classify("pkg:npm/ab-core", "ab-core", false, "AB"));

    [Theory]
    [InlineData("pkg:github/actions/checkout@v7.0.1")]
    [InlineData("pkg:github/docker/build-push-action@v7.4.0")]
    [InlineData("pkg:githubactions/actions/cache@v6.1.0")]
    public void Github_actions_are_build_time_even_when_declared_dev(string purl)
    {
        Assert.Equal(LicenseScopeKind.BuildTime, LicenseScope.Classify(purl, "x", declaredDev: false, Project));
        Assert.Equal(LicenseScopeKind.BuildTime, LicenseScope.Classify(purl, "x", declaredDev: true, Project));
    }

    [Theory]
    [InlineData("pkg:npm/@scope/name", false)]
    [InlineData("pkg:npm/@scope/name@1.0.0", true)]
    [InlineData("pkg:npm/%40scope/name@1.0.0", true)]
    [InlineData("pkg:nuget/x?repository_url=https://a@b", false)]
    [InlineData("pkg:maven/g/a@1#sub/path", true)]
    public void A_purl_version_is_read_from_the_last_segment_only(string purl, bool hasVersion) =>
        Assert.Equal(hasVersion, LicenseScope.HasVersion(purl));

    [Fact]
    public void The_declared_dev_flag_is_honoured_only_for_uncertainty_never_for_a_bad_licence()
    {
        // A caller's label can take an unknown out of the unknown-percentage …
        Assert.False(LicenseScope.Counts(LicenseScopeKind.DeclaredDev, LicensePolicy.Tier.Unknown));
        Assert.False(LicenseScope.Counts(LicenseScopeKind.DeclaredDev, LicensePolicy.Tier.Permissive));
        // … but a GPL package does not vanish because someone called it dev-only (TFND-203 principle).
        Assert.True(LicenseScope.Counts(LicenseScopeKind.DeclaredDev, LicensePolicy.Tier.Denied));
        Assert.True(LicenseScope.Counts(LicenseScopeKind.DeclaredDev, LicensePolicy.Tier.StrongCopyleft));
        Assert.False(LicenseScope.IsObligation(LicenseScopeKind.DeclaredDev));
    }

    [Theory]
    [InlineData(LicenseScopeKind.FirstParty)]
    [InlineData(LicenseScopeKind.BuildTime)]
    public void First_party_and_ci_actions_never_count(LicenseScopeKind scope)
    {
        Assert.False(LicenseScope.IsObligation(scope));
        Assert.False(LicenseScope.Counts(scope, LicensePolicy.Tier.Denied));
        Assert.False(LicenseScope.Counts(scope, LicensePolicy.Tier.Unknown));
    }

    [Fact]
    public void A_shipped_component_counts_at_every_tier()
    {
        Assert.True(LicenseScope.IsObligation(LicenseScopeKind.Shipped));
        foreach (var t in Enum.GetValues<LicensePolicy.Tier>())
            Assert.True(LicenseScope.Counts(LicenseScopeKind.Shipped, t));
    }
}
