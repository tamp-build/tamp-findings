using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Integration.Tests;

// TFND-275: first-party projects and CI actions are not licence obligations; caller-declared
// dev packages are listed visibly and a denied licence among them still counts. The page and
// the scorer must agree, so both are asserted against one seeded build.
[Collection(DatabaseCollection.Name)]
public class LicenseScopeTests
{
    private readonly DatabaseFixture _fx;
    public LicenseScopeTests(DatabaseFixture fx) => _fx = fx;

    [SkippableFact]
    public async Task First_party_and_ci_actions_leave_the_obligations_and_a_declared_dev_denied_licence_still_counts()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);
        var s = Guid.NewGuid().ToString("N")[..8];
        Guid projectId, cvId;
        const string sha = "275aa";
        using (var scope = _fx.Scope())
        {
            var db = _fx.Db(scope);
            var client = new Client { Name = $"lic-scope-{s}" };
            var project = new Project { ClientId = client.Id, Name = $"acme-widgets-{s}" };
            var cv = new ComponentVersion { ProjectId = project.Id, VersionString = "1.0.0", CommitSha = sha };
            var snap = new SbomSnapshot { ComponentVersionId = cv.Id };
            db.AddRange(client, project, cv, snap);
            SbomComponent C(string purl, string name, string version, string? lic, bool dev = false) => new()
            {
                SbomSnapshotId = snap.Id, Purl = purl, Name = name, Version = version, License = lic, DevDependency = dev,
            };
            db.SbomComponents.AddRange(
                C($"pkg:nuget/Mit.{s}@1.0.0", $"Mit.{s}", "1.0.0", "MIT"),
                C($"pkg:nuget/Unk.{s}@1.0.0", $"Unk.{s}", "1.0.0", null),
                // Syft's shape for a project reference: versionless, named under the project.
                C($"pkg:nuget/acme.widgets.{s}.api", $"acme.widgets.{s}.api", "UNKNOWN", null),
                C($"pkg:github/actions/checkout-{s}@v7.0.1", $"actions/checkout-{s}", "v7.0.1", null),
                C($"pkg:nuget/Bogus.{s}@35.6.1", $"Bogus.{s}", "35.6.1", null, dev: true),
                C($"pkg:nuget/GplTool.{s}@1.0.0", $"GplTool.{s}", "1.0.0", "AGPL-3.0-only", dev: true));
            await db.SaveChangesAsync();
            projectId = project.Id;
            cvId = cv.Id;
        }

        using var s2 = _fx.Scope();
        var ov = (await s2.ServiceProvider.GetRequiredService<CategoryFindingsQuery>().LicenseOverviewAsync(projectId, sha))!;

        // The obligation list: the two shipped third-party packages, nothing else.
        Assert.Equal(2, ov.TotalComponents);
        Assert.DoesNotContain(ov.Unknowns, u => u.Purl.StartsWith("pkg:github/") || u.Name.StartsWith("acme.widgets"));
        Assert.Equal($"Unk.{s}", Assert.Single(ov.Unknowns).Name);
        Assert.Equal(1, ov.UnknownCount);
        Assert.Equal(2, ov.Groups.Sum(g => g.Count));

        // Listed beside it, never dropped.
        Assert.Equal($"acme.widgets.{s}.api", Assert.Single(ov.FirstParty).Name);
        Assert.Equal($"actions/checkout-{s}", Assert.Single(ov.BuildTime).Name);
        Assert.Equal(2, ov.DeclaredDev.Count);

        // The pin: a caller-declared dev package with a denied licence is reported AND counted.
        var gpl = Assert.Single(ov.DeclaredDev, r => r.Counted);
        Assert.Equal($"GplTool.{s}", gpl.Name);
        Assert.Equal(LicensePolicy.Tier.Denied, gpl.Tier);
        Assert.Equal("AGPL-3.0-only", gpl.License);
        Assert.Equal(1, ov.DeniedCount);
        // The declared-dev unknown is shown with its licence state, but costs no unknown points.
        Assert.Contains(ov.DeclaredDev, r => r.Name == $"Bogus.{s}" && r.Tier == LicensePolicy.Tier.Unknown && !r.Counted);

        // The scorer reads the same scope.
        var inputs = await s2.ServiceProvider.GetRequiredService<RiskInputsBuilder>()
            .BuildAsync([cvId], new RiskPolicyConfig(), projectId, CancellationToken.None);
        Assert.Equal(6, inputs.SbomComponents);
        Assert.Equal(2, inputs.LicenseComponents);
        Assert.Equal(1, inputs.LicenseUnknown);
        Assert.Equal(1, inputs.LicenseDenied);
        Assert.Equal(0, inputs.LicenseStrongCopyleft);

        // …and the deniedLicenses gate still sees it.
        var gates = new ProjectGatesConfig { Gates = { [GateKeys.DeniedLicenses] = new GateConfig { Enabled = true } } };
        var gate = GateEvaluator.Evaluate(gates, inputs with { RanSbom = true }, 0, null, null);
        Assert.Contains(gate.Results, r => r.Key == GateKeys.DeniedLicenses && r.Verdict == GateVerdict.Fail);
    }
}
