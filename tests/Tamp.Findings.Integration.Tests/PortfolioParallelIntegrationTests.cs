using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.Risk;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Integration.Tests;

// The portfolio scores its projects concurrently, each in its own DI scope (TFND-303). The
// stopgap is only worth having if nobody can tell: same rows, same values, same order as the
// one-project-at-a-time loop it replaced. That loop is kept below, in the test only, as the
// reference the parallel query is held to.
[Collection(DatabaseCollection.Name)]
public class PortfolioParallelIntegrationTests
{
    private readonly DatabaseFixture _fx;

    public PortfolioParallelIntegrationTests(DatabaseFixture fx) => _fx = fx;

    [SkippableFact]
    public async Task Parallel_scoring_returns_exactly_what_the_serial_loop_did()
    {
        Skip.IfNot(_fx.Available, DatabaseFixture.SkipReason);

        var visible = await SeedEstateAsync();

        // Warm-up: a project with two or more commits backfills its trend snapshots on the
        // first load. That is a write, and the parallel path doing it for many projects at
        // once is itself worth exercising — but a freshly computed breakdown and one read
        // back from jsonb can differ in key order, which is not what this test is about.
        using (var scope = _fx.Scope())
            await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(visible);

        IReadOnlyList<PortfolioRow> serial, parallel;
        using (var scope = _fx.Scope())
            serial = await SerialReferenceAsync(scope.ServiceProvider, visible);
        using (var scope = _fx.Scope())
            parallel = await scope.ServiceProvider.GetRequiredService<PortfolioQuery>().LoadAsync(visible);

        // The seed really does cover the cases the ordering distinguishes.
        Assert.Equal(14, serial.Count);
        Assert.Equal(4, serial.Count(r => r.Ship == ShipState.NoScan));
        Assert.Contains(serial, r => r.Ship == ShipState.Blocked);
        Assert.Contains(serial, r => r.Ship == ShipState.Clear);
        Assert.Contains(serial, r => r.IsStale);
        Assert.Contains(serial, r => r.Scored.Count >= 2);
        Assert.True(serial.Where(r => r.Score is not null).Select(r => r.Score).Distinct().Count() >= 4,
            "the seeded projects should score differently");

        Assert.Equal(serial.Select(r => r.ProjectId), parallel.Select(r => r.ProjectId));
        Assert.Equal(Canonical(serial), Canonical(parallel));
    }

    /// <summary>
    /// Everything a row carries, as JSON. The one field taken out is the trend window's start,
    /// which is "now − 90 days" at the moment each load ran.
    /// </summary>
    private static string Canonical(IReadOnlyList<PortfolioRow> rows) =>
        JsonSerializer.Serialize(rows.Select(r =>
            r with { Trend = r.Trend is null ? null : r.Trend with { Since = default } }));

    // Two clients, fourteen projects. Names are chosen so client/project order and score
    // order disagree, and two projects tie on everything but their name.
    private async Task<VisibleSet> SeedEstateAsync()
    {
        using var scope = _fx.Scope();
        var db = _fx.Db(scope);
        var s = Guid.NewGuid().ToString("N")[..8];
        var now = DateTimeOffset.UtcNow;

        var a = new Client { Name = $"pp-a-{s}" };
        var b = new Client { Name = $"pp-b-{s}" };
        db.Clients.AddRange(a, b);

        var blockOnCriticalSast = new ProjectGatesConfig
        {
            Gates = { [GateKeys.CriticalSast] = new GateConfig { Enabled = true } },
        };
        // Enabled for a scanner that never ran: an unanswered gate blocks too.
        var blockOnCves = new ProjectGatesConfig
        {
            Gates = { [GateKeys.CriticalCves] = new GateConfig { Enabled = true } },
        };

        var n = 0;
        Project P(Client c, string name, ProjectGatesConfig? gates = null)
        {
            var p = new Project { ClientId = c.Id, Name = $"{name}-{s}", GatesConfig = gates };
            db.Projects.Add(p);
            return p;
        }
        ComponentVersion Build(Project p, DateTimeOffset at, bool telemetryOnly = false)
        {
            var cv = new ComponentVersion
            {
                ProjectId = p.Id, VersionString = $"0.{++n}.0", CommitSha = $"{s}{n:D4}",
                BranchName = "main", CreatedAt = at, TelemetryOnly = telemetryOnly,
            };
            db.ComponentVersions.Add(cv);
            return cv;
        }
        void Findings(ComponentVersion cv, Severity severity, int count)
        {
            for (var i = 0; i < count; i++)
            {
                db.Findings.Add(new Finding
                {
                    ComponentVersionId = cv.Id, Hash = $"h{s}-{cv.VersionString}-{severity}-{i}",
                    Scanner = ScannerKind.OpenGrep, RuleId = $"r{i}", Severity = severity, Title = "seeded",
                    FirstSeen = cv.CreatedAt, LastSeen = cv.CreatedAt, Status = FindingStatus.Open,
                });
            }
        }

        // Never ingested a build.
        P(a, "a01-empty");
        P(b, "b01-empty");
        P(b, "b02-empty-gated", blockOnCriticalSast);
        // Telemetry only: not a build either (TFND-299).
        Build(P(a, "a02-telemetry"), now.AddHours(-3), telemetryOnly: true);

        // Clean, ungated.
        Build(P(a, "a03-clean"), now.AddHours(-1));
        // Differing scores, no gates.
        Findings(Build(P(a, "a04-few-high"), now.AddHours(-2)), Severity.High, 2);
        Findings(Build(P(b, "b03-many-medium"), now.AddHours(-2)), Severity.Medium, 7);
        Findings(Build(P(b, "b04-critical"), now.AddHours(-2)), Severity.Critical, 3);
        // Gated and failing.
        Findings(Build(P(a, "a05-gated-critical", blockOnCriticalSast), now.AddHours(-4)), Severity.Critical, 1);
        // Gated and unanswered.
        Build(P(b, "b05-gated-unanswered", blockOnCves), now.AddHours(-4));
        // Stale: blocked by age alone.
        Findings(Build(P(a, "a06-stale"), now.AddDays(-45)), Severity.Low, 3);
        // A real trend: three commits, the latest worse.
        var trend = P(b, "b06-trend");
        Findings(Build(trend, now.AddDays(-10)), Severity.Low, 1);
        Findings(Build(trend, now.AddDays(-5)), Severity.Medium, 2);
        Findings(Build(trend, now.AddDays(-1)), Severity.High, 4);
        // Identical twins: only the name tells them apart, so their relative order is down to
        // the sort being stable over the client/project order it was handed.
        Findings(Build(P(b, "b07-twin"), now.AddHours(-6)), Severity.High, 1);
        Findings(Build(P(b, "b08-twin"), now.AddHours(-6)), Severity.High, 1);

        await db.SaveChangesAsync();
        return new VisibleSet(false, new HashSet<Guid> { a.Id, b.Id }, new HashSet<Guid>());
    }

    // ── The loop PortfolioQuery ran before TFND-303, one project at a time on one context ──

    private static async Task<IReadOnlyList<PortfolioRow>> SerialReferenceAsync(IServiceProvider sp, VisibleSet visible)
    {
        var db = sp.GetRequiredService<Tamp.Findings.Data.FindingsDbContext>();
        var scoring = sp.GetRequiredService<ScoringPolicyResolver>();
        var builder = sp.GetRequiredService<RiskInputsBuilder>();
        var trends = sp.GetRequiredService<ProjectTrendQuery>();

        var candidates = await (
            from p in db.Projects.AsNoTracking()
            join c in db.Clients.AsNoTracking() on p.ClientId equals c.Id
            orderby c.Name, p.Name
            select new { p.Id, p.Name, ClientName = c.Name, p.ClientId, p.GatesConfig })
            .ToArrayAsync();
        var projects = candidates.Where(p => visible.CanSeeProject(p.ClientId, p.Id)).ToArray();

        var rows = new List<PortfolioRow>();
        var now = DateTimeOffset.UtcNow;
        foreach (var project in projects)
        {
            var latest = await db.ComponentVersions.AsNoTracking()
                .Evidenced()
                .Where(cv => cv.ProjectId == project.Id)
                .OrderByDescending(cv => cv.CreatedAt)
                .FirstOrDefaultAsync();
            if (latest is null)
            {
                rows.Add(new PortfolioRow(project.Id, project.Name, project.ClientName,
                    null, null, null, null, ["never ingested a build"], null));
                continue;
            }

            var resolved = await scoring.ForProjectAsync(project.Id);
            var ids = await db.ComponentVersions.AsNoTracking()
                .Where(cv => cv.CommitSha == latest.CommitSha && cv.ProjectId == project.Id)
                .Select(cv => cv.Id)
                .ToArrayAsync();
            var inputs = await builder.BuildAsync(ids, resolved.Config, project.Id, default);
            var result = RiskScorer.Compute(resolved.Config, inputs);
            var gates = GateEvaluator.Evaluate(
                project.GatesConfig ?? new ProjectGatesConfig(), inputs, result.Score, prior: null, priorScore: null);
            var trend = await trends.LoadAsync(project.Id, coverage: false, policyName: resolved.Name);

            var reasons = gates.Results.Where(r => r.Blocks)
                .Select(g => g.Verdict == GateVerdict.Unknown ? $"{g.Key} unanswered — {g.Observed}" : g.Observed)
                .ToList();
            var age = now - latest.CreatedAt;
            if (age > PortfolioQuery.StaleAfter) reasons.Add($"no canonical build in {(int)age.TotalDays} days");

            rows.Add(new PortfolioRow(project.Id, project.Name, project.ClientName,
                result.Score, result.Band, gates, latest.CreatedAt, reasons, trend));
        }

        return rows
            .OrderByDescending(r => r.Ship == ShipState.NoScan)
            .ThenByDescending(r => r.Ship == ShipState.Blocked)
            .ThenByDescending(r => r.Score ?? 0)
            .ToArray();
    }
}
