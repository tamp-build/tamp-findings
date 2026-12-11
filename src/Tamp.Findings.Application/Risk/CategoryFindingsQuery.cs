using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Risk;

/// <summary>
/// The findings that make up one scored category, for the category detail page
/// (v3 §3). This resolves the build's canonical component-version set the same
/// way the hub does, then filters the Findings table by the category's own
/// classification — the SAME scanner/severity/sub-category rules RiskInputsBuilder
/// scores against, so the list and the number cannot disagree.
///
/// Only the FINDINGS-table categories are answered here (sastSevere, sastLow,
/// secrets, iacSevere). cve (SBOM vulnerabilities), coverage, tests, license,
/// sbomStaleness and missingScanners have their own data sources and their own
/// queries; this returns an empty list for them.
/// </summary>
public sealed partial class CategoryFindingsQuery(
    FindingsDbContext db, Licensing.LicenseResolutionService licenses, VexResolver vex, ScoringPolicyResolver scoring)
{
    // Set only on an instance made by ForBuild: the exact build ids a scoring pass used.
    private Guid[]? _pinned;

    /// <summary>
    /// This query, answering every method about exactly these builds rather than about a build it
    /// resolves from a sha (TFND-317). The agent surface passes the ids the scorer scored —
    /// <see cref="GateDecisionResult.CurrentBuildIds"/> — so the list it returns is read from the
    /// same rows the number was computed from. Re-resolving from the sha can differ: a sha
    /// resolves to every build of that commit, pull-request builds included, and a build with no
    /// sha falls back to whatever was ingested last. The projectId and commitSha arguments are
    /// then ignored for build selection; projectId still scopes VEX, exemptions and policy.
    /// </summary>
    public CategoryFindingsQuery ForBuild(IReadOnlyCollection<Guid> componentVersionIds) =>
        new(db, licenses, vex, scoring) { _pinned = componentVersionIds.ToArray() };

    // The build's CV set: the pinned build, else the requested commit, else the latest one.
    internal async Task<Guid[]> ResolveCvIdsAsync(Guid projectId, string? commitSha, CancellationToken ct)
    {
        if (_pinned is not null) return _pinned;
        var sha = commitSha;
        if (string.IsNullOrWhiteSpace(sha))
        {
            sha = await db.ComponentVersions.AsNoTracking()
                .Evidenced()   // TFND-299: the latest build that counts, never a usage-only one
                .Where(cv => cv.ProjectId == projectId)
                .OrderByDescending(cv => cv.CreatedAt)
                .Select(cv => cv.CommitSha)
                .FirstOrDefaultAsync(ct);
        }
        if (sha is null) return [];

        return await db.ComponentVersions.AsNoTracking()
            .Where(cv => cv.CommitSha == sha
                && cv.ProjectId == projectId)
            .Select(cv => cv.Id)
            .ToArrayAsync(ct);
    }

    public async Task<IReadOnlyList<CategoryFinding>> LoadAsync(
        Guid projectId, string? commitSha, string categoryKey, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return [];

        var dupeIds = (await FindingDedupe.DuplicateIdsAsync(db, cvIds, ct)).ToArray();
        var q = db.Findings.AsNoTracking().Where(f => cvIds.Contains(f.ComponentVersionId) && !dupeIds.Contains(f.Id));
        q = Filter(categoryKey, q);
        if (q is null) return [];

        return await q
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.FilePath)
            .ThenBy(f => f.Line)
            .Select(f => new CategoryFinding(
                f.Id, f.Scanner, f.RuleId, f.Severity, f.Title, f.Description,
                f.FilePath, f.Line, f.Snippet, f.SubCategory, f.Status, f.FirstSeen))
            .ToListAsync(ct);
    }

    /// <summary>Known-CVE rows for the `cve` category, from the SBOM vulnerabilities. Each row says
    /// whether a project VEX statement takes it out of the score (TFND-317) — the same
    /// <see cref="VexResolver"/> call RiskInputsBuilder makes, so the rows not marked are exactly
    /// the rows the cve sub-score counts.</summary>
    public async Task<IReadOnlyList<CveRow>> CvesAsync(
        Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return [];

        var rows = await db.Vulnerabilities.AsNoTracking()
            .Where(v => cvIds.Contains(v.SbomComponent!.SbomSnapshot!.ComponentVersionId))
            .OrderByDescending(v => v.Severity).ThenByDescending(v => v.CvssScore ?? 0)
            .Select(v => new
            {
                v.Id,
                Row = new CveRow(
                    v.AdvisoryId, v.Severity, v.SbomComponent!.Name, v.SbomComponent!.Version,
                    v.CvssScore, v.FixedInVersion, v.ReferenceUrl, v.SbomComponent!.Purl, false),
            })
            .ToListAsync(ct);

        var suppressed = await vex.SuppressedVulnIdsForProjectAsync(projectId, ct);
        return rows
            .Select(r => suppressed.Contains(r.Id) ? r.Row with { VexSuppressed = true } : r.Row)
            .ToList();
    }

    /// <summary>Per-COMMIT CVE scan evidence for the history strip — the actual scan behind each commit's
    /// "0 CVEs", not just that a build happened: commit, when, the SCA scanner + its advisory-DB
    /// provenance (from the receipt notes), and how many CVEs it found. A commit with no SCA receipt on
    /// any of its builds is marked unscanned so a bare zero can't read as clean.
    ///
    /// One row per commit across all its flavors, over a time window (TFND-271): listing build rows
    /// showed each commit up to four times, three of them as false "no scan" alarms, and a 12-row cap
    /// reached back only three commits.</summary>
    public async Task<CommitHistoryPage<CveScanHistoryRow>> CveScanHistoryAsync(
        Guid projectId, DateTimeOffset? since = null, CancellationToken ct = default)
    {
        var window = await Projects.CommitHistory.CanonicalCommitsAsync(db, projectId, since, ct);
        if (window.Commits.Count == 0) return CommitHistoryPage<CveScanHistoryRow>.Empty(window);
        var ids = window.AllComponentVersionIds.ToArray();

        var scaKinds = new[] { ScannerKind.OsvScanner, ScannerKind.Grype };
        var receipts = await db.ScanRunReceipts.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId) && scaKinds.Contains(r.Scanner)
                && r.Status == Domain.Entities.ScanRunStatus.Succeeded)
            .Select(r => new { r.ComponentVersionId, r.ToolName, r.ToolVersion, r.Notes, r.CompletedAt })
            .ToListAsync(ct);

        // Distinct (advisory, package) per build: the same CVE in the same package reported on two
        // flavors of one commit is one CVE, not two.
        var vulns = await db.Vulnerabilities.AsNoTracking()
            .Where(v => ids.Contains(v.SbomComponent!.SbomSnapshot!.ComponentVersionId))
            .Select(v => new { CvId = v.SbomComponent!.SbomSnapshot!.ComponentVersionId, v.AdvisoryId, v.SbomComponent!.Name })
            .Distinct()
            .ToListAsync(ct);

        var rows = window.Commits.Select(c =>
        {
            var cvs = c.ComponentVersionIds.ToHashSet();
            var r = receipts.Where(x => cvs.Contains(x.ComponentVersionId)).MaxBy(x => x.CompletedAt);
            var cves = vulns.Where(v => cvs.Contains(v.CvId)).Select(v => (v.AdvisoryId, v.Name)).Distinct().Count();
            return new CveScanHistoryRow(
                c.CommitSha, c.BuiltAt, r is not null,
                r?.ToolName, r?.ToolVersion, r?.Notes, cves);
        }).ToList();
        return new CommitHistoryPage<CveScanHistoryRow>(rows, window.Since, window.Truncated);
    }

    /// <summary>Aggregated coverage for the `coverage` category, or null when never measured.</summary>
    public async Task<CoverageSummary?> CoverageAsync(
        Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return null;

        var reports = await db.CoverageReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .Select(r => new { r.Id, r.CoveredSequences, r.TotalSequences, r.CoveredBranches, r.TotalBranches, r.ToolName, r.ToolVersion, r.IngestedAt })
            .ToListAsync(ct);
        if (reports.Count == 0) return null;

        var reportIds = reports.Select(r => r.Id).ToArray();
        var classes = await (from c in db.CoverageClasses.AsNoTracking()
                             join m in db.CoverageModules.AsNoTracking() on c.CoverageModuleId equals m.Id
                             join f in db.CoverageSourceFiles.AsNoTracking() on c.CoverageSourceFileId equals f.Id
                             where reportIds.Contains(m.CoverageReportId)
                             select new { Module = m.Name, c.FullName, f.RelativePath, c.CoveredSequences, c.TotalSequences, c.CoveredBranches, c.TotalBranches })
            .ToListAsync(ct);

        static double Pct(int c, int t) => t == 0 ? 0 : 100.0 * c / t;
        static string Ns(string full)
        {
            var top = full.Split('/', '+')[0];
            var i = top.LastIndexOf('.');
            return i > 0 ? top[..i] : "(global)";
        }
        var modules = classes.GroupBy(c => c.Module).Select(mg =>
        {
            var nss = mg.GroupBy(c => Ns(c.FullName)).Select(ng =>
            {
                var files = ng.GroupBy(c => c.RelativePath).Select(fg =>
                {
                    var cs = fg.Sum(x => x.CoveredSequences); var ts = fg.Sum(x => x.TotalSequences);
                    var cb = fg.Sum(x => x.CoveredBranches); var tb = fg.Sum(x => x.TotalBranches);
                    return new CoverageFileRow(fg.Key, Pct(cs, ts), cs, ts, Pct(cb, tb), cb, tb);
                }).OrderBy(f => f.SeqPercent).ThenByDescending(f => f.TotalSeq).ToList();
                var ncs = ng.Sum(x => x.CoveredSequences); var nts = ng.Sum(x => x.TotalSequences);
                var ncb = ng.Sum(x => x.CoveredBranches); var ntb = ng.Sum(x => x.TotalBranches);
                return new CoverageNamespaceRow(ng.Key, Pct(ncs, nts), ncs, nts, Pct(ncb, ntb), ncb, ntb, files);
            }).OrderBy(n => n.SeqPercent).ThenByDescending(n => n.TotalSeq).ToList();
            var mcs = nss.Sum(x => x.CoveredSeq); var mts = nss.Sum(x => x.TotalSeq);
            var mcb = nss.Sum(x => x.CoveredBranch); var mtb = nss.Sum(x => x.TotalBranch);
            return new CoverageModuleRow(mg.Key, Pct(mcs, mts), mcs, mts, Pct(mcb, mtb), mcb, mtb, nss);
        }).ToList();

        // Reports ingested before per-class persistence carry module rows only; show those as assemblies
        // with no namespace/file detail rather than hiding the breakdown.
        var seen = modules.Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var moduleOnly = await db.CoverageModules.AsNoTracking()
            .Where(m => reportIds.Contains(m.CoverageReportId))
            .Select(m => new { m.Name, m.CoveredSequences, m.TotalSequences, m.SequenceCoverage, m.BranchCoverage })
            .ToListAsync(ct);
        foreach (var m in moduleOnly.Where(m => !seen.Contains(m.Name)))
            modules.Add(new CoverageModuleRow(m.Name, m.TotalSequences == 0 ? m.SequenceCoverage : Pct(m.CoveredSequences, m.TotalSequences),
                m.CoveredSequences, m.TotalSequences, m.BranchCoverage, 0, 0, []));
        modules = modules.OrderBy(m => m.SeqPercent).ThenByDescending(m => m.TotalSeq).ToList();

        var cs = reports.Sum(r => r.CoveredSequences); var ts = reports.Sum(r => r.TotalSequences);
        var cb = reports.Sum(r => r.CoveredBranches); var tb = reports.Sum(r => r.TotalBranches);
        return new CoverageSummary(
            ts == 0 ? 0 : 100.0 * cs / ts, cs, ts,
            tb == 0 ? 0 : 100.0 * cb / tb, cb, tb,
            reports[0].ToolName, reports[0].ToolVersion, reports.Max(r => r.IngestedAt), modules);
    }

    /// <summary>Test outcomes for the `tests` category. Suite-level — per-test flaky/skipped
    /// detail is not ingested yet (a known model gap), so this reports the suites that failed
    /// or skipped, plus the run totals.</summary>
    public async Task<TestsSummary?> TestsAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return null;

        var reports = await db.TestRunReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .Select(r => new { r.Id, r.TotalCount, r.PassedCount, r.FailedCount, r.SkippedCount, r.DurationMs, r.ToolName, r.ToolVersion, r.CompletedAt })
            .ToListAsync(ct);
        if (reports.Count == 0) return null;

        var reportIds = reports.Select(r => r.Id).ToArray();
        var suites = await db.TestSuiteResults.AsNoTracking()
            .Where(s => reportIds.Contains(s.TestRunReportId) && (s.FailedCount > 0 || s.SkippedCount > 0))
            .OrderByDescending(s => s.FailedCount).ThenByDescending(s => s.SkippedCount)
            .Select(s => new TestSuiteRow(s.AssemblyName + " · " + s.ClassName, s.FailedCount, s.SkippedCount))
            .Take(200).ToListAsync(ct);

        // Full per-assembly breakdown (the "what was actually tested" evidence), failing-first.
        var byAssembly = (await db.TestSuiteResults.AsNoTracking()
                .Where(s => reportIds.Contains(s.TestRunReportId))
                .GroupBy(s => s.AssemblyName)
                .Select(g => new TestAssemblyRow(g.Key, g.Sum(s => s.TotalCount), g.Sum(s => s.PassedCount), g.Sum(s => s.FailedCount), g.Sum(s => s.SkippedCount)))
                .ToListAsync(ct))
            .OrderByDescending(a => a.Failed).ThenByDescending(a => a.Skipped).ThenByDescending(a => a.Total)
            .ToList();
        var suiteCount = await db.TestSuiteResults.AsNoTracking().CountAsync(s => reportIds.Contains(s.TestRunReportId), ct);

        var head = reports[0];
        return new TestsSummary(
            reports.Sum(r => r.TotalCount), reports.Sum(r => r.PassedCount),
            reports.Sum(r => r.FailedCount), reports.Sum(r => r.SkippedCount), suites,
            head.ToolName, head.ToolVersion, reports.Max(r => (DateTimeOffset?)r.CompletedAt),
            reports.Sum(r => r.DurationMs), suiteCount, byAssembly.Count, byAssembly);
    }

    /// <summary>Failed test cases for a build — name, class, assembly, error message + stack trace. The
    /// actual proof of what broke, not just a count (TFND-217).</summary>
    public async Task<IReadOnlyList<TestFailureRow>> TestFailuresAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return [];
        var reportIds = await db.TestRunReports.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId)).Select(r => r.Id).ToArrayAsync(ct);
        if (reportIds.Length == 0) return [];

        return await db.TestCaseResults.AsNoTracking()
            .Where(c => reportIds.Contains(c.Suite!.TestRunReportId) && c.Outcome == Domain.Values.TestOutcome.Failed)
            .OrderBy(c => c.Suite!.AssemblyName).ThenBy(c => c.Suite!.ClassName).ThenBy(c => c.Name)
            .Take(500)
            .Select(c => new TestFailureRow(c.Suite!.AssemblyName, c.Suite!.ClassName, c.Name, c.ErrorMessage, c.ErrorStackTrace))
            .ToListAsync(ct);
    }

    /// <summary>Per-COMMIT test evidence for the history strip — commit, when, tool, counts, coverage.
    /// One row per commit across its flavors, over a time window (TFND-271).</summary>
    public async Task<CommitHistoryPage<TestScanHistoryRow>> TestScanHistoryAsync(
        Guid projectId, DateTimeOffset? since = null, CancellationToken ct = default)
    {
        var window = await Projects.CommitHistory.CanonicalCommitsAsync(db, projectId, since, ct);
        if (window.Commits.Count == 0) return CommitHistoryPage<TestScanHistoryRow>.Empty(window);
        var ids = window.AllComponentVersionIds.ToArray();

        var reports = await db.TestRunReports.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId))
            .Select(r => new { r.ComponentVersionId, r.ToolName, r.TotalCount, r.PassedCount, r.FailedCount, r.SkippedCount })
            .ToListAsync(ct);
        var coverage = await db.CoverageReports.AsNoTracking()
            .Where(r => ids.Contains(r.ComponentVersionId))
            .Select(r => new { r.ComponentVersionId, r.SequenceCoverage })
            .ToListAsync(ct);

        var rows = window.Commits.Select(c =>
        {
            var cvs = c.ComponentVersionIds.ToHashSet();
            // Different flavors run different suites, so a commit's counts are the sum of its builds'.
            var rs = reports.Where(r => cvs.Contains(r.ComponentVersionId)).ToList();
            var cov = coverage.FirstOrDefault(x => cvs.Contains(x.ComponentVersionId));
            return new TestScanHistoryRow(
                c.CommitSha, c.BuiltAt, rs.Count > 0,
                rs.Count == 0 ? null : string.Join(", ", rs.Select(r => r.ToolName).Where(t => t is not null).Distinct()),
                rs.Sum(r => r.TotalCount), rs.Sum(r => r.PassedCount), rs.Sum(r => r.FailedCount), rs.Sum(r => r.SkippedCount),
                cov?.SequenceCoverage);
        }).ToList();
        return new CommitHistoryPage<TestScanHistoryRow>(rows, window.Since, window.Truncated);
    }

    /// <summary>The stored raw artifacts of a kind for a build, for download (evidence of record).</summary>
    public async Task<BuildRawArtifacts?> RawArtifactsAsync(Guid projectId, string? commitSha, Domain.Values.RawArtifactKind kind, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return null;
        var cvId = cvIds[0];
        var arts = await db.RawReportArtifacts.AsNoTracking()
            .Where(a => a.ComponentVersionId == cvId && a.Kind == kind)
            .OrderBy(a => a.FileName ?? a.Format).ThenBy(a => a.IngestedAt)
            .Select(a => new RawArtifactRef(a.Id, a.Format, a.FileName, a.SizeBytes, a.IngestedAt))
            .ToListAsync(ct);
        return arts.Count == 0 ? null : new BuildRawArtifacts(cvId, arts);
    }

    /// <summary>Licence mix for the `license` category.</summary>
    public async Task<IReadOnlyList<LicenseGroup>> LicensesAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return [];

        var groups = await db.SbomComponents.AsNoTracking()
            .Where(c => snapIds.Contains(c.SbomSnapshotId))
            .GroupBy(c => c.License)
            .Select(g => new { g.Key, Count = g.Count() })
            .OrderByDescending(g => g.Count)
            .ToListAsync(ct);

        return groups.Select(g => new LicenseGroup(g.Key ?? "unknown", g.Count)).ToArray();
    }

    /// <summary>
    /// Everything the license category page needs to be self-explanatory (TFND-222):
    /// the tier of each license, the policy in force, WHY the score is what it is,
    /// and the still-unknown packages a human can resolve. Applies the global
    /// license knowledge base before classifying — the same map the scorer uses —
    /// so the page and the number agree.
    /// </summary>
    public async Task<LicenseOverview?> LicenseOverviewAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return null;

        var comps = await db.SbomComponents.AsNoTracking()
            .Where(c => snapIds.Contains(c.SbomSnapshotId))
            .Select(c => new { c.Purl, c.Name, c.Version, c.License, c.DevDependency })
            .ToListAsync(ct);
        if (comps.Count == 0) return null;

        var projectName = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId).Select(p => p.Name).SingleOrDefaultAsync(ct);
        var policy = (await scoring.ForProjectAsync(projectId, ct)).Config;
        var rules = policy.Licenses;
        var map = await licenses.MapAsync(ct);

        // Apply the knowledge base, then classify — exactly as the scorer does,
        // through the same scope rule (TFND-275), so the page and the number agree.
        var rows = comps.Select(c =>
        {
            var eff = map.TryGetValue(c.Purl, out var s) ? s : (c.License ?? "");
            var tier = LicensePolicy.Classify(string.IsNullOrWhiteSpace(eff) ? null : eff, rules);
            var scope = Licensing.LicenseScope.Classify(c.Purl, c.Name, c.DevDependency, projectName);
            return new
            {
                c.Purl, c.Name, c.Version, c.License, Effective = eff, Tier = tier, Scope = scope,
                Resolved = map.ContainsKey(c.Purl),
                Counted = Licensing.LicenseScope.Counts(scope, tier),
            };
        }).ToList();

        // The obligation list: the licence mix, the tier counts and the worklist are
        // all over SHIPPED components only. Declared build/test-only rows join the
        // tier counts only where the scorer counts them (denied / strong copyleft).
        var shipped = rows.Where(r => Licensing.LicenseScope.IsObligation(r.Scope)).ToList();
        var resolvedApplied = shipped.Count(r => r.Resolved);
        var tierCounts = new Dictionary<LicensePolicy.Tier, int>();
        foreach (var r in rows.Where(r => r.Counted))
            tierCounts[r.Tier] = tierCounts.GetValueOrDefault(r.Tier) + 1;
        var groups = new Dictionary<string, (LicensePolicy.Tier Tier, int Count)>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in shipped)
        {
            var label = string.IsNullOrWhiteSpace(r.Effective) ? "unknown" : r.Effective;
            var cur = groups.GetValueOrDefault(label);
            groups[label] = (r.Tier, cur.Count + 1);
        }

        // Still-unknown packages, distinct by purl — the human-resolution worklist.
        var unknowns = shipped
            .Where(r => r.Tier == LicensePolicy.Tier.Unknown)
            .GroupBy(r => r.Purl, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .Select(r => new UnknownComponent(r.Purl, r.Name, r.Version, r.License))
            .ToArray();

        // The rows outside the obligation list — listed, never hidden.
        ScopedLicenseRow[] Listed(Licensing.LicenseScopeKind k) => rows
            .Where(r => r.Scope == k)
            .GroupBy(r => r.Purl, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(r => r.Counted)
            .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .Select(r => new ScopedLicenseRow(r.Purl, r.Name, r.Version,
                string.IsNullOrWhiteSpace(r.Effective) ? null : r.Effective, r.Tier, r.Counted))
            .ToArray();

        var total = shipped.Count;
        int Count(LicensePolicy.Tier t) => tierCounts.GetValueOrDefault(t);
        var denied = Count(LicensePolicy.Tier.Denied);
        var strong = Count(LicensePolicy.Tier.StrongCopyleft);
        var unknown = Count(LicensePolicy.Tier.Unknown);

        // The score math, mirrored from RiskScorer's License case so the page can
        // show its own working.
        double W(string k, double dflt) =>
            policy.Categories.TryGetValue(RiskCategoryNames.License, out var cat) && cat.Weights.TryGetValue(k, out var w)
                ? w : dflt;
        var wDenied = W("denied", 0.5);
        var wStrong = W("strongCopyleft", 0.1);
        var wUnknownMul = W("unknownPctMul", 0.2);
        var catMax = policy.Categories.TryGetValue(RiskCategoryNames.License, out var lc) && lc.Max > 0 ? lc.Max : 5;
        var unknownPct = (double)unknown / Math.Max(1, total);
        var raw = Math.Clamp(denied * wDenied + strong * wStrong + unknownPct * wUnknownMul, 0, 1);

        var groupRows = groups
            .Select(kv => new LicenseTierGroup(kv.Key, kv.Value.Tier, kv.Value.Count))
            .OrderByDescending(g => g.Tier == LicensePolicy.Tier.Denied)
            .ThenByDescending(g => g.Tier == LicensePolicy.Tier.StrongCopyleft)
            .ThenByDescending(g => g.Tier == LicensePolicy.Tier.Unknown)
            .ThenByDescending(g => g.Count)
            .ToArray();

        return new LicenseOverview(
            groupRows, unknowns, total,
            denied, strong, Count(LicensePolicy.Tier.WeakCopyleft), Count(LicensePolicy.Tier.Permissive), unknown,
            wDenied, wStrong, wUnknownMul, catMax, raw * catMax,
            rules.Deny.ToArray(), rules.Allow.ToArray(), rules.DenyUnknown, resolvedApplied,
            Listed(Licensing.LicenseScopeKind.DeclaredDev),
            Listed(Licensing.LicenseScopeKind.BuildTime),
            Listed(Licensing.LicenseScopeKind.FirstParty))
        {
            // TFND-317: every package that costs licence points — the denied, strong-copyleft and
            // unknown rows the tier counts above count, once per package, worst first. What an
            // agent replaces or researches; the groups say only which licences, not which
            // packages carry them. Counted alone means "joins the tier counts"; only these three
            // tiers cost anything.
            Counted = rows
                .Where(r => r.Counted && r.Tier is LicensePolicy.Tier.Denied
                    or LicensePolicy.Tier.StrongCopyleft or LicensePolicy.Tier.Unknown)
                .GroupBy(r => r.Purl, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .OrderByDescending(r => r.Tier == LicensePolicy.Tier.Denied)
                .ThenByDescending(r => r.Tier == LicensePolicy.Tier.StrongCopyleft)
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(r => new ScopedLicenseRow(r.Purl, r.Name, r.Version,
                    string.IsNullOrWhiteSpace(r.Effective) ? null : r.Effective, r.Tier, true))
                .ToArray(),
        };
    }

    /// <summary>The outdated SBOM components behind the `sbomStaleness` score.
    ///
    /// Mirrors RiskInputsBuilder EXACTLY so the list and the number cannot
    /// disagree: skip vulnerable rows (they score under cve, not here), keep the
    /// rows with a newer version available (<c>outdated</c>), and mark the ones
    /// whose newer release itself shipped over 180 days ago (<c>stale</c> — you
    /// have had the time to adopt it and have not).</summary>
    public async Task<IReadOnlyList<StaleComponent>> SbomStalenessAsync(Guid projectId, string? commitSha, CancellationToken ct = default) =>
        (await SbomStalenessAllAsync(projectId, commitSha, ct)).Take(100).ToArray();

    /// <summary>The whole list behind <see cref="SbomStalenessAsync"/>, uncapped (TFND-317): the
    /// agent surface reports the true total and pages it, where the page shows the first 100.</summary>
    public async Task<IReadOnlyList<StaleComponent>> SbomStalenessAllAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return [];

        var cutoff = DateTimeOffset.UtcNow.AddDays(-180);
        var rows = await db.SbomComponents.AsNoTracking()
            .Where(c => snapIds.Contains(c.SbomSnapshotId)
                && c.Vulnerabilities.Count == 0
                && c.LatestVersion != null && c.LatestVersion != "" && c.LatestVersion != c.Version)
            .Select(c => new { c.Id, c.Name, c.Version, c.Purl, c.LatestVersion, c.LatestReleasedAt, c.DevDependency })
            .ToListAsync(ct);

        var exemptions = await StalenessExemptions.LoadAsync(db, projectId, ct);
        var now = DateTimeOffset.UtcNow;
        return rows
            .Select(c =>
            {
                var ex = StalenessExemptions.Match(exemptions, c.Purl, c.Version);
                return new StaleComponent(
                    c.Name, c.Version, c.LatestVersion,
                    c.LatestReleasedAt is { } at ? (int)(now - at).TotalDays : null,
                    c.LatestReleasedAt is { } s && s < cutoff,
                    c.Purl, ex?.VexId, ex?.Justification.ToString()) { ComponentId = c.Id, Dev = c.DevDependency };
            })
            .OrderBy(c => c.ExemptVexId is not null)
            .ThenByDescending(c => c.Stale)
            .ThenByDescending(c => c.DaysBehind ?? -1)
            .ThenBy(c => c.Name)
            .ToArray();
    }

    private async Task<int> ExemptCountAsync(Guid projectId, IQueryable<SbomComponent> comps, CancellationToken ct)
    {
        var ex = await StalenessExemptions.LoadAsync(db, projectId, ct);
        if (ex.Count == 0) return 0;
        var outdated = await comps
            .Where(c => c.Vulnerabilities.Count == 0 && c.LatestVersion != null && c.LatestVersion != "" && c.LatestVersion != c.Version)
            .Select(c => new { c.Purl, c.Version }).ToListAsync(ct);
        return outdated.Count(c => StalenessExemptions.Match(ex, c.Purl, c.Version) is not null);
    }

    /// <summary>TFND-226. Components that plausibly share the clicked component's fate: outdated
    /// components reachable only through the same top-level dependencies (graph roots). If the roots
    /// are build-time-only, everything hanging only off them is too. Flat SBOMs (no edges) degrade
    /// to just the clicked component.</summary>
    public async Task<IReadOnlyList<ClosureSuggestion>> StalenessClosureAsync(
        Guid projectId, string? commitSha, string purl, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return [];

        var comps = await db.SbomComponents.AsNoTracking()
            .Where(c => snapIds.Contains(c.SbomSnapshotId))
            .Select(c => new { c.Id, c.Name, c.Version, c.Purl, c.LatestVersion, c.DevDependency, VulnCount = c.Vulnerabilities.Count })
            .ToListAsync(ct);
        var byId = comps.ToDictionary(c => c.Id);

        // The top-level dependencies a component hangs off. TFND-320 moved the walk into
        // DependencyRoles, so this closure, the agent's "pulledInBy" and its rollup all read one
        // answer to "what is direct" — the SBOM root's list where the producer recorded one, else
        // the components nothing depends on, as this method always used.
        var placed = await DependencyRoles.LoadAsync(db, snapIds, ct);
        HashSet<Guid> Roots(Guid id) => placed.Anchors(id).ToHashSet();

        var bare = VexResolver.StripPurlVersion(purl);
        var originIds = comps.Where(c => VexResolver.StripPurlVersion(c.Purl) == bare).Select(c => c.Id).ToArray();
        if (originIds.Length == 0) return [];
        var originRoots = new HashSet<Guid>();
        foreach (var o in originIds) originRoots.UnionWith(Roots(o));

        var originIsDev = comps.Any(c => originIds.Contains(c.Id) && c.DevDependency);
        var exemptions = await StalenessExemptions.LoadAsync(db, projectId, ct);
        var result = new Dictionary<string, ClosureSuggestion>();
        foreach (var c in comps)
        {
            var key = VexResolver.StripPurlVersion(c.Purl);
            if (result.ContainsKey(key)) continue;
            var isOrigin = key == bare;
            var roots = Roots(c.Id);
            var devPeer = originIsDev && c.DevDependency;
            if (!isOrigin && !devPeer && !roots.IsSubsetOf(originRoots)) continue;
            var outdated = c.VulnCount == 0 && !string.IsNullOrEmpty(c.LatestVersion) && c.LatestVersion != c.Version;
            if (!isOrigin && !outdated) continue;
            var via = devPeer && !isOrigin ? "producer: dev-only" : string.Join(", ", roots.Select(r => byId[r].Name).OrderBy(n => n).Take(3));
            result[key] = new ClosureSuggestion(c.Name, c.Version, c.Purl, isOrigin, outdated,
                StalenessExemptions.Match(exemptions, c.Purl, c.Version) is not null, via);
        }
        return result.Values.OrderByDescending(r => r.Clicked).ThenBy(r => r.Name).ToArray();
    }

    /// <summary>Provenance + enrichment coverage for the SBOM behind `sbomStaleness`, so "fresh" is
    /// evidence (how many components were actually checked), not an absence of rows.</summary>
    public async Task<SbomSummary?> SbomSummaryAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return null;
        var snaps = await db.SbomSnapshots.AsNoTracking().Where(s => snapIds.Contains(s.Id))
            .Select(s => new { s.ToolName, s.ToolVersion, s.SpecVersion, s.IngestedAt }).ToListAsync(ct);
        var comps = db.SbomComponents.AsNoTracking().Where(c => snapIds.Contains(c.SbomSnapshotId));
        var total = await comps.CountAsync(ct);
        var checkedCount = await comps.CountAsync(c => c.EnrichedAt != null || (c.LatestVersion != null && c.LatestVersion != ""), ct);
        var outdated = await comps.CountAsync(c => c.LatestVersion != null && c.LatestVersion != "" && c.LatestVersion != c.Version, ct);
        var vulnerable = await comps.CountAsync(c => c.Vulnerabilities.Count > 0, ct);
        var head = snaps.OrderByDescending(s => s.IngestedAt).First();
        return new SbomSummary(head.ToolName, head.ToolVersion, head.SpecVersion, head.IngestedAt, total, checkedCount, outdated, vulnerable, await ExemptCountAsync(projectId, comps, ct));
    }

    /// <summary>What a build's SCA result covers: SBOM components by package ecosystem (the purl type —
    /// nuget, npm, github …). A "0 CVEs" is only as wide as this list, so the page says what it spans
    /// (TFND-271).</summary>
    public async Task<IReadOnlyList<EcosystemCount>> ScaScopeAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var snapIds = await SnapshotIdsAsync(projectId, commitSha, ct);
        if (snapIds.Length == 0) return [];
        var purls = await db.SbomComponents.AsNoTracking()
            .Where(c => snapIds.Contains(c.SbomSnapshotId))
            .Select(c => c.Purl)
            .ToListAsync(ct);
        return purls
            .GroupBy(EcosystemOf, StringComparer.OrdinalIgnoreCase)
            .Select(g => new EcosystemCount(g.Key, g.Count()))
            .OrderByDescending(e => e.Count).ThenBy(e => e.Ecosystem, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>"pkg:nuget/Foo@1" → "nuget"; anything that is not a purl → "other".</summary>
    public static string EcosystemOf(string? purl)
    {
        if (purl is null || !purl.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return "other";
        var slash = purl.IndexOf('/', 4);
        return slash > 4 ? purl[4..slash].ToLowerInvariant() : "other";
    }

    /// <summary>The container images behind the `baseImageAge` category, worst base first — the
    /// query the hub's base-image card reads (TFND-317).</summary>
    public async Task<IReadOnlyList<Projects.ContainerImageRow>> ContainerImagesAsync(
        Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        return cvIds.Length == 0 ? [] : await Projects.ProjectHubQuery.ContainerImagesAsync(db, cvIds, ct);
    }

    /// <summary>Scan-run receipts for the `missingScanners` category — which scanners ran.</summary>
    public async Task<IReadOnlyList<ReceiptRow>> ReceiptsAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return [];

        return await db.ScanRunReceipts.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .OrderBy(r => r.Scanner)
            .Select(r => new ReceiptRow(r.Scanner, r.Status.ToString(), r.FindingsCount, r.CompletedAt, r.ToolName, r.ToolVersion, r.Notes))
            .ToListAsync(ct);
    }

    /// <summary>Everything the quality surfaces show for one build: type-routed findings (SonarQube or
    /// any quality-lane tool), the SonarQube quality-gate verdict with its named conditions, analysis
    /// coverage, the scan-run provenance, and per-build history. "Ran" is true only with real evidence
    /// (a successful quality receipt, a gate verdict or findings) — never inferred from a bare zero.</summary>
    public async Task<QualityOverview> QualityOverviewAsync(Guid projectId, string? commitSha, CancellationToken ct = default)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return QualityOverview.Empty;

        var dupeIds = (await FindingDedupe.DuplicateIdsAsync(db, cvIds, ct)).ToArray();
        var findings = await Filter("quality", db.Findings.AsNoTracking().Where(f => cvIds.Contains(f.ComponentVersionId) && !dupeIds.Contains(f.Id)))!
            .OrderByDescending(f => f.Severity).ThenBy(f => f.FilePath).ThenBy(f => f.Line)
            .Select(f => new CategoryFinding(
                f.Id, f.Scanner, f.RuleId, f.Severity, f.Title, f.Description,
                f.FilePath, f.Line, f.Snippet, f.SubCategory, f.Status, f.FirstSeen))
            .ToListAsync(ct);

        var qualityKinds = QualityScanners.Append(ScannerKind.SonarQube).ToArray();
        var receipts = await db.ScanRunReceipts.AsNoTracking()
            .Where(r => cvIds.Contains(r.ComponentVersionId) && qualityKinds.Contains(r.Scanner))
            .OrderBy(r => r.Scanner)
            .Select(r => new ReceiptRow(r.Scanner, r.Status.ToString(), r.FindingsCount, r.CompletedAt, r.ToolName, r.ToolVersion, r.Notes))
            .ToListAsync(ct);

        var gateRow = await db.QualityGateResults.AsNoTracking()
            .Where(g => cvIds.Contains(g.ComponentVersionId))
            .OrderByDescending(g => g.ObservedAt)
            .FirstOrDefaultAsync(ct);
        QualityGateView? gate = gateRow is null ? null : new QualityGateView(
            gateRow.Status, ParseConditions(gateRow.ConditionsJson), ParseMeasures(gateRow.MeasuresJson),
            // TFND-311: null = the producer did not state the source; the panel shows that as a gap.
            QualityGateResult.StatedSource(gateRow.Source), gateRow.AnalysisId, gateRow.ObservedAt);

        var cov = await db.AnalysisCoverageReports.AsNoTracking().Include(r => r.Languages)
            .Where(r => cvIds.Contains(r.ComponentVersionId))
            .OrderByDescending(r => r.ObservedAt)
            .FirstOrDefaultAsync(ct);
        AnalysisCoverageView? coverage = cov is null ? null : new AnalysisCoverageView(
            cov.Languages.OrderByDescending(l => l.LinesTotal)
                .Select(l => new AnalysisLanguageRow(l.Language, l.FilesAnalyzed, l.FilesTotal, l.LinesTotal, l.PercentAnalyzed, l.AnalyzedBy, l.UnanalyzedSample))
                .ToList(),
            SplitList(cov.GapLanguages), SplitList(cov.Excludes), cov.ObservedAt);

        var ran = findings.Count > 0 || gate is not null
            || receipts.Any(r => r.Status == "Succeeded");

        return new QualityOverview(ran, findings, receipts, gate, coverage, await QualityHistoryAsync(projectId, ct));
    }

    // One row per commit across its flavors, over the default time window (TFND-271).
    private async Task<IReadOnlyList<QualityHistoryRow>> QualityHistoryAsync(Guid projectId, CancellationToken ct)
    {
        var window = await Projects.CommitHistory.CanonicalCommitsAsync(db, projectId, null, ct);
        if (window.Commits.Count == 0) return [];
        var ids = window.AllComponentVersionIds.ToArray();

        var histDupes = (await FindingDedupe.DuplicateIdsAsync(db, ids, ct)).ToArray();
        var counts = (await Filter("quality", db.Findings.AsNoTracking().Where(f => ids.Contains(f.ComponentVersionId) && !histDupes.Contains(f.Id)))!
                .GroupBy(f => f.ComponentVersionId)
                .Select(g => new { CvId = g.Key, Count = g.Count() })
                .ToListAsync(ct))
            .ToDictionary(x => x.CvId, x => x.Count);
        var gates = await db.QualityGateResults.AsNoTracking()
            .Where(g => ids.Contains(g.ComponentVersionId))
            .Select(g => new { g.ComponentVersionId, g.Status, g.ConditionsJson })
            .ToListAsync(ct);

        return window.Commits.Select(c =>
        {
            var cvs = c.ComponentVersionIds.ToHashSet();
            var g = gates.FirstOrDefault(x => cvs.Contains(x.ComponentVersionId));
            var conds = g is null ? [] : ParseConditions(g.ConditionsJson);
            return new QualityHistoryRow(c.CommitSha, c.BuiltAt, c.ComponentVersionIds.Sum(id => counts.GetValueOrDefault(id, 0)),
                g?.Status, conds.Count(x => x.Failed), conds.Count);
        }).ToList();
    }

    private static IReadOnlyList<string> SplitList(string? s) =>
        string.IsNullOrWhiteSpace(s) ? [] : s.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    private static IReadOnlyList<QualityCondition> ParseConditions(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Array) return [];
            static string? Str(System.Text.Json.JsonElement e, string n) =>
                e.TryGetProperty(n, out var v) ? (v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : v.ToString()) : null;
            return doc.RootElement.EnumerateArray()
                .Select(c => new QualityCondition(Str(c, "Metric") ?? "?", Str(c, "Op"), Str(c, "Threshold"), Str(c, "Actual"),
                    string.Equals(Str(c, "Status"), "ERROR", StringComparison.OrdinalIgnoreCase)))
                .ToList();
        }
        catch { return []; }
    }

    private static IReadOnlyList<KeyValuePair<string, string>> ParseMeasures(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return [];
            return doc.RootElement.EnumerateObject()
                .Select(p => KeyValuePair.Create(p.Name, p.Value.ToString())).ToList();
        }
        catch { return []; }
    }

    /// <summary>Where every component of the build's SBOM sits — direct or transitive, and which
    /// direct dependencies pull it in (TFND-320). The same build this query answers everything else
    /// about, so the roles line up with <see cref="SbomStalenessAllAsync"/> row for row.</summary>
    public async Task<DependencyRoles> DependencyRolesAsync(Guid projectId, string? commitSha, CancellationToken ct = default) =>
        await DependencyRoles.LoadAsync(db, await SnapshotIdsAsync(projectId, commitSha, ct), ct);

    private async Task<Guid[]> SnapshotIdsAsync(Guid projectId, string? commitSha, CancellationToken ct)
    {
        var cvIds = await ResolveCvIdsAsync(projectId, commitSha, ct);
        if (cvIds.Length == 0) return [];
        return await db.SbomSnapshots.AsNoTracking()
            .Where(s => cvIds.Contains(s.ComponentVersionId))
            .Select(s => s.Id).ToArrayAsync(ct);
    }

    // Whether a category key is answered by this query (a findings table).
    public static bool IsFindingsCategory(string key) => key is
        "sastSevere" or "sastLow" or "secrets" or "iacSevere";

    private static readonly ScannerKind[] Sast = ScannerKinds.Sast.ToArray();
    private static readonly ScannerKind[] QualityScanners = ScannerKinds.Quality.ToArray();

    internal static IQueryable<Finding>? Filter(string key, IQueryable<Finding> q) => key switch
    {
        // Typed-unified routing (TFND-175), mirroring RiskInputsBuilder so the list and the score
        // agree: the issue TYPE on SubCategory wins over the scanner's default bucket. A code smell
        // (any tool) is quality and can never ride criticalSast; a security issue (any tool but Trivy,
        // whose "vulnerability" rows are CVEs) is SAST.
        "quality" => q.Where(f => QualityScanners.Contains(f.Scanner)
            || f.SubCategory == "bug" || f.SubCategory == "code_smell"),
        "sastSevere" => Family(key, q)!.Where(f => f.Severity == Severity.Critical || f.Severity == Severity.High),
        "sastLow" => Family(key, q)!.Where(f => f.Severity == Severity.Medium || f.Severity == Severity.Low),
        // DAST mirrors RiskInputsBuilder's dast counts: dynamic scanners, by severity band.
        "dastSevere" => Family(key, q)!.Where(f => f.Severity == Severity.Critical || f.Severity == Severity.High),
        "dastLow" => Family(key, q)!.Where(f => f.Severity == Severity.Medium || f.Severity == Severity.Low),
        // Secrets: TruffleHog, plus Trivy rows tagged secret.
        "secrets" => q.Where(f => f.Scanner == ScannerKind.TruffleHog
            || (f.Scanner == ScannerKind.Trivy && f.SubCategory == "secret")),
        // Accessibility (TFND-317): the axe-family scanners, every band — RiskInputsBuilder buckets
        // them severe / moderate / minor from the same set.
        "accessibility" => q.Where(f => A11y.Contains(f.Scanner)),
        // IaC: Trivy misconfiguration (or untagged Trivy), severe only.
        "iacSevere" => q.Where(f => f.Scanner == ScannerKind.Trivy
            && (f.SubCategory == null || f.SubCategory == "misconfiguration")
            && (f.Severity == Severity.Critical || f.Severity == Severity.High)),
        _ => null,
    };

    private static readonly ScannerKind[] Dast = ScannerKinds.Dast.ToArray();
    private static readonly ScannerKind[] A11y = ScannerKinds.Accessibility.ToArray();

    /// <summary>
    /// A category's findings WITHOUT its severity band — the whole family sastSevere/sastLow (or
    /// dastSevere/dastLow) split. Finding history (TFND-284) follows an identity through this: a
    /// finding whose severity was re-rated from High to Medium left sastSevere without being
    /// fixed, so presence has to be judged across the family and the band read off its latest row.
    /// </summary>
    internal static IQueryable<Finding>? Family(string key, IQueryable<Finding> q) => key switch
    {
        "sastSevere" or "sastLow" => q.Where(f =>
            f.SubCategory != "bug" && f.SubCategory != "code_smell"
            && (Sast.Contains(f.Scanner) || f.Scanner == ScannerKind.SonarQube
                || ((f.SubCategory == "vulnerability" && f.Scanner != ScannerKind.Trivy) || f.SubCategory == "security_hotspot"))),
        "dastSevere" or "dastLow" => q.Where(f => Dast.Contains(f.Scanner)),
        _ => Filter(key, q),
    };
}

public sealed record CategoryFinding(
    Guid Id,
    ScannerKind Scanner,
    string RuleId,
    Severity Severity,
    string Title,
    string? Description,
    string? FilePath,
    int? Line,
    string? Snippet,
    string? SubCategory,
    FindingStatus Status,
    DateTimeOffset FirstSeen);

public sealed record CveRow(
    string AdvisoryId, Severity Severity, string Package, string Version,
    double? Cvss, string? FixedIn, string? ReferenceUrl,
    string? Purl = null,
    /// <summary>A project VEX statement takes this row out of the cve score (TFND-317).</summary>
    bool VexSuppressed = false);

public sealed record CoverageSummary(
    double SequencePercent, int CoveredSequences, int TotalSequences,
    double BranchPercent, int CoveredBranches, int TotalBranches,
    string? ToolName = null, string? ToolVersion = null, DateTimeOffset? IngestedAt = null,
    IReadOnlyList<CoverageModuleRow>? Modules = null);

public sealed record CoverageFileRow(string Path, double SeqPercent, int CoveredSeq, int TotalSeq, double BranchPercent, int CoveredBranch, int TotalBranch);
public sealed record CoverageNamespaceRow(string Name, double SeqPercent, int CoveredSeq, int TotalSeq, double BranchPercent, int CoveredBranch, int TotalBranch, IReadOnlyList<CoverageFileRow> Files);
public sealed record CoverageModuleRow(string Name, double SeqPercent, int CoveredSeq, int TotalSeq, double BranchPercent, int CoveredBranch, int TotalBranch, IReadOnlyList<CoverageNamespaceRow> Namespaces);

public sealed record TestsSummary(
    int Total, int Passed, int Failed, int Skipped, IReadOnlyList<TestSuiteRow> Suites,
    // TFND-217: provenance so "N passed" is evidence, not just a number.
    string? ToolName = null, string? ToolVersion = null, DateTimeOffset? CompletedAt = null,
    double DurationMs = 0, int SuiteCount = 0, int AssemblyCount = 0,
    IReadOnlyList<TestAssemblyRow>? Assemblies = null);

public sealed record TestAssemblyRow(string Assembly, int Total, int Passed, int Failed, int Skipped);
public sealed record TestFailureRow(string Assembly, string ClassName, string Name, string? ErrorMessage, string? ErrorStackTrace);
public sealed record TestScanHistoryRow(
    string? CommitSha, DateTimeOffset BuiltAt, bool Measured, string? ToolName,
    int Total, int Passed, int Failed, int Skipped, double? CoveragePercent);
public sealed record RawArtifactRef(Guid Id, string Format, string? FileName, long SizeBytes, DateTimeOffset IngestedAt);
public sealed record BuildRawArtifacts(Guid ComponentVersionId, IReadOnlyList<RawArtifactRef> Artifacts);

public sealed record TestSuiteRow(string Suite, int Failed, int Skipped);

public sealed record LicenseGroup(string License, int Count);

/// <summary>A license row with its resolved permissiveness tier and how many components carry it.</summary>
public sealed record LicenseTierGroup(string License, LicensePolicy.Tier Tier, int Count);

/// <summary>A package whose license is still unknown after the knowledge base — a resolution candidate.</summary>
public sealed record UnknownComponent(string Purl, string Name, string Version, string? DeclaredLicense);

/// <summary>Self-explaining data for the license category page (TFND-222).</summary>
public sealed record LicenseOverview(
    IReadOnlyList<LicenseTierGroup> Groups,
    IReadOnlyList<UnknownComponent> Unknowns,
    int TotalComponents,
    int DeniedCount, int StrongCopyleftCount, int WeakCopyleftCount, int PermissiveCount, int UnknownCount,
    double WeightDenied, double WeightStrongCopyleft, double WeightUnknownPctMul, double CategoryMax,
    double DisplayedScore,
    IReadOnlyList<string> PolicyDeny, IReadOnlyList<string> PolicyAllow, bool DenyUnknown,
    int ResolvedApplied,
    // TFND-275: the components outside the obligation list. Groups/Unknowns/TotalComponents
    // above cover shipped third-party components only; these are listed beside them.
    IReadOnlyList<ScopedLicenseRow> DeclaredDev,
    IReadOnlyList<ScopedLicenseRow> BuildTime,
    IReadOnlyList<ScopedLicenseRow> FirstParty)
{
    /// <summary>Every package that adds to the licence score, once each, worst tier first (TFND-317).</summary>
    public IReadOnlyList<ScopedLicenseRow> Counted { get; init; } = [];
}

/// <summary>A component outside the licence obligations (TFND-275), with its licence still shown.
/// <c>Counted</c>: it nonetheless adds to the score — a declared-dev package with a denied or
/// strong-copyleft licence.</summary>
public sealed record ScopedLicenseRow(string Purl, string Name, string Version, string? License, LicensePolicy.Tier Tier, bool Counted);

public sealed record EcosystemCount(string Ecosystem, int Count);
public sealed record SbomSummary(string? ToolName, string? ToolVersion, string? SpecVersion, DateTimeOffset IngestedAt, int Components, int Checked, int Outdated, int Vulnerable, int Exempt = 0);
public sealed record StaleComponent(
    string Name, string Version, string? LatestVersion, int? DaysBehind, bool Stale,
    string Purl = "", Guid? ExemptVexId = null, string? ExemptReason = null)
{
    /// <summary>The SBOM row this is (TFND-320), to look its place in the graph up by.</summary>
    public Guid ComponentId { get; init; }
    /// <summary>The producer's dev-dependency flag (TFND-321): the scorer counts this row at the
    /// policy's devFactor of a runtime one, so the page has to say which rows those are.</summary>
    public bool Dev { get; init; }
}

/// <summary>A component suggested for the same staleness VEX as the one the user clicked.
/// <c>Clicked</c> is the origin; <c>Outdated</c> false means it is in the closure but not itself stale.</summary>
public sealed record ClosureSuggestion(string Name, string Version, string Purl, bool Clicked, bool Outdated, bool AlreadyExempt, string Via);

public sealed record ReceiptRow(
    ScannerKind Scanner, string Status, int FindingsCount, DateTimeOffset? CompletedAt, string? ToolName,
    string? ToolVersion = null, string? Notes = null);

// Per-build CVE scan evidence for the history strip (TFND-217): commit, when it was built, whether an
// SCA scan actually ran, the scanner + version, its advisory-DB provenance (receipt notes), CVE count.
/// <summary>A history table's rows (one per commit, newest first) and the window they cover (TFND-271).</summary>
public sealed record CommitHistoryPage<T>(IReadOnlyList<T> Rows, DateTimeOffset Since, bool Truncated)
{
    public static CommitHistoryPage<T> Empty(Projects.CommitHistory.CommitWindow w) => new([], w.Since, false);
}

public sealed record CveScanHistoryRow(
    string? CommitSha, DateTimeOffset BuiltAt, bool Scanned,
    string? ScannerTool, string? ScannerVersion, string? Notes, int CveCount);

public sealed record QualityCondition(string Metric, string? Op, string? Threshold, string? Actual, bool Failed);
/// <summary>The quality-gate verdict as the panels show it. <c>Source</c> is null when not stated (TFND-311).</summary>
public sealed record QualityGateView(
    string Status, IReadOnlyList<QualityCondition> Conditions, IReadOnlyList<KeyValuePair<string, string>> Measures,
    string? Source, string? AnalysisId, DateTimeOffset ObservedAt);
public sealed record AnalysisLanguageRow(
    string Language, int FilesAnalyzed, int FilesTotal, long Lines, double PercentAnalyzed, string? AnalyzedBy, string? UnanalyzedSample);
public sealed record AnalysisCoverageView(
    IReadOnlyList<AnalysisLanguageRow> Languages, IReadOnlyList<string> GapLanguages,
    IReadOnlyList<string> Excludes, DateTimeOffset ObservedAt);
public sealed record QualityHistoryRow(
    string? CommitSha, DateTimeOffset BuiltAt, int FindingCount, string? GateStatus, int FailedConditions, int TotalConditions);
public sealed record QualityOverview(
    bool Ran, IReadOnlyList<CategoryFinding> Findings, IReadOnlyList<ReceiptRow> Receipts,
    QualityGateView? Gate, AnalysisCoverageView? Coverage, IReadOnlyList<QualityHistoryRow> History)
{
    public static readonly QualityOverview Empty = new(false, [], [], null, null, []);
}
