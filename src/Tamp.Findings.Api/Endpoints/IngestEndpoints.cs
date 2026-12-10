using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Api.Authentication;
using Tamp.Findings.Api.Contracts;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Hashing;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Api.Endpoints;

public static class IngestEndpoints
{
    public static IEndpointRouteBuilder MapIngest(this IEndpointRouteBuilder app)
    {
        app.MapPost("/ingest/findings", IngestAsync)
           .WithName("IngestFindings")
           .WithIngestContract<IngestResponse>(
               "Ingest a batch of findings from one scanner run for one build. Findings are upserted by hash; open findings of this scanner that are absent from the batch are closed for this build. Requires Authorization: Bearer cli_… or prj_… ingest token.")
           .AllowAnonymous()
           .AddEndpointFilter<IngestAuthFilter>();
        return app;
    }

    private static async Task<IResult> IngestAsync(
        IngestRequest req, HttpContext ctx, FindingsDbContext db,
        CveReconciler reconciler, Tamp.Findings.Api.Services.CheckPublishQueue checks,
        AuditLog audit, Tamp.Findings.Application.Projects.ScoreSnapshotService snapshots,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Client)) return Results.BadRequest("client is required");
        if (string.IsNullOrWhiteSpace(req.Project)) return Results.BadRequest("project is required");
        if (string.IsNullOrWhiteSpace(req.Version)) return Results.BadRequest("version is required");

        var token = IngestAuthFilter.CurrentToken(ctx);
        var (client, project, scopeErr) = await IngestScopeGuard.ResolveAndGuardAsync(db, token, req.Client, req.Project, ct);
        if (scopeErr is not null) return scopeErr;

        // The build (ComponentVersion) is keyed on (project, flavor, version). component/
        // componentKind/componentProfile are still accepted on the wire for compatibility but no
        // longer modelled (component-collapse): the build anchors to the project and flavor is a
        // string tag. Case-insensitive flavor match so a case-variant doesn't fork a build.
        var version = await BuildResolver.GetOrCreateAsync(db, project!.Id, req.Flavor, req.Version,
            req.CommitSha, req.Branch, req.BuildId, req.PullRequestRef, IngestKind.Evidence, ct);

        // TFND-165: stamp the build with the actor that produced this ingest,
        // whether it was just created or already existed.
        version.ApplyActor(req.Actor);

        // Persist parents before processing findings so the FK targets exist
        // when we query existing findings for this version.
        await db.SaveChangesAsync(ct);

        // Scope to (componentVersion, scanner) — auto-close logic below
        // only acts on findings from THIS scanner; we never close a Roslyn
        // finding because Trivy didn't see it.
        var existing = await db.Findings
            .Where(f => f.ComponentVersionId == version.Id && f.Scanner == req.Scanner)
            .ToDictionaryAsync(f => f.Hash, ct);

        // Load the active suppression pool once. The table is small (n
        // suppressions per project, not per finding) so a single load and
        // in-memory match is simpler than per-finding queries.
        //
        // TFND-314: the pool also carries the suppression sets attached under this client, so a
        // set dismisses through the same matcher call as a plain suppression — not a second path.
        var now = DateTimeOffset.UtcNow;
        var pool = await Tamp.Findings.Application.Suppressions.SuppressionPools.LoadAsync(db, now, clientId: client!.Id, ct: ct);

        // The finding's full position in the tree, not just its component
        // (TFND-132). Rule-scoped suppressions are bounded by client and
        // project, and the matcher cannot apply that bound without being told
        // where the finding is.
        var suppressionTarget = new SuppressionTarget(client!.Id, project!.Id);

        // TFND-278: a person's verdict on this finding's stable identity — false positive,
        // won't fix, rotated — carries into every later build. Without this a per-finding
        // mark never reached the next commit, because every build mints new Finding rows.
        var dismissed = await Tamp.Findings.Application.Triage.TriageCoverage.DismissedAsync(db, [suppressionTarget.ProjectId], now, ct);

        bool CoveredBySuppression(FindingFacts facts, string hash)
            => dismissed.Contains((suppressionTarget.ProjectId, req.Scanner, facts.RuleId, hash))
               || SuppressionMatcher.AnyCovers(pool, suppressionTarget, facts, now);

        // In-batch dedup: a single scanner run may emit the same effective
        // finding twice (e.g., overlapping OpenGrep rule patterns). Collapse
        // them so the unique index doesn't reject the SaveChanges.
        var pendingInsert = new Dictionary<string, Finding>(StringComparer.Ordinal);
        var incomingHashes = new HashSet<string>(StringComparer.Ordinal);

        var inserted = 0;
        var updated = 0;
        var reopened = 0;
        var closed = 0;
        var suppressed = 0;

        // TFND-38: a dynamic scanner reports the request it made, not a
        // place in the source tree, so it needs the route-based hash.
        // Using the file/line hasher here would key on the raw URI —
        // which for a dynamic scan carries the attack payload — and mint
        // a fresh identity on every scan: nothing would ever dedup and
        // FirstSeen would reset each run.
        //
        // TFND-276: static hashes are numbered by occurrence so the same rule
        // on two identical lines of one file stays two findings once the
        // snippet, not the line, is what identifies them.
        var hashes = ScannerKinds.IsDynamic(req.Scanner)
            ? req.Findings.Select(f => FindingHasher.ComputeForDynamic(req.Scanner, f.RuleId, f.FilePath)).ToArray()
            : FindingHasher.AssignOccurrences(req.Findings
                .Select(f => (FindingHasher.Compute(req.Scanner, f.RuleId, f.FilePath, f.Snippet, f.Line), f.Line))
                .ToArray());

        for (var i = 0; i < req.Findings.Count; i++)
        {
            var f = req.Findings[i];
            var hash = hashes[i];
            incomingHashes.Add(hash);
            var (context, contextFirstLine) = CodeContextOf(f);

            if (existing.TryGetValue(hash, out var current))
            {
                var prev = current.Status;
                current.LastSeen = now;
                current.Severity = f.Severity;
                current.Title = f.Title;
                current.Description = f.Description;
                current.Line = f.Line;
                current.Snippet = f.Snippet;
                current.SubCategory = f.Type ?? f.SubCategory;   // TFND-175: Type (the routing key) wins
                current.Source = f.Source;
                current.Purl = f.Purl;
                current.CodeContext = context;
                current.CodeContextFirstLine = contextFirstLine;

                if (prev == FindingStatus.Accepted)
                {
                    // Untouchable — explicit "we know, accepting risk" decision.
                }
                else if (CoveredBySuppression(FindingFacts.Of(current), hash))
                {
                    current.Status = FindingStatus.Suppressed;
                    if (prev != FindingStatus.Suppressed) suppressed++;
                }
                else
                {
                    // No active suppression covers it — it's Open.
                    // Note: this also handles Suppression-expired (was
                    // Suppressed, no longer covered → Open) and Fixed-reappeared
                    // (was Fixed, now seen again → Open).
                    current.Status = FindingStatus.Open;
                    if (prev is FindingStatus.Fixed or FindingStatus.Suppressed) reopened++;
                }
                updated++;
            }
            else if (pendingInsert.TryGetValue(hash, out var queued))
            {
                // Same hash earlier in this same batch — fold into the queued
                // insert (latest wins on the mutable fields).
                queued.Severity = f.Severity;
                queued.Title = f.Title;
                queued.Description = f.Description;
                queued.Line = f.Line;
                queued.Snippet = f.Snippet;
                queued.SubCategory = f.Type ?? f.SubCategory;
                queued.Source = f.Source;
                queued.Purl = f.Purl;
                queued.CodeContext = context;
                queued.CodeContextFirstLine = contextFirstLine;
                updated++;
            }
            else
            {
                var finding = new Finding
                {
                    ComponentVersionId = version.Id,
                    Hash = hash,
                    Scanner = req.Scanner,
                    RuleId = f.RuleId,
                    Severity = f.Severity,
                    Title = f.Title,
                    Description = f.Description,
                    FilePath = f.FilePath,
                    Line = f.Line,
                    Snippet = f.Snippet,
                    SubCategory = f.Type ?? f.SubCategory,
                    Source = f.Source,
                    Purl = f.Purl,
                    CodeContext = context,
                    CodeContextFirstLine = contextFirstLine,
                    FirstSeen = now,
                    LastSeen = now,
                };
                if (CoveredBySuppression(FindingFacts.Of(finding) with { FindingId = null }, hash))
                {
                    finding.Status = FindingStatus.Suppressed;
                    suppressed++;
                }
                db.Findings.Add(finding);
                pendingInsert[hash] = finding;
                inserted++;
            }
        }

        // TFND-155: an empty findings batch only auto-closes prior Open findings
        // when a scan-run receipt shows the scanner actually SUCCEEDED. Without
        // that corroboration an empty post — accidental, or forged by someone
        // holding the ingest token — would silently retire real findings. A
        // non-empty batch is itself proof the scanner ran. (Clean runs must post
        // the scan-run receipt before/with the empty findings batch.)
        var scannerRan = req.Findings.Count > 0
            || await db.ScanRunReceipts.AsNoTracking().AnyAsync(
                r => r.ComponentVersionId == version.Id
                  && r.Scanner == req.Scanner
                  && r.Status == ScanRunStatus.Succeeded, ct);

        // TFND-162: an untrusted contributor's token may add findings but never
        // auto-close existing ones — it cannot make findings disappear by
        // omitting them, so it cannot silently produce a clean result.
        var untrusted = token?.Untrusted ?? false;

        // Auto-close: any existing Open finding for this (componentVersion,
        // scanner) whose hash wasn't in the incoming batch is now Fixed.
        // LastSeen is left untouched so consumers can see when it last
        // appeared. Suppressed/Accepted are deliberately skipped — their
        // status carries human intent we don't auto-override here.
        foreach (var (hash, current) in existing)
        {
            if (current.Status == FindingStatus.Open && !incomingHashes.Contains(hash))
            {
                // Fail-safe: don't close a finding without corroboration the
                // scanner ran (TFND-155), and never on an untrusted token (TFND-162).
                if (!scannerRan || untrusted) continue;
                current.Status = FindingStatus.Fixed;
                closed++;
            }
        }

        // TFND-158 + TFND-161: per-ingest audit, in the same transaction as the
        // findings write so the trail can never diverge from what was stored,
        // attributed to the token's minting user (identity-bound ingest). The
        // auto-close count is called out because an empty/partial batch can
        // silently retire real findings.
        var flavorPart = string.IsNullOrWhiteSpace(req.Flavor) ? "" : $"/{req.Flavor}";
        var shaPart = string.IsNullOrWhiteSpace(req.CommitSha) ? "" : $" ({req.CommitSha})";
        var actorLogin = await db.Users.AsNoTracking()
            .Where(u => u.Id == token!.CreatedByUserId).Select(u => u.Login).FirstOrDefaultAsync(ct);
        audit.RecordIngest(token!.Id, token.Name, actorLogin is null ? null : token.CreatedByUserId, actorLogin,
            AuditActions.IngestReceived,
            ScopeTarget.Project(client!.Id, project!.Id),
            $"{req.Scanner}: {inserted} new, {updated} updated, {reopened} reopened, " +
            $"{closed} auto-closed, {suppressed} suppressed — {req.Project}{flavorPart}@{req.Version}{shaPart}"
            + (untrusted ? " [untrusted contributor — auto-close suppressed]" : ""));

        await db.SaveChangesAsync(ct);
        // TFND-16: dependency scanners report CVEs as findings, while Grype
        // reports them as Vulnerability rows through the SBOM path. Reconciling
        // here gives each (component, advisory) pair one source of truth
        // instead of a count that depends on which scanner happened to see it.
        //
        // Runs on BOTH ingest paths because the order is not guaranteed — this
        // batch may arrive before the SBOM that gives it something to attach to.
        var reconciled = await reconciler.ReconcileAsync([version.Id], ct);

        // TFND-23: tell GitHub what this build's gates say. Queued rather than
        // awaited — the findings are stored, and an ingest must not fail
        // because api.github.com was slow.
        if (version.CommitSha is { Length: > 0 } sha)
        {
            checks.Enqueue(await ProjectIdForAsync(db, version.Id, ct), sha);
        }

        // TFND-176: freeze this build's score now that its evidence (findings + reconciled CVEs)
        // is stored, so the portfolio/history trends read it back instead of re-scoring on view.
        await snapshots.RecordForBuildAsync(version.Id, ct);

        return Results.Ok(new IngestResponse(
            version.Id, inserted, updated, reopened, closed, suppressed,
            reconciled.Attached, reconciled.Unattached, ResolvedBuild.From(version)));
    }

    // TFND-276: the producer's code context, kept only when it is usable and of a
    // size a finding row should carry. The build caps it far below this; the cap
    // is for producers that don't, since a context is stored on every finding of
    // every build. Dropped rather than clipped — a clipped context with a first
    // line number still reads as the whole picture.
    internal const int MaxCodeContextChars = 16_000;

    private static (string? Context, int? FirstLine) CodeContextOf(IngestFinding f) =>
        f.CodeContext is { Length: > 0 and <= MaxCodeContextChars } text && f.CodeContextFirstLine is >= 1 and var first
            ? (text, first)
            : (null, null);

    /// <summary>
    /// Which project a component version belongs to (TFND-23).
    ///
    /// The check publisher needs the project because a project is what carries
    /// the GitHub repository mapping — a commit sha says nothing about which
    /// repository it came from, and the same sha exists in every fork.
    /// </summary>
    private static async Task<Guid> ProjectIdForAsync(
        FindingsDbContext db, Guid componentVersionId, CancellationToken ct) =>
        await db.ComponentVersions.AsNoTracking()
            .Where(v => v.Id == componentVersionId)
            .Select(v => v.ProjectId)
            .SingleAsync(ct);
}
