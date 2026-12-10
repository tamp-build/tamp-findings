using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Suppressions;

namespace Tamp.Findings.Application.Suppressions;

/// <summary>
/// Loads the <see cref="SuppressionPool"/> every coverage decision reads (TFND-314): plain
/// suppressions, attached suppression sets, and the KEV ids those sets' exclusion needs.
///
/// One loader so the four places that decide "is this finding dismissed" — ingest, the expiry
/// sweep, triage and the re-evaluation — load the same thing. The tables are small (tens of
/// suppressions, a handful of sets), so each caller loads once and matches in memory.
/// </summary>
public static class SuppressionPools
{
    /// <summary>
    /// The pool as of <paramref name="now"/>.
    /// </summary>
    /// <param name="includeLapsed">
    /// Also load expired suppressions, sets past their review date and detached attachments. The
    /// matcher still ignores them; the sweep loads them so its audit entry can name the decision
    /// that stopped covering a finding.
    /// </param>
    /// <param name="clientId">Only sets attached under this client — ingest knows its tenant.</param>
    public static async Task<SuppressionPool> LoadAsync(
        FindingsDbContext db, DateTimeOffset now, bool includeLapsed = false, Guid? clientId = null,
        CancellationToken ct = default)
    {
        var suppressions = includeLapsed
            ? await db.Suppressions.AsNoTracking().ToArrayAsync(ct)
            : await db.Suppressions.AsNoTracking().Where(s => s.ExpiresAt == null || s.ExpiresAt > now).ToArrayAsync(ct);

        var sets = await LoadSetsAsync(db, now, includeLapsed, clientId, ct);

        // Only the KEV ids a set entry could name: a set's rule ids are the only way a KEV id
        // can reach the exclusion, so there is no need to read the whole catalog.
        var ruleIds = sets.SelectMany(s => s.Entries).SelectMany(e => e.RuleIds)
            .SelectMany(r => new[] { r.Trim(), r.Trim().ToUpperInvariant() })
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var kev = ruleIds.Length == 0
            ? []
            : await db.KevAdvisories.AsNoTracking().Where(k => ruleIds.Contains(k.CveId)).Select(k => k.CveId).ToArrayAsync(ct);

        return new SuppressionPool(suppressions, sets, kev);
    }

    private static async Task<SuppressionSet[]> LoadSetsAsync(
        FindingsDbContext db, DateTimeOffset now, bool includeLapsed, Guid? clientId, CancellationToken ct)
    {
        IQueryable<SuppressionSet> q = db.SuppressionSets.AsNoTracking().Include(s => s.Entries);
        if (includeLapsed)
        {
            q = clientId is { } c
                ? q.Include(s => s.Attachments.Where(a => a.ClientId == c)).Where(s => s.Attachments.Any(a => a.ClientId == c))
                : q.Include(s => s.Attachments).Where(s => s.Attachments.Any());
        }
        else
        {
            q = q.Where(s => s.ReviewBy == null || s.ReviewBy > now);
            q = clientId is { } c
                ? q.Include(s => s.Attachments.Where(a => a.DetachedAt == null && a.ClientId == c))
                    .Where(s => s.Attachments.Any(a => a.DetachedAt == null && a.ClientId == c))
                : q.Include(s => s.Attachments.Where(a => a.DetachedAt == null))
                    .Where(s => s.Attachments.Any(a => a.DetachedAt == null));
        }
        return await q.AsSplitQuery().ToArrayAsync(ct);
    }
}
