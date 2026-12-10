using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Suppressions;

/// <summary>
/// Where a finding sits, for the purpose of deciding whether a suppression
/// reaches it (TFND-132) — its client and project.
/// </summary>
public readonly record struct SuppressionTarget(Guid ClientId, Guid ProjectId);

// Pure-domain decision helper: does any active suppression in `pool` cover
// the given finding? Used by the ingest path to set Status=Suppressed
// during upsert. Kept out of the Data project so the rule stays
// reviewable without spelunking through EF.
public static class SuppressionMatcher
{
    public static bool Covers(
        Suppression s,
        SuppressionTarget target,
        string ruleId,
        string? filePath,
        Guid? existingFindingId,
        DateTimeOffset now)
    {
        // Active = no expiry or expiry still in the future.
        if (s.ExpiresAt is { } exp && exp <= now) return false;

        // TENANT FIRST, before any scope-specific rule (TFND-132).
        //
        // Without this, RuleOnFile and RuleEverywhere matched on rule id alone
        // and silenced a rule for every client on the instance. The check is
        // here rather than inside each case because it applies to all of them
        // and a per-case check is one new case away from being forgotten.
        if (!SameTenant(s, target)) return false;

        return s.Scope switch
        {
            SuppressionScope.SingleFinding =>
                existingFindingId is { } id && s.FindingId == id,

            SuppressionScope.RuleOnFile =>
                string.Equals(s.RuleId, ruleId, StringComparison.Ordinal)
                && PathsMatch(s.FilePath, filePath),

            SuppressionScope.RuleEverywhere =>
                string.Equals(s.RuleId, ruleId, StringComparison.Ordinal),

            _ => false,
        };
    }

    public static bool AnyCovers(
        IEnumerable<Suppression> pool,
        SuppressionTarget target,
        string ruleId,
        string? filePath,
        Guid? existingFindingId,
        DateTimeOffset now)
    {
        foreach (var s in pool)
        {
            if (Covers(s, target, ruleId, filePath, existingFindingId, now)) return true;
        }
        return false;
    }

    // ---- The pool: plain suppressions AND suppression sets (TFND-314) ---------------------------

    /// <summary>
    /// Does anything in the pool dismiss this finding? The one question ingest, the expiry sweep,
    /// triage and the re-evaluation all ask, so a set can never be honoured by one and not another.
    /// </summary>
    public static bool AnyCovers(SuppressionPool pool, SuppressionTarget target, FindingFacts finding, DateTimeOffset now)
        => Explain(pool, target, finding, now) is not null;

    /// <summary>
    /// What dismisses this finding, or null. Plain suppressions are consulted first — a person
    /// named this finding or file — then sets, in name order so the answer is stable.
    /// </summary>
    public static SuppressionCoverage? Explain(SuppressionPool pool, SuppressionTarget target, FindingFacts finding, DateTimeOffset now)
    {
        foreach (var s in pool.Suppressions)
            if (Covers(s, target, finding.RuleId, finding.FilePath, finding.FindingId, now))
                return SuppressionCoverage.By(s);

        if (pool.Sets.Count == 0) return null;
        foreach (var set in pool.Sets.OrderBy(x => x.Name, StringComparer.Ordinal))
            if (SetEntryCovering(set, target, finding, pool.KevListed, now) is { } entry)
                return SuppressionCoverage.By(set, entry);
        return null;
    }

    /// <summary>
    /// The entry of <paramref name="set"/> that dismisses this finding, or null.
    ///
    /// In order: the hard exclusions (a set never dismisses a verified secret, a KEV-listed
    /// vulnerability or anything Critical — those stay per-finding triage with a named person);
    /// the review date (a lapsed set applies nowhere until re-confirmed); tenancy (an attached,
    /// not-detached attachment that reaches the finding's client and project); then the entry's
    /// scanner, rule ids and path glob.
    ///
    /// <paramref name="ignoreLifecycle"/> skips the review date and the detached check: what the
    /// sweep uses to say WHICH set stopped covering a finding it reopened, and what the library
    /// uses to count what a set would cover.
    /// </summary>
    public static SuppressionSetEntry? SetEntryCovering(
        SuppressionSet set, SuppressionTarget target, FindingFacts finding,
        IReadOnlySet<string> kevListed, DateTimeOffset now, bool ignoreLifecycle = false)
    {
        if (SetExclusion(finding, kevListed) is not null) return null;
        if (!ignoreLifecycle && !set.IsLive(now)) return null;
        if (!set.Attachments.Any(a => (ignoreLifecycle || a.IsAttached) && a.Reaches(target))) return null;
        return set.Entries.FirstOrDefault(e => EntryMatches(e, finding));
    }

    /// <summary>Does the entry's scanner, rule and path match — tenancy and exclusions aside.</summary>
    public static bool EntryMatches(SuppressionSetEntry entry, FindingFacts finding)
    {
        if (entry.Scanner is { } scanner && scanner != finding.Scanner) return false;
        if (!entry.RuleIds.Contains(finding.RuleId, StringComparer.Ordinal)) return false;
        return PathGlob.Get(entry.PathGlob)?.MatchesFindingPath(finding.FilePath) == true;
    }

    /// <summary>
    /// Why a set may not dismiss this finding, or null when it may (ADR 0021).
    ///
    /// "Verified" is how the ingest encodes it: a secret scanner's finding (TruffleHog, or Trivy's
    /// secret sub-category) arrives Critical when the scanner authenticated with the credential —
    /// the same reading the verifiedSecrets gate and the exposure classes make. It is named
    /// separately from Critical so the reason a reader sees is the true one. "KEV-listed" is the
    /// rule id being a CVE on the CISA catalog, the join every KEV surface in this product makes.
    /// </summary>
    public static string? SetExclusion(FindingFacts finding, IReadOnlySet<string> kevListed)
    {
        if (IsVerifiedSecret(finding)) return "a verified (live) secret";
        if (kevListed.Contains(finding.RuleId.Trim())) return "KEV-listed";
        if (finding.Severity == Severity.Critical) return "Critical severity";
        return null;
    }

    public static bool IsVerifiedSecret(FindingFacts finding) =>
        finding.Severity == Severity.Critical
        && (finding.Scanner == ScannerKind.TruffleHog
            || (finding.Scanner == ScannerKind.Trivy && finding.SubCategory == "secret"));

    /// <summary>
    /// Does this suppression belong to the tenant the finding is in?
    ///
    /// A row with no ClientId is a LEGACY row, written before suppressions
    /// carried one, and it keeps its old instance-wide behaviour. Retroactively
    /// narrowing those would silently un-suppress findings people have already
    /// signed off — a compliance claim changing under them with no action on
    /// their part, which is worse than the defect. New rows always carry a
    /// client, so the legacy set only shrinks.
    /// </summary>
    private static bool SameTenant(Suppression s, SuppressionTarget target)
    {
        if (s.ClientId is null) return true;
        if (s.ClientId != target.ClientId) return false;

        // A project-scoped row does not reach a sibling project; a row with no
        // project reaches everything under its client, which is what a
        // client-tier author meant.
        return s.ProjectId is null || s.ProjectId == target.ProjectId;
    }

    // SARIF emitters disagree on whether file paths are URI-encoded (e.g.,
    // "file:///C:/repos/...") or plain; RepoPath normalises both sides, so a
    // suppression authored against "src/Foo.cs" matches a finding whose
    // location URI is "file:///C:/repos/x/src/Foo.cs".
    private static bool PathsMatch(string? suppressionPath, string? findingPath)
        => RepoPath.Matches(suppressionPath, findingPath);
}
