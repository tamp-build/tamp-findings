using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Suppressions;

/// <summary>
/// What the matcher needs to know about a finding (TFND-314). A plain suppression reads only the
/// rule, path and id; a suppression set also reads the scanner, and its hard exclusions read the
/// severity and sub-category.
/// </summary>
public readonly record struct FindingFacts(
    Guid? FindingId,
    ScannerKind Scanner,
    string RuleId,
    string? FilePath,
    Severity Severity,
    string? SubCategory)
{
    public static FindingFacts Of(Finding f) => new(f.Id, f.Scanner, f.RuleId, f.FilePath, f.Severity, f.SubCategory);
}

/// <summary>
/// Everything that can dismiss a finding, loaded once per ingest / sweep / re-evaluation:
/// plain suppressions, suppression sets (with their entries and attachments), and the KEV
/// catalog ids the sets' hard exclusion needs.
///
/// One pool, one matcher (<see cref="SuppressionMatcher.Explain"/>). Sets are not a parallel
/// path: every caller that asked "does a suppression cover this?" now asks the pool, so ingest,
/// the expiry sweep, triage and the history view cannot disagree about what is dismissed.
/// </summary>
public sealed class SuppressionPool
{
    public SuppressionPool(
        IReadOnlyList<Suppression> suppressions,
        IReadOnlyList<SuppressionSet>? sets = null,
        IEnumerable<string>? kevListed = null)
    {
        Suppressions = suppressions;
        Sets = sets ?? [];
        KevListed = new HashSet<string>(kevListed ?? [], StringComparer.OrdinalIgnoreCase);
    }

    public IReadOnlyList<Suppression> Suppressions { get; }

    /// <summary>Sets with <see cref="SuppressionSet.Entries"/> and <see cref="SuppressionSet.Attachments"/> loaded.</summary>
    public IReadOnlyList<SuppressionSet> Sets { get; }

    /// <summary>CVE ids on the CISA KEV catalog that a set entry names. Case-insensitive.</summary>
    public IReadOnlySet<string> KevListed { get; }

    public static SuppressionPool Empty { get; } = new([]);
}

/// <summary>What dismisses a finding: a plain suppression, or a set and the entry of it that matched.</summary>
public sealed record SuppressionCoverage(Suppression? Suppression, SuppressionSet? Set, SuppressionSetEntry? Entry)
{
    public static SuppressionCoverage By(Suppression s) => new(s, null, null);
    public static SuppressionCoverage By(SuppressionSet set, SuppressionSetEntry entry) => new(null, set, entry);

    /// <summary>"suppression set "X" (typescript:S2245 in **/celebration.ts)", or the suppression's scope.</summary>
    public string Describe() => Set is not null && Entry is not null
        ? $"suppression set \"{Set.Name}\" ({Entry.Describe()})"
        : $"{Suppression?.Scope} suppression";
}
