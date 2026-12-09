using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// A person's verdict on a finding, keyed on the finding's STABLE identity rather
/// than on a per-build row (TFND-278 / TFND-277).
///
/// Why not a Suppression: a Suppression's per-finding scope matches a
/// <c>FindingId</c>, and every build mints new Finding rows, so a per-finding mark
/// never reached the next commit — the defect both tickets start from. Bolting a
/// "hash" scope onto Suppressions would fix that, but two of the verdicts here are
/// not suppressions at all: Acknowledge keeps the finding counted, and Block makes
/// a gate FAIL and has to outlive the finding itself (deleting a leaked secret from
/// HEAD does not un-leak it). A suppression table that also holds "count this" and
/// "fail the build" rows would make every reader of it ask which kind it is.
/// Suppressions also carry client-wide tenancy and a mandatory expiry, neither of
/// which fits a judgement about one exact piece of code in one project.
///
/// Identity is (project, scanner, rule, hash). The hash already folds in scanner,
/// rule, path and the normalised snippet (for TruffleHog, the REDACTED value), so
/// it is stable across builds of the same code — and editing the flagged code
/// mints a new hash, so the mark lapses, which is the right default: the verdict
/// was about that code.
///
/// One row per identity holds the CURRENT state; the history of who set what is
/// the audit trail (every action writes a Risk-class entry in the same save).
/// </summary>
public sealed class FindingTriage
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ProjectId { get; set; }
    public ScannerKind Scanner { get; set; }
    public required string RuleId { get; set; }
    public required string Hash { get; set; }

    /// <summary>
    /// The scored category the verdict was given under ("secrets", "sastSevere"…).
    /// Decides which gate a Block holds, so it is recorded rather than re-derived
    /// from a finding that may no longer exist.
    /// </summary>
    public required string Category { get; set; }

    public TriageState State { get; set; }
    public required string Reason { get; set; }

    /// <summary>Acknowledge: optional due date. WontFix: optional expiry, after which it counts again.</summary>
    public DateTimeOffset? DueAt { get; set; }

    public Guid SetByUserId { get; set; }
    public required string SetByLogin { get; set; }
    public DateTimeOffset SetAt { get; set; } = DateTimeOffset.UtcNow;

    // What the finding looked like when last judged. A Block outlives its finding,
    // and "blocked by alice" with nothing to say WHAT is blocked is not a verdict
    // anyone can act on. Never the secret: Title and path only.
    public required string Title { get; set; }
    public string? FilePath { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
