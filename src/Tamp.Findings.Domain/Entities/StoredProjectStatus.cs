namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// A project's evaluated status, stored when something it depends on changes (TFND-304).
///
/// The portfolio has to know every project's score and verdict to order the estate worst
/// first, and it used to compute all of them on every load — a full RiskInputs, scorer and gate
/// pass per project, about 50 ms each, so 3.3 s for 68 projects. Pagination cannot help: the
/// worst project might be on the last page. So the verdict is computed at WRITE time and the
/// portfolio reads it back.
///
/// The row is produced by exactly the code that serves <c>GET /projects/{id}/build-evaluation</c>
/// (<c>GateDecisionService.ForLatestAsync</c>), never by a second copy of the scoring, so the
/// portfolio and the gate cannot disagree about a project. It is a CACHE of that answer, not a
/// source of truth: <see cref="InputsFingerprint"/> lets a reader detect a configuration change
/// the row predates, and the refresh worker re-derives every row on a schedule for the inputs
/// that move with the clock alone (SBOM age, POA&amp;M due dates, suppression expiry).
///
/// One row per project. Deleting the project deletes it.
/// </summary>
public sealed class StoredProjectStatus
{
    public Guid ProjectId { get; set; }

    /// <summary>The gate verdict for the evaluated build: <see cref="ProjectStatusVerdict.NoBuilds"/>
    /// when the project has no canonical build that counts (TFND-299). Staleness ("no canonical build
    /// in N days") is NOT folded in — it changes with the clock, so the portfolio derives it at read.</summary>
    public ProjectStatusVerdict Verdict { get; set; }

    /// <summary>The newest build that counts of the evaluated commit. The verdict is the whole
    /// commit's — every flavor's build of it — but this is the one build row a reader can open.</summary>
    public Guid? ComponentVersionId { get; set; }
    public string? CommitSha { get; set; }
    public string? VersionString { get; set; }

    /// <summary>When the evaluated commit's evidence last landed (build-evaluation's
    /// <c>current.latestCreatedAt</c>).</summary>
    public DateTimeOffset? LastBuildAt { get; set; }

    /// <summary>Rounded to one decimal, exactly as build-evaluation serves it.</summary>
    public double? Score { get; set; }
    public string? Band { get; set; }
    public double? PriorScore { get; set; }
    public double? DeltaPoints { get; set; }

    /// <summary>Every gate result, enabled or not, in evaluator order.</summary>
    public List<ProjectStatusGate> Gates { get; set; } = [];

    /// <summary>The keys of the gates that block, in evaluator order. Derived from
    /// <see cref="Gates"/>; stored so a reader can filter on it without unpacking the list.</summary>
    public List<string> BlockingGateKeys { get; set; } = [];

    /// <summary>The scoring policy the score was computed under.</summary>
    public Guid? PolicyId { get; set; }
    public string PolicyName { get; set; } = "";

    /// <summary>
    /// A hash of every configuration row the verdict can depend on — the project's gates, policy
    /// layer, archetype and policy assignment; its client's; the client's template; the archetype
    /// definitions; and every scoring policy on the resolution chain. A reader that computes a
    /// different value knows the row predates a configuration change and re-evaluates, so a
    /// configuration writer that forgot to refresh cannot leave the portfolio wrong.
    /// </summary>
    public string InputsFingerprint { get; set; } = "";

    /// <summary>When the evaluation STARTED. A refresh only replaces a row computed no later
    /// than it began, so two concurrent refreshes cannot let the older answer land last.</summary>
    public DateTimeOffset ComputedAt { get; set; }
}

public enum ProjectStatusVerdict
{
    /// <summary>No canonical build that counts — not a zero score, an absence.</summary>
    NoBuilds,
    /// <summary>Every enabled gate passed (or does not apply).</summary>
    Clear,
    /// <summary>At least one enabled gate failed, could not be answered, or errored.</summary>
    Blocked,
}

/// <summary>One stored gate result: <c>GateResult</c> with the verdict as a string, so a renamed
/// or reordered enum can never silently reinterpret a stored row.</summary>
public sealed class ProjectStatusGate
{
    public string Key { get; set; } = "";
    public bool Enabled { get; set; }
    public string Verdict { get; set; } = "";
    public bool Blocks { get; set; }
    public string Observed { get; set; } = "";
    public double? Threshold { get; set; }
    public string? Reason { get; set; }
    public bool ObservedIsProducerText { get; set; }
}
