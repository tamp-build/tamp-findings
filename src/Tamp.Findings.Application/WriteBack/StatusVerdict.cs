using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// What a build's gates say, reduced to the three answers a source host can be told (TFND-309).
///
/// Extracted from <see cref="GitHub.CheckRunComposer.Conclusion"/>, which had decided it inline since
/// TFND-23, so that the GitHub check run and every other kind's commit status are mapped from ONE
/// decision. Two copies of "what blocks" eventually disagree, and then a merge goes through on one
/// server that the same build would have stopped on another.
///
/// Under ADR 0001 a gate is Pass, Fail, Unknown or Error, and the last three all block. The split that
/// survives onto a git server is the one that tells a developer what to DO:
///
///   any Fail            → <see cref="Failure"/>     "we measured, and it is bad"
///   only Unknown/Error  → <see cref="Unmeasured"/>  "we could not measure"
///   nothing blocking    → <see cref="Success"/>
///
/// Every kind maps <see cref="Unmeasured"/> to a state its server treats as NOT successful — GitHub's
/// action_required, an "error" where the vendor has one, a failure where it does not — because a gate
/// that could not be answered must never let a merge through.
/// </summary>
public enum StatusVerdict
{
    Success,
    Failure,
    Unmeasured,
}

public static class StatusVerdicts
{
    /// <summary>The verdict for a build whose blocking gates are <paramref name="blocking"/>.</summary>
    public static StatusVerdict From(IReadOnlyCollection<GateResult> blocking)
    {
        if (blocking.Count == 0) return StatusVerdict.Success;
        return blocking.Any(r => r.Verdict == GateVerdict.Fail) ? StatusVerdict.Failure : StatusVerdict.Unmeasured;
    }

    /// <summary>The verdict for a whole evaluation: only the gates that block count.</summary>
    public static StatusVerdict From(GateEvaluation gates) =>
        From(gates.Results.Where(r => r.Blocks).ToArray());
}
