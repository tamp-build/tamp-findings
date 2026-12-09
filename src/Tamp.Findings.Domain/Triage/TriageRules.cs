using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Triage;

/// <summary>
/// The triage state machine (TFND-278 / TFND-277), pure so it can be read without
/// EF and tested without a database. The service layer adds who-may and audit.
/// </summary>
public static class TriageRules
{
    /// <summary>
    /// Does this verdict take the finding out of counts, the score and the gates?
    /// A WontFix with an expiry stops dismissing on that date.
    /// </summary>
    public static bool Dismisses(TriageState state, DateTimeOffset? dueAt, DateTimeOffset now) => state switch
    {
        TriageState.FalsePositive or TriageState.Resolved => true,
        TriageState.WontFix => dueAt is null || dueAt > now,
        _ => false,
    };

    /// <summary>Does this verdict hold its category's gate at Fail?</summary>
    public static bool Blocks(TriageState state) => state == TriageState.Blocked;

    public static TriageState Target(TriageAction action) => action switch
    {
        TriageAction.FalsePositive => TriageState.FalsePositive,
        TriageAction.Acknowledge => TriageState.Acknowledged,
        TriageAction.WontFix => TriageState.WontFix,
        TriageAction.Block => TriageState.Blocked,
        TriageAction.Resolve => TriageState.Resolved,
        TriageAction.Reopen => TriageState.Open,
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, null),
    };

    /// <summary>
    /// Why this action is not available from this state, or null when it is.
    ///
    /// The one hard rule: a Block lifts ONLY through Resolve. Deleting a leaked
    /// secret from HEAD does not un-leak it — it is still in history, forks and CI
    /// logs — so neither the scanner going quiet nor somebody re-labelling it a
    /// false positive can clear it. A person has to attest it was rotated.
    /// </summary>
    public static string? Refusal(TriageState current, TriageAction action)
    {
        if (current == TriageState.Blocked && action != TriageAction.Resolve)
            return "This finding is blocked. Only a Resolve — an attestation that the secret was rotated or revoked — lifts a block.";

        if (Target(action) == current)
            return current == TriageState.Open
                ? "This finding is already open."
                : $"This finding is already marked {Label(current)}.";

        return null;
    }

    /// <summary>Block tightens the release contract, so it is a hardening act (ADR 0007).</summary>
    public static bool IsHardening(TriageAction action) => action == TriageAction.Block;

    public static string Label(TriageState state) => state switch
    {
        TriageState.Open => "open",
        TriageState.Acknowledged => "acknowledged",
        TriageState.FalsePositive => "false positive",
        TriageState.WontFix => "won't fix",
        TriageState.Blocked => "blocked",
        TriageState.Resolved => "resolved",
        _ => state.ToString(),
    };

    /// <summary>
    /// The actions a category offers. Secrets (TFND-278) get Block and Resolve —
    /// rotation is the fix for a secret; SAST (TFND-277) gets Won't fix instead.
    /// </summary>
    public static IReadOnlyList<TriageAction> ActionsFor(string category) => category switch
    {
        "secrets" =>
        [
            TriageAction.FalsePositive, TriageAction.Acknowledge, TriageAction.Block,
            TriageAction.Resolve, TriageAction.Reopen,
        ],
        "sastSevere" or "sastLow" =>
        [
            TriageAction.Acknowledge, TriageAction.FalsePositive, TriageAction.WontFix, TriageAction.Reopen,
        ],
        _ => [],
    };
}
