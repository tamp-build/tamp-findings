namespace Tamp.Findings.Domain.Values;

/// <summary>
/// A person's verdict on one finding, held across builds (TFND-278, shared with
/// TFND-277). Persisted as an int — append new values, never renumber.
/// </summary>
public enum TriageState
{
    /// <summary>Nobody has judged it, or a judgement was withdrawn (Reopen).</summary>
    Open = 0,

    /// <summary>Real and known. Stays counted; marks it as looked at. SAST calls this "Confirm".</summary>
    Acknowledged = 1,

    /// <summary>Not a real problem. Dismissed: out of counts, score and gates.</summary>
    FalsePositive = 2,

    /// <summary>Real, risk accepted. Dismissed until its optional expiry, then counts again (TFND-277).</summary>
    WontFix = 3,

    /// <summary>
    /// Escalated: the category's gate FAILS on every build while this holds, even
    /// when the finding is unverified or has vanished from the scan. Only a
    /// <see cref="Resolved"/> attestation lifts it.
    /// </summary>
    Blocked = 4,

    /// <summary>
    /// Attested fixed at the source — for a secret, rotated or revoked. Dismissed:
    /// a rotated credential sitting in the tree authenticates nothing, and leaving
    /// it counted would make the score unrecoverable short of rewriting history.
    /// </summary>
    Resolved = 5,
}

/// <summary>What a person can do to a finding's triage state.</summary>
public enum TriageAction
{
    FalsePositive,
    Acknowledge,
    WontFix,
    Block,
    Resolve,
    Reopen,
}
