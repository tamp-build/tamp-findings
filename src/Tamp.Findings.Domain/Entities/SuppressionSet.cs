using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// A named, reusable suppression bundle (TFND-314, ADR 0021).
///
/// One justification and a handful of narrow rule + path entries, kept in an instance-level
/// library and attached to the clients and projects the noise lives in. It exists because the
/// alternative was sprawl: PocketParlour's cosmetic <c>Math.random</c> (282 findings across 15
/// copies of one file) needed a RuleOnFile row per project per file, each restating the same
/// reason, each with its own expiry to chase.
///
/// Edited by instance administrators only — an edit reaches every tenant the set is attached
/// to, so it is the same kind of act as editing any other instance registry.
/// </summary>
public sealed class SuppressionSet
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Unique on the instance: it is how the set is named in audit rows and on a finding.</summary>
    public required string Name { get; set; }

    /// <summary>Why this noise is not a risk. Required — a set without one is a silence nobody can defend.</summary>
    public required string Justification { get; set; }

    /// <summary>The person answerable for the justification — who is asked when the review date comes.</summary>
    public Guid OwnerUserId { get; set; }

    /// <summary>
    /// When the justification must be looked at again. Once it passes the set stops applying —
    /// the hourly expiry sweep reopens what it covered — until an administrator re-confirms it,
    /// which moves the date forward and is audited. Null means no review date, which the
    /// library shows rather than hides.
    /// </summary>
    public DateTimeOffset? ReviewBy { get; set; }

    /// <summary>The last re-confirmation, when there has been one.</summary>
    public DateTimeOffset? ConfirmedAt { get; set; }
    public Guid? ConfirmedByUserId { get; set; }

    public Guid CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public List<SuppressionSetEntry> Entries { get; set; } = [];
    public List<SuppressionSetAttachment> Attachments { get; set; } = [];

    /// <summary>Whether the review date still lets the set apply at <paramref name="now"/>.</summary>
    public bool IsLive(DateTimeOffset now) => ReviewBy is not { } by || by > now;
}

/// <summary>
/// One rule + path pair of a <see cref="SuppressionSet"/>.
///
/// <see cref="PathGlob"/> is REQUIRED and validated by <see cref="Suppressions.PathGlob"/> to name a
/// directory or a file: there is no rule-everywhere entry, so a set can never hide a check across
/// a whole codebase. That would be a policy change, and policy has its own screen.
/// </summary>
public sealed class SuppressionSetEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid SetId { get; set; }

    /// <summary>
    /// One or more rule ids, matched exactly. Several because one check often ships under more
    /// than one id — <c>typescript:S2245</c> and <c>javascript:S2245</c> are the same rule.
    /// </summary>
    public List<string> RuleIds { get; set; } = [];

    /// <summary>The repo-relative glob, e.g. <c>**/celebration.ts</c>. Semantics in docs/SUPPRESSION-SETS.md.</summary>
    public required string PathGlob { get; set; }

    /// <summary>Only this scanner's findings, when set. Null matches the rule from any scanner.</summary>
    public ScannerKind? Scanner { get; set; }

    /// <summary>How the entry reads in an audit row and on a dismissed finding.</summary>
    public string Describe() =>
        string.Join(", ", RuleIds) + " in " + PathGlob + (Scanner is { } s ? $" ({s})" : "");
}

/// <summary>
/// A set attached to a client — every project beneath it — or to one project.
///
/// Attaching takes <c>AuthorSuppression</c> at that scope, resolved from the database exactly as
/// a plain suppression's author is. Detaching EXPIRES the row rather than deleting it, like a
/// withdrawn suppression: the matcher stops honouring it at once, and "was this set applied to
/// that project in March, and who removed it" keeps an answer.
/// </summary>
public sealed class SuppressionSetAttachment
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid SetId { get; set; }
    public Guid ClientId { get; set; }

    /// <summary>Null attaches to the whole client.</summary>
    public Guid? ProjectId { get; set; }

    /// <summary>Why the set applies HERE — the set's justification says why the noise is harmless.</summary>
    public required string Reason { get; set; }

    public Guid AttachedByUserId { get; set; }
    public required string AttachedByLogin { get; set; }
    public DateTimeOffset AttachedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? DetachedAt { get; set; }
    public Guid? DetachedByUserId { get; set; }

    public bool IsAttached => DetachedAt is null;

    /// <summary>Does this attachment's tenancy reach a finding at <paramref name="target"/>?</summary>
    public bool Reaches(SuppressionTarget target) =>
        ClientId == target.ClientId && (ProjectId is null || ProjectId == target.ProjectId);
}
