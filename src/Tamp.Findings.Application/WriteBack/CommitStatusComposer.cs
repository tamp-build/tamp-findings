using System.Globalization;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Domain.Risk;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// A commit status as findings means it, before any server's vocabulary (TFND-309): what every kind's
/// publisher spells in its own words.
/// </summary>
/// <param name="Name">What the status is called on the commit — the host's StatusName. Branch protection
/// and merge checks are written against it.</param>
/// <param name="Verdict">The build's verdict (<see cref="StatusVerdicts"/>), the same one the GitHub check
/// run is mapped from.</param>
/// <param name="Description">One short line; at most <see cref="CommitStatusComposer.MaxDescription"/>
/// characters.</param>
/// <param name="TargetUrl">The findings build page — the same link a GitHub check's Details button opens.
/// Null when the instance does not know its own address.</param>
public sealed record CommitStatusPayload(string Name, StatusVerdict Verdict, string Description, string? TargetUrl);

/// <summary>
/// Composes the common commit-status payload (TFND-309). Pure, like <see cref="CheckRunComposer"/>, and
/// built from the same pieces: the verdict from <see cref="StatusVerdicts"/> and the headline from
/// <see cref="CheckRunComposer.Title(GateEvaluation)"/>, so the line a developer reads on a Forgejo commit is
/// the title they would read on a GitHub check for the same build.
/// </summary>
public static class CommitStatusComposer
{
    /// <summary>
    /// The longest description findings sends. GitLab refuses one over 255 characters
    /// (docs.gitlab.com/api/commits, "Set commit pipeline status"); the other three document no limit, but
    /// a status line is rendered on one line beside the commit, and a long one is cut off by the UI anyway.
    /// 140 keeps every server's rendering whole.
    /// </summary>
    public const int MaxDescription = 140;

    public static CommitStatusPayload Compose(
        string statusName, GateEvaluation gates, double score, string band, string policyName, string? targetUrl) =>
        new(statusName, StatusVerdicts.From(gates), Description(gates, score, band, policyName), targetUrl);

    /// <summary>
    /// The headline, then the score WITH its policy when both fit. The score never appears without the
    /// policy that produced it — the rule the check-run summary, the screen and the PDF all keep — so when
    /// the pair does not fit, the score is dropped rather than the policy cut off; the full breakdown is one
    /// click away on the target link.
    /// </summary>
    public static string Description(GateEvaluation gates, double score, string band, string policyName)
    {
        var title = CheckRunComposer.Title(gates);
        var full = string.Create(CultureInfo.InvariantCulture,
            $"{title} · risk {score:0.0} ({band}) under {policyName}");
        if (full.Length <= MaxDescription) return full;
        return title.Length <= MaxDescription ? title : title[..(MaxDescription - 1)] + "…";
    }
}
