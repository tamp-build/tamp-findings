namespace Tamp.Findings.Build.Adapters;

/// <summary>Where SonarCloud stands relative to the commit being ingested (TFND-300).</summary>
public enum SonarBinding
{
    /// <summary>The branch has no analyses at all.</summary>
    NoAnalysis,

    /// <summary>The branch's latest analysis is of this commit, so the branch-level API reads describe it.</summary>
    Ready,

    /// <summary>No analysis of this commit yet. CI's scan may still be running, so waiting can help.</summary>
    NotYetAnalysed,

    /// <summary>This commit was analysed, but a newer commit has been analysed since. Waiting cannot help: the
    /// branch-level reads now describe the newer commit, and this one will never be the latest again.</summary>
    Superseded,
}

/// <summary>
/// Decides whether SonarCloud's branch-level results belong to the commit being ingested (TFND-300).
///
/// SonarCloud's issue, hotspot, quality-gate, measure and file-index reads all describe the branch's LATEST
/// analysis, not a chosen one. So the build can only ingest them for a commit while that commit is the latest
/// analysis. Ingesting them for any other commit would label another commit's results as this build's.
///
/// Pure (no SonarCloud types), so the test project can compile it in directly.
/// </summary>
public static class SonarAnalysisBinding
{
    /// <param name="revisionsNewestFirst">The commit sha of each recent analysis of the branch, newest first.</param>
    /// <param name="headSha">The commit being ingested. Null when git could not say; the latest analysis is
    /// then accepted as it is, which is how IngestSonar behaved before TFND-300.</param>
    public static SonarBinding Decide(IReadOnlyList<string?> revisionsNewestFirst, string? headSha)
    {
        if (revisionsNewestFirst.Count == 0) return SonarBinding.NoAnalysis;
        if (headSha is null || Same(revisionsNewestFirst[0], headSha)) return SonarBinding.Ready;
        return revisionsNewestFirst.Skip(1).Any(r => Same(r, headSha))
            ? SonarBinding.Superseded
            : SonarBinding.NotYetAnalysed;
    }

    private static bool Same(string? revision, string sha) =>
        revision is not null && string.Equals(revision, sha, StringComparison.OrdinalIgnoreCase);
}
