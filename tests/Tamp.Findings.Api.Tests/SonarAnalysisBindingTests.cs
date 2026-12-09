using Tamp.Findings.Build.Adapters;

namespace Tamp.Findings.Api.Tests;

// TFND-300: SonarCloud's branch reads describe the LATEST analysis, so the build may only ingest them for the
// commit that analysis is of. "Not analysed yet" is worth waiting for; "superseded" never resolves.
public class SonarAnalysisBindingTests
{
    private const string Head = "b055c1b7dab2a24bf6bda2658685b8940b33ac87";
    private const string Older = "9f40db122eae4d4f37b050bec32671181629ad9d";
    private const string Newer = "1a44bb0b05a34d60fb97ccab6b3e0014f685d35e";

    [Fact]
    public void The_latest_analysis_of_this_commit_is_ready()
    {
        Assert.Equal(SonarBinding.Ready, SonarAnalysisBinding.Decide([Head, Older], Head));
    }

    [Fact]
    public void A_sha_in_a_different_case_is_the_same_commit()
    {
        Assert.Equal(SonarBinding.Ready, SonarAnalysisBinding.Decide([Head.ToUpperInvariant()], Head));
    }

    [Fact]
    public void An_older_commit_on_top_means_this_one_is_not_analysed_yet()
    {
        Assert.Equal(SonarBinding.NotYetAnalysed, SonarAnalysisBinding.Decide([Older], Head));
    }

    [Fact]
    public void An_analysis_without_a_revision_is_not_this_commit()
    {
        Assert.Equal(SonarBinding.NotYetAnalysed, SonarAnalysisBinding.Decide([null, Older], Head));
    }

    [Fact]
    public void A_newer_analysis_on_top_of_this_one_is_superseded_not_pending()
    {
        // Waiting would never help: this commit will not be the latest analysis again.
        Assert.Equal(SonarBinding.Superseded, SonarAnalysisBinding.Decide([Newer, Head, Older], Head));
    }

    [Fact]
    public void A_branch_with_no_analyses_has_nothing_to_bind_to()
    {
        Assert.Equal(SonarBinding.NoAnalysis, SonarAnalysisBinding.Decide([], Head));
    }

    [Fact]
    public void Without_a_head_sha_the_latest_analysis_is_taken_as_it_is()
    {
        Assert.Equal(SonarBinding.Ready, SonarAnalysisBinding.Decide([Older], null));
    }
}
