using System.Net;
using System.Text;
using Tamp.Findings.Application.GitHub;
using Tamp.Findings.Application.WriteBack;
using Tamp.Findings.Domain.Risk;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.Tests;

// TFND-309: the commit-status publishers for Forgejo/Gitea, GitLab, Azure DevOps and Bitbucket Data Center.
//
// Each request is SENT, through a stub handler (never the network), and asserted as it left: the exact
// absolute URL, verb, auth and other headers, content type and body bytes. The shapes come from each
// vendor's own API documentation, cited on each publisher; these tests pin them so a refactor cannot
// quietly change what a git server receives. Every verdict→state mapping is pinned too, for every kind,
// including the one that matters: a gate that could not be answered is never a success.
public class CommitStatusPublisherTests
{
    private const string Sha = "0123456789abcdef0123456789abcdef01234567";
    private const string Link = "https://findings.example/c/acme/p/widgets/build/0123456789abcdef0123456789abcdef01234567";

    private sealed record Sent(HttpMethod Method, string Uri, IReadOnlyDictionary<string, string> Headers, string? ContentType, string? Body);

    private sealed class StubHandler(HttpStatusCode code = HttpStatusCode.Created) : HttpMessageHandler
    {
        public List<Sent> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
            Calls.Add(new Sent(request.Method, request.RequestUri!.AbsoluteUri,
                request.Headers.ToDictionary(h => h.Key, h => string.Join(", ", h.Value)),
                request.Content?.Headers.ContentType?.ToString(), body));
            return new HttpResponseMessage(code);
        }
    }

    private static async Task<Sent> SendAsync(SourceHostKind kind, CommitStatusTarget target, CommitStatusPayload status)
    {
        var handler = new StubHandler();
        using var http = new HttpClient(handler);
        using var request = CommitStatusPublishers.For(kind)!.CreateRequest(target, status);
        using var response = await http.SendAsync(request);
        return Assert.Single(handler.Calls);
    }

    private static CommitStatusPayload Payload(StatusVerdict verdict = StatusVerdict.Success, string? link = Link) =>
        new("tamp.findings", verdict, "3 of 3 gates pass", link);

    // ---- One exact request per kind ------------------------------------------------------------

    [Fact]
    public async Task Forgejo_posts_a_commit_status_with_a_token_header()
    {
        var sent = await SendAsync(SourceHostKind.Forgejo,
            new CommitStatusTarget("http://git.home.local/api/v1/", "pocketparlour/server", Sha, "fj_secret"), Payload());

        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Equal($"http://git.home.local/api/v1/repos/pocketparlour/server/statuses/{Sha}", sent.Uri);
        Assert.Equal("token fj_secret", sent.Headers["Authorization"]);
        Assert.Equal("application/json", sent.Headers["Accept"]);
        Assert.Equal("tamp.findings", sent.Headers["User-Agent"]);
        Assert.Equal(3, sent.Headers.Count);
        Assert.Equal("application/json; charset=utf-8", sent.ContentType);
        Assert.Equal(
            $$"""{"state":"success","target_url":"{{Link}}","description":"3 of 3 gates pass","context":"tamp.findings"}""",
            sent.Body);
    }

    [Fact]
    public async Task GitLab_posts_to_the_url_encoded_project_path_with_a_private_token()
    {
        var sent = await SendAsync(SourceHostKind.GitLab,
            new CommitStatusTarget("https://gitlab.corp.test/api/v4/", "platform/team/sub/widgets", Sha, "glpat-secret"),
            Payload(StatusVerdict.Failure));

        Assert.Equal(HttpMethod.Post, sent.Method);
        // Every "/" of a nested path is %2F, and stays %2F on the wire: the project is one path segment.
        Assert.Equal($"https://gitlab.corp.test/api/v4/projects/platform%2Fteam%2Fsub%2Fwidgets/statuses/{Sha}", sent.Uri);
        Assert.Equal("glpat-secret", sent.Headers["PRIVATE-TOKEN"]);
        Assert.False(sent.Headers.ContainsKey("Authorization"));
        Assert.Equal("application/json", sent.Headers["Accept"]);
        Assert.Equal("tamp.findings", sent.Headers["User-Agent"]);
        Assert.Equal("application/json; charset=utf-8", sent.ContentType);
        Assert.Equal(
            $$"""{"state":"failed","name":"tamp.findings","description":"3 of 3 gates pass","target_url":"{{Link}}"}""",
            sent.Body);
    }

    [Fact]
    public async Task Azure_devops_posts_to_the_collection_project_and_repository_with_basic_auth()
    {
        var sent = await SendAsync(SourceHostKind.AzureDevOps,
            new CommitStatusTarget("https://ado.corp.test/tfs/", "DefaultCollection/Fabrikam Fiber/web app", Sha, "adopat"),
            Payload(StatusVerdict.Unmeasured));

        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Equal(
            $"https://ado.corp.test/tfs/DefaultCollection/Fabrikam%20Fiber/_apis/git/repositories/web%20app/commits/{Sha}/statuses?api-version=6.0",
            sent.Uri);
        // HTTP Basic over ":{PAT}" — an empty user name.
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(":adopat")), sent.Headers["Authorization"]);
        Assert.Equal("Basic OmFkb3BhdA==", sent.Headers["Authorization"]);
        Assert.Equal("application/json", sent.Headers["Accept"]);
        Assert.Equal("tamp.findings", sent.Headers["User-Agent"]);
        Assert.Equal("application/json; charset=utf-8", sent.ContentType);
        Assert.Equal(
            $$$"""{"state":"error","description":"3 of 3 gates pass","targetUrl":"{{{Link}}}","context":{"name":"tamp.findings"}}""",
            sent.Body);
    }

    [Fact]
    public async Task Azure_devops_on_services_and_a_two_segment_path_name_the_project_after_the_repository()
    {
        var sent = await SendAsync(SourceHostKind.AzureDevOps,
            new CommitStatusTarget("https://dev.azure.com/", "contoso/widgets", Sha, "adopat"), Payload());
        Assert.Equal(
            $"https://dev.azure.com/contoso/widgets/_apis/git/repositories/widgets/commits/{Sha}/statuses?api-version=6.0",
            sent.Uri);
        Assert.Contains("\"state\":\"succeeded\"", sent.Body);
    }

    [Fact]
    public async Task Bitbucket_posts_a_build_status_with_a_bearer_token()
    {
        var sent = await SendAsync(SourceHostKind.BitbucketDataCenter,
            new CommitStatusTarget("https://bitbucket.corp.test/rest/", "PLAT/widgets", Sha, "bbtoken"), Payload());

        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Equal($"https://bitbucket.corp.test/rest/api/latest/projects/PLAT/repos/widgets/commits/{Sha}/builds", sent.Uri);
        Assert.Equal("Bearer bbtoken", sent.Headers["Authorization"]);
        Assert.Equal("application/json", sent.Headers["Accept"]);
        Assert.Equal("tamp.findings", sent.Headers["User-Agent"]);
        Assert.Equal("application/json; charset=utf-8", sent.ContentType);
        Assert.Equal(
            $$"""{"key":"tamp.findings","state":"SUCCESSFUL","url":"{{Link}}","name":"tamp.findings","description":"3 of 3 gates pass"}""",
            sent.Body);
    }

    [Fact]
    public async Task Bitbucket_addresses_a_personal_repository_by_its_tilde_project_key()
    {
        var sent = await SendAsync(SourceHostKind.BitbucketDataCenter,
            new CommitStatusTarget("https://bitbucket.corp.test/rest/", "~jdoe/scratch", Sha, "bbtoken"), Payload());
        Assert.Equal($"https://bitbucket.corp.test/rest/api/latest/projects/~jdoe/repos/scratch/commits/{Sha}/builds", sent.Uri);
    }

    // An API root behind a path prefix keeps its prefix; a commit id or name with reserved characters is
    // escaped, never allowed to add a path segment or a query.
    [Theory]
    [InlineData(SourceHostKind.Forgejo, "owner/re po", "https://proxy.test/forgejo/api/v1/repos/owner/re%20po/statuses/a%2Fb%3Fc")]
    [InlineData(SourceHostKind.GitLab, "group/pro ject", "https://proxy.test/forgejo/api/v1/projects/group%2Fpro%20ject/statuses/a%2Fb%3Fc")]
    [InlineData(SourceHostKind.BitbucketDataCenter, "KEY/re po", "https://proxy.test/forgejo/api/v1/api/latest/projects/KEY/repos/re%20po/commits/a%2Fb%3Fc/builds")]
    public async Task Every_segment_is_escaped_under_the_configured_root(SourceHostKind kind, string repo, string expected)
    {
        var sent = await SendAsync(kind, new CommitStatusTarget("https://proxy.test/forgejo/api/v1/", repo, "a/b?c", "t"), Payload());
        Assert.Equal(expected, sent.Uri);
    }

    // ---- Every verdict, every kind --------------------------------------------------------------

    [Theory]
    [InlineData(SourceHostKind.Forgejo, StatusVerdict.Success, "success")]
    [InlineData(SourceHostKind.Forgejo, StatusVerdict.Failure, "failure")]
    [InlineData(SourceHostKind.Forgejo, StatusVerdict.Unmeasured, "error")]
    [InlineData(SourceHostKind.GitLab, StatusVerdict.Success, "success")]
    [InlineData(SourceHostKind.GitLab, StatusVerdict.Failure, "failed")]
    [InlineData(SourceHostKind.GitLab, StatusVerdict.Unmeasured, "failed")]
    [InlineData(SourceHostKind.AzureDevOps, StatusVerdict.Success, "succeeded")]
    [InlineData(SourceHostKind.AzureDevOps, StatusVerdict.Failure, "failed")]
    [InlineData(SourceHostKind.AzureDevOps, StatusVerdict.Unmeasured, "error")]
    [InlineData(SourceHostKind.BitbucketDataCenter, StatusVerdict.Success, "SUCCESSFUL")]
    [InlineData(SourceHostKind.BitbucketDataCenter, StatusVerdict.Failure, "FAILED")]
    [InlineData(SourceHostKind.BitbucketDataCenter, StatusVerdict.Unmeasured, "FAILED")]
    public async Task Each_verdict_maps_to_the_vendors_state(SourceHostKind kind, StatusVerdict verdict, string state)
    {
        var publisher = CommitStatusPublishers.For(kind)!;
        Assert.Equal(state, publisher.State(verdict));
        // …and that is the state on the wire.
        var sent = await SendAsync(kind, new CommitStatusTarget("https://h.test/api/", "a/b", Sha, "t"), Payload(verdict));
        Assert.Contains($"\"state\":\"{state}\"", sent.Body, StringComparison.Ordinal);
    }

    // THE RULE the four-valued gates exist for, held for every kind at once: only a build with nothing
    // blocking is ever reported as passing.
    [Theory]
    [InlineData(SourceHostKind.Forgejo)]
    [InlineData(SourceHostKind.GitLab)]
    [InlineData(SourceHostKind.AzureDevOps)]
    [InlineData(SourceHostKind.BitbucketDataCenter)]
    public void Only_success_is_ever_a_passing_state(SourceHostKind kind)
    {
        var publisher = CommitStatusPublishers.For(kind)!;
        var pass = publisher.State(StatusVerdict.Success);
        Assert.NotEqual(pass, publisher.State(StatusVerdict.Failure));
        Assert.NotEqual(pass, publisher.State(StatusVerdict.Unmeasured));
    }

    [Theory]
    [InlineData(SourceHostKind.GitHub)]
    [InlineData(SourceHostKind.GitHubEnterprise)]
    [InlineData(SourceHostKind.Generic)]
    public void The_github_kinds_and_generic_have_no_commit_status_publisher(SourceHostKind kind)
    {
        Assert.Null(CommitStatusPublishers.For(kind));
        Assert.False(SourceHostApi.PublishesCommitStatus(kind));
    }

    // ---- The shared verdict, and the GitHub conclusion it still produces -----------------------

    private static GateResult Gate(string key, GateVerdict verdict, string observed = "0", bool enabled = true) =>
        new(key, enabled, verdict, observed, Threshold: null, Reason: null);

    private static GateEvaluation Eval(params GateResult[] gates) => new(12.5, null, null, gates);

    [Theory]
    [InlineData(new GateVerdict[0], StatusVerdict.Success, "success")]
    [InlineData(new[] { GateVerdict.Pass, GateVerdict.NotApplicable }, StatusVerdict.Success, "success")]
    [InlineData(new[] { GateVerdict.Fail }, StatusVerdict.Failure, "failure")]
    [InlineData(new[] { GateVerdict.Unknown }, StatusVerdict.Unmeasured, "action_required")]
    [InlineData(new[] { GateVerdict.Error }, StatusVerdict.Unmeasured, "action_required")]
    [InlineData(new[] { GateVerdict.Unknown, GateVerdict.Fail, GateVerdict.Pass }, StatusVerdict.Failure, "failure")]
    public void One_verdict_drives_the_github_conclusion_and_every_commit_status(
        GateVerdict[] verdicts, StatusVerdict expected, string conclusion)
    {
        var evaluation = Eval(verdicts.Select((v, i) => Gate($"g{i}", v)).ToArray());
        var blocking = evaluation.Results.Where(r => r.Blocks).ToArray();

        Assert.Equal(expected, StatusVerdicts.From(evaluation));
        Assert.Equal(expected, StatusVerdicts.From(blocking));
        Assert.Equal(conclusion, CheckRunComposer.Conclusion(blocking));
        Assert.Equal(expected, CommitStatusComposer.Compose("n", evaluation, 1, "green", "p", null).Verdict);
    }

    [Fact]
    public void A_disabled_failing_gate_does_not_block_the_status()
    {
        Assert.Equal(StatusVerdict.Success, StatusVerdicts.From(Eval(Gate("anyCves", GateVerdict.Fail, enabled: false))));
    }

    // ---- The description ------------------------------------------------------------------------

    [Fact]
    public void The_description_is_the_check_title_with_the_score_and_its_policy()
    {
        var evaluation = Eval(Gate("criticalSast", GateVerdict.Fail, "3 critical"), Gate("kev", GateVerdict.Pass));
        var status = CommitStatusComposer.Compose("corp-gate", evaluation, 31.04, "red", "Tamp Federal v1", Link);

        Assert.Equal("corp-gate", status.Name);
        Assert.Equal(Link, status.TargetUrl);
        Assert.Equal("1 gate failing · risk 31.0 (red) under Tamp Federal v1", status.Description);
        // The same headline the GitHub check run carries for the same build.
        Assert.StartsWith(CheckRunComposer.Compose("corp-gate", evaluation, 31.04, "red", "Tamp Federal v1", Link).Title,
            status.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void A_score_is_never_shown_without_its_policy_even_when_the_policy_is_long()
    {
        var policy = new string('p', 200);
        var description = CommitStatusComposer.Description(Eval(Gate("kev", GateVerdict.Pass)), 4, "green", policy);

        Assert.Equal("Clear to ship — 1 gate passed", description);
        Assert.DoesNotContain("risk", description, StringComparison.Ordinal);
    }

    [Fact]
    public void No_gates_configured_is_said_plainly_and_fits()
    {
        var description = CommitStatusComposer.Description(Eval(), 0, "green", "Default");
        Assert.Equal("No acceptance gates configured · risk 0.0 (green) under Default", description);
        Assert.True(description.Length <= CommitStatusComposer.MaxDescription);
    }

    // ---- What a kind cannot send ------------------------------------------------------------------

    [Fact]
    public void Bitbucket_will_not_send_a_status_without_a_usable_link()
    {
        var bitbucket = CommitStatusPublishers.For(SourceHostKind.BitbucketDataCenter)!;
        Assert.Contains("Instance settings", bitbucket.CannotSend(Payload(link: null)), StringComparison.Ordinal);
        Assert.Contains("450", bitbucket.CannotSend(Payload(link: "https://f.test/" + new string('x', 450))), StringComparison.Ordinal);
        Assert.Null(bitbucket.CannotSend(Payload()));

        // The others send without a link.
        foreach (var kind in new[] { SourceHostKind.Forgejo, SourceHostKind.GitLab, SourceHostKind.AzureDevOps })
            Assert.Null(CommitStatusPublishers.For(kind)!.CannotSend(Payload(link: null)));
    }

    [Fact]
    public async Task GitLab_drops_a_link_longer_than_it_accepts_and_keeps_the_status()
    {
        var sent = await SendAsync(SourceHostKind.GitLab,
            new CommitStatusTarget("https://gitlab.test/api/v4/", "a/b", Sha, "t"), Payload(link: "https://f.test/" + new string('x', 250)));
        Assert.DoesNotContain("target_url", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"state\":\"success\"", sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_missing_link_is_left_out_of_the_body_not_sent_as_null()
    {
        var sent = await SendAsync(SourceHostKind.Forgejo, new CommitStatusTarget("https://f.test/api/v1/", "a/b", Sha, "t"), Payload(link: null));
        Assert.Equal("""{"state":"success","description":"3 of 3 gates pass","context":"tamp.findings"}""", sent.Body);
    }

    [Fact]
    public void A_target_never_prints_its_token()
    {
        var target = new CommitStatusTarget("https://f.test/api/v1/", "a/b", Sha, "super-secret-token");
        Assert.DoesNotContain("super-secret-token", target.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("super-secret-token", $"{target}", StringComparison.Ordinal);
    }
}
