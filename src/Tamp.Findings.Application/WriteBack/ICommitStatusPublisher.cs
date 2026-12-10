using System.Net.Http.Headers;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.WriteBack;

/// <summary>
/// Where one commit status goes: the host's API root, the project's repository path on it, the commit,
/// and the host's decrypted token. Built by <see cref="CommitStatusService"/> from ONE host row, so a token
/// can only ever be presented to the API address stored beside it.
/// </summary>
public sealed record CommitStatusTarget(string ApiBaseUrl, string RepoPath, string CommitSha, string Token)
{
    // The token is a secret; a record's generated ToString would print it into any log line that
    // formats the target.
    public override string ToString() => $"{ApiBaseUrl} {RepoPath}@{CommitSha}";
}

/// <summary>
/// One kind of source host's commit-status API (TFND-309): how a <see cref="CommitStatusPayload"/> is
/// spelled as that vendor's request. One implementation per kind that takes a plain status
/// (<see cref="SourceHostApi.PublishesCommitStatus"/>), from <see cref="CommitStatusPublishers.For"/>.
///
/// Pure: a publisher builds the request and never sends it. <see cref="CommitStatusService"/> owns the
/// HttpClient, the timeout, the logging and the audit, once for every kind, so a vendor's quirks stay in
/// its spelling and never in how a failure is handled. Every endpoint, verb, field, state value and
/// header below was taken from the vendor's own API documentation; each implementation cites it.
/// </summary>
public interface ICommitStatusPublisher
{
    SourceHostKind Kind { get; }

    /// <summary>The vendor's state for a verdict. <see cref="StatusVerdict.Unmeasured"/> is never a success.</summary>
    string State(StatusVerdict verdict);

    /// <summary>
    /// Why this status cannot be sent as composed (configuration, not a failure), or null. Bitbucket, for
    /// one, refuses a build status without a link.
    /// </summary>
    string? CannotSend(CommitStatusPayload status) => null;

    /// <summary>The request, ready to send. The caller disposes it.</summary>
    HttpRequestMessage CreateRequest(CommitStatusTarget target, CommitStatusPayload status);
}

public static class CommitStatusPublishers
{
    private static readonly Dictionary<SourceHostKind, ICommitStatusPublisher> ByKind = new ICommitStatusPublisher[]
    {
        new ForgejoStatusPublisher(),
        new GitLabStatusPublisher(),
        new AzureDevOpsStatusPublisher(),
        new BitbucketDataCenterStatusPublisher(),
    }.ToDictionary(p => p.Kind);

    /// <summary>The publisher for <paramref name="kind"/>, or null for a kind that takes no plain status.</summary>
    public static ICommitStatusPublisher? For(SourceHostKind kind) => ByKind.GetValueOrDefault(kind);

    /// <summary>
    /// The headers every kind sends: a JSON Accept and the same User-Agent the GitHub publisher sends, so a
    /// git server's access log names the caller.
    /// </summary>
    internal static void Common(HttpRequestMessage request)
    {
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd("tamp.findings");
    }

    /// <summary>One path segment, every reserved character escaped.</summary>
    internal static string Esc(string value) => Uri.EscapeDataString(value);

    /// <summary>A JSON body with only the fields that have a value, in the order given.</summary>
    internal static HttpContent Json(params (string Name, object? Value)[] fields) =>
        System.Net.Http.Json.JsonContent.Create(
            fields.Where(f => f.Value is not null).ToDictionary(f => f.Name, f => f.Value));
}
