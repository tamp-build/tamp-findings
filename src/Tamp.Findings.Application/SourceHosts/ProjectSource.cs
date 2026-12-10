using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;

namespace Tamp.Findings.Application.SourceHosts;

/// <summary>
/// The reads every link site shares (TFND-307): a project's repository on its host, a pasted URL
/// resolved against the registry, and "is this origin a registered host".
///
/// All of them read THIS instance's database. None of them contacts a host (ADR 0020).
/// </summary>
public static class ProjectSource
{
    /// <summary>
    /// The project's repository, or null when it has none or its host is disabled — a disabled host is
    /// off the allowlist, so no link points at it.
    /// </summary>
    public static async Task<SourceRepository?> LoadAsync(FindingsDbContext db, Guid projectId, CancellationToken ct = default)
    {
        var row = await db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId && p.RepoPath != null && p.SourceHost != null && p.SourceHost.Enabled)
            .Select(p => new { p.RepoPath, Host = p.SourceHost! })
            .FirstOrDefaultAsync(ct);
        return row is null ? null : new SourceRepository(row.Host.ToSettings(), row.RepoPath!);
    }

    /// <summary>
    /// The registered host and repository path a pasted browser URL names. The host is the enabled
    /// one with the LONGEST matching web address; an unregistered server is refused with a message
    /// that says where to register it. Never a guess, never a lookup on the server itself.
    /// </summary>
    public static async Task<(SourceHost? Host, string? RepoPath, string? Error)> ResolveAsync(
        FindingsDbContext db, string url, CancellationToken ct = default)
    {
        var text = url.Trim();
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return (null, null, "Paste the repository's web address, e.g. https://github.com/owner/name — the page you see in a browser, not an ssh clone address.");

        var hosts = await db.SourceHosts.AsNoTracking().ToListAsync(ct);
        var match = SourceHostUrl.Resolve(text, hosts.Select(h => (h, h.WebBaseUrl)));
        if (match is not { } hit)
            return (null, null,
                $"{SourceHostUrl.Origin(uri)} is not a registered source host. An instance administrator can add it under System > Source hosts.");

        var (host, rest) = hit;
        if (!host.Enabled)
            return (null, null, $"{host.Name} is registered but disabled. An instance administrator can enable it under System > Source hosts.");

        var links = SourceHostLinks.For(host.Kind);
        var repoPath = links.RepoPathFromUrl(rest);
        if (repoPath is null || !links.IsValidRepoPath(repoPath) || repoPath.Length > 256)
            return (null, null, $"That address does not name a repository on {host.Name} ({host.Kind}). Paste the repository's home page.");

        return (host, repoPath, null);
    }
}
