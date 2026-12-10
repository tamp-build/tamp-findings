namespace Tamp.Findings.Domain.SourceHosts;

/// <summary>
/// What kind of source-control server a registered host is (TFND-307, ADR 0020). The kind decides
/// how a browser link into the host is spelled and how a pasted repository URL is read back into a
/// repository path. It never decides anything findings READS: findings reads nothing from any host.
///
/// Stored by NAME (a string column), so reordering this enum cannot silently re-kind a host.
/// </summary>
public enum SourceHostKind
{
    /// <summary>
    /// github.com itself. Reserved for the built-in host: it is the only kind the GitHub check
    /// publisher writes to, and that publisher's credentials are github.com credentials.
    /// </summary>
    GitHub,

    /// <summary>GitHub Enterprise Server under its own hostname. Same web paths as github.com.</summary>
    GitHubEnterprise,

    /// <summary>Forgejo, and Gitea, which Forgejo forked from and still shares its web routes with.</summary>
    Forgejo,

    /// <summary>GitLab, gitlab.com or self-managed. Repository paths may nest subgroups.</summary>
    GitLab,

    /// <summary>Azure DevOps Services or Azure DevOps Server: <c>collection/project/repo</c>.</summary>
    AzureDevOps,

    /// <summary>Bitbucket Data Center / Bitbucket Server (not bitbucket.org): <c>KEY/repo</c>.</summary>
    BitbucketDataCenter,

    /// <summary>Anything else: the operator supplies URL templates.</summary>
    Generic,
}
