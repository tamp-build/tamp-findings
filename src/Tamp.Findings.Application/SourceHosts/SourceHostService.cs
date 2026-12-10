using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Application.SystemAdmin;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.SourceHosts;

/// <summary>
/// A host as the admin screen and the API show it. Note what is NOT here: the GitHub App's private key,
/// in any form (TFND-308), or the commit-status token (TFND-309). <paramref name="HasGitHubAppKey"/> and
/// <paramref name="HasStatusToken"/> say whether one is stored, which is all a screen needs, and the way to
/// never return a secret is to never have the shape that could.
/// </summary>
public sealed record SourceHostRow(
    Guid Id, string Name, SourceHostKind Kind, string WebBaseUrl, bool Enabled, bool IsBuiltIn,
    IReadOnlyList<string> RunnerRoots, string? FileTemplate, string? CommitTemplate, string? CompareTemplate,
    int ProjectCount, DateTimeOffset UpdatedAt,
    string? ApiBaseUrl = null, bool StatusEnabled = false, string StatusName = SourceHost.DefaultStatusName,
    string? GitHubAppId = null, bool HasGitHubAppKey = false, bool HasStatusToken = false);

/// <summary>
/// What an admin submits to add or edit a host. <paramref name="RunnerRoots"/> null on a NEW host means
/// "the kind's defaults"; on an edit it means "leave them as they are".
///
/// The write-back fields (TFND-308) follow the same rule: null on an edit leaves the stored value, null
/// on a new host takes the default. <paramref name="ApiBaseUrl"/> blank means the kind's default address.
/// <paramref name="GitHubAppId"/> blank clears it. <paramref name="GitHubAppPrivateKey"/> is the PEM in
/// plain text, encrypted by the service before it is stored; blank keeps the stored key, because rotating
/// a check name should not need a key the operator may no longer have.
///
/// TFND-309: <paramref name="StatusToken"/> is the Forgejo / GitLab / Azure DevOps / Bitbucket Data Center
/// access token, in plain text, encrypted by the service before it is stored, and kept on a blank for the
/// same reason as the App key. <paramref name="ClearStatusToken"/> removes the stored one — what an operator
/// does after revoking it on the git server — and cannot be combined with a new token.
/// </summary>
public sealed record SourceHostDraft(
    string Name, SourceHostKind Kind, string WebBaseUrl, bool Enabled = true,
    IReadOnlyList<string>? RunnerRoots = null,
    string? FileTemplate = null, string? CommitTemplate = null, string? CompareTemplate = null,
    string? ApiBaseUrl = null, bool? StatusEnabled = null, string? StatusName = null,
    string? GitHubAppId = null, string? GitHubAppPrivateKey = null,
    string? StatusToken = null, bool ClearStatusToken = false);

/// <summary>
/// The source-host registry (TFND-307, ADR 0020).
///
/// Same three rules as the identity-provider registry (TFND-111), enforced here rather than in the UI
/// because a UI rule is a courtesy:
///  1. Instance administrators only (AssignRoles at instance scope) — a host is an outbound
///     destination for every tenant.
///  2. Every change writes an Access-class audit entry: the registry is the outbound allowlist, and
///     widening it is exactly the kind of change an assessor reads first.
///  3. The seeded github.com is permanent; a host in use by any project cannot be deleted (that would
///     silently unmap projects and stop their checks).
///
/// Since TFND-308 a host also carries where and how findings WRITES to it: its API address and, on the
/// GitHub kinds, the GitHub App that posts check runs. The App moved here from InstanceSettings because
/// an App belongs to one GitHub server — github.com's App cannot act on an Enterprise Server — so the
/// credential and the only address it may be sent to are one row. The private key is write-only:
/// encrypted here under the provider-secret key ring, and never on a <see cref="SourceHostRow"/>.
///
/// TFND-309 adds the other four kinds' credential: a status token for Forgejo/Gitea, GitLab, Azure DevOps
/// and Bitbucket Data Center hosts, and only for them. Same handling as the App key — encrypted here under
/// its own purpose, write-only, every set / rotation / removal named in the Access-class audit entry — and
/// the same rule that publishing cannot be switched on without it.
///
/// Nothing on this class makes a request to any host. There is no "test connection": findings never
/// reads from source control, so there is nothing for it to test.
/// </summary>
public sealed class SourceHostService(
    FindingsDbContext db, CapabilityEvaluator capabilities, AuditLog audit, ProviderSecretProtector protector)
{
    public async Task<IReadOnlyList<SourceHostRow>> ListAsync(CancellationToken ct = default)
    {
        var counts = await db.Projects.AsNoTracking()
            .Where(p => p.SourceHostId != null)
            .GroupBy(p => p.SourceHostId!.Value)
            .Select(g => new { g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Key, x => x.Count, ct);

        var hosts = await db.SourceHosts.AsNoTracking().ToListAsync(ct);
        return hosts
            .OrderByDescending(h => h.IsBuiltIn)
            .ThenBy(h => h.Name, StringComparer.OrdinalIgnoreCase)
            .Select(h => new SourceHostRow(
                h.Id, h.Name, h.Kind, h.WebBaseUrl, h.Enabled, h.IsBuiltIn, h.RunnerRoots,
                h.FileTemplate, h.CommitTemplate, h.CompareTemplate, counts.GetValueOrDefault(h.Id), h.UpdatedAt,
                h.ApiBaseUrl, h.StatusEnabled, h.StatusName, h.GitHubAppId,
                HasGitHubAppKey: h.GitHubAppPrivateKeyProtected is { Length: > 0 },
                HasStatusToken: h.StatusCredentialProtected is { Length: > 0 }))
            .ToList();
    }

    public async Task<Result<Guid>> SaveAsync(
        Principal actor, Guid? id, SourceHostDraft draft, CancellationToken ct = default)
    {
        var decision = capabilities.Evaluate(actor, Capability.AssignRoles);
        if (!decision.Allowed) return Result<Guid>.Denied(decision.Reason!);

        var name = draft.Name?.Trim() ?? "";
        if (name.Length == 0) return Result<Guid>.Invalid("The host needs a name.");
        if (name.Length > 128) return Result<Guid>.Invalid("The name is longer than 128 characters.");
        if (!Enum.IsDefined(draft.Kind)) return Result<Guid>.Invalid("Unknown host kind.");
        if (SourceHostUrl.NormalizeBase(draft.WebBaseUrl, out var webBase) is { } baseError)
            return Result<Guid>.Invalid(baseError);

        SourceHost? host = null;
        if (id is { } existingId)
        {
            host = await db.SourceHosts.SingleOrDefaultAsync(h => h.Id == existingId, ct);
            if (host is null) return Result<Guid>.Invalid("That host no longer exists.");
        }

        // github.com is the one host the GitHub check publisher writes to, with github.com credentials.
        // Letting a second row claim the kind — or letting the seeded row move — would point those
        // credentials somewhere else.
        if (host is { IsBuiltIn: true }
            && (host.Kind != draft.Kind || !string.Equals(host.WebBaseUrl, webBase, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(host.Name, name, StringComparison.Ordinal)))
            return Result<Guid>.Invalid("github.com is built in: its name, kind and address cannot change. It can be disabled, and its runner roots edited.");
        if (host is not { IsBuiltIn: true } && draft.Kind == SourceHostKind.GitHub)
            return Result<Guid>.Invalid("The GitHub kind is github.com itself, which is built in. Register any other GitHub server as GitHub Enterprise.");

        if (host is not null && host.Kind != draft.Kind
            && await db.Projects.AnyAsync(p => p.SourceHostId == host.Id, ct))
            return Result<Guid>.Invalid("Projects link to this host, so its kind cannot change: their repository paths were read as the old kind. Remap them first.");

        var clash = await db.SourceHosts.AsNoTracking()
            .Where(h => h.Id != (id ?? Guid.Empty))
            .Where(h => h.WebBaseUrl.ToLower() == webBase.ToLower() || h.Name.ToLower() == name.ToLower())
            .Select(h => h.Name)
            .FirstOrDefaultAsync(ct);
        if (clash is not null)
            return Result<Guid>.Invalid($"\"{clash}\" already uses that name or web address.");

        // Runner roots: the kind's defaults for a new host when none are given.
        var roots = draft.RunnerRoots is null
            ? (host?.RunnerRoots ?? [.. RunnerRoots.Defaults(draft.Kind)])
            : draft.RunnerRoots.Select(RunnerRoots.Normalize).Where(r => r.Length > 0).Distinct().ToList();
        if (roots.Count > RunnerRoots.MaxRoots)
            return Result<Guid>.Invalid($"At most {RunnerRoots.MaxRoots} runner roots.");
        if (roots.Select(RunnerRoots.Validate).FirstOrDefault(e => e is not null) is { } rootError)
            return Result<Guid>.Invalid(rootError);

        // Templates: the Generic kind's, and only the Generic kind's.
        string? file = Blank(draft.FileTemplate), commit = Blank(draft.CommitTemplate), compare = Blank(draft.CompareTemplate);
        if (draft.Kind == SourceHostKind.Generic)
        {
            if (file is null)
                return Result<Guid>.Invalid("A Generic host needs at least a file template, e.g. " + webBase + "/{repo}/blob/{sha}/{path}#L{line}");
            if (LinkTemplate.Validate(file, LinkTemplate.Kind.File, webBase) is { } e1) return Result<Guid>.Invalid(e1);
            if (commit is not null && LinkTemplate.Validate(commit, LinkTemplate.Kind.Commit, webBase) is { } e2) return Result<Guid>.Invalid(e2);
            if (compare is not null && LinkTemplate.Validate(compare, LinkTemplate.Kind.Compare, webBase) is { } e3) return Result<Guid>.Invalid(e3);
        }
        else if (file is not null || commit is not null || compare is not null)
        {
            return Result<Guid>.Invalid($"URL templates are for the Generic kind; {draft.Kind} builds its own links.");
        }

        // ---- Write-back (TFND-308) ----
        // The API address. github.com's is fixed with the rest of its address: the built-in row is the
        // one host whose App credentials are github.com's, and they go to api.github.com and nowhere else.
        string? apiBase;
        if (draft.Kind == SourceHostKind.GitHub)
        {
            apiBase = SourceHostApi.GitHubComApiBase;
            if (Blank(draft.ApiBaseUrl) is { } wanted
                && (SourceHostApi.Normalize(wanted, out var n) is not null || n != apiBase))
                return Result<Guid>.Invalid($"github.com's API address is fixed at {apiBase}.");
        }
        else if (draft.ApiBaseUrl is null && host is not null && host.ApiBaseUrl is not null
                 && host.ApiBaseUrl != SourceHostApi.DefaultFor(host.Kind, host.WebBaseUrl))
        {
            apiBase = host.ApiBaseUrl;   // edited by hand: keep it, even if the web address moved
        }
        else if (Blank(draft.ApiBaseUrl) is { } typed)
        {
            if (SourceHostApi.Normalize(typed, out var normalized) is { } apiError) return Result<Guid>.Invalid(apiError);
            apiBase = normalized;
        }
        else
        {
            // New, blank, or still on the derived default: follow the (possibly new) web address.
            apiBase = SourceHostApi.DefaultFor(draft.Kind, webBase);
        }

        var githubKind = SourceHostApi.PublishesGitHubChecks(draft.Kind);
        var statusKind = SourceHostApi.PublishesCommitStatus(draft.Kind);
        var appId = draft.GitHubAppId is null ? host?.GitHubAppId : Blank(draft.GitHubAppId);
        var newKey = Blank(draft.GitHubAppPrivateKey);
        var newToken = Blank(draft.StatusToken);
        // A kind change drops the old kind's credential (below), so it also switches publishing off unless
        // this same save switches it back on with the new kind's credential.
        var kindChanged = host is not null && host.Kind != draft.Kind;
        var statusEnabled = draft.StatusEnabled ?? (!kindChanged && (host?.StatusEnabled ?? false));
        var statusName = draft.StatusName is null
            ? host?.StatusName ?? SourceHost.DefaultStatusName
            : Blank(draft.StatusName) ?? SourceHost.DefaultStatusName;

        if (!SourceHostApi.PublishesStatus(draft.Kind))
        {
            // Generic: nothing writes to it. A switch that publishes nothing would be an operator watching
            // for statuses that can never appear, which reads exactly like passing.
            if (draft.StatusEnabled == true)
                return Result<Guid>.Invalid($"A {draft.Kind} host takes no status write-back: findings does not know its API.");
            statusEnabled = false;
        }
        if (!githubKind)
        {
            if (Blank(draft.GitHubAppId) is not null || newKey is not null)
                return Result<Guid>.Invalid("A GitHub App belongs to a GitHub or GitHub Enterprise Server host.");
            // A host that stops being a GitHub server stops holding a GitHub App's credentials.
            appId = null;
        }
        if (!statusKind && newToken is not null)
            return Result<Guid>.Invalid(githubKind
                ? "GitHub and GitHub Enterprise Server hosts post checks with their GitHub App, not a status token."
                : "A status token belongs to a Forgejo, GitLab, Azure DevOps or Bitbucket Data Center host.");
        if (newToken is not null && draft.ClearStatusToken)
            return Result<Guid>.Invalid("Either paste a new status token or remove the stored one, not both.");
        if (newToken is { Length: > MaxStatusToken })
            return Result<Guid>.Invalid($"The status token is longer than {MaxStatusToken} characters.");
        if (newToken is not null && newToken.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return Result<Guid>.Invalid("The status token must not contain spaces or line breaks; paste the token alone.");

        if (appId is { Length: > 32 }) return Result<Guid>.Invalid("The GitHub App id is longer than 32 characters.");
        if (appId is not null && appId.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return Result<Guid>.Invalid("The GitHub App id must not contain spaces.");
        if (statusName.Length > 128) return Result<Guid>.Invalid("The check name is longer than 128 characters.");
        if (newKey is not null && !LooksLikePem(newKey))
            return Result<Guid>.Invalid("The GitHub App private key should be the .pem file GitHub generated, starting with -----BEGIN.");

        var hasKey = newKey is not null || (githubKind && host?.GitHubAppPrivateKeyProtected is { Length: > 0 });
        // A token belongs to the server software it was issued by: a host whose kind changes (only
        // possible while no project links to it) drops it, like a GitHub App's key.
        var keepToken = statusKind && !draft.ClearStatusToken && !kindChanged
                        && host?.StatusCredentialProtected is { Length: > 0 };
        var hasToken = newToken is not null || keepToken;
        // TFND-23's rule, now per host: enabling checks without credentials would mean an operator
        // watching for check runs that can never appear — indistinguishable from ones that passed.
        if (statusEnabled && githubKind && (appId is null || !hasKey))
            return Result<Guid>.Invalid("GitHub checks need an App id and a private key before they can be enabled.");
        // TFND-309: the same rule for a commit status, whose credential is the token.
        if (statusEnabled && statusKind && !hasToken)
            return Result<Guid>.Invalid("Commit statuses need a status token before they can be enabled.");
        if (statusEnabled && apiBase is null)
            return Result<Guid>.Invalid("Checks need the host's API address.");

        var created = host is null;
        var before = host is null ? null : Describe(host);
        var hadKey = host?.GitHubAppPrivateKeyProtected is { Length: > 0 };
        var hadToken = host?.StatusCredentialProtected is { Length: > 0 };
        var wasEnabled = host?.Enabled;
        if (host is null)
        {
            host = new SourceHost { Name = name, WebBaseUrl = webBase };
            db.SourceHosts.Add(host);
        }

        host.Name = name;
        host.Kind = draft.Kind;
        host.WebBaseUrl = webBase;
        host.Enabled = draft.Enabled;
        host.RunnerRoots = roots;
        host.FileTemplate = file;
        host.CommitTemplate = commit;
        host.CompareTemplate = compare;
        host.ApiBaseUrl = apiBase;
        host.StatusEnabled = statusEnabled;
        host.StatusName = statusName;
        host.GitHubAppId = appId;
        if (!githubKind) host.GitHubAppPrivateKeyProtected = null;
        // Protected HERE, so the plaintext never travels further than this call, and under the same
        // purpose the instance-wide key always used — the key ring that encrypted the migrated key is the
        // key ring that decrypts it.
        else if (newKey is not null)
            host.GitHubAppPrivateKeyProtected = protector.Protect(ProviderSecretProtector.GitHubAppPurpose, newKey);
        // TFND-309: the status token, protected here for the same reason, under its own purpose.
        if (newToken is not null)
            host.StatusCredentialProtected = protector.Protect(ProviderSecretProtector.StatusTokenPurpose, newToken);
        else if (!keepToken)
            host.StatusCredentialProtected = null;
        host.UpdatedAt = DateTimeOffset.UtcNow;

        // Whether a credential was set, rotated or removed, never anything derived from it. A token
        // replaced by an identical one still reads "rotated": the service never compares plaintexts.
        var tokenChange = (newToken is not null, hadToken, host.StatusCredentialProtected is null) switch
        {
            (true, true, _) => " — status token rotated",
            (true, false, _) => " — status token set",
            (false, true, true) => " — status token removed",
            _ => "",
        };
        var after = Describe(host) + (newKey is null ? "" : hadKey ? " — GitHub App key rotated" : " — GitHub App key set")
                    + tokenChange;
        var toggled = wasEnabled is { } was && was != host.Enabled
            ? $"{host.Name} {(host.Enabled ? "ENABLED" : "DISABLED")}"
            : null;
        var detail = created
            ? after + (host.Enabled ? "" : " — added disabled")
            : before == after
                ? toggled ?? $"{host.Name} saved unchanged"
                : $"{before} → {after}" + (toggled is null ? "" : $"; {toggled}");
        audit.Record(actor,
            created ? AuditActions.SourceHostAdded : AuditActions.SourceHostUpdated,
            AuditClass.Access, ScopeTarget.Instance,
            subjectId: host.Id, subjectKind: nameof(SourceHost), detail: detail);

        await db.SaveChangesAsync(ct);
        return Result<Guid>.Ok(host.Id);
    }

    public async Task<Result<bool>> DeleteAsync(Principal actor, Guid id, CancellationToken ct = default)
    {
        var decision = capabilities.Evaluate(actor, Capability.AssignRoles);
        if (!decision.Allowed) return Result<bool>.Denied(decision.Reason!);

        var host = await db.SourceHosts.SingleOrDefaultAsync(h => h.Id == id, ct);
        if (host is null) return Result<bool>.Ok(false);
        if (host.IsBuiltIn)
            return Result<bool>.Invalid("github.com is built in and cannot be deleted. Disable it instead.");

        var inUse = await db.Projects.CountAsync(p => p.SourceHostId == id, ct);
        if (inUse > 0)
            return Result<bool>.Invalid(
                $"{inUse} project{(inUse == 1 ? "" : "s")} link{(inUse == 1 ? "s" : "")} to {host.Name}. Remap or clear "
                + "their repository first, or disable the host to stop its links without losing anything.");

        db.SourceHosts.Remove(host);
        audit.Record(actor, AuditActions.SourceHostRemoved, AuditClass.Access, ScopeTarget.Instance,
            subjectId: host.Id, subjectKind: nameof(SourceHost), detail: Describe(host));
        await db.SaveChangesAsync(ct);
        return Result<bool>.Ok(true);
    }

    /// <summary>
    /// Keep the built-in github.com row present and correct, without touching what the operator owns
    /// (enabled, runner roots). Run at startup, like PaidComponentRegistry.SeedAsync. The TFND-307
    /// migration also inserts the row, because it maps existing projects to it before any startup code runs.
    /// </summary>
    public static async Task SeedAsync(FindingsDbContext db, CancellationToken ct = default)
    {
        var row = await db.SourceHosts.SingleOrDefaultAsync(h => h.Id == SourceHost.GitHubComId, ct);
        var seed = SourceRepository.GitHubCom;
        if (row is null)
        {
            db.SourceHosts.Add(new SourceHost
            {
                Id = SourceHost.GitHubComId, Name = "github.com", Kind = seed.Kind, WebBaseUrl = seed.WebBaseUrl,
                IsBuiltIn = true, RunnerRoots = [.. seed.RunnerRoots], ApiBaseUrl = SourceHostApi.GitHubComApiBase,
            });
        }
        else
        {
            row.Name = "github.com";
            row.Kind = seed.Kind;
            row.WebBaseUrl = seed.WebBaseUrl;
            row.ApiBaseUrl = SourceHostApi.GitHubComApiBase;
            row.IsBuiltIn = true;
        }
        await db.SaveChangesAsync(ct);
    }

    private static string Describe(SourceHost h) =>
        $"{h.Name} ({h.Kind}, {h.WebBaseUrl}; roots: "
        + (h.RunnerRoots.Count == 0 ? "none" : string.Join(' ', h.RunnerRoots))
        + (h.FileTemplate is null ? "" : $"; file {h.FileTemplate}")
        + (h.CommitTemplate is null ? "" : $"; commit {h.CommitTemplate}")
        + (h.CompareTemplate is null ? "" : $"; compare {h.CompareTemplate}")
        + (h.ApiBaseUrl is null ? "" : $"; api {h.ApiBaseUrl}")
        + (h.GitHubAppId is null ? "" : $"; GitHub App {h.GitHubAppId}")
        // Whether a key is stored, never anything derived from it.
        + (h.GitHubAppPrivateKeyProtected is { Length: > 0 } ? ", key stored" : "")
        + (h.StatusCredentialProtected is { Length: > 0 } ? "; status token stored" : "")
        + (h.StatusEnabled ? $"; checks ON as \"{h.StatusName}\""
           : h.StatusName != SourceHost.DefaultStatusName ? $"; checks off, named \"{h.StatusName}\"" : "")
        + ")";

    // A shape check, not a parse: a key that does not import fails loudly at publish time
    // ("could not be decrypted" / a signing error), and parsing here would hold the plaintext in an RSA
    // object for no gain. This catches the common mistake — pasting the App's client secret or its id.
    private static bool LooksLikePem(string key) =>
        key.StartsWith("-----BEGIN", StringComparison.Ordinal) && key.Contains("PRIVATE KEY-----", StringComparison.Ordinal);

    /// <summary>
    /// The longest status token accepted. Every vendor's is far shorter (Forgejo's are 40 hex characters,
    /// Azure DevOps PATs 52 or 84); the bound only keeps a pasted file out of the column.
    /// </summary>
    public const int MaxStatusToken = 512;

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
