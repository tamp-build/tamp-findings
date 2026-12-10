using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.SourceHosts;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.SourceHosts;

/// <summary>A host as the admin screen and the API show it.</summary>
public sealed record SourceHostRow(
    Guid Id, string Name, SourceHostKind Kind, string WebBaseUrl, bool Enabled, bool IsBuiltIn,
    IReadOnlyList<string> RunnerRoots, string? FileTemplate, string? CommitTemplate, string? CompareTemplate,
    int ProjectCount, DateTimeOffset UpdatedAt);

/// <summary>
/// What an admin submits to add or edit a host. <paramref name="RunnerRoots"/> null on a NEW host means
/// "the kind's defaults"; on an edit it means "leave them as they are".
/// </summary>
public sealed record SourceHostDraft(
    string Name, SourceHostKind Kind, string WebBaseUrl, bool Enabled = true,
    IReadOnlyList<string>? RunnerRoots = null,
    string? FileTemplate = null, string? CommitTemplate = null, string? CompareTemplate = null);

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
/// Nothing on this class makes a request to any host. There is no "test connection": findings never
/// reads from source control, so there is nothing for it to test.
/// </summary>
public sealed class SourceHostService(FindingsDbContext db, CapabilityEvaluator capabilities, AuditLog audit)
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
                h.FileTemplate, h.CommitTemplate, h.CompareTemplate, counts.GetValueOrDefault(h.Id), h.UpdatedAt))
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

        var created = host is null;
        var before = host is null ? null : Describe(host);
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
        host.UpdatedAt = DateTimeOffset.UtcNow;

        var after = Describe(host);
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
                IsBuiltIn = true, RunnerRoots = [.. seed.RunnerRoots],
            });
        }
        else
        {
            row.Name = "github.com";
            row.Kind = seed.Kind;
            row.WebBaseUrl = seed.WebBaseUrl;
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
        + ")";

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
