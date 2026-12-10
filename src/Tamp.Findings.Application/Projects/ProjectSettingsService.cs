using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Ingest;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Projects;

/// <summary>
/// Project settings: ingest tokens and the disclosure policy
/// (TFND-107 / TFND-108).
///
/// Two very different surfaces sharing a screen, and both are about the same
/// thing: what this project tells the outside world. A token is how CI proves
/// it may write here; a VDP is how a researcher knows where to report.
/// </summary>
public sealed class ProjectSettingsService
{
    private readonly FindingsDbContext _db;
    private readonly CapabilityEvaluator _capabilities;
    private readonly IngestTokenService _tokens;
    private readonly AuditLog _audit;
    private readonly ProjectStatusService _status;

    public ProjectSettingsService(
        FindingsDbContext db, CapabilityEvaluator capabilities,
        IngestTokenService tokens, AuditLog audit, ProjectStatusService status)
    {
        _db = db;
        _capabilities = capabilities;
        _tokens = tokens;
        _audit = audit;
        _status = status;
    }

    // ---- Ingest tokens ----------------------------------------------------

    /// <summary>
    /// Tokens for this project, revoked ones included.
    ///
    /// Revoked tokens stay visible because "was this key live in March?" is the
    /// question that gets asked after an incident, and a list that quietly
    /// drops them cannot answer it.
    /// </summary>
    public async Task<IReadOnlyList<TokenRow>> TokensAsync(
        Guid projectId, DateTimeOffset asOf, CancellationToken ct = default)
    {
        var tokens = await _db.IngestTokens.AsNoTracking()
            .Where(t => t.ProjectId == projectId)
            .Select(t => new
            {
                t.Id, t.Name, t.TokenHash, t.CreatedAt, t.LastUsedAt, t.RevokedAt, t.CreatedByUserId,
            })
            .ToArrayAsync(ct);

        var authorIds = tokens.Select(t => t.CreatedByUserId).Distinct().ToArray();
        var authors = await _db.Users.AsNoTracking()
            .Where(u => authorIds.Contains(u.Id))
            .Select(u => new { u.Id, u.DisplayName })
            .ToArrayAsync(ct);
        var names = authors.ToDictionary(a => a.Id, a => a.DisplayName);

        return tokens
            .Select(t => new TokenRow(
                t.Id,
                t.Name,
                // The hash prefix, not the token. It is enough to match a
                // rejected request in a log against a row here, and it is not
                // enough to authenticate with.
                t.TokenHash[..8],
                names.TryGetValue(t.CreatedByUserId, out var name) ? name : "(unknown)",
                t.CreatedAt,
                t.LastUsedAt,
                t.RevokedAt,
                // A token nobody has ever used is worth flagging: either the
                // pipeline that needed it was never wired up, or it was and it
                // is failing silently.
                t.LastUsedAt is null && t.RevokedAt is null && (asOf - t.CreatedAt).TotalDays > 7))
            .OrderBy(t => t.RevokedAt is not null)
            .ThenByDescending(t => t.CreatedAt)
            .ToArray();
    }

    /// <summary>
    /// Mint a token. The plaintext comes back ONCE and is never recoverable.
    /// </summary>
    public async Task<Result<MintedToken>> MintTokenAsync(
        Principal actor, ScopeTarget scope, Guid projectId, string name, CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.ManageIngestKey);
        if (!decision.Allowed) return Result<MintedToken>.Denied(decision.Reason!);

        name = name.Trim();
        if (name.Length == 0)
            return Result<MintedToken>.Invalid(
                "A token needs a label. \"ci · brewerybot\" is what makes a revoke decision possible "
                + "six months from now.");

        var minted = await _tokens.MintProjectTokenAsync(projectId, name, actor.UserId, ct);

        // Access class: a new key is a new way in, and that is what an assessor
        // reads first alongside role grants and risk acceptance.
        _audit.Record(actor, AuditActions.TokenCreated, AuditClass.Access, scope,
            subjectId: minted.Record.Id, subjectKind: nameof(IngestToken), detail: name);

        await _db.SaveChangesAsync(ct);
        return Result<MintedToken>.Ok(minted);
    }

    public async Task<Result<bool>> RevokeTokenAsync(
        Principal actor, ScopeTarget scope, Guid projectId, Guid tokenId, CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.ManageIngestKey);
        if (!decision.Allowed) return Result<bool>.Denied(decision.Reason!);

        var token = await _db.IngestTokens.SingleOrDefaultAsync(
            t => t.Id == tokenId && t.ProjectId == projectId, ct);
        if (token is null) return Result<bool>.Ok(false);
        if (token.RevokedAt is not null) return Result<bool>.Ok(false);

        token.RevokedAt = DateTimeOffset.UtcNow;

        _audit.Record(actor, AuditActions.TokenRevoked, AuditClass.Access, scope,
            subjectId: token.Id, subjectKind: nameof(IngestToken), detail: token.Name);

        await _db.SaveChangesAsync(ct);
        return Result<bool>.Ok(true);
    }

    // ---- Archetype (TFND-203) --------------------------------------------

    public async Task<ProjectArchetype?> ArchetypeAsync(Guid projectId, CancellationToken ct = default) =>
        await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId).Select(p => p.Archetype).SingleOrDefaultAsync(ct);

    /// <summary>
    /// Classify the project's archetype (Library / Container-Action / Service-App) — the additive
    /// obligation layer for what this project IS. This is the trust boundary: the obligation is set
    /// HERE, by a human with EditGates, and NEVER asserted by the ingesting caller. Null clears the
    /// classification, and an unclassified project fails UPWARD to Service (the strictest posture),
    /// so a project only ever gets a lighter set of obligations by a deliberate human act.
    /// </summary>
    public async Task<Result<bool>> SaveArchetypeAsync(
        Principal actor, ScopeTarget scope, Guid projectId, ProjectArchetype? archetype,
        CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.EditGates);
        if (!decision.Allowed) return Result<bool>.Denied(decision.Reason!);

        var project = await _db.Projects.SingleOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Result<bool>.Invalid("That project no longer exists.");
        if (project.Archetype == archetype) return Result<bool>.Ok(false);

        var before = project.Archetype;
        project.Archetype = archetype;

        // Risk class: it changes which gates a build must clear.
        _audit.Record(actor, "project.archetype_changed", AuditClass.Risk, scope,
            subjectId: project.Id, subjectKind: nameof(Project),
            detail: $"{ArchetypeName(before)} → {ArchetypeName(archetype)}");

        await _db.SaveChangesAsync(ct);
        // TFND-304: the archetype decides which gates apply and which categories score.
        await _status.ProjectChangedAsync(project.Id, ct);
        return Result<bool>.Ok(true);
    }

    // ---- Public evidence report (TFND-215) ---------------------------------

    public async Task<(bool Enabled, string? Key)> PublicReportAsync(Guid projectId, CancellationToken ct = default)
    {
        var p = await _db.Projects.AsNoTracking().Where(x => x.Id == projectId)
            .Select(x => new { x.PublicReportEnabled, x.ReportKey }).SingleOrDefaultAsync(ct);
        return p is null ? (false, null) : (p.PublicReportEnabled, p.ReportKey);
    }

    /// <summary>Turn the public report on or off. Enabling mints a key if there is none. This PUBLISHES
    /// project posture to anyone holding the link, so it is a Risk-class audited act gated like gates.</summary>
    public async Task<Result<string?>> SetPublicReportAsync(
        Principal actor, ScopeTarget scope, Guid projectId, bool enabled, bool rotateKey = false,
        CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.EditGates);
        if (!decision.Allowed) return Result<string?>.Denied(decision.Reason!);

        var project = await _db.Projects.SingleOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Result<string?>.Invalid("That project no longer exists.");

        var changed = project.PublicReportEnabled != enabled;
        project.PublicReportEnabled = enabled;
        if (rotateKey || (enabled && string.IsNullOrWhiteSpace(project.ReportKey)))
            project.ReportKey = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

        if (changed || rotateKey)
            _audit.Record(actor, rotateKey ? "project.public_report_key_rotated" : "project.public_report_changed",
                AuditClass.Risk, scope, subjectId: project.Id, subjectKind: nameof(Project),
                detail: rotateKey ? "report key rotated" : (enabled ? "public report enabled" : "public report disabled"));

        await _db.SaveChangesAsync(ct);
        return Result<string?>.Ok(project.ReportKey);
    }

    public static string ArchetypeName(ProjectArchetype? a) => a switch
    {
        ProjectArchetype.Library => "library",
        ProjectArchetype.ContainerAction => "container / action",
        ProjectArchetype.ServiceApp => "service / app",
        _ => "unclassified (fail-upward → service)",
    };

    // ---- Disclosure policy ------------------------------------------------

    /// <summary>
    /// Where this project's source lives (TFND-307; TFND-23 before it, GitHub only): the host, the
    /// repository path on it, and the repository's web address — what the settings field shows and
    /// accepts back. Null when the project has no repository set.
    /// </summary>
    public async Task<ProjectRepository?> RepositoryAsync(Guid projectId, CancellationToken ct = default)
    {
        var row = await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId && p.RepoPath != null && p.SourceHost != null)
            .Select(p => new { p.RepoPath, Host = p.SourceHost! })
            .SingleOrDefaultAsync(ct);
        if (row is null) return null;
        var source = new Domain.SourceHosts.SourceRepository(row.Host.ToSettings(), row.RepoPath!);
        return new ProjectRepository(row.Host.Id, row.Host.Name, row.Host.Kind, row.Host.Enabled, row.RepoPath!,
            source.Url ?? $"{row.Host.WebBaseUrl}/{row.RepoPath}");
    }

    /// <summary>
    /// Whether this instance serves the MCP endpoint at all (TFND-12).
    ///
    /// Read on the project settings screen so minting an agent token can say,
    /// at the moment of minting, that the token will not work yet. Finding that
    /// out when the agent fails instead is a worse discovery path than one
    /// sentence.
    /// </summary>
    public async Task<bool> McpEnabledAsync(CancellationToken ct = default) =>
        await _db.InstanceSettings.AsNoTracking()
            .Where(s => s.Id == InstanceSettings.SingletonId)
            .Select(s => s.McpEnabled)
            .SingleOrDefaultAsync(ct);

    /// <summary>
    /// May an agent author policy on this instance (TFND-252)?
    ///
    /// SingleOrDefaultAsync returns false for a row that does not exist yet,
    /// which is the right default: an instance that has never been configured
    /// has not opted in, and a missing settings row must not read as consent.
    /// </summary>
    public async Task<bool> AgentPolicyAuthoringAsync(CancellationToken ct = default) =>
        await _db.InstanceSettings.AsNoTracking()
            .Where(s => s.Id == InstanceSettings.SingletonId)
            .Select(s => s.AgentPolicyAuthoring)
            .SingleOrDefaultAsync(ct);

    /// <summary>
    /// Map this project to a repository, or unmap it, from a pasted browser URL (TFND-307).
    ///
    /// Per project rather than derived from the commit, because a commit sha
    /// says nothing about which repository it came from — the same sha exists
    /// in every fork, and posting a check run to the wrong repository is a
    /// message to somebody else's team. A person sets it; ingest never does.
    ///
    /// The URL is resolved against the source-host registry by its longest
    /// matching web address. An unregistered server is refused, never added:
    /// the registry is the outbound allowlist and only an instance
    /// administrator widens it (ADR 0020).
    /// </summary>
    public async Task<Result<bool>> SaveRepositoryAsync(
        Principal actor, ScopeTarget scope, Guid projectId, string? repositoryUrl,
        CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.ManageIngestKey);
        if (!decision.Allowed) return Result<bool>.Denied(decision.Reason!);

        SourceHost? host = null;
        string? repoPath = null;
        if (Normalise(repositoryUrl) is { } url)
        {
            var (resolved, path, error) = await SourceHosts.ProjectSource.ResolveAsync(_db, url, ct);
            if (error is not null) return Result<bool>.Invalid(error);
            (host, repoPath) = (resolved, path);
        }

        var project = await _db.Projects.Include(p => p.SourceHost).SingleOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Result<bool>.Invalid("That project no longer exists.");

        var before = project.SourceHost is { } h && project.RepoPath is { } rp ? $"{h.Name}:{rp}" : null;
        var after = host is not null ? $"{host.Name}:{repoPath}" : null;
        project.SourceHostId = host?.Id;
        project.RepoPath = repoPath;

        // Access class: this decides where this instance links and writes on somebody
        // else's platform, which is a reach outward rather than housekeeping.
        _audit.Record(actor, AuditActions.ProjectSourceRepositoryChanged, AuditClass.Access, scope,
            subjectId: project.Id, subjectKind: nameof(Project),
            detail: after is null
                ? $"unmapped from {before ?? "(nothing)"}"
                : $"{before ?? "(nothing)"} → {after}");

        await _db.SaveChangesAsync(ct);
        return Result<bool>.Ok(true);
    }

    public async Task<VdpSettings?> DisclosureAsync(Guid projectId, CancellationToken ct = default) =>
        await _db.Projects.AsNoTracking()
            .Where(p => p.Id == projectId)
            .Select(p => new VdpSettings(p.VdpPolicyUrl, p.VdpContactEmail, p.VdpReportingFormUrl))
            .SingleOrDefaultAsync(ct);

    /// <summary>
    /// Save the VDP metadata.
    ///
    /// This is not cosmetic: a published policy URL flips SSDF RV.3.1 from
    /// Manual to Yes, and a contact email alone caps it at Partial. Saving a
    /// URL that does not resolve would put a claim in an attestation that
    /// nobody can check, so the shape is validated even though the reachability
    /// cannot be.
    /// </summary>
    public async Task<Result<VdpEffect>> SaveDisclosureAsync(
        Principal actor, ScopeTarget scope, Guid projectId, VdpSettings settings,
        CancellationToken ct = default)
    {
        var decision = _capabilities.Evaluate(actor, Capability.EditDisclosurePolicy);
        if (!decision.Allowed) return Result<VdpEffect>.Denied(decision.Reason!);

        if (Normalise(settings.PolicyUrl) is { } policyUrl && !IsHttpUrl(policyUrl))
            return Result<VdpEffect>.Invalid("The policy URL needs to be a full http or https address.");
        if (Normalise(settings.ReportingFormUrl) is { } formUrl && !IsHttpUrl(formUrl))
            return Result<VdpEffect>.Invalid("The reporting form URL needs to be a full http or https address.");
        if (Normalise(settings.ContactEmail) is { } email && !email.Contains('@'))
            return Result<VdpEffect>.Invalid("The security contact needs to be an email address.");

        var project = await _db.Projects.SingleOrDefaultAsync(p => p.Id == projectId, ct);
        if (project is null) return Result<VdpEffect>.Invalid("That project no longer exists.");

        var before = Effect(new VdpSettings(
            project.VdpPolicyUrl, project.VdpContactEmail, project.VdpReportingFormUrl));

        project.VdpPolicyUrl = Normalise(settings.PolicyUrl);
        project.VdpContactEmail = Normalise(settings.ContactEmail);
        project.VdpReportingFormUrl = Normalise(settings.ReportingFormUrl);

        var after = Effect(settings);

        _audit.Record(actor, "project.vdp_changed",
            // Risk class only when the ATTESTATION ANSWER moves. Editing a
            // contact address is housekeeping; turning RV.3.1 from Manual to
            // Yes changes what a signed document claims.
            before == after ? AuditClass.Other : AuditClass.Risk,
            scope,
            subjectId: project.Id, subjectKind: nameof(Project),
            detail: before == after ? "VDP details updated" : $"SSDF RV.3.1 {before} → {after}");

        await _db.SaveChangesAsync(ct);
        return Result<VdpEffect>.Ok(after);
    }

    /// <summary>
    /// What the current VDP metadata does to SSDF RV.3.1.
    ///
    /// Mirrors SsdfAttestationBuilder's own rule so the settings screen can say
    /// what the attestation will say. Two different answers on two screens is
    /// how a team learns to trust neither.
    /// </summary>
    public static VdpEffect Effect(VdpSettings settings)
    {
        if (!string.IsNullOrWhiteSpace(settings.PolicyUrl)) return VdpEffect.Yes;
        if (!string.IsNullOrWhiteSpace(settings.ContactEmail)) return VdpEffect.Partial;
        return VdpEffect.No;
    }

    private static string? Normalise(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool IsHttpUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);
}

public sealed record TokenRow(
    Guid Id,
    string Name,
    string HashPrefix,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastUsedAt,
    DateTimeOffset? RevokedAt,
    /// <summary>
    /// Live, older than a week, and never used. Either the pipeline was never
    /// wired up or it is failing silently — both worth knowing.
    /// </summary>
    bool NeverUsed)
{
    public bool Revoked => RevokedAt is not null;
}

/// <summary>A project's repository as the settings screen shows it (TFND-307).</summary>
/// <param name="Url">The repository's web address, which is also what the field accepts back.</param>
public sealed record ProjectRepository(
    Guid HostId, string HostName, Domain.SourceHosts.SourceHostKind Kind, bool HostEnabled, string RepoPath, string Url);

public sealed record VdpSettings(string? PolicyUrl, string? ContactEmail, string? ReportingFormUrl);

/// <summary>What the VDP metadata makes SSDF RV.3.1 answer.</summary>
public enum VdpEffect { No, Partial, Yes }
