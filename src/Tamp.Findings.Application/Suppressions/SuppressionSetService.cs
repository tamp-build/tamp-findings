using Microsoft.EntityFrameworkCore;
using Tamp.Findings.Application.Auditing;
using Tamp.Findings.Application.Authorization;
using Tamp.Findings.Application.Projects;
using Tamp.Findings.Data;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Suppressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Application.Suppressions;

/// <summary>One rule + path entry as an administrator submits it.</summary>
public sealed record SuppressionSetEntryDraft(IReadOnlyList<string> RuleIds, string PathGlob, ScannerKind? Scanner = null);

/// <summary>
/// What an administrator submits to create or edit a set. <paramref name="OwnerLogin"/> blank means
/// the person saving it. The entries REPLACE the set's entries on an edit.
/// </summary>
public sealed record SuppressionSetDraft(
    string Name, string Justification, string? OwnerLogin, DateTimeOffset? ReviewBy,
    IReadOnlyList<SuppressionSetEntryDraft> Entries);

/// <summary>A set as the library lists it.</summary>
public sealed record SuppressionSetRow(
    Guid Id, string Name, string Justification, string OwnerLogin, DateTimeOffset? ReviewBy, bool Lapsed,
    int EntryCount, int AttachmentCount, DateTimeOffset UpdatedAt, DateTimeOffset? ConfirmedAt, string? ConfirmedBy);

public sealed record SuppressionSetEntryView(Guid Id, IReadOnlyList<string> RuleIds, string PathGlob, ScannerKind? Scanner)
{
    public string Describe() => string.Join(", ", RuleIds) + " in " + PathGlob + (Scanner is { } s ? $" ({s})" : "");
}

/// <summary>
/// How much one attachment reaches in one project, on that project's newest build: findings an
/// entry matches and the set dismisses, and findings an entry matches that the hard exclusions
/// keep open (verified secret, KEV, Critical). Shown so over-breadth is visible, not inferred.
/// </summary>
public sealed record SuppressionSetCoverage(Guid ProjectId, string ProjectName, int Covered, int Excluded);

/// <summary>A live attachment of a set. <paramref name="ProjectId"/> null = the whole client.</summary>
public sealed record SuppressionSetAttachmentView(
    Guid Id, Guid SetId, string SetName, Guid ClientId, string ClientName, Guid? ProjectId, string? ProjectName,
    string Reason, string AttachedBy, DateTimeOffset AttachedAt, bool SetLapsed, DateTimeOffset? SetReviewBy,
    IReadOnlyList<SuppressionSetCoverage> Coverage);

/// <summary>The set page: the set, its entries, and its attachments the viewer may see.</summary>
public sealed record SuppressionSetDetail(
    SuppressionSetRow Set, IReadOnlyList<SuppressionSetEntryView> Entries,
    IReadOnlyList<SuppressionSetAttachmentView> Attachments, int HiddenAttachments);

/// <summary>
/// The suppression-set library and its attachments (TFND-314, ADR 0021).
///
/// Two authorities, both resolved here from the acting user's id against the database — never
/// from a header, a claim or a role the caller states:
/// <list type="bullet">
///   <item>Creating, editing and re-confirming a set is an INSTANCE administrator's act
///   (AssignRoles at instance scope, the rule every instance registry follows): a set's entries
///   reach every tenant it is attached to.</item>
///   <item>Attaching or detaching takes <see cref="Capability.AuthorSuppression"/> at the scope the
///   attachment reaches — the project, or the client — resolved the way SuppressionAuthorization
///   resolves a plain suppression's author: the target comes from the database rows, so a Lead
///   Dev on project A holds nothing at project B or at the client.</item>
/// </list>
///
/// Every change writes a Risk-class audit entry in the same transaction, and the created / updated /
/// re-confirmed entries name every client and project the set reaches. Each change is then applied
/// to the findings that already exist (<see cref="SuppressionReevaluationService"/>) rather than
/// waiting for the next build.
/// </summary>
public sealed class SuppressionSetService(
    FindingsDbContext db,
    PrincipalResolver principals,
    CapabilityEvaluator capabilities,
    AuditLog audit,
    SuppressionReevaluationService reevaluation)
{
    public const int MaxEntries = 100;
    public const int MaxRuleIdsPerEntry = 20;

    // ---- Reads -----------------------------------------------------------------------------------

    public async Task<IReadOnlyList<SuppressionSetRow>> ListAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var sets = await db.SuppressionSets.AsNoTracking()
            .Select(s => new
            {
                s.Id, s.Name, s.Justification, s.OwnerUserId, s.ReviewBy, s.UpdatedAt, s.ConfirmedAt, s.ConfirmedByUserId,
                Entries = s.Entries.Count,
                Attachments = s.Attachments.Count(a => a.DetachedAt == null),
            })
            .ToListAsync(ct);
        var logins = await LoginsAsync(sets.Select(s => s.OwnerUserId).Concat(sets.Where(s => s.ConfirmedByUserId != null).Select(s => s.ConfirmedByUserId!.Value)), ct);
        return sets
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .Select(s => new SuppressionSetRow(
                s.Id, s.Name, s.Justification, logins.GetValueOrDefault(s.OwnerUserId, "(unknown)"),
                s.ReviewBy, s.ReviewBy is { } by && by <= now, s.Entries, s.Attachments, s.UpdatedAt, s.ConfirmedAt,
                s.ConfirmedByUserId is { } c ? logins.GetValueOrDefault(c, "(unknown)") : null))
            .ToList();
    }

    /// <summary>
    /// The set page. Attachments outside what <paramref name="visible"/> reaches are counted, not
    /// listed: which other tenants carry a set is theirs to know.
    /// </summary>
    public async Task<SuppressionSetDetail?> GetAsync(Guid id, VisibleSet visible, CancellationToken ct = default)
    {
        var set = await db.SuppressionSets.AsNoTracking()
            .Include(s => s.Entries)
            .Include(s => s.Attachments.Where(a => a.DetachedAt == null))
            .AsSplitQuery()
            .SingleOrDefaultAsync(s => s.Id == id, ct);
        if (set is null) return null;

        var row = (await ListAsync(ct)).Single(r => r.Id == id);
        var entries = set.Entries.OrderBy(e => e.PathGlob, StringComparer.Ordinal)
            .Select(e => new SuppressionSetEntryView(e.Id, e.RuleIds, e.PathGlob, e.Scanner)).ToList();

        var shown = set.Attachments.Where(a => a.ProjectId is { } p ? visible.CanSeeProject(a.ClientId, p) : visible.CanSeeClient(a.ClientId)).ToList();
        var views = await ViewsAsync(set, shown, withCoverage: true, ct);
        return new SuppressionSetDetail(row, entries, views, set.Attachments.Count - shown.Count);
    }

    /// <summary>
    /// The live attachments that reach a client (every one under it) or a project (its own and its
    /// client's) — what the client and project settings list.
    /// </summary>
    public async Task<IReadOnlyList<SuppressionSetAttachmentView>> AttachmentsAtAsync(
        Guid clientId, Guid? projectId, CancellationToken ct = default)
    {
        var q = db.SuppressionSetAttachments.AsNoTracking().Where(a => a.DetachedAt == null && a.ClientId == clientId);
        if (projectId is { } p) q = q.Where(a => a.ProjectId == null || a.ProjectId == p);
        var attachments = await q.ToListAsync(ct);
        if (attachments.Count == 0) return [];

        var setIds = attachments.Select(a => a.SetId).Distinct().ToArray();
        var sets = await db.SuppressionSets.AsNoTracking().Include(s => s.Entries)
            .Where(s => setIds.Contains(s.Id)).ToDictionaryAsync(s => s.Id, ct);

        var views = new List<SuppressionSetAttachmentView>();
        foreach (var group in attachments.GroupBy(a => a.SetId))
        {
            var set = sets[group.Key];
            set.Attachments = group.ToList();
            views.AddRange(await ViewsAsync(set, set.Attachments, withCoverage: projectId is not null, ct, onlyProject: projectId));
        }
        return views.OrderBy(v => v.SetName, StringComparer.OrdinalIgnoreCase).ThenBy(v => v.ProjectName).ToList();
    }

    /// <summary>The client a project belongs to, or null when there is no such project.</summary>
    public async Task<Guid?> ClientOfAsync(Guid projectId, CancellationToken ct = default) =>
        await db.Projects.AsNoTracking().Where(p => p.Id == projectId).Select(p => (Guid?)p.ClientId).SingleOrDefaultAsync(ct);

    // ---- Library writes (instance administrators) ----------------------------------------------

    public async Task<Result<Guid>> SaveAsync(Guid actingUserId, Guid? id, SuppressionSetDraft draft, CancellationToken ct = default)
    {
        var actor = await principals.ResolveAsync(actingUserId, ScopeTarget.Instance, ct);
        if (actor is null) return Result<Guid>.Denied("You are not signed in, or your account is awaiting approval.");
        var decision = capabilities.Evaluate(actor, Capability.AssignRoles);
        if (!decision.Allowed) return Result<Guid>.Denied("Only an instance administrator can author or edit a suppression set. " + decision.Reason);

        var name = draft.Name?.Trim() ?? "";
        if (name.Length == 0) return Result<Guid>.Invalid("The set needs a name.");
        if (name.Length > 128) return Result<Guid>.Invalid("The name is longer than 128 characters.");
        var justification = draft.Justification?.Trim() ?? "";
        if (justification.Length == 0)
            return Result<Guid>.Invalid("A justification is required: it is the argument for why every finding this set dismisses is not a risk.");
        if (justification.Length > 4096) return Result<Guid>.Invalid("The justification is longer than 4096 characters.");

        var ownerLogin = string.IsNullOrWhiteSpace(draft.OwnerLogin) ? actor.Login : draft.OwnerLogin.Trim();
        var owner = await db.Users.AsNoTracking()
            .Where(u => u.Login.ToLower() == ownerLogin.ToLower())
            .Select(u => new { u.Id, u.Login, u.IsApproved })
            .FirstOrDefaultAsync(ct);
        if (owner is null || !owner.IsApproved) return Result<Guid>.Invalid($"No approved user '{ownerLogin}' to own the set.");

        var (entries, entryError) = ValidateEntries(draft.Entries);
        if (entryError is not null) return Result<Guid>.Invalid(entryError);

        var now = DateTimeOffset.UtcNow;
        SuppressionSet? set = null;
        if (id is { } existing)
        {
            set = await db.SuppressionSets.Include(s => s.Entries).SingleOrDefaultAsync(s => s.Id == existing, ct);
            if (set is null) return Result<Guid>.Invalid("That suppression set no longer exists.");
        }

        // A review date may be cleared or kept as it is; one that is SET must be in the future, or the
        // save would create a set that applies nowhere. Moving a lapsed date forward is re-confirming,
        // which has its own audited action — so an edit may not do it on the side.
        if (set is not null && !set.IsLive(now) && draft.ReviewBy != set.ReviewBy)
            return Result<Guid>.Invalid("This set's review date has passed. Re-confirm it to move the date forward — that is recorded as its own decision.");
        if (draft.ReviewBy is { } reviewBy && reviewBy != set?.ReviewBy && reviewBy <= now)
            return Result<Guid>.Invalid("The review date is in the past, so the set would apply nowhere.");

        if (await db.SuppressionSets.AsNoTracking().AnyAsync(s => s.Id != (id ?? Guid.Empty) && s.Name.ToLower() == name.ToLower(), ct))
            return Result<Guid>.Invalid($"A suppression set named \"{name}\" already exists.");

        var created = set is null;
        var before = set is null ? null : Describe(set, (await LoginsAsync([set.OwnerUserId], ct)).GetValueOrDefault(set.OwnerUserId));
        var oldRules = set?.Entries.SelectMany(e => e.RuleIds).ToList() ?? [];
        if (set is null)
        {
            set = new SuppressionSet { Name = name, Justification = justification, CreatedByUserId = actor.UserId, CreatedAt = now };
            db.SuppressionSets.Add(set);
        }
        else
        {
            db.SuppressionSetEntries.RemoveRange(set.Entries);
            set.Entries.Clear();
        }

        set.Name = name;
        set.Justification = justification;
        set.OwnerUserId = owner.Id;
        set.ReviewBy = draft.ReviewBy;
        set.UpdatedAt = now;
        foreach (var e in entries)
        {
            var entry = new SuppressionSetEntry { SetId = set.Id, RuleIds = e.RuleIds.ToList(), PathGlob = e.PathGlob, Scanner = e.Scanner };
            // Added through the DbSet, not only the navigation: the key is set client-side, and an
            // entity with a key found by fix-up on an already-tracked set is taken as an UPDATE.
            // Fix-up then puts it in set.Entries; the guard covers a context that does not track.
            db.SuppressionSetEntries.Add(entry);
            if (!set.Entries.Contains(entry)) set.Entries.Add(entry);
        }

        var (reach, projects) = await ReachAsync(set.Id, ct);
        var after = Describe(set, owner.Login);
        audit.Record(actor,
            created ? AuditActions.SuppressionSetCreated : AuditActions.SuppressionSetUpdated,
            AuditClass.Risk, ScopeTarget.Instance,
            subjectId: set.Id, subjectKind: nameof(SuppressionSet),
            detail: (created ? after : before == after ? $"\"{name}\" saved unchanged" : $"{before} → {after}") + " — " + reach);
        await db.SaveChangesAsync(ct);

        if (!created && projects.Count > 0)
        {
            var rules = oldRules.Concat(set.Entries.SelectMany(e => e.RuleIds)).ToList();
            await reevaluation.ReevaluateAsync(projects, rules, $"suppression set \"{name}\" edited", ct);
        }
        return Result<Guid>.Ok(set.Id);
    }

    /// <summary>
    /// Re-confirm a set: its justification still holds, and the next review is
    /// <paramref name="reviewBy"/>. The way a lapsed set applies again.
    /// </summary>
    public async Task<Result<Guid>> ReconfirmAsync(Guid actingUserId, Guid id, DateTimeOffset reviewBy, string? note, CancellationToken ct = default)
    {
        var actor = await principals.ResolveAsync(actingUserId, ScopeTarget.Instance, ct);
        if (actor is null) return Result<Guid>.Denied("You are not signed in, or your account is awaiting approval.");
        var decision = capabilities.Evaluate(actor, Capability.AssignRoles);
        if (!decision.Allowed) return Result<Guid>.Denied("Only an instance administrator can re-confirm a suppression set. " + decision.Reason);

        var now = DateTimeOffset.UtcNow;
        if (reviewBy <= now) return Result<Guid>.Invalid("The next review date must be in the future.");
        var set = await db.SuppressionSets.Include(s => s.Entries).SingleOrDefaultAsync(s => s.Id == id, ct);
        if (set is null) return Result<Guid>.Invalid("That suppression set no longer exists.");

        var was = set.ReviewBy;
        var lapsed = !set.IsLive(now);
        set.ReviewBy = reviewBy;
        set.ConfirmedAt = now;
        set.ConfirmedByUserId = actor.UserId;
        set.UpdatedAt = now;

        var (reach, projects) = await ReachAsync(set.Id, ct);
        audit.Record(actor, AuditActions.SuppressionSetReconfirmed, AuditClass.Risk, ScopeTarget.Instance,
            subjectId: set.Id, subjectKind: nameof(SuppressionSet),
            detail: $"\"{set.Name}\" re-confirmed: review {(was is { } w ? w.ToString("yyyy-MM-dd") : "none")}"
                    + (lapsed ? " (lapsed)" : "") + $" → {reviewBy:yyyy-MM-dd}"
                    + (string.IsNullOrWhiteSpace(note) ? "" : $": {note.Trim()}") + " — " + reach);
        await db.SaveChangesAsync(ct);

        if (projects.Count > 0)
            await reevaluation.ReevaluateAsync(projects, set.Entries.SelectMany(e => e.RuleIds).ToList(),
                $"suppression set \"{set.Name}\" re-confirmed", ct);
        return Result<Guid>.Ok(set.Id);
    }

    // ---- Attachments (AuthorSuppression at the attachment's scope) ---------------------------------

    /// <summary>
    /// Attach a set to a project (<paramref name="projectId"/> given) or to a whole client.
    /// <paramref name="clientId"/> is optional with a project — the project's own client is used, and
    /// a different one is refused rather than believed.
    /// </summary>
    public async Task<Result<Guid>> AttachAsync(
        Guid actingUserId, Guid setId, Guid? clientId, Guid? projectId, string reason, CancellationToken ct = default)
    {
        ScopeTarget target;
        string where;
        if (projectId is { } pid)
        {
            var p = await db.Projects.AsNoTracking().Where(x => x.Id == pid)
                .Select(x => new { x.Id, x.ClientId, x.Name, Client = x.Client!.Name }).SingleOrDefaultAsync(ct);
            if (p is null) return Result<Guid>.Invalid("That project does not exist.");
            if (clientId is { } cid && cid != p.ClientId) return Result<Guid>.Invalid("That project is not under that client.");
            target = ScopeTarget.Project(p.ClientId, p.Id);
            where = $"project {p.Client}/{p.Name}";
        }
        else if (clientId is { } cid)
        {
            var c = await db.Clients.AsNoTracking().Where(x => x.Id == cid).Select(x => x.Name).SingleOrDefaultAsync(ct);
            if (c is null) return Result<Guid>.Invalid("That client does not exist.");
            target = ScopeTarget.Client(cid);
            where = $"client {c} (every project)";
        }
        else
        {
            // There is no instance-wide attachment: a set reaches the tenants it is attached to.
            return Result<Guid>.Invalid("Attach a set to a client or a project.");
        }

        var actor = await principals.ResolveAsync(actingUserId, target, ct);
        if (actor is null) return Result<Guid>.Denied("You are not signed in, or your account is awaiting approval.");
        var decision = capabilities.Evaluate(actor, Capability.AuthorSuppression);
        if (!decision.Allowed) return Result<Guid>.Denied(decision.Reason!);

        if (string.IsNullOrWhiteSpace(reason)) return Result<Guid>.Invalid("A reason is required: why this set applies here.");
        if (reason.Trim().Length > 2048) return Result<Guid>.Invalid("The reason is longer than 2048 characters.");

        var set = await db.SuppressionSets.AsNoTracking().Include(s => s.Entries).SingleOrDefaultAsync(s => s.Id == setId, ct);
        if (set is null) return Result<Guid>.Invalid("That suppression set does not exist.");

        if (await db.SuppressionSetAttachments.AnyAsync(a => a.SetId == setId && a.DetachedAt == null
                && a.ClientId == target.ClientId && a.ProjectId == target.ProjectId, ct))
            return Result<Guid>.Invalid($"\"{set.Name}\" is already attached to that {(target.ProjectId is null ? "client" : "project")}.");

        var attachment = new SuppressionSetAttachment
        {
            SetId = setId,
            // From the RESOLVED target, never the request: the row can reach no further than the
            // authorization that allowed it (the TFND-132 rule for plain suppressions).
            ClientId = target.ClientId!.Value,
            ProjectId = target.ProjectId,
            Reason = reason.Trim(),
            AttachedByUserId = actor.UserId,
            AttachedByLogin = actor.Login,
        };
        db.SuppressionSetAttachments.Add(attachment);
        audit.Record(actor, AuditActions.SuppressionSetAttached, AuditClass.Risk, target,
            subjectId: set.Id, subjectKind: nameof(SuppressionSet),
            detail: $"\"{set.Name}\" attached to {where}: {attachment.Reason}"
                    + (set.IsLive(DateTimeOffset.UtcNow) ? "" : " (the set is past its review date, so it applies once re-confirmed)"));
        await db.SaveChangesAsync(ct);

        await reevaluation.ReevaluateAsync(await ProjectsUnderAsync(target, ct), set.Entries.SelectMany(e => e.RuleIds).ToList(),
            $"suppression set \"{set.Name}\" attached to {where}", ct);
        return Result<Guid>.Ok(attachment.Id);
    }

    /// <summary>
    /// Detach: authorized at the attachment's OWN scope, read from the row, never from the request.
    /// The row is expired rather than deleted; what it covered reopens now.
    /// </summary>
    public async Task<Result<bool>> DetachAsync(Guid actingUserId, Guid attachmentId, string? reason, CancellationToken ct = default)
    {
        var attachment = await db.SuppressionSetAttachments.SingleOrDefaultAsync(a => a.Id == attachmentId, ct);
        if (attachment is null) return Result<bool>.Ok(false);
        var target = new ScopeTarget(attachment.ClientId, attachment.ProjectId);

        var actor = await principals.ResolveAsync(actingUserId, target, ct);
        if (actor is null) return Result<bool>.Denied("You are not signed in, or your account is awaiting approval.");
        var decision = capabilities.Evaluate(actor, Capability.AuthorSuppression);
        if (!decision.Allowed) return Result<bool>.Denied(decision.Reason!);

        // Idempotent: a retried detach is not a failure.
        if (attachment.DetachedAt is not null) return Result<bool>.Ok(true);

        var set = await db.SuppressionSets.AsNoTracking().Include(s => s.Entries).SingleAsync(s => s.Id == attachment.SetId, ct);
        var where = await WhereAsync(attachment, ct);
        attachment.DetachedAt = DateTimeOffset.UtcNow;
        attachment.DetachedByUserId = actor.UserId;
        audit.Record(actor, AuditActions.SuppressionSetDetached, AuditClass.Risk, target,
            subjectId: set.Id, subjectKind: nameof(SuppressionSet),
            detail: $"\"{set.Name}\" detached from {where}"
                    + (string.IsNullOrWhiteSpace(reason) ? "" : $": {reason.Trim()}")
                    + $" (attached by {attachment.AttachedByLogin} on {attachment.AttachedAt:yyyy-MM-dd}: {attachment.Reason})");
        await db.SaveChangesAsync(ct);

        await reevaluation.ReevaluateAsync(await ProjectsUnderAsync(target, ct), set.Entries.SelectMany(e => e.RuleIds).ToList(),
            $"suppression set \"{set.Name}\" detached from {where}", ct);
        return Result<bool>.Ok(true);
    }

    // ---- Helpers -----------------------------------------------------------------------------------

    private static (List<SuppressionSetEntryDraft> Entries, string? Error) ValidateEntries(IReadOnlyList<SuppressionSetEntryDraft>? drafts)
    {
        if (drafts is null || drafts.Count == 0) return ([], "A set needs at least one entry: a rule id and a path glob.");
        if (drafts.Count > MaxEntries) return ([], $"At most {MaxEntries} entries per set.");

        var clean = new List<SuppressionSetEntryDraft>();
        for (var i = 0; i < drafts.Count; i++)
        {
            var d = drafts[i];
            var n = i + 1;
            var rules = (d.RuleIds ?? []).Select(r => r?.Trim() ?? "").Where(r => r.Length > 0).Distinct(StringComparer.Ordinal).ToList();
            // No rule-everywhere entries, in either direction: a path with no rule hides every check
            // in that file, a rule with no path hides that check across the codebase (ADR 0021).
            if (rules.Count == 0) return ([], $"Entry {n} needs at least one rule id.");
            if (rules.Count > MaxRuleIdsPerEntry) return ([], $"Entry {n} names more than {MaxRuleIdsPerEntry} rule ids.");
            if (rules.FirstOrDefault(r => r.Length > 256 || r.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) is { } bad)
                return ([], $"Entry {n}: '{bad}' is not a rule id (no spaces, at most 256 characters).");
            if (rules.FirstOrDefault(r => r.Contains('*') || r.Contains('?')) is { } wild)
                return ([], $"Entry {n}: rule ids are matched exactly; '{wild}' looks like a pattern. Name each rule.");
            var glob = d.PathGlob?.Trim() ?? "";
            if (PathGlob.Validate(glob) is { } globError) return ([], $"Entry {n}: {globError}");
            if (d.Scanner is { } s && !Enum.IsDefined(s)) return ([], $"Entry {n}: unknown scanner.");
            clean.Add(new SuppressionSetEntryDraft(rules, glob, d.Scanner is ScannerKind.Unknown ? null : d.Scanner));
        }
        return (clean, null);
    }

    private static string Describe(SuppressionSet s, string? ownerLogin) =>
        $"\"{s.Name}\" (owner {ownerLogin ?? s.OwnerUserId.ToString()}; review "
        + (s.ReviewBy is { } r ? r.ToString("yyyy-MM-dd") : "none")
        + $"; entries: {string.Join("; ", s.Entries.Select(e => e.Describe()).Order(StringComparer.Ordinal))}; justification: {Trim(s.Justification)})";

    private static string Trim(string text) => text.Length <= 200 ? text : text[..197] + "…";

    /// <summary>
    /// Every client and project a set reaches through its live attachments, named for the audit
    /// row, and the project ids for the re-evaluation.
    /// </summary>
    private async Task<(string Reach, IReadOnlyList<Guid> Projects)> ReachAsync(Guid setId, CancellationToken ct)
    {
        var attachments = await db.SuppressionSetAttachments.AsNoTracking()
            .Where(a => a.SetId == setId && a.DetachedAt == null).ToListAsync(ct);
        if (attachments.Count == 0) return ("attached nowhere, so no finding is affected", []);

        var clientIds = attachments.Select(a => a.ClientId).Distinct().ToArray();
        var projects = await db.Projects.AsNoTracking().Where(p => clientIds.Contains(p.ClientId))
            .Select(p => new { p.Id, p.Name, p.ClientId, Client = p.Client!.Name }).ToListAsync(ct);
        var clientNames = await db.Clients.AsNoTracking().Where(c => clientIds.Contains(c.Id)).ToDictionaryAsync(c => c.Id, c => c.Name, ct);

        var parts = new List<string>();
        var reached = new HashSet<Guid>();
        foreach (var a in attachments.Where(a => a.ProjectId is null).OrderBy(a => clientNames.GetValueOrDefault(a.ClientId)))
        {
            var under = projects.Where(p => p.ClientId == a.ClientId).OrderBy(p => p.Name).ToList();
            foreach (var p in under) reached.Add(p.Id);
            parts.Add($"client {clientNames.GetValueOrDefault(a.ClientId, a.ClientId.ToString())} (every project: "
                      + (under.Count == 0 ? "none yet" : string.Join(", ", under.Select(p => p.Name))) + ")");
        }
        foreach (var a in attachments.Where(a => a.ProjectId is not null))
        {
            var p = projects.FirstOrDefault(x => x.Id == a.ProjectId);
            if (p is null) continue;
            reached.Add(p.Id);
            parts.Add($"project {p.Client}/{p.Name}");
        }
        return ("affects " + string.Join("; ", parts), reached.ToList());
    }

    private async Task<IReadOnlyList<Guid>> ProjectsUnderAsync(ScopeTarget target, CancellationToken ct) =>
        target.ProjectId is { } p
            ? [p]
            : await db.Projects.AsNoTracking().Where(x => x.ClientId == target.ClientId).Select(x => x.Id).ToListAsync(ct);

    private async Task<string> WhereAsync(SuppressionSetAttachment a, CancellationToken ct)
    {
        var client = await db.Clients.AsNoTracking().Where(c => c.Id == a.ClientId).Select(c => c.Name).SingleOrDefaultAsync(ct);
        if (a.ProjectId is not { } pid) return $"client {client} (every project)";
        var project = await db.Projects.AsNoTracking().Where(p => p.Id == pid).Select(p => p.Name).SingleOrDefaultAsync(ct);
        return $"project {client}/{project}";
    }

    private async Task<Dictionary<Guid, string>> LoginsAsync(IEnumerable<Guid> ids, CancellationToken ct)
    {
        var wanted = ids.Distinct().ToArray();
        return await db.Users.AsNoTracking().Where(u => wanted.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.Login, ct);
    }

    private async Task<List<SuppressionSetAttachmentView>> ViewsAsync(
        SuppressionSet set, IReadOnlyList<SuppressionSetAttachment> attachments, bool withCoverage, CancellationToken ct,
        Guid? onlyProject = null)
    {
        if (attachments.Count == 0) return [];
        var clientIds = attachments.Select(a => a.ClientId).Distinct().ToArray();
        var clients = await db.Clients.AsNoTracking().Where(c => clientIds.Contains(c.Id)).ToDictionaryAsync(c => c.Id, c => c.Name, ct);
        var projects = await db.Projects.AsNoTracking().Where(p => clientIds.Contains(p.ClientId))
            .Select(p => new { p.Id, p.Name, p.ClientId }).ToListAsync(ct);
        var attachers = await LoginsAsync(attachments.Select(a => a.AttachedByUserId), ct);

        var kev = await KevAsync(set, ct);
        var now = DateTimeOffset.UtcNow;
        var views = new List<SuppressionSetAttachmentView>();
        foreach (var a in attachments)
        {
            var reached = projects.Where(p => p.ClientId == a.ClientId && (a.ProjectId is null || a.ProjectId == p.Id))
                .Where(p => onlyProject is null || p.Id == onlyProject)
                .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var coverage = new List<SuppressionSetCoverage>();
            if (withCoverage)
                foreach (var p in reached)
                {
                    var (covered, excluded) = await CoverageAsync(set, p.Id, kev, ct);
                    coverage.Add(new SuppressionSetCoverage(p.Id, p.Name, covered, excluded));
                }
            views.Add(new SuppressionSetAttachmentView(
                a.Id, set.Id, set.Name, a.ClientId, clients.GetValueOrDefault(a.ClientId, "(deleted)"),
                a.ProjectId, a.ProjectId is { } pid ? projects.FirstOrDefault(p => p.Id == pid)?.Name : null,
                a.Reason, attachers.GetValueOrDefault(a.AttachedByUserId, a.AttachedByLogin), a.AttachedAt,
                !set.IsLive(now), set.ReviewBy, coverage));
        }
        return views;
    }

    private async Task<HashSet<string>> KevAsync(SuppressionSet set, CancellationToken ct)
    {
        var ids = set.Entries.SelectMany(e => e.RuleIds).SelectMany(r => new[] { r.Trim(), r.Trim().ToUpperInvariant() }).Distinct().ToArray();
        if (ids.Length == 0) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hits = await db.KevAdvisories.AsNoTracking().Where(k => ids.Contains(k.CveId)).Select(k => k.CveId).ToListAsync(ct);
        return new HashSet<string>(hits, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// What the set's entries match among a project's open-or-dismissed findings on its newest build, counted once per finding identity
    /// (two flavors of one commit carry the same finding twice). Ignores the review date on
    /// purpose: the page answers "how much does this reach", which matters most for a set about to
    /// be re-confirmed.
    /// </summary>
    private async Task<(int Covered, int Excluded)> CoverageAsync(SuppressionSet set, Guid projectId, IReadOnlySet<string> kev, CancellationToken ct)
    {
        var sha = await db.ComponentVersions.AsNoTracking().Evidenced()
            .Where(cv => cv.ProjectId == projectId)
            .OrderByDescending(cv => cv.CreatedAt)
            .Select(cv => cv.CommitSha)
            .FirstOrDefaultAsync(ct);
        if (sha is null) return (0, 0);

        var rules = set.Entries.SelectMany(e => e.RuleIds).Distinct().ToArray();
        var rows = await (
                from f in db.Findings.AsNoTracking()
                join cv in db.ComponentVersions.AsNoTracking() on f.ComponentVersionId equals cv.Id
                where cv.ProjectId == projectId && cv.CommitSha == sha && rules.Contains(f.RuleId)
                      // What a set can dismiss: open, or already dismissed. An Accepted or
                      // otherwise decided finding is someone's signed call, not the set's reach.
                      && (f.Status == FindingStatus.Open || f.Status == FindingStatus.Suppressed)
                select new { f.Id, f.Scanner, f.RuleId, f.FilePath, f.Severity, f.SubCategory, f.Hash })
            .ToListAsync(ct);

        int covered = 0, excluded = 0;
        foreach (var f in rows.DistinctBy(r => (r.Scanner, r.RuleId, r.Hash)))
        {
            var facts = new FindingFacts(f.Id, f.Scanner, f.RuleId, f.FilePath, f.Severity, f.SubCategory);
            if (!set.Entries.Any(e => SuppressionMatcher.EntryMatches(e, facts))) continue;
            if (SuppressionMatcher.SetExclusion(facts, kev) is not null) excluded++;
            else covered++;
        }
        return (covered, excluded);
    }
}
