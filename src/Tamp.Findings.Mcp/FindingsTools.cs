using System.ComponentModel;
using ModelContextProtocol.Server;
using Tamp.Findings.Application.Mcp;
using Tamp.Findings.Domain.Compliance;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Mcp;

/// <summary>
/// The tools an agent gets (TFND-12 / F11.3).
///
/// Thin on purpose. Every method here does two things: turn loose tool
/// arguments into a typed request, and hand it to <see cref="AgentReadService"/>
/// — which is where the token's scope is applied. No query lives in this class,
/// because a query in this class would be a query that skipped the scope check.
///
/// The descriptions matter as much as the code. They are the only documentation
/// the model on the other end will ever read, so each one says what the tool
/// answers AND what it does not, which is how an agent avoids reporting a
/// truncated list as a complete one.
///
/// Mostly reads. The two exceptions are create_project and harden_gate
/// (TFND-250 / TFND-252), which go to their own services rather than to
/// AgentReadService — that class reads, and a write path inside it would make
/// its own comment false. Neither can touch evidence, and harden_gate can only
/// move a verdict in the stricter direction (ADR 0019 §5).
/// </summary>
[McpServerToolType]
public sealed class FindingsTools
{
    // Not a static class, only because WithTools<T> cannot take one as a type
    // argument. Explicit registration is worth that: assembly scanning would
    // expose any tool type added later without anyone deciding to, and on a
    // surface over other people's evidence — one that can now also create a
    // project and tighten a gate — that decision should be typed out.
    private FindingsTools() { }

    [McpServerTool(Name = "list_scope")]
    [Description("""
        List the clients and projects this token can see. Start here: the other
        tools take project ids from this tree, and a token is scoped down, never
        up — a project-scoped token cannot see its sibling projects, and asking
        for one returns nothing rather than an error.

        The hierarchy is client → project → build. A build is a commit of a
        project; there is no tier between a project and its builds, so a project
        id is the id every other tool wants.
        """)]
    public static async Task<object> ListScopeAsync(
        AgentReadService reads,
        AgentContext context,
        CancellationToken ct = default)
    {
        var scope = await reads.ScopeAsync(context.Require(), ct);

        return new
        {
            projects = scope,
            // Said explicitly rather than left as an empty array. An agent that
            // sees nothing should know the difference between "this instance is
            // empty" and "your token does not reach anything".
            note = scope.Count == 0
                ? "This token's scope contains no projects. It may be scoped to a client that has "
                  + "none yet, or the role it carries cannot view evidence."
                : null,
        };
    }

    [McpServerTool(Name = "get_findings")]
    [Description("""
        Open findings on the latest build of everything this token can see,
        worst severity first. Filter by minimum severity, scanner, commit sha, or
        a path fragment. Returns at most 500 (100 by default) and reports the
        true total: when 'truncated' is true, do NOT state the returned count as
        the number of problems — narrow the filter instead.

        One build per project: the newest canonical one, which is main or master
        with no pull-request ref — the same build the gate judges. Pass a
        commitSha to ask about a different build instead. A project whose only
        builds are from pull-request branches contributes nothing here, because
        "open on main" is the question this answers.

        Three fields carry time, and they are not interchangeable:
        - 'firstSeenInProject' is the finding's real age.
        - 'introducedInThisBuild' is true when the previous canonical build did
          not have it, so the change under review caused it. Null means there is
          no previous build to compare against — not false.
        - 'firstSeen' is only when THIS BUILD saw it, because findings are keyed
          per build. A year-old finding gets a fresh 'firstSeen' on every build
          it survives, so quoting it as "open since" makes old problems look new.

        Severity ranks these; time makes them actionable. A critical that has
        been open for a year is somebody's accepted risk, and a medium this
        commit introduced is this commit's job.
        """)]
    public static async Task<object> GetFindingsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("Minimum severity: Critical, High, Medium, Low, or Info. Omit for all.")]
        string? minimumSeverity = null,
        [Description("Scanner that produced it, e.g. OpenGrep, Trivy, Zap. Omit for all.")]
        string? scanner = null,
        [Description("Only findings from the build at this commit sha. Omit for the latest of each.")]
        string? commitSha = null,
        [Description("Only findings whose file path contains this fragment.")]
        string? pathContains = null,
        [Description("How many to return, 1-500. Defaults to 100.")]
        int? limit = null,
        CancellationToken ct = default)
    {
        // An unparseable filter is refused rather than ignored. Silently
        // dropping "minimumSeverity: Criticall" would return every Info finding
        // in the tree and look like a complete answer to the question asked.
        if (!TryParse<Severity>(minimumSeverity, out var severity))
            return Invalid($"'{minimumSeverity}' is not a severity. Use {Names<Severity>()}.");

        if (!TryParse<ScannerKind>(scanner, out var kind))
            return Invalid($"'{scanner}' is not a scanner this instance knows. Use {Names<ScannerKind>()}.");

        var page = await reads.FindingsAsync(
            context.Require(),
            new AgentFindingsFilter(severity, kind, commitSha, pathContains, limit),
            ct);

        if (page.Refusal is { } refusal) return Invalid(refusal);

        return new
        {
            findings = page.Findings,
            returned = page.Findings.Count,
            total = page.Total,
            truncated = page.Truncated,
            note = page.Truncated
                ? $"Showing {page.Findings.Count} of {page.Total}. This is a filtered view, not "
                  + "the whole set — say \"at least\" or narrow the filter before counting."
                : null,
        };
    }

    [McpServerTool(Name = "get_finding")]
    [Description("""
        One finding in full, with the surrounding source when this instance holds
        it. Code context is only available for files a coverage report brought in
        — for everything else 'context' is null and 'snippet' is whatever the
        scanner captured. A finding outside this token's scope returns not-found,
        which is not the same as it not existing.
        """)]
    public static async Task<object> GetFindingAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The finding id, as returned by get_findings.")] Guid findingId,
        [Description("Lines of source either side of the flagged line, 0-200. Defaults to 12.")]
        int contextLines = 12,
        CancellationToken ct = default)
    {
        var detail = await reads.FindingAsync(context.Require(), findingId, contextLines, ct);

        if (detail is null)
            return Invalid("No finding with that id is visible to this token.");

        return new
        {
            finding = detail,
            note = detail.Context is null && detail.FilePath is { Length: > 0 }
                ? "No stored source for this file, so there is no code context. This instance only "
                  + "holds source for files a coverage report included — read the file from the "
                  + "repository instead of inferring it from the snippet."
                : null,
        };
    }

    [McpServerTool(Name = "get_gate")]
    [Description("""
        Whether a project's latest build is clear to ship, and what is stopping
        it. Ask this FIRST when you have been sent to fix something: severity is
        not the same thing as a gate, so the worst finding and the thing blocking
        the release are often not the same work.

        Each row is one gate with the evaluator's own 'observed' and 'reason'
        text — the same strings the CLI gate prints, so your account of a failure
        matches the pipeline's. Blocking rows come first.

        Five verdicts, and the difference between them is what to DO:
        - Pass — within threshold.
        - Fail — exceeded. Go fix the finding.
        - Unknown — could not be evaluated, usually because the scanner never
          ran. Blocks, but the remedy is the pipeline, not the code.
        - Error — evaluation itself broke. Blocks; tell an operator.
        - NotApplicable — the gate does not apply to this project's archetype (a
          library cannot run DAST). Ships, and is not a pass.

        'enforcementMode' says whether a blocking gate actually stops a release:
        under Advisory it is recorded and does not block. Do not describe an
        advisory failure as a blocked release.

        The verdict belongs to the commit named in the result. If you have
        changed code since, it is the verdict for the build BEFORE your change —
        say so rather than implying your work has been judged.
        """)]
    public static async Task<object> GetGateAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var decision = await reads.GateAsync(context.Require(), projectId, ct);

        if (decision is null)
            return Invalid("That project is outside this token's scope.");

        if (decision.Unavailable is { } why) return new { decision.ProjectId, note = why };

        return new
        {
            decision.ProjectId,
            decision.CommitSha,
            decision.VersionString,
            decision.BuiltAt,
            decision.EnforcementMode,
            decision.ClearToShip,
            decision.Blocking,
            decision.Score,
            decision.Band,
            gates = decision.Gates,
            note = decision.Blocking == 0
                ? "Nothing is blocking. Under Advisory mode that is also true of a build with "
                  + "failing gates, so check enforcementMode before calling a release clear."
                : null,
        };
    }

    [McpServerTool(Name = "get_score")]
    [Description("""
        The project's risk score for its latest build, and which categories are
        costing it. Scores run 0-100 where HIGHER IS WORSE, and the band
        (green/yellow/orange/red) is this instance's own policy, named in the
        result — it is not a universal scale and should not be quoted as one.

        Read the categories, not just the number. 'contribution' is the points a
        category is actually costing, which is the only thing that says where the
        work is. A category marked 'saturated' is at its ceiling: fixing one more
        finding in it moves the score by nothing until the count drops below the
        clamp, so it is usually the wrong place to start.

        A category with enabled=false is NOT scored by this policy — that is
        different from scoring zero, and the advice for each is opposite.

        'unavailable' means the project has never had a canonical build. Unscored
        is not a score of zero and not a clean bill of health.

        To see what is behind a category, call get_score_category with its key.
        """)]
    public static async Task<object> GetScoreAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var score = await reads.ScoreAsync(context.Require(), projectId, ct);

        if (score is null)
            return Invalid("That project is outside this token's scope.");

        if (score.Unavailable is { } why) return new { score.ProjectId, note = why };

        return new
        {
            score.ProjectId,
            score.CommitSha,
            score.VersionString,
            score.Score,
            score.Band,
            score.PriorScore,
            score.DeltaPoints,
            score.PolicyName,
            categories = score.Categories,
            note = score.DeltaPoints is > 0
                ? $"The score moved {score.DeltaPoints} points the wrong way against the previous "
                  + "canonical build. Higher is worse."
                : null,
        };
    }

    [McpServerTool(Name = "get_score_category")]
    [Description("""
        What is behind ONE score category: the worklist for the points it costs.
        Call get_score first, pick the category with the largest 'contribution',
        and pass its key here. Keys: cve, secrets, sastSevere, iacSevere,
        coverage, sbomStaleness, baseImageAge, tests, license, sastLow,
        missingScanners, dastSevere, dastLow, quality, accessibility.

        The list is the scorer's own list, for the same build get_score scored:
        it is read from the exact builds that scoring pass used, with the same
        queries the category pages in the web UI show. The category's figures
        (enabled, contribution, subScore, saturated, effectiveMax) come from that
        same pass, and 'scorerInputs' / 'scorerCounted' are the counts the
        sub-score was computed from. If 'total' and 'scorerCounted' ever differ,
        a note says why — and the scorer's count is the one the points come from.

        What an item is depends on the category ('itemKind'):
        - finding (secrets, sast*, iac*, dast*, quality, accessibility) — an OPEN
          finding; call get_finding with its id for code context. Dismissed and
          fixed rows do not count and are only tallied in 'summary'.
        - cve — an advisory on an SBOM package, with 'fixedIn' when known.
          CVEs a project VEX statement rules out do not count and are not listed.
        - outdatedPackage (sbomStaleness) — a package with ANY newer version,
          a new major included. 'stale' means that newer release itself is over
          180 days old. Each carries 'devDependency' (the producer's word: test,
          build or analyzer only), 'direct', 'pulledInBy' (the direct
          dependencies that bring a transitive package in — what to upgrade),
          and 'currentReleasedAt' / 'latestReleasedAt'. Every listed package
          is counted, but a devDependency at the policy's 'devFactor' of a
          runtime one (0.25 unless the policy sets it), over the same
          denominator of every package in the SBOM; 'scorerInputs' carries
          the runtime and dev counts, the factor, the weighted counts and the
          weights, so the sub-score multiplies out by hand. 'summary.directSource'
          says how "direct" was decided (see get_dependencies). Pass 'purl' to
          get 'closure': the other outdated packages hanging off the same
          top-level dependencies. Across several projects, get_outdated_rollup.
        - file (coverage) — files by uncovered code, most first.
        - testFailure (tests) — failed cases with the first line of the message.
        - package (license) — packages that cost points: Denied, StrongCopyleft
          or Unknown. A licence is attested by a person, not resolved here.
        - scannerClass (missingScanners) — the scanner classes the policy
          expects, missing first. The remedy is the pipeline, not the code.
        - image (baseImageAge) — container images and their base image's age.

        A disabled category is NOT scored by this policy — different from
        scoring zero; fixing anything there will not move the number. Saturated
        means at the ceiling: fixing one item moves nothing until the count
        drops below the clamp.

        Lists are paged: at most 500 items (100 by default). 'total' is the
        whole list, 'matching' what 'contains' kept, and 'truncated' says more
        remain — page with 'offset' rather than reporting the page as the list.
        Fixing an item moves the score only after the next build is ingested.
        """)]
    public static async Task<object> GetScoreCategoryAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        [Description("The category key, as returned by get_score, e.g. sbomStaleness.")] string category,
        [Description("A canonical (main/master) commit sha. Omit for the latest build, the one get_score scores.")]
        string? commitSha = null,
        [Description("Only items whose path, rule, title, package, purl or advisory contains this text.")]
        string? contains = null,
        [Description("sbomStaleness only: a package purl from the list, to get its closure.")]
        string? purl = null,
        [Description("How many items to return, 1-500. Defaults to 100.")]
        int? limit = null,
        [Description("How many matching items to skip, for paging. Defaults to 0.")]
        int? offset = null,
        CancellationToken ct = default)
    {
        var detail = await reads.ScoreCategoryAsync(
            context.Require(), projectId,
            new AgentCategoryRequest(category, commitSha, contains, purl, limit, offset),
            ct);

        if (detail is null)
            return Invalid("That project is outside this token's scope.");

        if (detail.Refusal is { } refusal) return Invalid(refusal);

        if (detail.Unavailable is { } why) return new { detail.ProjectId, detail.Category, note = why };

        var figures = detail.Figures;
        return new
        {
            detail.ProjectId,
            detail.CommitSha,
            detail.VersionString,
            detail.PolicyName,
            detail.Category,
            enabled = figures?.Enabled ?? false,
            contribution = figures?.Contribution ?? 0,
            subScore = figures?.SubScore ?? 0,
            saturated = figures?.Saturated ?? false,
            effectiveMax = figures?.EffectiveMax ?? 0,
            scorerInputs = detail.ScorerInputs,
            scorerCounted = detail.ScorerCounted,
            itemKind = detail.ItemKind,
            // As objects, so each item serializes as its own shape: declared as the interface,
            // every row would come out as {}.
            items = detail.Items.Cast<object>().ToArray(),
            total = detail.Total,
            matching = detail.Matching,
            returned = detail.Items.Count,
            offset = detail.Offset,
            truncated = detail.Offset + detail.Items.Count < detail.Matching,
            summary = detail.Summary,
            closure = detail.Closure,
            note = detail.Note,
        };
    }

    [McpServerTool(Name = "list_builds")]
    [Description("""
        The project's recent canonical builds, newest first, each with its score,
        the points it moved, and its gate tally. Use it to tell a regression from
        a long-standing problem — a score that has been red for six builds is a
        different conversation from one that went red on the last commit.

        Canonical means main or master, with no pull-request ref: the same builds
        the gate judges. A build from a PR branch is not here.

        Capped at six builds, and the cap is not raisable through this tool —
        every row is a full re-score, so this is the most expensive read on this
        surface. Six is what the dashboard shows.
        """)]
    public static async Task<object> ListBuildsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var history = await reads.BuildsAsync(context.Require(), projectId, ct);

        if (history is null)
            return Invalid("That project is outside this token's scope.");

        if (history.Unavailable is { } why) return new { history.ProjectId, note = why };

        return new
        {
            history.ProjectId,
            builds = history.Builds,
            returned = history.Builds.Count,
            note = history.Builds.Count == 1
                ? "Only one canonical build exists, so no build-over-build movement can be read "
                  + "from this and nothing here attributes a finding to a change."
                : null,
        };
    }

    [McpServerTool(Name = "get_dependencies")]
    [Description("""
        The dependency graph from a project's most recent SBOM: every package,
        the edges between them, and the advisories attached to each.

        Each package says where it sits, so "what pulls this in" needs no walk:
        - 'devDependency': the SBOM producer's word that it is outside every
          shipping project (test, build, analyzer). Not this server's guess.
        - 'direct': the project depends on it itself. A transitive package has
          'pulledInBy' — the DIRECT dependencies whose closure contains it,
          which are what to upgrade (capped at 10; 'pulledInByTotal' is all).
          A package can be direct and also pulled in by another.
        - 'currentReleasedAt' / 'latestReleasedAt': when the version in use and
          the newest version were released, when the registry said.

        'directSource' says how "direct" was decided: 'sbomRoot' is the SBOM's
        own root dependency list; 'noIncomingEdge' (the fallback when no root
        was recorded) takes a package nothing depends on as direct, and so
        reads a package that is both direct and transitive as transitive; 'none'
        means the SBOM has no edges, so 'direct' is null — unknown, not false.

        Paged by package (500 by default, at most 2000), in purl order. 'edges'
        on a page are those INTO its packages, so paging through returns every
        edge once. 'packages' / 'edges' at the top level are the whole SBOM's
        counts; 'truncated' says more pages remain.

        Only the newest build's SBOM, and the build it came from is named in the
        result: do not treat it as the graph of code you have since changed.
        Returns not-found when the project has no SBOM or is outside this token's
        scope.
        """)]
    public static async Task<object> GetDependenciesAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        [Description("How many packages to return, 1-2000. Defaults to 500.")]
        int? limit = null,
        [Description("How many packages to skip, for paging. Defaults to 0.")]
        int? offset = null,
        CancellationToken ct = default)
    {
        var graph = await reads.DependenciesAsync(context.Require(), projectId, limit, offset, ct);

        return graph is null
            ? Invalid("No SBOM is available for that project, or it is outside this token's scope.")
            : new
            {
                graph,
                packages = graph.TotalPackages,
                edges = graph.TotalEdges,
                returned = graph.Packages.Count,
                offset = graph.Offset,
                truncated = graph.Offset + graph.Packages.Count < graph.TotalPackages,
                directSource = graph.DirectSource,
            };
    }

    [McpServerTool(Name = "get_outdated_rollup")]
    [Description("""
        Outdated packages across EVERY project this token can see (or one
        client's, with clientId), grouped, with the direct dependencies that
        bring them in. Use it to plan upgrades across many similar repos in one
        call instead of get_score_category per project.

        It is the scorer's own list: per project it reads the build get_score
        scored, through the same query get_score_category's sbomStaleness list
        uses, so 'projects[].outdated' is exactly that project's
        get_score_category total. A project with no canonical build, or that
        does not score sbomStaleness, contributes nothing and is listed in
        'notScored' with the reason. Exempted (staleness-VEX'd) and vulnerable
        packages are not here, as they are not in the score.

        'packages' — one row per package, version and newest version: 'stale'
        (that newer release is over 180 days old), 'devDependency' (dev /
        runtime / mixed across projects), 'direct' (direct / transitive / mixed
        / unknown), 'pulledInBy', 'projectCount' and per-project detail.
        "Outdated" means ANY newer version, a new major included. The scorer
        counts a dev dependency at the policy's sbomStaleness 'devFactor' of a
        runtime one (0.25 unless the policy sets it); 'projects[].outdatedDev'
        says how many of a project's are dev. That is how the score weighs
        them, not advice about which to upgrade first.

        'directDependencies' — per direct dependency, the outdated packages an
        upgrade of it could clear: 'items' (its closure, itself included when it
        is outdated) and 'solelyVia' (the ones no other direct dependency pulls
        in). A transitive package clears only if the newer version depends on a
        newer version of it; this says where to look, not what will happen.
        'unattributed' counts packages a project's SBOM cannot place.

        Both lists are paged ('limit'/'offset' for packages, 100 by default and
        at most 500; 'directLimit'/'directOffset' for direct dependencies, 50 by
        default and at most 200) and report their totals. 'contains' filters
        both by name or purl (packages also by what pulls them in). It re-scores
        each project, so it reads at most 100; 'projectsInScope' above
        'projectsRead' means narrow with clientId.
        """)]
    public static async Task<object> GetOutdatedRollupAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("A client id from list_scope, to roll up only its projects. Omit for the whole scope.")]
        Guid? clientId = null,
        [Description("Only packages and direct dependencies whose name or purl contains this text.")]
        string? contains = null,
        [Description("How many packages to return, 1-500. Defaults to 100.")]
        int? limit = null,
        [Description("How many matching packages to skip, for paging. Defaults to 0.")]
        int? offset = null,
        [Description("How many direct dependencies to return, 1-200. Defaults to 50.")]
        int? directLimit = null,
        [Description("How many matching direct dependencies to skip, for paging. Defaults to 0.")]
        int? directOffset = null,
        CancellationToken ct = default)
    {
        var rollup = await reads.OutdatedRollupAsync(
            context.Require(),
            new AgentRollupRequest(clientId, contains, limit, offset, directLimit, directOffset),
            ct);

        if (rollup.Refusal is { } refusal) return Invalid(refusal);

        string? note = null;
        if (rollup.ProjectsInScope == 0)
            note = clientId is null
                ? "This token's scope contains no projects."
                : "No project of that client is in this token's scope.";
        else if (rollup.ProjectsRead < rollup.ProjectsInScope)
            note = $"Read {rollup.ProjectsRead} of {rollup.ProjectsInScope} projects in scope — the rest are "
                 + "not in these lists. Pass a clientId to narrow the scope.";

        return new
        {
            clientId = rollup.ClientId,
            projectsInScope = rollup.ProjectsInScope,
            projectsRead = rollup.ProjectsRead,
            projects = rollup.Projects,
            notScored = rollup.NotScored,
            packages = rollup.Packages,
            packagesTotal = rollup.PackagesTotal,
            packagesMatching = rollup.PackagesMatching,
            packagesReturned = rollup.Packages.Count,
            offset = rollup.Offset,
            packagesTruncated = rollup.Offset + rollup.Packages.Count < rollup.PackagesMatching,
            directDependencies = rollup.DirectDependencies,
            directTotal = rollup.DirectTotal,
            directMatching = rollup.DirectMatching,
            directReturned = rollup.DirectDependencies.Count,
            directOffset = rollup.DirectOffset,
            directTruncated = rollup.DirectOffset + rollup.DirectDependencies.Count < rollup.DirectMatching,
            unattributed = rollup.Unattributed,
            note,
        };
    }

    [McpServerTool(Name = "get_suppressions")]
    [Description("""
        What has already been muted on a project, and why — both suppressions (a
        person silenced this finding) and VEX statements (this CVE does not reach
        us, with the argument). Read this BEFORE proposing remediation: a finding
        that is suppressed has already been decided, and an expired suppression
        (marked 'expired') is the one case where re-raising it is the right move.
        """)]
    public static async Task<object> GetSuppressionsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var state = await reads.SuppressionsAsync(
            context.Require(), projectId, DateTimeOffset.UtcNow, ct);

        if (state is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            suppressions = state.Suppressions,
            vex = state.Vex,
            note = state.Suppressions.Count == 0 && state.Vex.Count == 0
                ? "Nothing is suppressed on this project. Every open finding is genuinely open."
                : null,
        };
    }

    [McpServerTool(Name = "get_suppression_sets")]
    [Description("""
        The named suppression sets that apply to a project: reusable bundles of
        rule + path-glob entries, each with one justification, an owner and a
        review date, attached to the project or to its client. A finding an entry
        covers is dismissed. Read this alongside get_suppressions before proposing
        a fix for a dismissed finding — a set records a decision already taken.
        A set marked 'lapsed' is past its review date and has stopped applying.
        Sets never cover a verified secret, a KEV-listed CVE or a Critical finding.
        Read-only: sets are authored and attached by people.
        """)]
    public static async Task<object> GetSuppressionSetsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var sets = await reads.SuppressionSetsAsync(context.Require(), projectId, DateTimeOffset.UtcNow, ct);
        if (sets is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            sets,
            note = sets.Count == 0 ? "No suppression set is attached to this project or its client." : null,
        };
    }

    [McpServerTool(Name = "get_policy")]
    [Description("""
        The policy in force for a project: every gate, its threshold, and WHICH
        LAYER imposed it. Read this before proposing any policy change, and
        before explaining why a gate behaves the way it does.

        Policy is layered — a compliance template, then the client, then the
        project's archetype, then the project itself — and the merge takes the
        strictest value at every field. So 'source' is the layer whose value won,
        and it is the difference between a change you can make and one you
        cannot: a threshold imposed by a template is not yours to loosen, and
        writing a looser one into the project layer changes nothing because the
        merge discards it.

        Each gate reports both the effective value and this project's own
        ('projectEnabled', 'projectThreshold'). When they differ, the project's
        layer is not what is in force. Treat the effective value as the truth.

        'enforcementLocked' says the deployment pins enforcement by
        configuration. While it is true, policy EDIT tooling is closed and will
        refuse with a permission error — this read still works. Check it before
        attempting an edit rather than discovering it by failing.

        A gate with enabled=false is not gated here at all, which is different
        from a gate that passes. Do not report an ungated risk as a passing one.
        """)]
    public static async Task<object> GetPolicyAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var policy = await reads.PolicyAsync(context.Require(), projectId, ct);

        if (policy is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            policy.ProjectId,
            gates = policy.Gates,
            enforcement = new
            {
                effective = policy.EffectiveEnforcementMode,
                projectOverride = policy.ProjectEnforcementOverride,
                source = policy.EnforcementSource,
                locked = policy.EnforcementLocked,
            },
            requiredScanners = policy.RequiredScanners,
            deniedLicenses = policy.DeniedLicenses,
            poamDeadlines = policy.PoamDeadlines,
            note = policy.EnforcementLocked
                ? "This deployment pins enforcement by configuration. Policy editing is closed "
                  + "through this surface; do not attempt an edit and do not describe the policy as "
                  + "changeable here."
                : null,
        };
    }

    [McpServerTool(Name = "get_controls")]
    [Description("""
        Which compliance controls this project owns, inherits, or has ruled out,
        and which are still unmapped. Read this before saying anything about
        compliance: a disposition is an AUTHORED HUMAN POSITION, not a fact you
        can derive from the findings, and the project — not the template — is the
        authority for it.

        Four dispositions:
        - Gated — we own it, and automated gates prove it. 'detail' names them.
        - Inherited — a layer below provides it (a hosting provider, an
          authorizing boundary). 'detail' carries the justification, which by
          convention points at the code that backs the call.
        - NotApplicable — asserted N/A, or every gate it needs evidence this
          project cannot produce.
        - Unmapped — nothing asserts it. This is the gap, and it is what the
          no-unmapped meta-gate blocks on.

        Unmapped controls sort first and are never the rows the cap cuts. Filter
        with 'disposition' to see one kind. 'matching' is how many met the
        filter, which can exceed what was returned.

        Do not propose a disposition and do not describe an Unmapped control as
        compliant or as non-compliant — unmapped means nobody has said yet.
        """)]
    public static async Task<object> GetControlsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        [Description("Only this disposition: Gated, Inherited, NotApplicable or Unmapped. Omit for all.")]
        string? disposition = null,
        [Description("How many controls to return, 1-500. Defaults to 100.")]
        int? limit = null,
        CancellationToken ct = default)
    {
        if (!TryParse<ControlDisposition>(disposition, out var only))
            return Invalid($"'{disposition}' is not a disposition. Use {Names<ControlDisposition>()}.");

        var coverage = await reads.ControlsAsync(context.Require(), projectId, only, limit, ct);

        if (coverage is null)
            return Invalid("That project is outside this token's scope.");

        if (coverage.Unavailable is { } why) return new { coverage.ProjectId, note = why };

        return new
        {
            coverage.ProjectId,
            coverage.InScope,
            coverage.Gated,
            coverage.Inherited,
            coverage.NotApplicable,
            coverage.Unmapped,
            coverage.Complete,
            controls = coverage.Controls,
            returned = coverage.Controls.Count,
            matching = coverage.Matching,
            note = coverage.Unmapped > 0
                ? $"{coverage.Unmapped} of {coverage.InScope} in-scope controls are Unmapped. That "
                  + "is an unanswered question, not a failure — and not something to answer here."
                : null,
        };
    }

    [McpServerTool(Name = "list_poams")]
    [Description("""
        Plans of action and milestones for this project — the formal record of
        weaknesses somebody has accepted, scheduled and taken ownership of.

        This is the answer to "why is this still open". A finding covered by a
        POA&M item has an owner, a date and a plan; proposing a fix for it is
        fine, but presenting it as unaddressed is wrong, and escalating it is
        wrong twice.

        'pastDue' marks an item whose scheduled date has passed — a different
        state from in-progress, and one whose remedy is somebody's attention
        rather than code. 'unscheduled' counts items with no date at all.

        'controlIds' lists the 800-53 controls each weakness is in, in the
        catalog's display form (CM-6, AC-4(2)). Use it to answer what is
        outstanding against a control rather than reading it out of the
        weakness prose. An empty list means nobody has mapped the item to a
        control — not that no control is affected.
        """)]
    public static async Task<object> ListPoamsAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var board = await reads.PoamsAsync(
            context.Require(), projectId, DateTimeOffset.UtcNow, ct);

        if (board is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            board.ProjectId,
            items = board.Items,
            board.Open,
            board.InProgress,
            board.Completed,
            board.RiskAccepted,
            board.PastDue,
            board.Unscheduled,
            note = board.Items.Count == 0
                ? "This project has no POA&M items. Every open finding is open on its own account."
                : board.PastDue > 0
                    ? $"{board.PastDue} item(s) are past their scheduled date."
                    : null,
        };
    }

    [McpServerTool(Name = "get_conformance")]
    [Description("""
        ADR-conformance verdicts: claims checked against this project's OWN
        architecture decision records, rather than rules a scanner shipped.

        Read this before changing structural code. The thing you are about to do
        may be the thing an ADR forbids, and this is the only place that says so.
        'claim' is what was checked, 'codeEvidence' and 'location' are what it was
        checked against, and 'adrRef' names the decision.

        Two methods, and the difference matters when you weigh a verdict:
        Deterministic (a rule evaluated the code) and Semantic (a model read the
        ADR and judged). 'controlRefs' links a verdict to the compliance controls
        it supplies evidence for.

        'dispositioned' means somebody has already accepted this verdict with a
        justification. It is settled. Re-raising it is the same mistake as
        re-raising a suppressed finding.

        An empty result means nothing has been checked — which is not the same as
        conforming.
        """)]
    public static async Task<object> GetConformanceAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var report = await reads.ConformanceAsync(context.Require(), projectId, ct);

        if (report is null)
            return Invalid("That project is outside this token's scope.");

        if (report.Unavailable is { } why) return new { report.ProjectId, note = why };

        return new
        {
            report.ProjectId,
            report.CommitSha,
            report.EvaluatedAt,
            report.Pass,
            report.Fail,
            report.Unknown,
            report.Error,
            report.Dispositioned,
            findings = report.Findings,
            note = report.Unknown + report.Error > 0
                ? "Some claims could not be evaluated. An unevaluated claim is not a conforming "
                  + "one — the remedy is usually the conformance run, not the code."
                : null,
        };
    }

    [McpServerTool(Name = "get_quality")]
    [Description("""
        Tests and coverage for the project's latest canonical build. Read it
        before you change code: whether the area you are about to touch is tested
        at all, and whether the build you are working from was already red.

        A fix shipped into a red build is indistinguishable, in the next report,
        from whatever was broken before you arrived.

        Coverage is the build-level roll-up. Per-file coverage is deliberately not
        offered — this instance only holds it for files a coverage report happened
        to include, and a partial map presented as a map is worse than none.

        Both reports absent means the build was not measured. That is not a
        passing build.

        'qualityGate' is the attested code-quality gate verdict (pass/fail/warn),
        or null when none was reported. Its 'source' names the server that
        attested it (e.g. "sonarcloud:<project>", "sonarqube:<server>"); null
        means the producer did not state one, and its 'note' says so. Do not
        guess a server.
        """)]
    public static async Task<object> GetQualityAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var quality = await reads.QualityAsync(context.Require(), projectId, ct);

        if (quality is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            quality.ProjectId,
            quality.CommitSha,
            tests = quality.Tests,
            coverage = quality.Coverage,
            // TFND-311: a verdict with no source is still a verdict — it counts in the gate — but
            // nothing says which server attested it. Said in words, not left as a bare null.
            qualityGate = quality.QualityGate is { } g
                ? new
                {
                    g.Status,
                    g.Source,
                    g.AnalysisId,
                    g.ObservedAt,
                    note = g.Source is null
                        ? "Source not stated: the producer did not say which server attested this "
                          + "verdict. The verdict still counts toward the gate; its origin is unproven."
                        : null,
                }
                : null,
            note = quality.Unavailable
                ?? (quality.Tests is { Failed: > 0 }
                    ? $"{quality.Tests.Failed} test(s) failed on this build. Anything you change "
                      + "lands on top of that."
                    : null),
        };
    }

    [McpServerTool(Name = "get_license_worklist")]
    [Description("""
        Packages in this project's SBOM whose license nobody could classify.

        A license is a global FACT about a package, not this project's opinion of
        it, and attesting to one is a human act. But establishing what the license
        actually is — reading the repository, the package metadata, the LICENSE
        file — is exactly the legwork worth doing, and this is the list of it.

        Report what you find as evidence for a human to attest. Do not state a
        license as resolved; you cannot resolve one through this surface.

        'declaredLicense' is what the SBOM said when it said something
        unparseable rather than nothing at all — often the most useful clue.
        'deniedCount' is separate and already decided: packages this project's
        policy rejects outright.
        """)]
    public static async Task<object> GetLicenseWorklistAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var worklist = await reads.LicenseWorklistAsync(context.Require(), projectId, ct);

        if (worklist is null)
            return Invalid("That project is outside this token's scope.");

        if (worklist.Unavailable is { } why) return new { worklist.ProjectId, note = why };

        return new
        {
            worklist.ProjectId,
            unresolved = worklist.Unresolved,
            count = worklist.Unresolved.Count,
            worklist.TotalComponents,
            worklist.DeniedCount,
            worklist.ResolvedApplied,
            note = worklist.Unresolved.Count == 0
                ? "Every package in this build's SBOM has a classifiable license."
                : null,
        };
    }

    [McpServerTool(Name = "get_posture")]
    [Description("""
        Repository and organisation posture: branch protection, whether reviews
        are required, signed commits, organisation 2FA. Control evidence that is
        a setting rather than a scanner result.

        You cannot remediate most of this — these are checkboxes a person owns.
        The value in reading it is not proposing code for a control that is
        failing because of a repository setting.

        An empty result means nothing has been observed, not that everything
        passes. An unobserved check is not a passing check.
        """)]
    public static async Task<object> GetPostureAsync(
        AgentReadService reads,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        CancellationToken ct = default)
    {
        var posture = await reads.PostureAsync(context.Require(), projectId, ct);

        if (posture is null)
            return Invalid("That project is outside this token's scope.");

        return new
        {
            posture.ProjectId,
            checks = posture.Checks,
            note = posture.Unavailable,
        };
    }

    [McpServerTool(Name = "create_project")]
    [Description("""
        Create a project inside this token's client.

        The client is taken from the token, not from an argument, so there is no
        way to create one inside somebody else's tree. The hierarchy is
        client → project → build; a build is not created here, it arrives when a
        pipeline ingests one.

        THIS IS NOT REVERSIBLE. There is no delete and no rename, in this surface
        or anywhere in the application — a project created by mistake stays until
        somebody edits the database. Get the name right, and if you are unsure
        whether a project already exists, call list_scope first.

        Needs a token minted as Architect. CreateProject is held by Admin and
        Architect, and an agent is never Admin, so an Auditor or Lead Dev token
        will be refused. Creating a CLIENT is not offered at all: a client is a
        tenant boundary and not an agent's to mint.
        """)]
    public static async Task<object> CreateProjectAsync(
        AgentAdminService admin,
        AgentContext context,
        [Description("The project name. Unique within the client; trimmed.")] string name,
        [Description("Optional one-line description.")] string? description = null,
        CancellationToken ct = default)
    {
        var result = await admin.CreateProjectAsync(context.Require(), name, description, ct);

        if (!result.Success) return Invalid(result.Refusal!);

        return new
        {
            projectId = result.ProjectId,
            name = result.Name,
            client = result.Client,
            note = "Created. There is no way to delete or rename it through any surface, so do not "
                 + "offer to undo this.",
        };
    }

    [McpServerTool(Name = "harden_gate")]
    [Description("""
        Tighten one gate on a project: turn it on, or lower its threshold.

        HARDENING ONLY. This surface can make a build harder to ship and never
        easier. Disabling a gate, raising a threshold, or lowering enforcement
        are all refused — those are decisions for a person, and asking for one is
        not something this tool can do for you.

        Refused when the deployment pins enforcement by configuration. Check
        'enforcement.locked' from get_policy first; the refusal is a permission
        error and not something to retry.

        Also refused when the change would do NOTHING because a template, the
        client or the archetype already imposes something stricter — policy
        layers merge to the strictest value, so a looser write into the project's
        layer is discarded. The refusal names the layer. This matters because the
        alternative is you reporting "I tightened the gate" about a record that
        did not change.

        Read get_policy before calling this. It gives the gate keys, what is in
        force, and which layer imposed it — everything needed to know whether a
        call here will do anything at all.
        """)]
    public static async Task<object> HardenGateAsync(
        AgentPolicyService policy,
        AgentContext context,
        [Description("The project id, as returned by list_scope.")] Guid projectId,
        [Description("The gate key, as returned by get_policy.")] string gateKey,
        [Description("The new threshold, lower than what is in force. Omit for a boolean gate.")]
        double? threshold = null,
        CancellationToken ct = default)
    {
        var result = await policy.HardenGateAsync(
            context.Require(), projectId, gateKey ?? "", enabled: true, threshold, ct);

        if (result.Refusal is { } refusal) return Invalid(refusal);

        if (result.NoChangeReason is { } unchanged)
            return new { changed = false, note = unchanged };

        return new
        {
            changed = true,
            gateKey = result.GateKey,
            label = result.Label,
            enabled = result.Enabled,
            threshold = result.Threshold,
            inForceFrom = result.Source,
            note = "Hardened. The verdict for the latest build does not change until the gate is "
                 + "evaluated again — call get_gate to see the effect rather than assuming it.",
        };
    }

    // ---- Helpers ------------------------------------------------------------

    /// <summary>
    /// A refusal the model can act on.
    ///
    /// Shaped as an ordinary result rather than thrown: an exception reaches the
    /// agent as a protocol error with no room for the sentence that says what to
    /// do instead, and "the tool failed" is the least useful thing it could be
    /// told.
    /// </summary>
    private static object Invalid(string reason) => new { error = reason };

    private static bool TryParse<T>(string? value, out T? parsed) where T : struct, Enum
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(value)) return true;

        if (!Enum.TryParse<T>(value, ignoreCase: true, out var result)) return false;

        parsed = result;
        return true;
    }

    private static string Names<T>() where T : struct, Enum =>
        string.Join(", ", Enum.GetNames<T>());
}
