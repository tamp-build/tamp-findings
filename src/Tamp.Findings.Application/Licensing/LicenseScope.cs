using Tamp.Findings.Application.Risk;

namespace Tamp.Findings.Application.Licensing;

/// <summary>Where an SBOM component sits relative to the licence obligations of what ships (TFND-275).</summary>
public enum LicenseScopeKind
{
    /// <summary>A third-party dependency of the product: a licence obligation, scored in full.</summary>
    Shipped,
    /// <summary>The producer says it is outside every shipping closure (test/build-only). Shown, licence and all.</summary>
    DeclaredDev,
    /// <summary>A CI action: build-time supply chain, scanned for vulnerabilities but never redistributed.</summary>
    BuildTime,
    /// <summary>The product's own project — not a dependency of itself.</summary>
    FirstParty,
}

/// <summary>
/// Decides which SBOM components are licence obligations (TFND-275). The scorer,
/// the licence page and /aggregates all classify through here, so the list a
/// user reads and the number they are scored on cannot drift apart.
///
/// Two of the three exclusions are derived INSIDE findings from the SBOM's own
/// data, never from a caller flag:
///
/// <list type="bullet">
/// <item><b>Build-time</b> — purl type <c>github</c> / <c>githubactions</c>. Syft's
/// GitHub Actions cataloger records every <c>uses:</c> in the workflows under that
/// type. They run on the CI runner with the repo's token, so they stay in the SBOM
/// and in SCA (tj-actions/changed-files is why), but nothing redistributes them.</item>
/// <item><b>First-party</b> — BOTH: the purl carries no version, AND its name sits
/// under the project's own name (<c>tamp.findings.api</c> under <c>tamp-findings</c>,
/// on a separator boundary). Syft emits a project reference from
/// <c>packages.lock.json</c> exactly this way — nothing was fetched, so nothing was
/// resolved. Either signal alone over-matches: an unpinned <c>requirements.txt</c>
/// line is versionless and third-party, and a third-party package can share a name
/// prefix. Requiring both fails safe — a miss leaves the row counted as an
/// obligation, it never drops a real dependency. (The SBOM's root component would
/// be the textbook signal, but a Syft directory scan names it <c>"."</c>, type
/// <c>file</c>, and the ingest contract does not carry it.)</item>
/// </list>
///
/// The third is the producer's word, <see cref="Domain.Entities.SbomComponent.DevDependency"/>,
/// and is therefore honoured only VISIBLY and only downward on uncertainty: a
/// declared-dev package with an unknown licence stops costing "unknown" points,
/// but a denied or strong-copyleft licence still counts in the score and the
/// deniedLicenses gate. Labelling a GPL package dev-only must not make it vanish
/// — the same "excuse an obligation by self-declaring" hole TFND-203 closed.
/// </summary>
public static class LicenseScope
{
    public static LicenseScopeKind Classify(string purl, string? name, bool declaredDev, string? projectName)
    {
        if (IsBuildTime(purl)) return LicenseScopeKind.BuildTime;
        if (IsFirstParty(purl, name, projectName)) return LicenseScopeKind.FirstParty;
        return declaredDev ? LicenseScopeKind.DeclaredDev : LicenseScopeKind.Shipped;
    }

    /// <summary>Does this component, at this tier, add to the licence score's tier counts?</summary>
    public static bool Counts(LicenseScopeKind scope, LicensePolicy.Tier tier) => scope switch
    {
        LicenseScopeKind.Shipped => true,
        LicenseScopeKind.DeclaredDev => tier is LicensePolicy.Tier.Denied or LicensePolicy.Tier.StrongCopyleft,
        _ => false,
    };

    /// <summary>Is it in the denominator the unknown-percentage is taken over? Only real obligations.</summary>
    public static bool IsObligation(LicenseScopeKind scope) => scope == LicenseScopeKind.Shipped;

    public static bool IsBuildTime(string purl) =>
        purl.StartsWith("pkg:github/", StringComparison.OrdinalIgnoreCase)
        || purl.StartsWith("pkg:githubactions/", StringComparison.OrdinalIgnoreCase);

    public static bool IsFirstParty(string purl, string? name, string? projectName) =>
        !HasVersion(purl) && SitsUnder(name, projectName);

    /// <summary>A purl's version is the <c>@…</c> on its LAST path segment, before any qualifiers or
    /// subpath — so an npm scope (<c>pkg:npm/@scope/x</c>) is not mistaken for one.</summary>
    public static bool HasVersion(string purl)
    {
        var end = purl.IndexOfAny(['?', '#']);
        var core = end < 0 ? purl : purl[..end];
        var lastSlash = core.LastIndexOf('/');
        return core.IndexOf('@', lastSlash + 1) >= 0;
    }

    /// <summary>
    /// Does <paramref name="name"/> start with the project's name, ignoring case and
    /// punctuation, and END that match on a separator (or the end of the name)?
    /// <c>Tamp.Findings.Api</c>, <c>tamp-findings-gate</c>, <c>TampFindings.Web</c> sit
    /// under <c>tamp-findings</c>; <c>tamperproof</c> does not sit under <c>tamp</c>.
    /// </summary>
    public static bool SitsUnder(string? name, string? projectName)
    {
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(projectName)) return false;
        var stem = new string(projectName.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());
        if (stem.Length < 3) return false;   // a one- or two-letter project name would claim half the ecosystem

        var matched = 0;
        var i = 0;
        for (; i < name.Length && matched < stem.Length; i++)
        {
            var ch = name[i];
            if (!char.IsLetterOrDigit(ch)) continue;
            if (char.ToLowerInvariant(ch) != stem[matched]) return false;
            matched++;
        }
        return matched == stem.Length && (i == name.Length || !char.IsLetterOrDigit(name[i]));
    }
}
