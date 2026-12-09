namespace Tamp.Findings.Domain.Entities;

/// <summary>
/// The one definition of "a build that counts" (TFND-299).
///
/// A build counts when something was posted about it as evidence — findings, an SBOM, scan
/// receipts, coverage, tests, a quality gate, analysis coverage, an image inspection or a tamp build
/// run. A build created by telemetry alone (LLM scan usage) is <see cref="ComponentVersion.TelemetryOnly"/>:
/// it exists so the usage has a home, and it is never a project's latest or evaluated build.
///
/// Every "latest build" pick goes through <see cref="Evidenced(IQueryable{ComponentVersion})"/>. Where a
/// COMMIT is the unit (the gate, the hub, history), a commit is eligible when at least one of its builds
/// counts, and it is then read as ALL of its builds — so anything a TelemetryOnly sibling holds still
/// belongs to the commit once the commit has evidence.
/// </summary>
public static class EvidencedBuilds
{
    /// <summary>The builds that count: everything except telemetry-only builds.</summary>
    public static IQueryable<ComponentVersion> Evidenced(this IQueryable<ComponentVersion> builds) =>
        builds.Where(v => !v.TelemetryOnly);

    /// <summary>In-memory form of <see cref="Evidenced(IQueryable{ComponentVersion})"/>.</summary>
    public static IEnumerable<ComponentVersion> Evidenced(this IEnumerable<ComponentVersion> builds) =>
        builds.Where(v => !v.TelemetryOnly);
}
