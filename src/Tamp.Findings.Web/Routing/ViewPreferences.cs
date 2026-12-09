using Microsoft.AspNetCore.Http;

namespace Tamp.Findings.Web.Routing;

/// <summary>How dense a table should be. A persona setting, not a screen setting.</summary>
public enum Density
{
    /// <summary>The developer's default — several visits a day, wants room to read.</summary>
    Comfortable,

    /// <summary>The security lead's weekly sweep — wants more rows on screen.</summary>
    Compact,
}

/// <summary>
/// Per-viewer view preferences: row density and whether per-build deltas are
/// shown.
///
/// The hand-off lists both as first-class state because the four personas want
/// very different densities of information from the same data, and that was
/// "the central design problem" — the old UI served the developer only.
///
/// <para><b>Stored in cookies, read on the server (TFND-270).</b> This used to
/// live in localStorage, loaded by the layout "after the first interactive
/// render". The layout is never interactive — pages opt in one by one and the
/// shell around them renders statically — so that load never ran, and the
/// header toggles that wrote it were inert <c>@onclick</c>s. Both preferences
/// were stuck on their defaults. A cookie arrives with every request, static or
/// interactive (the circuit's own connection carries it), so every render sees
/// the same answer with no JavaScript and no "load later" step.</para>
///
/// <para>Per BROWSER, not per account, which is the right weight for a
/// remembered convenience and costs no schema change. A malformed or missing
/// cookie is the default, never an error.</para>
/// </summary>
public sealed class ViewPreferences
{
    /// <summary>Cookie holding <see cref="Density"/>; absent = comfortable.</summary>
    public const string DensityCookie = "tf.density";

    /// <summary>Cookie holding the deltas toggle; absent = on.</summary>
    public const string DeltasCookie = "tf.deltas";

    /// <summary>The endpoint the header links to; sets a cookie and redirects back.</summary>
    public const string Endpoint = "/view/prefs";

    public ViewPreferences(IHttpContextAccessor http)
    {
        var cookies = http.HttpContext?.Request.Cookies;
        if (cookies is null) return;

        if (Enum.TryParse<Density>(cookies[DensityCookie], ignoreCase: true, out var d)) Density = d;
        if (bool.TryParse(cookies[DeltasCookie], out var on)) ShowDeltas = on;
    }

    // Private on purpose: DI picks the public constructor with the most
    // parameters it can satisfy, and defaulted parameters count — a public
    // overload here would silently win and ignore the cookies.
    private ViewPreferences(Density density, bool showDeltas)
    {
        Density = density;
        ShowDeltas = showDeltas;
    }

    /// <summary>For tests and previews that have no request.</summary>
    public static ViewPreferences Fixed(Density density = Density.Comfortable, bool showDeltas = true) =>
        new(density, showDeltas);

    public Density Density { get; } = Density.Comfortable;

    /// <summary>
    /// Deltas default ON. The brief's ninth problem was that nothing was
    /// time-aware; a build score with no comparison is the state the redesign
    /// set out to fix, so opting OUT is the deliberate act.
    /// </summary>
    public bool ShowDeltas { get; } = true;

    /// <summary>CSS class for the current density, applied at the shell.</summary>
    public string DensityClass => Density == Density.Compact ? "density-compact" : "";

    /// <summary>Link that flips density and comes back to <paramref name="returnUrl"/>.</summary>
    public string ToggleDensityHref(string returnUrl) =>
        $"{Endpoint}?density={(Density == Density.Compact ? "comfortable" : "compact")}&returnUrl={Uri.EscapeDataString(returnUrl)}";

    /// <summary>Link that flips the deltas toggle and comes back to <paramref name="returnUrl"/>.</summary>
    public string ToggleDeltasHref(string returnUrl) =>
        $"{Endpoint}?deltas={(ShowDeltas ? "false" : "true")}&returnUrl={Uri.EscapeDataString(returnUrl)}";

    /// <summary>
    /// Only same-site paths are followed back to. <c>//evil.example</c> and
    /// <c>/\evil.example</c> are protocol-relative to a browser, so a bare
    /// "starts with /" test would make this endpoint an open redirect.
    /// </summary>
    public static string SafeReturnUrl(string? returnUrl) =>
        returnUrl is { Length: > 0 } u && u[0] == '/'
        && (u.Length == 1 || (u[1] != '/' && u[1] != '\\'))
            ? u
            : "/";
}
