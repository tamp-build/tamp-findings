using Microsoft.AspNetCore.StaticFiles;

namespace Tamp.Findings.Api.Services;

// Which static files a browser must revalidate on every load. See the
// UseStaticFiles call in Program.cs for the incident behind it.
public static class StaticAssetCaching
{
    public const string Revalidate = "no-cache";

    public static bool MustRevalidate(string fileName) =>
        fileName.EndsWith(".css", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".js", StringComparison.OrdinalIgnoreCase);

    public static void Apply(StaticFileResponseContext ctx)
    {
        if (MustRevalidate(ctx.File.Name))
            ctx.Context.Response.Headers.CacheControl = Revalidate;
    }
}
