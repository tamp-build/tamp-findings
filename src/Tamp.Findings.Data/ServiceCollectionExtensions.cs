using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Tamp.Findings.Data;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddFindingsDb(this IServiceCollection services, string connectionString)
    {
        // Npgsql 8+ requires opt-in for serializing arbitrary types into
        // jsonb. We use List<Dictionary<string,string?>> for
        // SbomSnapshot.MetadataTools and Dictionary<string,string> for
        // SbomComponent.Hashes — both need dynamic JSON to round-trip.
        //
        // Registered by FACTORY so the container owns the data source and disposes it with
        // itself, closing its pooled connections (TFND-286). As an instance the container never
        // disposed it, so every container that went away — each bUnit test's, each test host —
        // left its idle connections open until the pool's idle lifetime expired, five minutes
        // later. CI's Postgres (max_connections 100) hit "53300 too many clients" on that.
        services.AddSingleton(_ =>
        {
            var dsBuilder = new NpgsqlDataSourceBuilder(connectionString);
            dsBuilder.EnableDynamicJson();
            return dsBuilder.Build();
        });
        services.AddDbContext<FindingsDbContext>((sp, o) => o.UseNpgsql(sp.GetRequiredService<NpgsqlDataSource>()));
        return services;
    }
}
