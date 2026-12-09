using System.Text.Json;
using Tamp.Findings.Build.Ingest;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Build.Adapters;

// TruffleHog 3.x emits one JSON object per line ("jsonl") to its output
// file. Each object carries the detector name, a redacted view of the
// secret, the source location, and a Verified bool indicating whether
// the secret actually authenticated against the live service.
//
// Severity mapping is opinionated: a verified secret is Critical (it
// authenticates RIGHT NOW), an unverified detection is High (it matches
// the detector pattern but we couldn't or didn't probe).
public static class TrufflehogIngestMapper
{
    public static IngestRequestDto? Map(string jsonlPath, IngestBuildContext ctx)
    {
        if (!File.Exists(jsonlPath)) return null;

        var findings = new List<IngestFindingDto>();
        foreach (var line in File.ReadLines(jsonlPath))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            JsonElement obj;
            try { obj = JsonDocument.Parse(line).RootElement; }
            catch (JsonException) { continue; }

            var detector = obj.TryGetProperty("DetectorName", out var d) ? d.GetString() : null;
            if (string.IsNullOrEmpty(detector)) continue;

            var verified = obj.TryGetProperty("Verified", out var v) && v.GetBoolean();

            // TFND-278: git-history mode reports SourceMetadata.Data.Git, with the commit that
            // INTRODUCED the secret — and its line is that commit's line, not the scanned one.
            // Only Filesystem was read, so a git-mode scan lost path, line and commit alike.
            // The mode and commit go in Source so the UI can say which tree the line is from.
            // Location only — never the secret.
            string? filePath = null;
            int? line2 = null;
            string? mode = null;
            string? commit = null;
            if (obj.TryGetProperty("SourceMetadata", out var sm)
                && sm.TryGetProperty("Data", out var data))
            {
                JsonElement loc = default;
                if (data.TryGetProperty("Filesystem", out var fs)) { mode = "filesystem"; loc = fs; }
                else if (data.TryGetProperty("Git", out var git))
                {
                    mode = "git";
                    loc = git;
                    if (git.TryGetProperty("commit", out var c) && c.ValueKind == JsonValueKind.String) commit = c.GetString();
                }
                if (mode is not null)
                {
                    if (loc.TryGetProperty("file", out var fp)) filePath = fp.GetString();
                    if (loc.TryGetProperty("line", out var ln) && ln.ValueKind == JsonValueKind.Number)
                        line2 = ln.GetInt32();
                }
            }
            var source = mode is null ? null : JsonSerializer.Serialize(new { mode, commit });

            // Redacted preview — TruffleHog provides Redacted, but the raw
            // is needed for hash stability. We hash on the Redacted value
            // (or Raw if Redacted absent) so two scans of the same secret
            // dedupe but we don't store the raw secret in the snippet field.
            var redacted = obj.TryGetProperty("Redacted", out var r) ? r.GetString() : null;

            findings.Add(new IngestFindingDto(
                RuleId: detector!,
                Severity: verified ? Severity.Critical : Severity.High,
                Title: verified
                    ? $"Verified {detector} secret"
                    : $"Potential {detector} secret",
                Description: verified
                    ? $"TruffleHog verified this secret against the live {detector} service."
                    : $"TruffleHog detected a value matching the {detector} pattern; verification disabled or failed.",
                FilePath: filePath,
                Line: line2,
                Snippet: redacted,
                Source: source));
        }

        if (findings.Count == 0) return null;

        return new IngestRequestDto(
            Client: ctx.Client,
            Project: ctx.Project,
            Component: ctx.Component,
            ComponentKind: ctx.ComponentKind,
            Flavor: ctx.Flavor,
            Version: ctx.Version,
            CommitSha: ctx.CommitSha,
            Branch: ctx.Branch,
            BuildId: ctx.BuildId,
            PullRequestRef: ctx.PullRequestRef,
            Scanner: ScannerKind.TruffleHog,
            Findings: findings,
            Actor: ctx.Actor);
    }
}
