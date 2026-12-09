using System.Globalization;
using System.Text.Json;

namespace Tamp.Findings.Api.Ingest.Raw;

// TFND-289: parses Tamp's NDJSON build-event stream (ADR 0019 `#0b`, `--events <path>` / `TAMP_EVENTS`) into
// one ParsedRun per tamp runId. Tamp owns the format; findings reads only what a build-run history needs and
// is tolerant of the rest:
//
//   - required on every line: schemaVersion (major 1), type, ts, runId, buildId, seq
//   - read: build.started, build.finished, target.started, target.finished
//   - ignored (counted, not rejected): every other event type, every unknown field
//   - a line repeated within a run (same runId + seq, e.g. the same file concatenated twice) is ignored
//
// It never assumes success: a run with no build.finished is "incomplete", and a target that started and never
// finished is "incomplete" too.
public static class BuildEventStreamParser
{
    // One line per target and tool call: a real stream is kilobytes. The cap only stops abuse.
    public const long MaxBytes = 5 * 1024 * 1024;
    public const string SupportedMajor = "1";

    public const string Incomplete = "incomplete";

    private const int MaxNameLength = 256;
    private const int MaxReasonLength = 1024;
    private const int MaxStatusLength = 16;
    private const int MaxIdLength = 64;

    public sealed class MalformedException(string message) : Exception(message);

    public sealed record ParsedTarget(
        int Order, string Name, string Status, DateTimeOffset? StartedAt, double? DurationMs, string? Reason);

    public sealed record ParsedRun(
        string RunId, string BuildId, string SchemaVersion, string Status,
        DateTimeOffset? StartedAt, DateTimeOffset? FinishedAt, double? DurationMs, int? ExitCode,
        string? FirstFailedTarget, string? Reason, IReadOnlyList<string> RequestedTargets,
        int TargetsTotal, int Succeeded, int Failed, int Skipped, int NotRun, int Cancelled,
        IReadOnlyList<ParsedTarget> Targets);

    public sealed record Result(IReadOnlyList<ParsedRun> Runs, int LinesRead, int LinesIgnored);

    private sealed record Line(int Number, string Type, DateTimeOffset Ts, string RunId, string BuildId,
        string SchemaVersion, long Seq, JsonElement Payload);

    public static Result Parse(string text)
    {
        var lines = new List<Line>();
        var linesRead = 0;
        var ignored = 0;
        var number = 0;
        foreach (var rawLine in text.Split('\n'))
        {
            number++;
            var lineText = rawLine.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(lineText)) continue;
            linesRead++;
            lines.Add(ReadLine(lineText, number));
        }

        var runs = new List<ParsedRun>();
        foreach (var group in lines.GroupBy(l => l.RunId, StringComparer.Ordinal))
        {
            var seen = new HashSet<long>();
            var ordered = new List<Line>();
            foreach (var l in group.OrderBy(l => l.Seq))
            {
                if (seen.Add(l.Seq)) ordered.Add(l);
                else ignored++;
            }
            var (run, ignoredInRun) = BuildRun(ordered);
            ignored += ignoredInRun;
            runs.Add(run);
        }
        return new Result(runs, linesRead, ignored);
    }

    private static Line ReadLine(string text, int number)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(text); }
        catch (JsonException ex) { throw new MalformedException($"line {number}: not JSON ({ex.Message})"); }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new MalformedException($"line {number}: not a JSON object");

            var schema = RequiredString(root, "schemaVersion", number);
            var major = schema.Split('.')[0];
            if (major != SupportedMajor)
                throw new MalformedException($"line {number}: unsupported event schema version '{schema}' (this server reads {SupportedMajor}.x)");

            var type = RequiredString(root, "type", number);
            var runId = RequiredString(root, "runId", number);
            var buildId = RequiredString(root, "buildId", number);
            if (runId.Length > MaxIdLength || buildId.Length > MaxIdLength)
                throw new MalformedException($"line {number}: runId/buildId longer than {MaxIdLength} characters");
            var tsText = RequiredString(root, "ts", number);
            if (!DateTimeOffset.TryParse(tsText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var ts))
                throw new MalformedException($"line {number}: ts '{tsText}' is not a timestamp");
            if (!root.TryGetProperty("seq", out var seqEl) || !seqEl.TryGetInt64(out var seq))
                throw new MalformedException($"line {number}: seq missing or not an integer");

            var payload = root.TryGetProperty("payload", out var p) && p.ValueKind == JsonValueKind.Object
                ? p.Clone()
                : default;
            return new Line(number, type, ts.ToUniversalTime(), runId, buildId, schema, seq, payload);
        }
    }

    private sealed class TargetAcc
    {
        public required int Order;
        public required string Name;
        public string? Status;
        public DateTimeOffset? StartedAt;
        public double? DurationMs;
        public string? Reason;
    }

    private static (ParsedRun Run, int Ignored) BuildRun(List<Line> lines)
    {
        var ignored = 0;
        var first = lines[0];
        var targets = new Dictionary<string, TargetAcc>(StringComparer.Ordinal);
        TargetAcc Target(string name) =>
            targets.TryGetValue(name, out var t)
                ? t
                : targets[name] = new TargetAcc { Order = targets.Count, Name = Clamp(name, MaxNameLength) };

        DateTimeOffset? startedAt = null;
        IReadOnlyList<string> requested = [];
        Line? finished = null;

        foreach (var l in lines)
        {
            switch (l.Type)
            {
                case "build.started":
                    startedAt ??= l.Ts;
                    requested = StringArray(l.Payload, "requestedTargets");
                    break;
                case "build.finished":
                    finished = l;
                    break;
                case "target.started":
                    if (TargetName(l) is { } startedName) Target(startedName).StartedAt ??= l.Ts;
                    else ignored++;
                    break;
                case "target.finished":
                    if (TargetName(l) is { } finishedName)
                    {
                        var t = Target(finishedName);
                        t.Status = Clamp(String(l.Payload, "status") ?? Incomplete, MaxStatusLength);
                        t.DurationMs = Number(l.Payload, "durationMs");
                        t.Reason = ClampOrNull(String(l.Payload, "reason"), MaxReasonLength);
                    }
                    else ignored++;
                    break;
                default:
                    ignored++;
                    break;
            }
        }

        startedAt ??= lines.Min(l => l.Ts);
        var parsedTargets = targets.Values
            .OrderBy(t => t.Order)
            .Select(t => new ParsedTarget(t.Order, t.Name, t.Status ?? Incomplete, t.StartedAt, t.DurationMs, t.Reason))
            .ToList();

        ParsedRun run;
        if (finished is not null)
        {
            var p = finished.Payload;
            var duration = Number(p, "durationMs") ?? (finished.Ts - startedAt.Value).TotalMilliseconds;
            run = new ParsedRun(
                first.RunId, first.BuildId, first.SchemaVersion,
                Clamp(String(p, "status") ?? Incomplete, MaxStatusLength),
                startedAt, finished.Ts, duration, Int(p, "exitCode"),
                ClampOrNull(String(p, "firstFailedTarget"), MaxNameLength), ClampOrNull(String(p, "reason"), MaxReasonLength),
                requested,
                Int(p, "targetsTotal") ?? parsedTargets.Count,
                Int(p, "succeeded") ?? Count(parsedTargets, "success"),
                Int(p, "failed") ?? Count(parsedTargets, "failure"),
                Int(p, "skipped") ?? Count(parsedTargets, "skipped"),
                Int(p, "notRun") ?? Count(parsedTargets, "not_run"),
                Int(p, "cancelled") ?? Count(parsedTargets, "cancelled"),
                parsedTargets);
        }
        else
        {
            // No build.finished: the process died or the upload was cut. Say so — never guess an outcome.
            run = new ParsedRun(
                first.RunId, first.BuildId, first.SchemaVersion, Incomplete,
                startedAt, null, null, null,
                parsedTargets.FirstOrDefault(t => t.Status == "failure")?.Name, "no build.finished event in the stream",
                requested,
                parsedTargets.Count, Count(parsedTargets, "success"), Count(parsedTargets, "failure"),
                Count(parsedTargets, "skipped"), Count(parsedTargets, "not_run"), Count(parsedTargets, "cancelled"),
                parsedTargets);
        }
        return (run, ignored);
    }

    private static int Count(List<ParsedTarget> targets, string status) => targets.Count(t => t.Status == status);

    // target.* carry the name in the payload and, redundantly, as the envelope's targetId. The payload wins.
    private static string? TargetName(Line l) =>
        String(l.Payload, "target") is { Length: > 0 } name ? name : null;

    private static string RequiredString(JsonElement root, string name, int number) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } s
            ? s
            : throw new MalformedException($"line {number}: '{name}' missing or not a string");

    private static string? String(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static double? Number(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number
            ? el.GetDouble()
            : null;

    private static int? Int(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number
            && el.TryGetInt32(out var i)
            ? i
            : null;

    private static IReadOnlyList<string> StringArray(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Array
            ? el.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String)
                .Select(e => Clamp(e.GetString()!, MaxNameLength)).ToList()
            : [];

    private static string Clamp(string value, int max) => value.Length <= max ? value : value[..(max - 1)] + "…";

    private static string? ClampOrNull(string? value, int max) => value is null ? null : Clamp(value, max);
}
