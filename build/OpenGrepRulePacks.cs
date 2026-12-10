using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Tamp.Findings.Build;

// TFND-316: OpenGrep's rule packs are pinned by a committed hash lock, and the
// scan reads them from a local directory. Nothing is fetched at scan time.
//
// Until 2026-12-10 the build passed eleven registry names (`auto`, `p/...`)
// to OpenGrep, and every scan downloaded them from semgrep.dev. That morning
// the registry changed the shape it serves `p/xss` in, OpenGrep 2.1.0 refused
// the config with exit 7, ScanAll aborted before the secrets leg, and the
// project sat Blocked on the lab for three hours. A scan that downloads its
// rules is not reproducible (two runs of one commit can use different rules),
// cannot run air-gapped (TFND-306 / TFND-310), and breaks whenever upstream
// does.
//
// WHY A LOCK AND NOT THE RULES THEMSELVES. The registry's rules are under the
// Semgrep Rules License v1.0 (https://semgrep.dev/legal/rules-license), which
// says: "You may use the rules only for your own internal business purposes.
// This license does not allow you to distribute the rules, or to make them
// available to others as a service." This repository is public, so committing
// the packs would distribute them. Only the lock is committed (source URL,
// fetch time and SHA-256 per pack). Each machine that scans fetches the packs
// itself, or is handed a directory fetched under the same licence, and the
// build refuses any file that does not match the lock.
//
// The OSS alternative was checked and rejected: opengrep/opengrep-rules (the
// LGPL-2.1 + Commons Clause fork of semgrep-rules, taken on 2024-12-13) is
// ARCHIVED, describes itself as "intended for research, testing &
// benchmarking", and has no curated packs: no p/default, no p/owasp-top-ten.
//
// The packs are stored BYTE FOR BYTE as the registry served them. Never
// reformat them: the hash would stop matching, and the licence requires that
// the licensor's notices (each rule's metadata.license) survive any copy.
internal static class OpenGrepRulePacks
{
    /// <summary>Where a registry pack is served. The registry answers YAML.</summary>
    public const string RegistryBase = "https://semgrep.dev/c/";

    /// <summary>
    /// The committed lock. Its pack list is also the scan's config list: adding a
    /// pack means adding an entry here (name and why) and running the refresh.
    /// </summary>
    public sealed class LockFile
    {
        [JsonPropertyName("$comment")] public List<string> Comment { get; set; } = [];
        public string Licence { get; set; } = "";
        /// <summary>The OpenGrep version the last refresh validated the packs with.</summary>
        public string? ValidatedWith { get; set; }
        /// <summary>Distinct rules OpenGrep loaded from all packs together at the last refresh.</summary>
        public int? TotalRules { get; set; }
        public List<Pack> Packs { get; set; } = [];
    }

    public sealed class Pack
    {
        /// <summary>Registry name, e.g. <c>p/default</c>.</summary>
        public string Name { get; set; } = "";
        public string Why { get; set; } = "";
        public string? Url { get; set; }
        public string? File { get; set; }
        public DateTimeOffset? Fetched { get; set; }
        public string? Sha256 { get; set; }
        public long? Bytes { get; set; }
        public int? Rules { get; set; }

        [JsonIgnore] public string SourceUrl => string.IsNullOrWhiteSpace(Url) ? RegistryBase + Name : Url;
        [JsonIgnore] public string FileName => string.IsNullOrWhiteSpace(File) ? DefaultFileName(Name) : File;
    }

    /// <summary><c>p/owasp-top-ten</c> → <c>p-owasp-top-ten.yaml</c>.</summary>
    public static string DefaultFileName(string name) =>
        Regex.Replace(name, "[^A-Za-z0-9._-]", "-") + ".yaml";

    static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        // Keep the em dashes and quotes in the comment readable in a diff.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static LockFile Load(string path) =>
        JsonSerializer.Deserialize<LockFile>(System.IO.File.ReadAllText(path), Json)
        ?? throw new InvalidOperationException($"{path} is empty");

    public static void Save(string path, LockFile lockFile) =>
        System.IO.File.WriteAllText(path, JsonSerializer.Serialize(lockFile, Json) + "\n");

    public static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    /// <summary>
    /// Rules in a pack, counted from its text: every top-level <c>- id:</c> under
    /// <c>rules:</c>. Only a diagnostic for a refused download, which never reaches
    /// OpenGrep; the lock's own counts come from OpenGrep at refresh time.
    /// </summary>
    public static int CountRules(byte[] yaml) =>
        Regex.Matches(System.Text.Encoding.UTF8.GetString(yaml), @"^- id:", RegexOptions.Multiline).Count;

    /// <summary>
    /// Why the pack directory cannot be scanned as-is, one line per pack. Empty
    /// means every pack the lock lists is present and matches it.
    /// </summary>
    public static List<string> Verify(LockFile lockFile, string dir)
    {
        var problems = new List<string>();
        if (lockFile.Packs.Count == 0) problems.Add("the lock lists no packs");
        foreach (var pack in lockFile.Packs)
        {
            if (string.IsNullOrWhiteSpace(pack.Sha256))
            {
                problems.Add($"{pack.Name}: the lock has no sha256 for it yet (run OpenGrepRulesRefresh)");
                continue;
            }
            var path = Path.Combine(dir, pack.FileName);
            if (!System.IO.File.Exists(path))
            {
                problems.Add($"{pack.Name}: {path} is missing");
                continue;
            }
            var actual = Sha256Hex(System.IO.File.ReadAllBytes(path));
            if (!string.Equals(actual, pack.Sha256, StringComparison.OrdinalIgnoreCase))
                problems.Add($"{pack.Name}: {path} has sha256 {actual}, the lock pins {pack.Sha256}");
        }
        return problems;
    }

    /// <summary>
    /// Make <paramref name="dir"/> hold exactly what the lock pins. Packs already
    /// present and matching are left alone and cost no network call, which is
    /// the air-gapped path. Any other pack is fetched from its source URL and
    /// written ONLY if it hashes to the lock's value, so a file in the directory
    /// is always one the lock vouches for (CI caches this directory, and a
    /// mismatched file must never be cached under the lock's key).
    /// </summary>
    /// <returns>The problems that remain; empty means the directory is ready.</returns>
    public static async Task<List<string>> RestoreAsync(LockFile lockFile, string dir, HttpClient http, TextWriter log)
    {
        Directory.CreateDirectory(dir);
        var problems = new List<string>();
        foreach (var pack in lockFile.Packs)
        {
            if (string.IsNullOrWhiteSpace(pack.Sha256))
            {
                problems.Add($"{pack.Name}: the lock has no sha256 for it yet. Run OpenGrepRulesRefresh to fetch, validate and pin it.");
                continue;
            }
            var path = Path.Combine(dir, pack.FileName);
            if (System.IO.File.Exists(path)
                && string.Equals(Sha256Hex(System.IO.File.ReadAllBytes(path)), pack.Sha256, StringComparison.OrdinalIgnoreCase))
                continue;

            byte[] bytes;
            try { bytes = await DownloadAsync(http, pack.SourceUrl); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
            {
                problems.Add($"{pack.Name}: not in {dir}, and fetching {pack.SourceUrl} failed: {ex.Message}");
                continue;
            }

            var sha = Sha256Hex(bytes);
            if (!string.Equals(sha, pack.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                // The registry has moved on since the lock was written. That is
                // the whole reason for the lock: say so, and keep the new bytes
                // OUT of the directory.
                problems.Add(
                    $"{pack.Name}: {pack.SourceUrl} now serves sha256 {sha} ({CountRules(bytes)} rules, {bytes.Length} bytes); " +
                    $"the lock pins {pack.Sha256} ({pack.Rules?.ToString() ?? "?"} rules, fetched {pack.Fetched:yyyy-MM-dd}). " +
                    "The registry has changed this pack since it was pinned.");
                continue;
            }

            WriteAtomically(path, bytes);
            log.WriteLine($"[opengrep-rules] {pack.Name}: fetched and verified ({bytes.Length} bytes) → {path}");
        }
        return problems;
    }

    /// <summary>Largest pack accepted (p/default, the largest today, is ~2.5 MB).</summary>
    const long MaxPackBytes = 64L * 1024 * 1024;

    public static async Task<byte[]> DownloadAsync(HttpClient http, string url)
    {
        using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > MaxPackBytes)
            throw new InvalidOperationException($"{url} is {response.Content.Headers.ContentLength} bytes, over the {MaxPackBytes}-byte cap");
        var bytes = await response.Content.ReadAsByteArrayAsync();
        if (bytes.Length > MaxPackBytes)
            throw new InvalidOperationException($"{url} is {bytes.Length} bytes, over the {MaxPackBytes}-byte cap");
        return bytes;
    }

    /// <summary>
    /// The rules OpenGrep loaded (<c>tool.driver.rules</c>) and any error-level
    /// <c>toolExecutionNotifications</c>, which is where OpenGrep puts the reason
    /// it rejected a config when it runs with <c>--quiet</c> (TAM-306).
    /// </summary>
    public static (int Rules, List<string> Errors) ReadSarif(string path)
    {
        using var doc = JsonDocument.Parse(System.IO.File.ReadAllBytes(path));
        var rules = 0;
        var errors = new List<string>();
        if (!doc.RootElement.TryGetProperty("runs", out var runs)) return (0, ["the SARIF has no runs"]);
        foreach (var run in runs.EnumerateArray())
        {
            if (run.TryGetProperty("tool", out var tool) && tool.TryGetProperty("driver", out var driver)
                && driver.TryGetProperty("rules", out var ruleArray) && ruleArray.ValueKind == JsonValueKind.Array)
                rules += ruleArray.GetArrayLength();
            if (!run.TryGetProperty("invocations", out var invocations)) continue;
            foreach (var invocation in invocations.EnumerateArray())
            {
                if (!invocation.TryGetProperty("toolExecutionNotifications", out var notes)) continue;
                foreach (var note in notes.EnumerateArray())
                {
                    if (!note.TryGetProperty("level", out var level) || level.GetString() != "error") continue;
                    errors.Add(note.TryGetProperty("message", out var m) && m.TryGetProperty("text", out var t)
                        ? t.GetString() ?? "(no message)"
                        : "(no message)");
                }
            }
        }
        return (rules, errors);
    }

    /// <summary>Write via a temp file and a rename, so a killed run never leaves half a pack behind.</summary>
    public static void WriteAtomically(string path, byte[] bytes)
    {
        var tmp = path + ".tmp";
        System.IO.File.WriteAllBytes(tmp, bytes);
        System.IO.File.Move(tmp, path, overwrite: true);
    }
}
