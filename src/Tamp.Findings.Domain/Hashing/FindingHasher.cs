using System.Security.Cryptography;
using System.Text;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Hashing;

// Line-independent finding hash per TFND-6 / F5. Inputs are scanner, rule
// id, project-relative file path, and a whitespace-normalized snippet.
// When the scanner does not emit a snippet, line is used as a fallback
// disambiguator — brittle on edits but at least keeps sibling findings of
// the same rule in the same file distinct from each other within one run.
// Since TFND-276 the build captures the flagged lines itself when a SARIF
// result carries no snippet, so the fallback is for producers that send none.
public static class FindingHasher
{
    public static string Compute(ScannerKind scanner, string ruleId, string? filePath, string? snippet, int? line = null)
    {
        var sb = new StringBuilder();
        sb.Append((int)scanner).Append('');
        sb.Append(ruleId).Append('');
        sb.Append(filePath ?? string.Empty).Append('');

        var normalized = NormalizeSnippet(snippet);
        if (normalized.Length > 0)
        {
            sb.Append(normalized);
        }
        else if (line is not null)
        {
            sb.Append("#L").Append(line.Value);
        }

        var bytes = Encoding.UTF8.GetBytes(sb.ToString());
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexStringLower(hash);
    }

    // Keeps two findings apart when everything that identifies them is the
    // same except where they are (TFND-276).
    //
    // Once the snippet stands in for the line number, the same rule firing on
    // two textually identical lines of one file — `if (deny is not null)
    // return deny;` four times in one endpoint class — yields one hash, and
    // ingest would fold four findings into one. On tamp-findings that was 26 of
    // 560 Roslyn findings. Numbering the occurrences in line order keeps them
    // apart without bringing the line number back into the identity: a blank
    // line added above all of them shifts every line and changes no ordinal.
    //
    // Ordinal 0 is the plain hash, so a snippet that occurs once is keyed
    // exactly as Compute keys it. Entries that share a line as well share an
    // ordinal — that is the same finding reported twice (overlapping OpenGrep
    // rules), which ingest folds as it always has.
    public static string[] AssignOccurrences(IReadOnlyList<(string Hash, int? Line)> findings)
    {
        var ordinals = findings
            .GroupBy(f => f.Hash, StringComparer.Ordinal)
            .ToDictionary(
                g => g.Key,
                g => g.Select(f => f.Line).Distinct().OrderBy(l => l ?? int.MinValue)
                      .Select((line, i) => (line, i))
                      .ToDictionary(x => x.line ?? int.MinValue, x => x.i),
                StringComparer.Ordinal);

        var result = new string[findings.Count];
        for (var i = 0; i < findings.Count; i++)
        {
            var (hash, line) = findings[i];
            result[i] = WithOccurrence(hash, ordinals[hash][line ?? int.MinValue]);
        }
        return result;
    }

    public static string WithOccurrence(string hash, int ordinal)
    {
        if (ordinal == 0) return hash;
        var bytes = Encoding.UTF8.GetBytes($"{hash}#{ordinal}");
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    // Dynamic-scan (DAST) hash. Static scanners key a finding on where it
    // lives in the source tree; a dynamic scanner has no source, only the
    // request it made. The identity of a DAST finding is
    // (rule, endpoint, method, injected parameter).
    //
    // Why this can't reuse Compute(): ZAP puts the ATTACK PAYLOAD inside the
    // reported URI — the documented example is
    // /greeting?name=%3C%2Fp%3E%3Cscript%3E... — so hashing the raw URI mints
    // a brand-new hash on every scan. Findings would never dedup across
    // builds, FirstSeen would reset every run, and open-finding counts would
    // grow without bound. Stripping query VALUES while keeping the parameter
    // NAMES is what makes the hash stable across scans while still telling
    // two distinct injectable parameters apart.
    //
    // The origin (scheme/host/port) is deliberately excluded: the same
    // weakness on the same route is the same finding whether it was observed
    // on staging-7 or on a renamed ingress. Environment lives on the
    // ComponentVersion, not in the finding identity.
    public static string ComputeForDynamic(
        ScannerKind scanner,
        string ruleId,
        string? targetUrl,
        string? httpMethod = null,
        string? parameter = null)
    {
        var sb = new StringBuilder();
        sb.Append((int)scanner).Append('');
        sb.Append(ruleId).Append('');

        var (path, paramNames) = DastRoute.Normalize(targetUrl);
        sb.Append(path).Append('');
        sb.Append(paramNames).Append('');
        sb.Append(httpMethod?.Trim().ToUpperInvariant() ?? string.Empty).Append('');
        sb.Append(parameter?.Trim() ?? string.Empty);

        var bytes = Encoding.UTF8.GetBytes(sb.ToString());
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    private static string NormalizeSnippet(string? snippet)
    {
        if (string.IsNullOrWhiteSpace(snippet))
        {
            return string.Empty;
        }

        var trimmed = snippet.AsSpan().Trim();
        var sb = new StringBuilder(trimmed.Length);
        var inWhitespace = false;
        foreach (var c in trimmed)
        {
            if (char.IsWhiteSpace(c))
            {
                if (!inWhitespace)
                {
                    sb.Append(' ');
                    inWhitespace = true;
                }
            }
            else
            {
                sb.Append(c);
                inWhitespace = false;
            }
        }
        return sb.ToString();
    }
}
