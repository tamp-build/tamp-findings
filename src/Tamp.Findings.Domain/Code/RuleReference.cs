using System.Text.RegularExpressions;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Domain.Code;

/// <summary>
/// Where a static-analysis rule is explained, for the triage row's "what does this rule mean" (TFND-277).
///
/// The ingested finding carries the scanner's MESSAGE, not the rule's help: Roslyn's SARIF puts the rule's
/// description and helpUri on the run's rule table, and the SARIF mapper does not carry it across (an
/// upstream Tamp.Sarif gap). On tamp-findings every Roslyn finding's Description equals its Title. A person
/// deciding "false positive or not" needs the rule's rationale, so the well-known analyzer families are
/// mapped to their published pages here. Unknown ids answer null — never a guessed URL that 404s.
/// </summary>
public static partial class RuleReference
{
    public static string? HelpUrl(ScannerKind scanner, string? ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return null;
        var id = ruleId.Trim();

        switch (scanner)
        {
            case ScannerKind.Roslyn:
            case ScannerKind.ReSharper when id.StartsWith("CA", StringComparison.Ordinal):
                return Dotnet(id);

            case ScannerKind.SonarQube:
                return Sonar(id);

            case ScannerKind.ESLint:
                return EsLint(id);

            default:
                return null;
        }
    }

    // .NET analyzers: Microsoft's quality (CA) and style (IDE) rules, SonarAnalyzer.CSharp (S####) and
    // Roslynator (RCS####) — the four families on the lab's tamp-findings build.
    private static string? Dotnet(string id)
    {
        var m = DotnetId().Match(id);
        if (!m.Success) return null;
        var family = m.Groups[1].Value;
        var number = m.Groups[2].Value;
        return family switch
        {
            "CA" => $"https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca{number}",
            "IDE" => $"https://learn.microsoft.com/dotnet/fundamentals/code-analysis/style-rules/ide{number}",
            "S" => $"https://rules.sonarsource.com/csharp/RSPEC-{number}",
            "RCS" => $"https://josefpihrt.github.io/docs/roslynator/analyzers/RCS{number}",
            _ => null,
        };
    }

    // SonarQube keys are "<repository>:S<n>"; the repository names the language page.
    private static string? Sonar(string id)
    {
        var colon = id.IndexOf(':');
        if (colon <= 0) return null;
        var repo = id[..colon];
        var m = SonarId().Match(id[(colon + 1)..]);
        if (!m.Success) return null;
        var language = repo switch
        {
            "csharpsquid" => "csharp",
            "vbnet" => "vbnet",
            "java" or "squid" => "java",
            "javascript" => "javascript",
            "typescript" => "typescript",
            "python" => "python",
            "go" => "go",
            "kotlin" => "kotlin",
            "php" => "php",
            "Web" => "html",
            "css" => "css",
            "tsql" => "tsql",
            "docker" => "docker",
            _ => null,
        };
        return language is null ? null : $"https://rules.sonarsource.com/{language}/RSPEC-{m.Groups[1].Value}";
    }

    // Core rules are bare ("no-eval"); the TypeScript plugin is "@typescript-eslint/<rule>". Other
    // plugins publish their docs in too many shapes to guess.
    private static string? EsLint(string id)
    {
        if (CoreEsLint().IsMatch(id)) return $"https://eslint.org/docs/latest/rules/{id}";
        const string ts = "@typescript-eslint/";
        if (id.StartsWith(ts, StringComparison.Ordinal) && CoreEsLint().IsMatch(id[ts.Length..]))
            return $"https://typescript-eslint.io/rules/{id[ts.Length..]}";
        return null;
    }

    [GeneratedRegex(@"^(CA|IDE|S|RCS)(\d{1,5})$")]
    private static partial Regex DotnetId();

    [GeneratedRegex(@"^S(\d{1,5})$")]
    private static partial Regex SonarId();

    [GeneratedRegex(@"^[a-z][a-z0-9-]*$")]
    private static partial Regex CoreEsLint();
}
