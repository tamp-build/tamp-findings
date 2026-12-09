using Tamp.Findings.Build.Adapters;
using Tamp.Findings.Domain.Values;

namespace Tamp.Findings.Api.Tests;

// TFND-276: the build reads a SARIF result's flagged lines out of its own checkout. What it may read, and
// what it sends, is the security-relevant half: nothing outside the repo root, no binaries, no secrets.
public sealed class SourceSnippetReaderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tfnd276-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _outside;

    public SourceSnippetReaderTests()
    {
        Directory.CreateDirectory(Path.Combine(_root, "src", "Api"));
        File.WriteAllText(Path.Combine(_root, "src", "Api", "Program.cs"),
            "using System;\nnamespace Api;\nclass P\n{\n    static void Main() { var unused = 1; }\n}\n");
        _outside = Path.Combine(Path.GetTempPath(), "tfnd276-outside-" + Guid.NewGuid().ToString("N")[..8] + ".cs");
        File.WriteAllText(_outside, "outside\n");
    }

    public void Dispose()
    {
        Directory.Delete(_root, recursive: true);
        File.Delete(_outside);
    }

    private SourceSnippetReader Reader() => new(_root);

    [Fact]
    public void A_file_uri_inside_the_checkout_yields_snippet_context_and_a_relative_path()
    {
        var uri = new Uri(Path.Combine(_root, "src", "Api", "Program.cs")).AbsoluteUri;   // file:///…

        var e = Reader().Read(uri, 5, 5);

        Assert.NotNull(e);
        Assert.Equal("src/Api/Program.cs", e.RelativePath);
        Assert.Equal("    static void Main() { var unused = 1; }", e.Snippet);
        Assert.Equal(2, e.Context.FirstLine);
        Assert.Equal(6, e.Context.Text.Split('\n').Length);   // lines 2..7: clamped at the end of the file
    }

    [Fact]
    public void A_repo_relative_uri_resolves_against_the_root()
    {
        var e = Reader().Read("src/Api/Program.cs", 3, null);
        Assert.Equal("class P", e?.Snippet);
        Assert.Equal("src/Api/Program.cs", e?.RelativePath);
    }

    [Theory]
    [InlineData("../outside.cs")]
    [InlineData("src/../../outside.cs")]
    public void A_path_that_climbs_out_of_the_checkout_is_never_read(string uri)
    {
        Assert.Null(Reader().Resolve(uri));
        Assert.Null(Reader().Read(uri, 1, null));
    }

    [Fact]
    public void An_absolute_path_outside_the_checkout_is_never_read()
    {
        Assert.Null(Reader().Read(new Uri(_outside).AbsoluteUri, 1, null));
        Assert.Null(Reader().Read(_outside, 1, null));
    }

    [Fact]
    public void A_sibling_directory_sharing_the_roots_prefix_is_outside()
    {
        // "/tmp/repo-evil/x.cs" starts with "/tmp/repo" — the check is on the root plus a separator.
        var sibling = _root + "-evil";
        Directory.CreateDirectory(sibling);
        try
        {
            File.WriteAllText(Path.Combine(sibling, "x.cs"), "x\n");
            Assert.Null(Reader().Read(new Uri(Path.Combine(sibling, "x.cs")).AbsoluteUri, 1, null));
        }
        finally { Directory.Delete(sibling, recursive: true); }
    }

    [Fact]
    public void A_url_location_is_not_a_file()
    {
        Assert.Null(Reader().Resolve("https://app.example.test/src/Api/Program.cs"));
    }

    [Fact]
    public void A_binary_file_is_skipped()
    {
        File.WriteAllBytes(Path.Combine(_root, "blob.dll"), [0x4D, 0x5A, 0x00, 0x01, 0x0A, 0x41]);
        Assert.Null(Reader().Read("blob.dll", 1, null));
    }

    [Fact]
    public void A_file_over_the_size_cap_is_skipped()
    {
        File.WriteAllText(Path.Combine(_root, "big.json"), new string('a', (int)SourceSnippetReader.MaxFileBytes + 1));
        Assert.Null(Reader().Read("big.json", 1, null));
    }

    [Fact]
    public void A_missing_file_or_a_line_past_its_end_yields_nothing()
    {
        Assert.Null(Reader().Read("src/Api/Missing.cs", 1, null));
        Assert.Null(Reader().Read("src/Api/Program.cs", 99, null));
        Assert.Null(Reader().Read("src/Api/Program.cs", null, null));
    }

    [Theory]
    [InlineData(ScannerKind.Roslyn, null, true)]
    [InlineData(ScannerKind.ReSharper, null, true)]
    [InlineData(ScannerKind.ESLint, null, true)]
    [InlineData(ScannerKind.OpenGrep, null, true)]
    [InlineData(ScannerKind.Trivy, "misconfiguration", true)]
    [InlineData(ScannerKind.Trivy, "secret", false)]           // the lines ARE the secret
    [InlineData(ScannerKind.TruffleHog, null, false)]
    [InlineData(ScannerKind.Trivy, "vulnerability", false)]    // dependency CVE: keyed on the package
    [InlineData(ScannerKind.OsvScanner, null, false)]
    [InlineData(ScannerKind.Zap, "dast", false)]               // a URL, not a file
    [InlineData(ScannerKind.AxeCore, "accessibility", false)]
    public void Secrets_dependencies_and_dynamic_findings_are_never_read(ScannerKind scanner, string? sub, bool expected)
    {
        Assert.Equal(expected, SourceSnippetReader.AppliesTo(scanner, sub));
    }
}
