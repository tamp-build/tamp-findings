using System.Text;
using Tamp;
using Tamp.Findings.Build;
using Tamp.Findings.Build.Adapters;
using Tamp.Findings.Build.Ingest;
using Tamp.Findings.Domain.Entities;
using Tamp.Findings.Domain.Values;
using Tamp.Grype;
using Tamp.NetCli.V10;
using Tamp.Sarif;
using Tamp.Sbom;
using Tamp.SonarScanner.V10;
using Tamp.Security.Pipeline;
using Tamp.Syft;
using Tamp.TruffleHog.V3;
using SyftCli = Tamp.Syft.Syft;
using TrufflehogCli = Tamp.TruffleHog.V3.TruffleHog;
using OpenGrepCli = Tamp.OpenGrep.OpenGrep;
using Tamp.OsvScanner.V2;
using OsvScannerCli = Tamp.OsvScanner.V2.OsvScanner;
using Tamp.Eslint.V9;
using EslintCli = Tamp.Eslint.V9.Eslint;
using Tamp.AxeCore;
using AxeCoreCli = Tamp.AxeCore.AxeCore;
using Tamp.Zap;
using ZapCli = Tamp.Zap.Zap;
using Tamp.Nuclei;
using NucleiCli = Tamp.Nuclei.Nuclei;
using System.Text.Json;
using Tamp.Docker.V27;
using DockerCli = Tamp.Docker.V27.Docker;
using Tamp.Kubectl;
using KubectlCli = Tamp.Kubectl.Kubectl;
using AnalysisCoverageAccountant = Tamp.Conformance.Quality.AnalysisCoverageAccountant;
using CoverageContribution = Tamp.Conformance.Quality.CoverageContribution;

// tamp.findings self-hosted build script. Run with:
//   dotnet run --project build -- <target>
// e.g. `dotnet run --project build -- Compile` or `... -- Ci`.
class Build : SecurityPipelineBuild
{
    public static int Main(string[] args)
    {
        // Load repo-root .env into process env BEFORE Execute<Build> kicks
        // off Nuke's parameter binding — that's when [Parameter(
        // EnvironmentVariable = ...)] resolves. Keeps the bearer token
        // for ingest out of every contributor's shell profile.
        DotEnvLoader.LoadFromRepoRoot();
        return Execute<Build>(args);
    }

    [Parameter("Build configuration")]
    Configuration Configuration = IsLocalBuild ? Configuration.Debug : Configuration.Release;

    [Solution] readonly Solution Solution = null!;
    [GitRepository] readonly GitRepository Git = null!;

    [Parameter("tamp.findings API URL", EnvironmentVariable = "TAMP_FINDINGS_URL")]
    readonly string IngestUrl = "http://localhost:5080";

    // Bearer token for /ingest/*. Mint per client/project in the SPA's
    // settings dialog; store in repo-root .env (gitignored) as
    // TAMP_FINDINGS_INGEST_TOKEN=cli_... or prj_... The .env file is
    // loaded into the process env at startup (see DotEnvLoader).
#pragma warning disable CS0649
    [Parameter("Ingest bearer token (cli_/prj_)", EnvironmentVariable = "TAMP_FINDINGS_INGEST_TOKEN")]
    readonly string? IngestToken;
#pragma warning restore CS0649

    // Grype binary resolved off PATH (winget install Anchore.Grype). The
    // Grype satellite uses the newer "pass Tool explicitly" wrapper style.
#pragma warning disable CS0649
    [FromPath("grype", Optional = true)] readonly Tool? GrypeTool;

    // TruffleHog v3 binary resolved off PATH (scoop install trufflehog).
    // Optional so targets that don't need it (Ingest, Compile, Test) can
    // run from a shell where scoop's shims aren't on PATH.
    [FromPath("trufflehog", Optional = true)] readonly Tool? TrufflehogTool;
#pragma warning restore CS0649

    // CycloneDX SBOM enriched with the Vulnerabilities array — Grype's
    // cyclonedx-json output reads the source SBOM and re-emits it with
    // CVE annotations under top-level vulnerabilities. Our existing
    // SbomIngestMapper already folds those into per-component vuln lists.
    AbsolutePath SbomWithCvesFile => RootDirectory / "artifacts" / "security" / "tamp.findings.cves.cdx.json";

    // TruffleHog JSON: one finding per line (jsonl). The wrapper writes
    // raw secret material here when scanning, so make sure this path is
    // gitignored (it already is under artifacts/).
    AbsolutePath TrufflehogJsonFile => RootDirectory / "artifacts" / "security" / "trufflehog.jsonl";

    AbsolutePath Artifacts => RootDirectory / "artifacts";
    AbsolutePath CoverageDir => Artifacts / "coverage";
    AbsolutePath TestResults => Artifacts / "test-results";
    // Where the Node-based scanners live.
    //
    // It used to be web/, whose devDependencies carried @axe-core/cli and
    // eslint. TFND-128 retired web/ — and took the accessibility scan with it,
    // silently: AxeCoreBinaryResolver simply reported "not installed" and the
    // target skipped, so a scan that had been running stopped running and
    // nothing said so.
    //
    // build/tools/node/ has no application in it, only the two CLIs the build
    // shells out to. That is the honest home for them now: this repository has
    // no JavaScript application, but it still has a browser-rendered UI that
    // Section 508 applies to.
    AbsolutePath NodeToolsDir => RootDirectory / "build" / "tools" / "node";
    // ReSharper InspectCode SARIF. Output lives next to roslyn/opengrep so
    // the SAST merge step finds it consistently.
    AbsolutePath SecuritySarifResharperFile => RootDirectory / "artifacts" / "security" / "resharper.sarif";
    // ESLint SARIF — TS/JS style + best-practice for the SPA. The TS
    // equivalent of ReSharper for C#; covers what OpenGrep's security-only
    // packs intentionally don't.
    AbsolutePath SecuritySarifEslintFile => RootDirectory / "artifacts" / "security" / "eslint.sarif";
    // TFND-27 / TAM-277: axe-core a11y scan against a deployed SPA URL.
    // axe-core's CLI emits JSON natively; axe-sarif-converter wraps it into
    // SARIF 2.1.0 — same shape /ingest/findings already accepts for ESLint
    // and Trivy.
    AbsolutePath SecurityJsonAxeCoreFile => RootDirectory / "artifacts" / "security" / "axe-core.json";
    AbsolutePath SecuritySarifAxeCoreFile => RootDirectory / "artifacts" / "security" / "axe-core.sarif";
    // TFND-38 / TAM-278 / TAM-280: DAST SARIF against a deployed target.
    // Both scanners emit SARIF natively, so unlike axe-core there's no
    // converter leg.
    AbsolutePath SecuritySarifZapFile => RootDirectory / "artifacts" / "security" / "zap.sarif";
    AbsolutePath SecuritySarifNucleiFile => RootDirectory / "artifacts" / "security" / "nuclei.sarif";

    // The deployed (or locally running) SPA URL axe-core scans. Defaults to
    // the Vite dev server; set TAMP_FINDINGS_AXE_TARGET_URL in CI to point
    // at the staging URL. Empty value → SecurityScanAxeCore skips with a
    // clear log line instead of failing.
#pragma warning disable CS0649
    [Parameter("Target URL for axe-core a11y scan (defaults to local dev SPA)", EnvironmentVariable = "TAMP_FINDINGS_AXE_TARGET_URL")]
    readonly string? AxeTargetUrl;

    // TFND-38: deployed target for the DAST leg. Separate from AxeTargetUrl
    // because axe-core scans the SPA specifically while ZAP/Nuclei scan the
    // whole running service. Empty → both DAST targets skip with a clear log
    // line rather than failing the build.
    [Parameter("Target URL for the DAST scan (ZAP / Nuclei)", EnvironmentVariable = "TAMP_FINDINGS_DAST_TARGET_URL")]
    readonly string? DastTargetUrl;

    // ZAP runs in a container and bind-mounts its work directory, so that path
    // has to be one the Docker daemon can actually mount. The repo checkout
    // isn't always: Docker Desktop file sharing may not cover the drive, and
    // restricted CI runners often only allow mounts under a scratch path.
    // Override to relocate the scan's scratch space; the SARIF is copied back
    // into artifacts/security either way, so nothing downstream changes.
    [Parameter("Host directory ZAP bind-mounts as its work dir (default: artifacts/security)", EnvironmentVariable = "TAMP_FINDINGS_ZAP_WORK_DIR")]
    readonly string? ZapWorkDirOverride;

    // Which ZAP plan to run. Default "anonymous" is spider + passive rules
    // only, safe against any environment. "active" adds the AJAX spider and a
    // full active scan, which SUBMITS FORMS AND FUZZES PARAMETERS — it will
    // create, modify and delete data through whatever endpoints answer. It is
    // opt-in by name for that reason: nobody should reach it by leaving an
    // env var set from a previous run.
    [Parameter("ZAP scan profile: anonymous (default, passive) | active (DESTRUCTIVE, disposable targets only)", EnvironmentVariable = "TAMP_FINDINGS_ZAP_PROFILE")]
    readonly string? ZapProfile;

    // Hierarchy overrides. The dogfood path scans this repo and posts under
    // tamp-build/tamp-findings, but a dynamic scan can target ANY
    // deployed app — that's the point of the dashboard being multi-tenant.
    // Set these to file a scan of an external target under its own hierarchy
    // instead of silently attributing it to this repo.
    [Parameter("Docker --network for the ZAP container. Defaults to 'host' on Linux; unset elsewhere.",
        EnvironmentVariable = "TAMP_FINDINGS_ZAP_NETWORK")]
    readonly string? ZapNetworkMode;

    [Parameter("Ingest client name override", EnvironmentVariable = "TAMP_FINDINGS_INGEST_CLIENT")]
    readonly string? IngestClientOverride;

    [Parameter("Ingest project name override", EnvironmentVariable = "TAMP_FINDINGS_INGEST_PROJECT")]
    readonly string? IngestProjectOverride;

    [Parameter("Ingest component name override", EnvironmentVariable = "TAMP_FINDINGS_INGEST_COMPONENT")]
    readonly string? IngestComponentOverride;
#pragma warning restore CS0649

    // ----- SecurityPipelineBuild overrides --------------------------------

    protected override string SecurityProductName => "tamp.findings";
    protected override string SecuritySolutionPath => Solution.Path;

    // Replace dotnet-CycloneDX (.NET-only) with Syft so the SBOM also covers
    // web/'s npm tree. Syft handles both ecosystems via the directory source
    // and pnpm-lock.yaml support. Trade-off: Syft's .NET cataloger is slightly
    // less precise than dotnet-CycloneDX's project graph traversal, but the
    // cross-ecosystem coverage is the bigger win.
    protected override Target Sbom => _ => _
        .Produces("artifacts/security/*.cdx.json")
        .DependsOn(SbomDependencies)
        // TFND-318: the base declares this; an override does not inherit it.
        // See ScanAll.
        .AssuredAfterFailure()
        .Description("Cross-ecosystem CycloneDX SBOM via Syft (.NET + npm + anything else Syft catalogs).")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            // Tamp.Syft 0.1.2 uses the "pass Tool explicitly" wrapper style
            // (like Grype), so resolve syft off PATH and hand it in.
            var syft = Tool.TryFromPath("syft", RootDirectory.Value)
                ?? throw new Exception(
                    "syft not found on PATH — install it (winget install Anchore.Syft) so the SBOM leg can run.");
            // NOT SetQuiet(true): syft's -q suppresses its own error output too,
            // which is exactly how the old wrapper produced a silent 0-byte SBOM
            // (TAM-286). Leaving progress on means a future failure surfaces on
            // stderr instead of vanishing.
            return SyftCli.Scan(syft, s => s
                .SetDirectorySource(RootDirectory.Value)
                .AddOutputCycloneDxJson(SecuritySbomFile.Value)
                .AddExclude("./artifacts")
                .AddExclude("./**/bin")
                .AddExclude("./**/obj")
                .AddExclude("./**/node_modules")
                .AddExclude("./.git")
                .SetWorkingDirectory(RootDirectory));
        });

    // TFND-272: osv-scanner's native JSON is the receipt of the SCA run — every package it checked
    // (--all-packages), the lockfile/SBOM it read, each vulnerability with aliases and severity. The
    // pipeline's SARIF lists only hits, so a clean SARIF could not say what was checked. The SARIF leg
    // stays exactly as the base target runs it (findings, the vulnerability upsert and the pipeline's
    // own publish stage all read it); the JSON leg runs first and never fails the target itself.
    //
    // Two invocations, because osv-scanner writes one format per run: the two query osv.dev seconds
    // apart, so in principle an advisory published in between could appear in one and not the other.
    // Upstream gaps (for a TAM ticket): Tamp.OsvScanner.V2 has no setter for --all-packages (appended
    // to the plan below), no way to emit JSON and SARIF from one run, and reports no run metadata
    // (start/end, exit code, advisory source), which is why this target writes its own sidecar.
    AbsolutePath SecurityCveJsonFile => SecurityArtifactsDir / "cve.osv.json";
    AbsolutePath SecurityCveRunFile => SecurityArtifactsDir / "cve.osv.run.json";

    protected override Target SecurityScanCveSbom => _ => _
        .Description($"Cross-ecosystem SCA: osv-scanner against {nameof(SecuritySbomFile)} → {nameof(SecuritySarifCveFile)}, plus its JSON receipt (every package checked) → cve.osv.json.")
        .DependsOn(nameof(Sbom))
        // Assured like the base target (#151 collect stage): one scanner failing must not suppress the
        // others' evidence.
        .AssuredAfterFailure()
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            RecordOsvJsonRun();
            return OsvScannerCli.ScanSource(s => s
                .SetSbomFile(SecuritySbomFile)
                .SetOutputFile(SecuritySarifCveFile)
                .SetFormat(OsvScannerFormat.Sarif)
                .SetAllowNoLockfiles(true)
                .SetWorkingDirectory(RootDirectory));
        });

    void RecordOsvJsonRun()
    {
        // A stale receipt from an earlier run must not be posted as this one's.
        SecurityCveJsonFile.DeleteFile();
        SecurityCveRunFile.DeleteFile();

        var plan = OsvScannerCli.ScanSource(s => s
            .SetSbomFile(SecuritySbomFile)
            .SetOutputFile(SecurityCveJsonFile)
            .SetFormat(OsvScannerFormat.Json)
            .SetAllowNoLockfiles(true)
            .SetWorkingDirectory(RootDirectory));
        plan = plan with { Arguments = [.. plan.Arguments, "--all-packages"] };   // no wrapper setter (see above)

        var started = DateTimeOffset.UtcNow;
        int exit;
        try { exit = ProcessRunner.Execute(plan); }
        catch (System.ComponentModel.Win32Exception ex)
        {
            Console.WriteLine($"[security] osv-scanner JSON receipt not produced: {ex.Message}");
            return;
        }
        var completed = DateTimeOffset.UtcNow;

        string? version = null;
        try
        {
            var v = ProcessRunner.Capture(new CommandPlan { Executable = "osv-scanner", Arguments = ["--version"] });
            // "osv-scanner version: 2.3.8"
            version = v.Lines.Select(l => l.Text).FirstOrDefault(t => t.StartsWith("osv-scanner version:", StringComparison.OrdinalIgnoreCase))
                ?.Split(':', 2)[1].Trim();
        }
        catch (System.ComponentModel.Win32Exception) { /* the scan above already ran; the version is a nicety */ }

        OsvScannerRunReceipt.Write(SecurityCveRunFile, new OsvScannerRunReceipt.Sidecar(
            started, completed, exit, "osv-scanner " + string.Join(' ', plan.Arguments), version,
            OsvScannerRunReceipt.LiveAdvisorySource));
        Console.WriteLine($"[security] osv-scanner JSON receipt → {SecurityCveJsonFile.Value} (exit {exit}, {(completed - started).TotalSeconds:F1}s)");
    }

    // TAM-262 update: OpenGrep v1.22.0 (2026-05-19) ships an official
    // standalone Windows binary + install.ps1; resolves as `opengrep` once
    // %USERPROFILE%\.opengrep\cli\latest is on PATH. We let the base class
    // SecurityScanOpenGrep run — it builds the CommandPlan via Tool.FromPath
    // and ProcessRunner.Execute. The override is kept defensive in case the
    // binary disappears: if Tool.TryFromPath returns null, no-op like before.
    //
    // TFND-316: the rule packs are no longer registry names fetched at scan
    // time. They are local files pinned by build/opengrep-rules.lock.json and
    // verified against it before OpenGrep starts, so the scan itself makes no
    // network call at all. The pack list, and why each pack is in it, lives in
    // the lock. See OpenGrepRulePacks for the licence reasoning that keeps the
    // packs themselves out of git, and docs/OPERATIONS.md for refreshing them
    // and for air-gapped machines.
    protected override Target SecurityScanOpenGrep => _ => _
        .Description("OpenGrep SAST scan (SARIF) using the hash-locked rule packs in build/opengrep-rules.lock.json, read from TAMP_FINDINGS_OPENGREP_RULES_DIR (TFND-316). Fetches only a pinned pack that is missing locally. Skipped only when opengrep is not on PATH.")
        // TFND-318: the base declares this; an override does not inherit it.
        // It matters less for OpenGrep's own failure (that is the throw below)
        // than for a failure BEFORE it, such as the SBOM. See ScanAll.
        .AssuredAfterFailure()
        .Executes(async () =>
        {
            var resolved = Tool.TryFromPath("opengrep", RootDirectory.Value);
            if (resolved is null)
            {
                Console.WriteLine("[security] OpenGrep skipped — opengrep.exe not on PATH (install via https://github.com/opengrep/opengrep install.ps1)");
                return;
            }
            SecurityArtifactsDir.CreateDirectory();

            // TODO(TAM-306): Tamp.OpenGrep has no notion of a pinned local rules
            // directory, so the lock is verified here and each pack is passed to
            // --config as a plain file path.
            var lockFile = await RestoreOpenGrepRulesAsync();
            WarnOnOpenGrepVersionDrift(lockFile);

            var plan = OpenGrepCli.Scan(s =>
            {
                // web/ was retired with the SPA (TFND-128). The target stayed
                // behind pointing at a directory that no longer exists — which
                // OpenGrep tolerates silently, so nothing said so.
                s.AddTarget((RootDirectory / "src").Value);
                foreach (var pack in lockFile.Packs)
                    s.AddConfig(Path.Combine(OpenGrepRulesDir.Value, pack.FileName));
                s.SetSarif(true)
                    .SetOutputFile(SecuritySarifOpenGrepFile.Value)
                    .SetQuiet(true)
                    .SetDisableVersionCheck(true)
                    .SetWorkingDirectory(RootDirectory.Value);
            });
            plan = WithRegistryRuleIds(plan);
            // A previous run's SARIF must not be read below as this run's.
            File.Delete(SecuritySarifOpenGrepFile.Value);
            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);

            // A clean scan still has to leave evidence it happened.
            //
            // Nuclei writes no SARIF when it finds nothing, so the receipt
            // builder — which reads receipts OUT of the SARIF — produced
            // nothing either, and the dashboard showed Nuclei as "never ran".
            // That is the precise defect this product exists to make visible,
            // occurring in its own pipeline: a scan that ran clean and a scan
            // that never happened looked identical.
            //
            // Writing the empty-but-valid report is how every other scanner in
            // the chain already behaves (OpenGrep reports 0 findings and gets a
            // receipt saying so).
            if (rc == 0 && !File.Exists(SecuritySarifNucleiFile.Value))
            {
                Console.WriteLine("[security] Nuclei found nothing — writing an empty SARIF so the run still gets a receipt.");
                File.WriteAllText(SecuritySarifNucleiFile.Value, EmptySarif("nuclei"));
            }
            // opengrep exits 0 = clean, 1 = findings reported, both fine for ingest.
            // TODO(TAM-306): with --quiet, OpenGrep's reason for a failure (exit 7
            // names the config it rejected) is only in the SARIF, and the wrapper
            // never reads it. Read it here so the failure says why.
            if (rc != 0 && rc != 1)
            {
                var why = File.Exists(SecuritySarifOpenGrepFile.Value)
                    ? OpenGrepRulePacks.ReadSarif(SecuritySarifOpenGrepFile.Value).Errors
                    : [];
                throw new Exception($"opengrep exited with {rc}{(why.Count > 0 ? ": " + string.Join(" | ", why) : "")}");
            }

            // The rule count is the evidence that pinning lost nothing: the
            // refresh records how many distinct rules the packs load together,
            // and a scan that loads fewer is not the scan the lock describes.
            if (File.Exists(SecuritySarifOpenGrepFile.Value))
            {
                var (rules, _) = OpenGrepRulePacks.ReadSarif(SecuritySarifOpenGrepFile.Value);
                Console.WriteLine($"[security] OpenGrep loaded {rules} rules from {lockFile.Packs.Count} pinned packs (the lock recorded {lockFile.TotalRules?.ToString() ?? "?"} at its last refresh).");
                if (lockFile.TotalRules is { } expected && rules < expected)
                    Console.WriteLine($"::warning::[security] OpenGrep loaded {rules} rules, fewer than the {expected} the lock recorded. Some pinned rules did not load; check the SARIF's toolExecutionNotifications.");
            }
        });

    // ----- OpenGrep rule packs (TFND-316) ----------------------------------

    AbsolutePath OpenGrepRulesLockFile => RootDirectory / "build" / "opengrep-rules.lock.json";

    // Where the pinned packs live on THIS machine. Deliberately outside the
    // repository by default:
    //  - the packs are under the Semgrep Rules License and must not be
    //    committed or published (see OpenGrepRulePacks), and the dogfood job
    //    uploads artifacts/security/ as a downloadable artifact;
    //  - TruffleHog walks every top-level directory of the checkout
    //    (SecretScanPaths) and Trivy's fs scan reads the tree, so rule files
    //    full of secret-shaped regexes inside the repo would be scanned as
    //    though they were our code.
    // CI points this at a directory it caches, keyed on the lock's hash. An
    // air-gapped machine points it at the directory it was handed.
#pragma warning disable CS0649
    [Parameter("Directory holding the hash-locked OpenGrep rule packs (default: <LocalApplicationData>/tamp-findings/opengrep-rules)",
        EnvironmentVariable = "TAMP_FINDINGS_OPENGREP_RULES_DIR")]
    readonly string? OpenGrepRulesDirOverride;
#pragma warning restore CS0649

    AbsolutePath OpenGrepRulesDir
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(OpenGrepRulesDirOverride))
                return AbsolutePath.Create(Path.GetFullPath(OpenGrepRulesDirOverride));
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(appData)) appData = Path.GetTempPath();
            return AbsolutePath.Create(Path.Combine(appData, "tamp-findings", "opengrep-rules"));
        }
    }

    Target OpenGrepRulesRestore => _ => _
        .Description("Fill TAMP_FINDINGS_OPENGREP_RULES_DIR with the packs build/opengrep-rules.lock.json pins, fetching only what is missing, and verify every file against the lock. Needs no OpenGrep. Use it to prepare a directory to carry to an air-gapped machine (TFND-316).")
        .Executes(async () => { await RestoreOpenGrepRulesAsync(); });

    // Deliberately NOT a dependency of any scan. A refresh changes which rules
    // the build runs, so it is something a person does on purpose and then
    // reviews as a diff of the lock, never something a scan does on its own.
    Target OpenGrepRulesRefresh => _ => _
        .Description("DELIBERATE, never part of a scan: re-download every pack listed in build/opengrep-rules.lock.json, validate each by running OpenGrep against an empty directory, then rewrite the lock and the local pack directory. Review and commit the lock diff (TFND-316).")
        .Executes(async () =>
        {
            var opengrep = Tool.TryFromPath("opengrep", RootDirectory.Value)
                ?? throw new Exception("OpenGrepRulesRefresh validates every pack with OpenGrep, and opengrep is not on PATH.");
            var version = OpenGrepVersion(opengrep)
                ?? throw new Exception("could not read `opengrep --version`; the lock records which version validated the packs.");
            var lockFile = OpenGrepRulePacks.Load(OpenGrepRulesLockFile.Value);

            var scratch = Path.Combine(Path.GetTempPath(), $"tamp-findings-opengrep-refresh-{Guid.NewGuid():N}");
            var staging = Directory.CreateDirectory(Path.Combine(scratch, "packs")).FullName;
            var empty = Directory.CreateDirectory(Path.Combine(scratch, "empty")).FullName;
            try
            {
                using var http = OpenGrepRulesHttpClient();
                var now = DateTimeOffset.UtcNow;
                var fetched = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, now.Minute, now.Second, TimeSpan.Zero);
                var staged = new List<(OpenGrepRulePacks.Pack Pack, byte[] Bytes, int Rules)>();
                var failures = new List<string>();

                foreach (var pack in lockFile.Packs)
                {
                    byte[] bytes;
                    try { bytes = await OpenGrepRulePacks.DownloadAsync(http, pack.SourceUrl); }
                    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
                    {
                        failures.Add($"{pack.Name}: fetching {pack.SourceUrl} failed: {ex.Message}");
                        continue;
                    }
                    var path = Path.Combine(staging, pack.FileName);
                    File.WriteAllBytes(path, bytes);

                    // Validate each pack ALONE, so a pack OpenGrep rejects is
                    // named — the p/xss failure was a bare "exited with 7".
                    var (rc, rules, errors) = ValidateOpenGrepConfigs([path], empty, Path.Combine(scratch, pack.FileName + ".sarif"));
                    if (rc != 0 || errors.Count > 0)
                    {
                        failures.Add($"{pack.Name}: OpenGrep {version} rejects it (exit {rc}){(errors.Count > 0 ? ": " + string.Join(" | ", errors) : "")}");
                        continue;
                    }
                    staged.Add((pack, bytes, rules));
                }

                if (failures.Count > 0)
                    throw new Exception(
                        "OpenGrepRulesRefresh changed nothing: the lock and the pack directory are as they were.\n  - "
                        + string.Join("\n  - ", failures)
                        + "\nDrop or fix the failing pack in build/opengrep-rules.lock.json and run the refresh again.");

                // Then all together: duplicate rule ids across packs are only
                // warnings, but the combined count is the number the scan's own
                // log is compared against.
                var (allRc, totalRules, allErrors) = ValidateOpenGrepConfigs(
                    staged.Select(s => Path.Combine(staging, s.Pack.FileName)).ToList(), empty, Path.Combine(scratch, "all.sarif"));
                if (allRc != 0 || allErrors.Count > 0)
                    throw new Exception($"OpenGrepRulesRefresh changed nothing: every pack loads alone, but OpenGrep {version} rejects them together (exit {allRc}): {string.Join(" | ", allErrors)}");

                Directory.CreateDirectory(OpenGrepRulesDir.Value);
                Console.WriteLine($"[opengrep-rules] validated with OpenGrep {version}; {totalRules} distinct rules in total (was {lockFile.TotalRules?.ToString() ?? "unrecorded"}).");
                foreach (var (pack, bytes, rules) in staged)
                {
                    var sha = OpenGrepRulePacks.Sha256Hex(bytes);
                    var change = sha == pack.Sha256 ? "unchanged" : $"{pack.Rules?.ToString() ?? "new"} → {rules} rules";
                    Console.WriteLine($"[opengrep-rules]   {pack.Name,-20} {change}");
                    OpenGrepRulePacks.WriteAtomically(Path.Combine(OpenGrepRulesDir.Value, pack.FileName), bytes);
                    pack.Url = pack.SourceUrl;
                    pack.File = pack.FileName;
                    // `fetched` is when THESE bytes were pinned, so an unchanged
                    // pack keeps its date and the diff shows only real changes.
                    if (sha != pack.Sha256 || pack.Fetched is null) pack.Fetched = fetched;
                    pack.Sha256 = sha;
                    pack.Bytes = bytes.Length;
                    pack.Rules = rules;
                }
                lockFile.ValidatedWith = version;
                lockFile.TotalRules = totalRules;
                OpenGrepRulePacks.Save(OpenGrepRulesLockFile.Value, lockFile);
                Console.WriteLine($"[opengrep-rules] wrote {OpenGrepRulesLockFile} and {OpenGrepRulesDir}. Review the lock diff and commit it.");
            }
            finally
            {
                try { Directory.Delete(scratch, recursive: true); } catch (IOException) { /* temp; the OS will reap it */ }
            }
        });

    /// <summary>
    /// Verify the pack directory against the lock, fetching only a pinned pack
    /// that is missing. Throws, naming every problem and both ways out, when
    /// the directory cannot be made to match.
    /// </summary>
    async Task<OpenGrepRulePacks.LockFile> RestoreOpenGrepRulesAsync()
    {
        var lockFile = OpenGrepRulePacks.Load(OpenGrepRulesLockFile.Value);
        using var http = OpenGrepRulesHttpClient();
        var problems = await OpenGrepRulePacks.RestoreAsync(lockFile, OpenGrepRulesDir.Value, http, Console.Out);
        if (problems.Count > 0)
            throw new Exception(
                $"OpenGrep rule packs in {OpenGrepRulesDir} do not match build/opengrep-rules.lock.json:\n  - "
                + string.Join("\n  - ", problems)
                + "\nThe scan runs only packs that match the lock. Either:"
                + "\n  (1) on a machine that can reach semgrep.dev, run `dotnet run --project build -- OpenGrepRulesRefresh`, review the lock diff and commit it; or"
                + $"\n  (2) copy pack files that match the lock into {OpenGrepRulesDir} (TAMP_FINDINGS_OPENGREP_RULES_DIR)."
                + "\nSee docs/OPERATIONS.md, \"OpenGrep rule packs\".");
        Console.WriteLine($"[opengrep-rules] {lockFile.Packs.Count} packs in {OpenGrepRulesDir} match the lock.");
        return lockFile;
    }

    static HttpClient OpenGrepRulesHttpClient()
    {
        var http = new HttpClient { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("tamp-findings-build/1.0");
        return http;
    }

    // TODO(TAM-307): Tamp.OpenGrep has no setter for --no-rewrite-rule-ids.
    // Without it OpenGrep prefixes every rule id from a LOCAL config file with
    // that file's directory, dot-joined: `go.jwt-go...` became
    // `Temp.x.y.go.jwt-go...`. Every finding's ruleId would change when we moved
    // off the registry, and again whenever the pack directory moved, which
    // breaks finding identity and every suppression keyed on a rule id. With
    // the flag the ids are exactly the ones the registry run produced.
    static CommandPlan WithRegistryRuleIds(CommandPlan plan) =>
        plan with { Arguments = [.. plan.Arguments, "--no-rewrite-rule-ids"] };

    (int ExitCode, int Rules, List<string> Errors) ValidateOpenGrepConfigs(IReadOnlyList<string> configs, string emptyTarget, string sarif)
    {
        var plan = WithRegistryRuleIds(OpenGrepCli.Scan(s =>
        {
            s.AddTarget(emptyTarget);
            foreach (var config in configs) s.AddConfig(config);
            s.SetSarif(true).SetOutputFile(sarif).SetQuiet(true).SetWorkingDirectory(emptyTarget);
        }));
        var rc = ProcessRunner.Execute(plan, TextWriter.Null, Console.Error);
        if (!File.Exists(sarif)) return (rc == 0 ? -1 : rc, 0, ["OpenGrep wrote no SARIF"]);
        var (rules, errors) = OpenGrepRulePacks.ReadSarif(sarif);
        return (rc, rules, errors);
    }

    static string? OpenGrepVersion(Tool opengrep)
    {
        try
        {
            // `opengrep --version` prints the bare version, e.g. "2.1.0".
            return ProcessRunner.Capture(opengrep.Plan("--version")).Lines
                .Select(l => l.Text.Trim())
                .LastOrDefault(t => System.Text.RegularExpressions.Regex.IsMatch(t, @"^\d+\.\d+\.\d+"));
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }

    // The lock records which OpenGrep validated its packs. A different binary
    // may parse them differently (2.1.0 rejected what 1.22.0 accepted), so say
    // so, without failing: the scan's own exit code is the hard check.
    void WarnOnOpenGrepVersionDrift(OpenGrepRulePacks.LockFile lockFile)
    {
        var opengrep = Tool.TryFromPath("opengrep", RootDirectory.Value);
        var version = opengrep is null ? null : OpenGrepVersion(opengrep);
        if (version is not null && lockFile.ValidatedWith is not null && version != lockFile.ValidatedWith)
            Console.WriteLine($"::warning::[opengrep-rules] the pinned packs were validated with OpenGrep {lockFile.ValidatedWith}; this is OpenGrep {version}. Run OpenGrepRulesRefresh with this version to re-validate them.");
    }

    // JetBrains InspectCode — runs the same ~2200-rule ReSharper inspection
    // engine the IDE uses. SARIF output. Excludes test projects (their bugs
    // are noise) and the build orchestrator itself (would re-invoke us).
    Target SecurityScanResharper => _ => _
        .Produces("artifacts/security/resharper.sarif")
        .Description("InspectCode SARIF over the full solution. Requires JetBrains.ReSharper.GlobalTools (dotnet tool install -g JetBrains.ReSharper.GlobalTools).")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            var resolved = Tool.TryFromPath("jb", RootDirectory.Value);
            if (resolved is null)
            {
                Console.WriteLine("[security] ReSharper InspectCode skipped — `jb` not on PATH (dotnet tool install -g JetBrains.ReSharper.GlobalTools)");
                return;
            }
            // Severity SUGGESTION matches the default IDE-on-save behavior;
            // matches what the user sees in Rider/ReSharper inspections panel.
            var plan = resolved.Plan(
                "inspectcode",
                Solution.Path,
                $"--output={SecuritySarifResharperFile.Value}",
                "--format=Sarif",
                "--severity=SUGGESTION",
                "--exclude=**/Tests/**;**/bin/**;**/obj/**;**/artifacts/**;build/**");
            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
            if (rc != 0) throw new Exception($"jb inspectcode exited with {rc}");
        });

    // TAM-276: ESLint v9 over web/src — style + best-practice for the SPA.
    // The TS analogue of ReSharper for C# (which only walks .sln C# projects
    // and never enters the pnpm workspace). Skips cleanly when no ESLint
    // install is found, same posture as OpenGrep / ReSharper.
    Target SecurityScanEslint => _ => _
        .Produces("artifacts/security/eslint.sarif")
        .Description("ESLint v9 SARIF. Skips unless a JavaScript/TypeScript source tree and an eslint install are present — there is none in this repository since TFND-128, and the target stays for tenants that have one.")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            if (!EslintBinaryResolver.IsAvailable(NodeToolsDir.Value))
            {
                Console.WriteLine($"[security] ESLint skipped — no install found at {NodeToolsDir}. This repository has no JavaScript application since TFND-128; the target stays wired for tenants that do.");
                return;
            }
            var plan = EslintCli.Scan(s => s
                .SetWorkingDirectory(NodeToolsDir.Value)
                .AddTarget("src")
                .SetSarif()
                .SetOutputFile(SecuritySarifEslintFile.Value)
                .SetQuiet());
            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
            // ESLint: 0 clean, 1 = findings (still a successful scan), 2+ = error.
            if (rc > 1) throw new Exception($"eslint exited with {rc}");
        });

    // TFND-27 / TAM-277: axe-core a11y scan via Tamp.AxeCore 0.1.0. Two
    // verbs because axe-core's CLI emits JSON natively — Scan produces
    // axe.json, ConvertToSarif wraps it into SARIF 2.1.0 via the
    // axe-sarif-converter npm tool. The SARIF then plugs into the same
    // /ingest/findings path Trivy / OpenGrep / ESLint already use, with
    // scanner=AxeCore and sub-category=accessibility.
    //
    // Skip cases:
    //   - Both npm tools must be in web/'s devDependencies (resolver
    //     handles project-local → pnpm exec → npm exec → global).
    //   - AxeTargetUrl empty → no deployed/dev SPA to scan; log and skip.
    //
    // CI: needs headless Chromium. The wrapper's SetNoSandbox() handles
    // the Docker / restricted-runner case; first-time runs may need
    // `npx playwright install chromium` as a one-off pre-step.
    Target SecurityScanAxeCore => _ => _
        .RequiresNetwork().Produces("artifacts/security/axe-core.sarif")
        .Description("axe-core a11y SARIF against the running app (TFND-27 / TFND-131). Requires @axe-core/cli + axe-sarif-converter under build/tools/node.")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            // The app and the API are one host since TFND-128 retired the
            // separate Vite dev server on :5173, so the ingest URL IS the URL
            // to scan. Rewriting the port here used to point axe at a server
            // that is no longer started.
            var url = string.IsNullOrWhiteSpace(AxeTargetUrl) ? IngestUrl : AxeTargetUrl;
            if (string.IsNullOrWhiteSpace(url))
            {
                Console.WriteLine("[security] AxeCore skipped — no target URL (set TAMP_FINDINGS_AXE_TARGET_URL).");
                return;
            }
            if (!AxeCoreBinaryResolver.IsAvailable(NodeToolsDir.Value))
            {
                Console.WriteLine($"[security] AxeCore skipped — @axe-core/cli + axe-sarif-converter not installed at {NodeToolsDir} (pnpm install --dir build/tools/node).");
                return;
            }

            // TODO(TAM-283): pass SecurityJsonAxeCoreFile directly once the
            // wrapper exposes --dir (or splits a rooted path itself).
            //
            // An ABSOLUTE --save path can never be written. @axe-core/cli does
            // `path.join(dir, fileName)` with dir defaulting to cwd, and
            // path.join CONCATENATES an absolute second segment instead of
            // resetting to it — so an absolute output file became
            // <cwd>/<abs path>, whose parent directories do not exist, and the
            // write failed with a single line of stderr: "Unable to save
            // file!". It guards path.isAbsolute for `dir` but not for the
            // filename.
            //
            // This cost a full CI cycle to see, because the scan itself is
            // fine: it launches the browser, drives the page, finds real
            // violations, prints them — and then discards them. The exit code
            // is 1, which for this CLI already means "violations found", so a
            // broken invocation is shaped exactly like a successful one. The
            // file-existence check below is what separates them.
            //
            // A path relative to the working directory joins correctly, and
            // the target directory is created above.
            var axeOutput = Path.GetRelativePath(NodeToolsDir.Value, SecurityJsonAxeCoreFile.Value);

            var scanPlan = AxeCoreCli.Scan(s => s
                .SetWorkingDirectory(NodeToolsDir.Value)
                .AddUrl(url)
                .SetOutputFile(axeOutput)
                .AddTag("wcag2a").AddTag("wcag2aa").AddTag("wcag21aa").AddTag("best-practice")
                // NO SetBrowser, deliberately. @axe-core/cli's parseBrowser
                // defaults to 'chrome-headless' when nothing is passed, which
                // is exactly what CI wants — and it is the only way to GET
                // headless: the switch matches against
                // 'chrome'.substring(0, input.length), so any value longer
                // than "chrome" can never match. Both "chromium" and
                // "chrome-headless" throw "Unknown browser"; passing "chrome"
                // would work but asks for a headed browser, which has no
                // display on a runner.
                // No SetNoSandbox: @axe-core/cli 4.10 rejects --no-sandbox
                // outright ("error: unknown option"). It exited 1, which the
                // check below used to read as "violations found", so a
                // rejected argument looked like a completed scan.
                .SetTimeoutSeconds(60)
                .SetLoadDelayMs(2000));
            var scanRc = ProcessRunner.Execute(scanPlan, Console.Out, Console.Error);
            // axe-core: 0 = no violations, 1 = violations found (still a
            // successful scan), 2+ = tool error. Mirrors ESLint posture.
            if (scanRc > 1) throw new Exception($"axe-core exited with {scanRc}");

            // Exit code alone is not enough. A CLI that rejects an argument
            // also exits 1, and "1" here is supposed to mean "violations
            // found" — so the only trustworthy evidence that a scan happened
            // is the file it was asked to write. Without this, a broken
            // invocation reads as a clean run and the converter is handed
            // nothing, which is exactly how this failed in CI.
            if (!File.Exists(SecurityJsonAxeCoreFile.Value))
            {
                throw new Exception(
                    $"axe-core exited {scanRc} but wrote no results to {SecurityJsonAxeCoreFile.Value} "
                  + $"(--save {axeOutput}, relative to {NodeToolsDir}). "
                  + "That is a tool error, not a clean scan — check the arguments above.");
            }

            // TODO(TAM-284): go back to AxeCoreCli.ConvertToSarif once the
            // wrapper emits the flags.
            //
            // It passes both paths POSITIONALLY, and axe-sarif-converter takes
            // neither that way — -i and -o are both declared required, so every
            // invocation fails its argument check, prints its whole help text
            // and exits 1. The method cannot ever have worked; there is no
            // other code path through it.
            //
            // The cost of that landed here as a missing receipt: the scan ran,
            // found a real WCAG violation, wrote its JSON, and the finding was
            // thrown away one step later. On our own dashboard a missing
            // receipt reads as "nobody looked", which is precisely the failure
            // this product exists to make visible.
            var converter = AxeCoreBinaryResolver.TryResolveSarifConverter(NodeToolsDir.Value)
                ?? throw new Exception(
                    $"axe-sarif-converter could not be resolved under {NodeToolsDir}. "
                  + "IsAvailable passed above, so this means the scan tool is installed and the "
                  + "converter is not — run: pnpm install --dir build/tools/node");

            var sarifPlan = new CommandPlan
            {
                Executable = converter.Executable,
                Arguments =
                [
                    .. converter.PrefixArguments,
                    "-i", SecurityJsonAxeCoreFile.Value,
                    "-o", SecuritySarifAxeCoreFile.Value,
                    // Without --force the converter refuses to overwrite, so
                    // the second run on any machine that keeps its artifacts
                    // fails on a file the first run wrote.
                    "--force",
                ],
                WorkingDirectory = NodeToolsDir.Value,
            };
            var convertRc = ProcessRunner.Execute(sarifPlan, Console.Out, Console.Error);
            if (convertRc != 0) throw new Exception($"axe-sarif-converter exited with {convertRc}");

            // Same reasoning as the scan guard above: the exit code is not the
            // evidence, the file is. A converter that writes nowhere useful
            // still leaves the ingest step with nothing to post, and that is
            // indistinguishable from a leg that never ran.
            if (!File.Exists(SecuritySarifAxeCoreFile.Value))
            {
                throw new Exception(
                    $"axe-sarif-converter exited 0 but wrote no SARIF to {SecuritySarifAxeCoreFile.Value}.");
            }

            Console.WriteLine($"[security] AxeCore → {SecuritySarifAxeCoreFile.Value}");
        });

    // TFND-38 / TAM-278: ZAP DAST via Tamp.Zap 0.1.0.
    //
    // Runs the Automation Framework rather than the packaged zap-baseline.py:
    // the framework composes contexts/auth, spec import, spidering, scanning
    // and reporting as one declarative plan, and the packaged scripts have no
    // way to express an authentication context.
    //
    // Anonymous profile deliberately. It spiders and runs passive rules only,
    // so it is safe against any environment, and its job is to assert that
    // nothing outside the intended public allow-list answers without
    // credentials. The authenticated + active profiles need a disposable
    // target and a session/token, which is a separate opt-in target.
    /// <summary>
    /// A valid SARIF 2.1.0 log with no results.
    ///
    /// For scanners that write nothing when they find nothing. The receipt is
    /// built from the SARIF, so "no file" and "no findings" are the same thing
    /// downstream — and they must not be, because one of them means nobody
    /// looked.
    /// </summary>
    static string EmptySarif(string toolName) =>
        """
        {
          "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
          "version": "2.1.0",
          "runs": [
            { "tool": { "driver": { "name": "TOOL_NAME" } }, "results": [] }
          ]
        }
        """.Replace("TOOL_NAME", toolName);

    Target SecurityScanZap => _ => _
        .RequiresDocker().RequiresNetwork().Capability(CapabilityTier.SideEffectful).Produces("artifacts/security/zap.sarif")
        .Description("ZAP DAST (anonymous baseline) against the deployed app; SARIF for /ingest/findings. Requires Docker.")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            if (string.IsNullOrWhiteSpace(DastTargetUrl))
            {
                Console.WriteLine("[security] ZAP skipped — no target URL (set TAMP_FINDINGS_DAST_TARGET_URL).");
                return;
            }

            var workDir = string.IsNullOrWhiteSpace(ZapWorkDirOverride)
                ? SecurityArtifactsDir
                : AbsolutePath.Create(ZapWorkDirOverride!);
            workDir.CreateDirectory();

            // Fingerprinted bundles are excluded: their filenames change every
            // SPA build, so a finding against one gets a new identity on each
            // deploy and can never be triaged or trended. The first real scan
            // put four of five discovered routes on /assets/index-<hash>.*.
            var excludes = ZapAutomationPlan.DefaultAssetExcludes;
            var active = string.Equals(ZapProfile, "active", StringComparison.OrdinalIgnoreCase);
            if (active)
            {
                Console.WriteLine($"[security] ZAP profile=ACTIVE against {DastTargetUrl} — this submits forms and fuzzes parameters; it WILL write through any endpoint that answers.");
            }

            var planFile = ZapAutomationPlan.Write(
                workDir / (active ? "zap-active.yaml" : "zap-anon.yaml"),
                active
                    ? ZapAutomationPlan.Active(DastTargetUrl!, SecuritySarifZapFile.Name, excludePaths: excludes)
                    : ZapAutomationPlan.Anonymous(DastTargetUrl!, SecuritySarifZapFile.Name, excludePaths: excludes));

            // ZAP runs in a CONTAINER, so 127.0.0.1 inside it is ZAP's own
            // loopback — not the host. Against a target on the build machine
            // that is a flat "Connection refused", which is how the first CI
            // run failed even though the app was up and answering.
            //
            // On Linux, --network host puts ZAP in the host's namespace and
            // 127.0.0.1 means what the caller meant. Elsewhere (Docker Desktop)
            // there is no host networking and the target should be addressed
            // as host.docker.internal instead, so the mode is left unset.
            var networkMode = string.IsNullOrWhiteSpace(ZapNetworkMode)
                ? (OperatingSystem.IsLinux() ? "host" : null)
                : ZapNetworkMode;

            if (networkMode is not null)
                Console.WriteLine($"[security] ZAP container network: {networkMode}");

            var plan = ZapCli.Automation(s => s
                .SetWorkingDirectory(RootDirectory)
                .SetWorkDirectory(workDir)
                .SetNetworkMode(networkMode)
                .SetPlanFile(planFile));

            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
            // The Automation Framework exits 0 when the plan completes,
            // regardless of what it found — findings live in the report. A
            // non-zero exit means the plan itself failed (bad YAML, target
            // unreachable, unknown report template), which is a real failure.
            if (rc != 0) throw new Exception($"zap exited with {rc}");

            // Bring the report back under artifacts/security so the Ingest
            // target finds it at the usual path regardless of where the scan
            // ran — and resolve the name through the wrapper, because ZAP
            // appends the template extension (zap.sarif -> zap.sarif.json).
            var produced = workDir / ZapAutomationPlan.SarifReportFileOnDisk(SecuritySarifZapFile.Name);
            if (!File.Exists(produced))
                throw new Exception($"zap reported success but produced no report at {produced}");
            if (produced.Value != SecuritySarifZapFile.Value)
            {
                produced.CopyTo(SecuritySarifZapFile, overwrite: true);
                Console.WriteLine($"[security] ZAP report {produced.Name} -> {SecuritySarifZapFile}");
            }
        });

    // TFND-38 / TAM-280: Nuclei DAST via Tamp.Nuclei 0.1.0.
    //
    // Template-driven probing, not fuzzing: -dast is deliberately NOT set
    // here. Fuzzing templates submit crafted payloads to every parameter they
    // find, which creates/modifies/deletes data through whatever endpoints
    // answer — fine against a disposable target, not something the default
    // pipeline should do. Info severity is excluded because the corpus emits a
    // large volume of fingerprinting notes that would swamp the findings list.
    //
    // -duc pins the template set for this run: the corpus moves daily, and an
    // unpinned scan can report a finding today it didn't yesterday with no
    // code change to explain it. -ni keeps out-of-band callbacks off a
    // third-party interactsh server.
    Target SecurityScanNuclei => _ => _
        .RequiresNetwork().Capability(CapabilityTier.SideEffectful).Produces("artifacts/security/nuclei.sarif")
        .Description("Nuclei template scan against the deployed app; SARIF for /ingest/findings. Requires the nuclei binary on PATH.")
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            if (string.IsNullOrWhiteSpace(DastTargetUrl))
            {
                Console.WriteLine("[security] Nuclei skipped — no target URL (set TAMP_FINDINGS_DAST_TARGET_URL).");
                return;
            }
            if (Tool.TryFromPath("nuclei", RootDirectory.Value) is null)
            {
                Console.WriteLine("[security] Nuclei skipped — nuclei not on PATH (go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest).");
                return;
            }

            // Pre-flight the target from THIS host, because nuclei's failure
            // mode here is silent: when it can't resolve or reach a target it
            // logs "Skipped ... found unresponsive permanently", reports
            // "No results found", writes no SARIF, and exits 0. A scan that
            // never ran is then indistinguishable from a clean one — the worst
            // possible outcome for a security gate. Observed with
            // http://localhost:3000, which nuclei failed to resolve while curl
            // on the same box was fine.
            using (var probe = new HttpClient { Timeout = TimeSpan.FromSeconds(15) })
            {
                try
                {
                    var resp = probe.GetAsync(DastTargetUrl!).GetAwaiter().GetResult();
                    Console.WriteLine($"[security] Nuclei pre-flight {DastTargetUrl} -> {(int)resp.StatusCode}");
                }
                catch (Exception ex)
                {
                    throw new Exception(
                        $"Nuclei target {DastTargetUrl} is not reachable from the build host ({ex.Message}). " +
                        "Refusing to run: nuclei would report a clean scan for an unreachable target. " +
                        "If the app is on this machine, prefer 127.0.0.1 over localhost — nuclei does not always resolve it.");
                }
            }

            var plan = NucleiCli.Scan(s => s
                .SetWorkingDirectory(RootDirectory)
                .AddTarget(DastTargetUrl!)
                .SetSarifExportFile(SecuritySarifNucleiFile.Value)
                .AddExcludeSeverity(NucleiSeverity.Info)
                .SetNoInteractsh()
                .SetDisableUpdateCheck()
                .SetSilent()
                .SetNoColor());

            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
            // Nuclei exits 0 on a completed scan whether or not it found
            // anything. Non-zero means the scan failed — do NOT copy the
            // `rc > 1` pattern used for OpenGrep/ESLint here.
            if (rc != 0) throw new Exception($"nuclei exited with {rc}");
        });

    // Roslyn analyzer scan must skip the build project itself: dotnet build
    // of the whole solution would try to overwrite our own Build.exe while
    // we're running. Restricting to src/ also keeps test projects out of the
    // SARIF (Directory.Build.props condition handles IsTestProject).
    protected override Target SecurityScanRoslyn => _ => _
        .Description("Roslyn SARIF leg — builds each src/ project with /p:IncludeSecurityAnalyzers=true. Excludes build/ to avoid the build orchestrator overwriting itself; excludes tests/ via Directory.Build.props condition.")
        .DependsOn(SbomDependencies)
        // TFND-318: the base declares this; an override does not inherit it.
        // Without it this leg was "not run" whenever OpenGrep failed. See ScanAll.
        .AssuredAfterFailure()
        .Executes(() =>
        {
            SecurityArtifactsDir.CreateDirectory();
            SecuritySarifRoslynDir.CreateDirectory();
            foreach (var f in SecuritySarifRoslynDir.GlobFiles("*.sarif")) f.Delete();

            return (RootDirectory / "src").GlobFiles("**/*.csproj")
                .Select(proj => DotNet.Build(s => s
                    .SetProject(proj)
                    .SetProperty("IncludeSecurityAnalyzers", "true")
                    .SetProperty("TreatWarningsAsErrors", "false")
                    .SetNoIncremental(true)));
        });

    // ----- .NET-side targets ----------------------------------------------

    Target Info => _ => _
        .Description("Print build context — useful at the top of CI logs.")
        .Executes(() =>
        {
            Console.WriteLine($"  Product:       tamp.findings");
            Console.WriteLine($"  Branch:        {Git.Branch ?? "<detached>"}");
            Console.WriteLine($"  Commit:        {Git.Commit[..7]}");
            Console.WriteLine($"  Configuration: {Configuration}");
            Console.WriteLine($"  Solution:      {Solution.Name} ({Solution.Projects.Count} project{(Solution.Projects.Count == 1 ? "" : "s")})");
            Console.WriteLine($"  Local build:   {IsLocalBuild}");
            Console.WriteLine($"  Ingest URL:    {IngestUrl}");
        });

    Target Clean => _ => _
        .Description("Delete bin/obj across the tree and the artifacts directory.")
        .Executes(() => CleanArtifacts());

    Target Restore => _ => _
        .Description("dotnet restore the solution.")
        .Executes(() => DotNet.Restore(s => s.SetProject(Solution.Path)));

    Target Compile => _ => _
        .DependsOn(nameof(Restore))
        .Description("dotnet build the solution.")
        .Executes(() => DotNet.Build(s => s
            .SetProject(Solution.Path)
            .SetConfiguration(Configuration)
            .SetNoRestore(true)));

    Target Test => _ => _
        .Produces("artifacts/test-results/*.trx")
        .DependsOn(nameof(Compile))
        .Description("Run all tests with XPlat Code Coverage (OpenCover format for downstream tooling).")
        .Executes(() => DotNet.Test(s => s
            .SetProject(Solution.Path)
            .SetConfiguration(Configuration)
            .SetNoBuild(true)
            .AddLogger("trx;LogFileName=test-results.trx")
            .AddDataCollector("XPlat Code Coverage")
            .SetSettings((RootDirectory / "build" / "coverlet.runsettings").Value)
            .SetResultsDirectory(TestResults)));

    // TestSpa is gone with web/ (TFND-128 / TFND-131). It ran Vitest in a
    // directory that no longer exists, so it could only ever fail — and it
    // would have failed at "pnpm: not found" on a machine with no Node, which
    // reads as a tooling problem rather than as a target that should not exist.

    Target Coverage => _ => _
        .Produces("artifacts/coverage/**")
        .DependsOn(nameof(Test))
        .Description("Aggregate coverage reports across test projects into artifacts/coverage/.")
        .Executes(() =>
        {
            CoverageDir.CreateDirectory();
            Console.WriteLine($"  Coverage outputs landed under {TestResults.Value}");
        });

    // ----- Grype CVE enrichment -------------------------------------------

    Target SecurityScanGrype => _ => _
        .RequiresNetwork().Produces("artifacts/security/tamp.findings.cves.cdx.json")
        .DependsOn(nameof(Sbom))
        // TFND-318: a ScanAll leg must run whatever failed before it. See ScanAll.
        .AssuredAfterFailure()
        .Requires(() => GrypeTool is not null)
        .Description("Run Grype against the CycloneDX SBOM, emit an enriched CycloneDX file with CVEs folded in. First run downloads Grype's vuln DB (~5 min); subsequent runs are seconds.")
        .Executes(() => Grype.Scan(GrypeTool!, s => s
            .SetSbomSource(SecuritySbomFile.Value)
            .AddOutput($"cyclonedx-json={SbomWithCvesFile.Value}")
            .SetWorkingDirectory(RootDirectory)));

    // ----- TruffleHog secrets ---------------------------------------------

    Target SecurityScanSecrets => _ => _
        .Produces("artifacts/security/trufflehog.jsonl")
        // TFND-318: this is the leg the 2026-12-10 OpenGrep failure skipped,
        // which left a build with no secrets evidence and the project Blocked.
        // Secrets evidence must not depend on the SAST tooling working. See ScanAll.
        .AssuredAfterFailure()
        .Requires(() => TrufflehogTool is not null)
        .Description("TruffleHog filesystem scan emitting JSONL findings (one per line). --no-verification keeps this offline and fast; verification can be re-enabled in CI when network egress is allowed. Scans explicit top-level paths rather than '.' because --exclude-paths filters RESULTS and not traversal (TFND-172 / TAM-291). NOTE: bypasses Tamp.TruffleHog.V3.SetOutput due to TAM-263 — TruffleHog v3 has no --output flag, so we capture stdout to a file directly.")
        .Executes(() => RunTrufflehog());

    // Top-level entries TruffleHog must not be handed, because it WALKS whatever
    // it is given (TFND-172).
    //
    // --exclude-paths filters RESULTS, not traversal: TruffleHog still reads
    // every file in an excluded path and applies every detector regex before
    // discarding the matches. So the ignore file cannot save us from
    // build/tools/node/node_modules, where the reflow tooling's puppeteer
    // bundles a full Chromium — the whole-tree scan then runs for minutes or
    // effectively hangs.
    //
    // TODO(TAM-291): the wrapper has no way to express "do not walk here".
    // Remove this enumeration once Tamp.TruffleHog.V3 can take scan paths or a
    // traversal deny-list directly.
    static readonly string[] SecretScanSkip =
    [
        ".git",          // compressed object blobs: random bytes, and random bytes match detectors
        "artifacts",     // our own scan output — findings about findings
        "docker",        // docker/.data is the dev Postgres volume: data files and WAL segments
        ".vs",
        "node_modules",
        // Build output. .trufflehogignore already drops these from the RESULTS,
        // so walking them is pure cost — which is the whole point here.
        "bin", "obj", "dist",
    ];

    /// <summary>
    /// What to hand TruffleHog: every top-level entry EXCEPT the known-heavy
    /// trees, plus the build directory's own sources without its tool downloads.
    ///
    /// Enumerated rather than listed, so a new top-level directory is scanned by
    /// DEFAULT. A hardcoded list of paths to scan would mean a new folder is
    /// silently never secret-scanned, and for a security scan that failure is
    /// worse than being slow — it is the one that looks like success.
    /// </summary>
    IEnumerable<string> SecretScanPaths()
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(RootDirectory.Value))
        {
            var name = Path.GetFileName(entry);

            if (SecretScanSkip.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;

            // The build directory holds our sources AND the downloaded tools
            // (build/tools/node). Descend one level so the sources are scanned
            // and the tool tree is not.
            if (string.Equals(name, "build", StringComparison.OrdinalIgnoreCase)
                && Directory.Exists(entry))
            {
                foreach (var inner in Directory.EnumerateFileSystemEntries(entry))
                {
                    var innerName = Path.GetFileName(inner);
                    if (string.Equals(innerName, "tools", StringComparison.OrdinalIgnoreCase)) continue;
                    if (SecretScanSkip.Contains(innerName, StringComparer.OrdinalIgnoreCase)) continue;
                    yield return inner;
                }
                continue;
            }

            yield return entry;
        }
    }

    void RunTrufflehog()
    {
        SecurityArtifactsDir.CreateDirectory();
        var excludeFile = (RootDirectory / "build" / ".trufflehogignore").Value;
        var psi = new System.Diagnostics.ProcessStartInfo(TrufflehogTool!.Executable.Value)
        {
            // Explicit paths rather than "." — see SecretScanPaths and TFND-172.
            // --exclude-paths is STILL passed: it is the right tool for in-tree
            // noise that cannot be skipped at the top level (bin/obj under every
            // project, lock files), and it correctly removes those from results.
            ArgumentList =
            {
                "filesystem",
                "--json", "--no-verification", "--no-update",
                "--exclude-paths", excludeFile,
            },
            WorkingDirectory = RootDirectory.Value,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };

        foreach (var path in SecretScanPaths()) psi.ArgumentList.Add(path);
        using var proc = System.Diagnostics.Process.Start(psi)!;
        // BOTH pipes must be drained CONCURRENTLY (TFND-172).
        //
        // This used to read stdout to EOF and then read stderr, with a comment
        // claiming that drained stderr "so the buffer doesn't deadlock". Doing
        // it in sequence IS the deadlock: trufflehog logs a line per unit to
        // stderr, fills that pipe's buffer, blocks on the write, therefore
        // stops writing stdout — while we are still blocked reading stdout.
        // Neither side can move.
        //
        // It presented as "the secret scan hangs", and it was blamed on
        // TruffleHog walking node_modules, because scoping the scan smaller
        // made it go away: fewer stderr lines, buffer never fills. The scoping
        // in SecretScanPaths is still worth having, but this is what was
        // actually wrong — a whole-tree scan of this repo takes 97ms when both
        // pipes are read.
        var stderrDrain = proc.StandardError.ReadToEndAsync();

        using (var sw = File.CreateText(TrufflehogJsonFile.Value))
        {
            sw.Write(proc.StandardOutput.ReadToEnd());
        }

        // Ignore the contents — trufflehog logs progress there — but wait for
        // the drain so the child is never left blocked on a full pipe.
        stderrDrain.GetAwaiter().GetResult();
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            Console.WriteLine($"[security] TruffleHog exited {proc.ExitCode} — output may be partial.");
        }
    }

    // ----- Ingestion -------------------------------------------------------

    Target InspectContainerImage => _ => _
        .RequiresDocker().RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .Description("TFND-134: inspect the built image and its base, then POST both to /ingest/container-image. Requires trivy on PATH and the API up. Run DockerBuildImage first.")
        .Executes(async () =>
        {
            // FIRST, before the token check and before trivy runs. Being told
            // where this is aimed is only useful before the work, not after a
            // scan has already happened.
            WarnIfRemote();

            var ctx = BuildIngestContext();

            if (string.IsNullOrWhiteSpace(IngestToken))
            {
                throw new InvalidOperationException(
                    "TAMP_FINDINGS_INGEST_TOKEN is not set. Mint a cli_/prj_ token under the "
                  + "project's Settings > Ingest tokens and put it in repo-root .env (gitignored).");
            }

            if (Tool.TryFromPath("trivy", RootDirectory.Value) is null)
            {
                throw new InvalidOperationException(
                    "trivy is not on PATH. Install it (winget/brew/apt) — this target reads image "
                  + "metadata, so it needs no vulnerability database and runs in about a second.");
            }

            SecurityArtifactsDir.CreateDirectory();

            // The image we just built. LOCAL on purpose: it may not be pushed
            // yet, so there is nothing in a registry to read.
            var appReport = (SecurityArtifactsDir / "container-image.json").Value;
            RunTrivy(ContainerImageInspector.InspectArgs(ImageRefShaTag, appReport, remoteOnly: false));
            var app = ContainerImageInspector.Parse(File.ReadAllText(appReport));

            Console.WriteLine($"[image] {app.Reference}  built {app.Created:yyyy-MM-dd}  {app.OsFamily} {app.OsVersion}");

            // The base image, from the Dockerfile's FINAL stage — the earlier
            // SDK stage is a compiler that never ships, and scoring its age
            // would report a number about something nobody deploys.
            var baseRef = ContainerImageInspector.BaseImageOf(File.ReadAllText(RootDirectory / "Dockerfile"));

            ImageFacts? baseImage = null;
            if (baseRef is null)
            {
                Console.WriteLine("[image] base   — could not read a base image from the Dockerfile; reporting it as unidentified rather than guessing");
            }
            else
            {
                // REMOTE on purpose, and this is the one that bites. Trivy
                // prefers a local daemon copy, so a cached tag answers with the
                // date the cache was filled rather than the date the tag points
                // at now. Measured here: aspnet:10.0-alpine read 2026-05-12
                // from the daemon and 2026-08-10 from the registry — ninety
                // days, in the direction of making a current base look
                // neglected.
                var baseReport = (SecurityArtifactsDir / "container-base-image.json").Value;
                RunTrivy(ContainerImageInspector.InspectArgs(baseRef, baseReport, remoteOnly: true));
                baseImage = ContainerImageInspector.Parse(File.ReadAllText(baseReport));

                Console.WriteLine($"[image] base   {baseRef}  published {baseImage.Created:yyyy-MM-dd}  {baseImage.OsFamily} {baseImage.OsVersion}");
            }

            var client = new IngestClient(IngestUrl, IngestToken);
            var payload = new ContainerImageIngestRequestDto(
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
                Reference: app.Reference ?? ImageRefShaTag,
                Digest: app.Digest,
                CreatedAt: app.Created,
                OsFamily: app.OsFamily,
                OsVersion: app.OsVersion,
                SizeBytes: app.SizeBytes,
                BaseImageReference: baseRef,
                BaseImageDigest: baseImage?.Digest,
                BaseImageCreatedAt: baseImage?.Created);

            var resp = await client.PostContainerImageAsync(payload);

            var age = resp.TryGetProperty("baseImageAgeInDays", out var a) && a.ValueKind != JsonValueKind.Null
                ? a.GetInt32().ToString()
                : "unknown";
            Console.WriteLine($"[ingest] Image      → base age {age} day(s)");

            // The API says what is MISSING rather than only returning 200. A
            // pipeline author who thinks they wired this up and did not should
            // find out from the call that was supposed to do it, not from a
            // gate reading Unknown three weeks later.
            if (resp.TryGetProperty("note", out var note) && note.ValueKind == JsonValueKind.String)
                Console.WriteLine($"[ingest] Image      ! {note.GetString()}");
        });

    /// <summary>
    /// Run trivy with the argv Tamp.Trivy.InspectImage produces.
    ///
    /// Direct rather than through the wrapper only because the InspectImage API
    /// is unreleased (TAM-282, Tamp.Trivy 1.11.2). Switch to
    /// <c>Trivy.InspectImage(s =&gt; s.SetImageRef(r).SetRemoteOnly())</c> and
    /// delete ContainerImageInspector once the package ships.
    /// </summary>
    void RunTrivy(string[] args)
    {
        // A CommandPlan rather than a Tool invocation, because ONE of these
        // arguments is the empty string (--scanners "") and that is what makes
        // this a metadata read rather than a scan. Joining argv into a command
        // line would drop it, Trivy would fall back to its default scanners,
        // and the "instant" inspect would quietly become a full vulnerability
        // scan with a database download attached.
        var plan = new CommandPlan
        {
            Executable = "trivy",
            Arguments = args,
            WorkingDirectory = RootDirectory.Value,
        };

        var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
        if (rc == 0) return;

        // The overwhelmingly likely cause is a target that was never built,
        // and Trivy reports that as four stacked socket errors (docker,
        // containerd, podman, remote) which bury the one line that matters.
        // Naming the fix beats making somebody read all four.
        throw new Exception(
            $"trivy exited with {rc}. If the image was not found, build it first: "
          + "`dotnet run --project build -- DockerBuildImage`. If a BASE image was not found, "
          + "check the reference resolves from the registry — this target reads bases remotely "
          + "on purpose, so a stale local copy cannot answer with the wrong publish date.");
    }

    /// <summary>
    /// Say loudly when an ingest is aimed somewhere that is not this machine.
    ///
    /// The repo-root .env used to set TAMP_FINDINGS_URL to the cluster, which
    /// made PROD the default for every local run — an ingest target run by
    /// accident wrote to a shared instance. The default is local now, but a
    /// forgotten uncomment puts it back, and the failure is silent: the run
    /// succeeds, against the wrong instance.
    ///
    /// A banner rather than a prompt, deliberately. A prompt would hang CI,
    /// and posting to a remote instance is a legitimate thing to do on purpose
    /// — it just should not be a thing that happens without being noticed.
    /// </summary>
    void WarnIfRemote()
    {
        if (Uri.TryCreate(IngestUrl, UriKind.Absolute, out var uri)
            && (uri.IsLoopback || string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        Console.WriteLine();
        Console.WriteLine("  ┌──────────────────────────────────────────────────────────────┐");
        Console.WriteLine("  │  INGESTING TO A REMOTE INSTANCE                              │");
        Console.WriteLine("  └──────────────────────────────────────────────────────────────┘");
        Console.WriteLine($"  {IngestUrl}");
        Console.WriteLine("  Not localhost. If that was not deliberate, stop now and comment");
        Console.WriteLine("  TAMP_FINDINGS_URL back out of .env (see .env.example).");
        Console.WriteLine();
    }

    Target Ingest => _ => _
        .RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .Description("POST every artifact under artifacts/security/ to the running tamp.findings API. Run ScanAll first to produce the artifacts; the API process must be up.")
        .Executes(async () =>
        {
            var ctx = BuildIngestContext();
            WarnIfRemote();
            Console.WriteLine($"[ingest] target: {IngestUrl}  context: {ctx.Client}/{ctx.Project}/{ctx.Component} {ctx.Version} @{ctx.CommitSha?[..7]}");

            if (string.IsNullOrWhiteSpace(IngestToken))
            {
                throw new InvalidOperationException(
                    "TAMP_FINDINGS_INGEST_TOKEN is not set. Mint a cli_/prj_ token via the SPA's "
                  + "client settings dialog and put it in repo-root .env (gitignored).");
            }
            var client = new IngestClient(IngestUrl, IngestToken);

            // SBOM: post the original CycloneDx (full component metadata) and,
            // when Grype produced an enriched file, splice its vulnerabilities
            // into the in-memory bom before mapping. Grype's cyclonedx-json
            // output drops hashes/authors/externalRefs, so we don't want it as
            // the canonical SBOM — just as a source of CVEs.
            if (File.Exists(SecuritySbomFile))
            {
                var bom = SbomReader.LoadFromFile(SecuritySbomFile);
                int grypeVulns = 0;
                if (File.Exists(SbomWithCvesFile))
                {
                    var grypeBom = SbomReader.LoadFromFile(SbomWithCvesFile);
                    if (grypeBom.Vulnerabilities is { Count: > 0 } gv)
                    {
                        bom = bom with { Vulnerabilities = gv };
                        grypeVulns = gv.Count;
                    }
                }
                var payload = SbomIngestMapper.Map(bom, ctx);
                var resp = await client.PostSbomAsync(payload);
                var snapshotId = resp.GetProperty("sbomSnapshotId").GetGuid();
                Console.WriteLine($"[ingest] SBOM       → snapshot {snapshotId}  components={resp.GetProperty("componentsCount")}  deps={resp.GetProperty("dependenciesCount")}  vulns={resp.GetProperty("vulnerabilitiesCount")} (grype matches={grypeVulns})");

                // Registry enrichment populates LatestVersion for the just-
                // ingested components by hitting nuget.org / registry.npmjs.org.
                // ~3-4s for ~300 deps at 8 concurrent. Errors are individual-
                // component failures that don't stop the batch.
                var enrichResp = await client.EnrichSbomVersionsAsync(snapshotId);
                Console.WriteLine($"[ingest] Enrich     → checked={enrichResp.GetProperty("checked")} updated={enrichResp.GetProperty("updated")} cleared={enrichResp.GetProperty("cleared")} skipped={enrichResp.GetProperty("skipped")} errors={enrichResp.GetProperty("errors")}");

                // TFND-16: OsvScanner SARIF → Vulnerability upserts. After
                // Grype already enriched the SBOM, OSV-Scanner's findings get
                // matched back to SbomComponents by (Name, Version) so the
                // SBOM ring's "vulnerable" bucket reflects every known CVE,
                // not just the Grype-matched ones.
                var osvVulns = OsvScannerCveSarifMapper.Map(SecuritySarifCveFile.Value);
                if (osvVulns.Count > 0)
                {
                    var osvPayload = new OsvVulnerabilityUpsertRequestDto(
                        SnapshotId: snapshotId,
                        Vulnerabilities: osvVulns);
                    var osvResp = await client.PostOsvVulnerabilityUpsertAsync(osvPayload);
                    Console.WriteLine($"[ingest] OsvCveMatch → matched {osvResp.GetProperty("matched")} / {osvVulns.Count}  inserted {osvResp.GetProperty("inserted")}  updated {osvResp.GetProperty("updated")}  unmatched {osvResp.GetProperty("unmatched")}");
                }
                else
                {
                    Console.WriteLine("[ingest] OsvCveMatch — no parseable CVE rows in cve.sarif (clean scan or 0 matches)");
                }
            }
            else
            {
                Console.WriteLine($"[ingest] SBOM       — file not found at {SecuritySbomFile.Value}, skipping");
            }

            await PostSarifAsync(client, ctx, SecuritySarifSastFile, "SAST");
            await PostSarifAsync(client, ctx, SecuritySarifResharperFile, "ReSharper");
            await PostSarifAsync(client, ctx, SecuritySarifCveFile, "CVE");
            await PostSarifAsync(client, ctx, SecuritySarifTrivyFile, "Trivy");
            // The "web" flavor is the BROWSER-RENDERED SURFACE, which since
            // TFND-128 is served by the API project rather than by a separate
            // application. It is still a distinct flavor because what these
            // scanners look at — rendered markup and client assets — is a
            // different artefact from the compiled service, even though one
            // process now serves both.
            var webCtx = ctx with { Flavor = "web" };
            // TFND-171: ESLint is gone — the React SPA it linted (web/) was
            // retired (TFND-128). Its only findings were React-specific rules
            // (react-refresh/only-export-components) against a tree that no
            // longer exists. axe-core stays: it scans the RENDERED UI, which the
            // Blazor surface still has.
            // TFND-27 / TFND-131: axe-core scans the rendered UI.
            await PostSarifAsync(client, webCtx, SecuritySarifAxeCoreFile, "AxeCore");

            // TFND-38 / TFND-170: DAST (ZAP + Nuclei) is deliberately NOT swept
            // here. The self-Ingest attributes everything to THIS repo's
            // hierarchy, but the DAST target (TAMP_FINDINGS_DAST_TARGET_URL) is
            // frequently an external fixture — the Security Lab juice-shop —
            // whose findings are not ours. Filing juice-shop's SQL-injection
            // under tamp-findings/deployed is exactly the two-hosts
            // misattribution we hit. DAST flows through the dedicated IngestDast
            // target instead, which takes explicit INGEST_CLIENT/PROJECT/
            // COMPONENT overrides naming whatever was actually scanned — our own
            // deployed instance, or the fixture, on purpose rather than by
            // accident.

            // TruffleHog jsonl is not SARIF — its own adapter.
            var trufflehog = TrufflehogIngestMapper.Map(TrufflehogJsonFile.Value, ctx);
            if (trufflehog is null)
            {
                Console.WriteLine("[ingest] TruffleHog — no secrets in jsonl (file missing or empty)");
            }
            else
            {
                var resp = await client.PostFindingsAsync(trufflehog);
                Console.WriteLine($"[ingest] TruffleHog → +{resp.GetProperty("findingsInserted")} ~{resp.GetProperty("findingsUpdated")} ↺{resp.GetProperty("findingsReopened")} ✓{resp.GetProperty("findingsClosed")} ⊘{resp.GetProperty("findingsSuppressed")}");
            }

            // Coverage (.NET / Coverlet OpenCover): scan every opencover.xml
            // under artifacts/test-results, aggregate, POST. Skips when the
            // Test target hasn't run.
            var coverage = CoverageIngestMapper.Map(TestResults.Value, ctx, RootDirectory.Value);
            if (coverage is null)
            {
                Console.WriteLine($"[ingest] Coverage   — no opencover.xml under {TestResults.Value}, skipping");
            }
            else
            {
                var resp = await client.PostCoverageAsync(coverage);
                Console.WriteLine($"[ingest] Coverage   → {coverage.SequenceCoverage:F1}% sequence  ({resp.GetProperty("modulesCount")} modules, {coverage.CoveredSequences}/{coverage.TotalSequences} points)");
            }

            // No SPA coverage leg any more (TFND-128 / TFND-131). It posted a
            // separate ComponentVersion under Flavor="web" from a Vitest lcov
            // that nothing produces now. Leaving it in would have kept a
            // "web" flavor alive on the dashboard whose coverage silently
            // stopped updating — a stale number is worse than an absent one.

            // Test results (TFND-20): TRX → TestRunReport. Same artifacts dir
            // as coverage; same replace-on-ingest semantic.
            var trxPayload = TestResultsIngestMapper.Map(TestResults.Value, ctx);
            if (trxPayload is null)
            {
                Console.WriteLine($"[ingest] TestResults — no *.trx under {TestResults.Value}, skipping");
            }
            else
            {
                var resp = await client.PostTestResultsAsync(trxPayload);
                Console.WriteLine($"[ingest] TestResults → {trxPayload.PassedCount}p / {trxPayload.FailedCount}f / {trxPayload.SkippedCount}s ({resp.GetProperty("suitesCount")} suites, {resp.GetProperty("casesCount")} cases)");
            }

            // Scan-run receipts (TFND-15): one row per scanner that left an
            // artifact on disk, regardless of whether it found anything. The
            // dashboard uses these to distinguish "ran clean" from "never ran".
            var receipts = new List<ScanRunReceiptDto>();
            // OpenGrep has its own SARIF in addition to being merged into
            // sast.sarif. Reading both ensures a clean OpenGrep run (0 findings,
            // sometimes dropped from the merge) still gets a receipt.
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifOpenGrepFile.Value));
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifSastFile.Value));
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifResharperFile.Value));
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifCveFile.Value));
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifTrivyFile.Value));
            // TFND-27: axe-core receipt — same SARIF shape as the others.
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifAxeCoreFile.Value));
            // TFND-171: ESLint dropped — the React SPA (web/) was retired
            // (TFND-128), so there is no TS/JS surface for it to lint; its
            // receipt/findings were stale React rules.
            // TFND-38 / TFND-170: DAST receipts are NOT emitted here for the same
            // reason DAST findings are not — the target is usually an external
            // fixture. RanDast for THIS project is set by IngestDast when the
            // deployed app under test is actually tamp-findings.
            var thReceipt = ScanRunReceiptBuilder.FromTrufflehogJsonl(TrufflehogJsonFile.Value);
            if (thReceipt is not null) receipts.Add(thReceipt);
            // Dedup by scanner (the merged sast.sarif may have already
            // emitted a Roslyn receipt that resharper.sarif would re-emit).
            // Keep the entry with the latest CompletedAt.
            var dedup = receipts
                .GroupBy(r => r.Scanner)
                .Select(g => g.OrderByDescending(r => r.CompletedAt).First())
                .ToList();
            // TFND-272: the osv-scanner receipt carries the run itself — real times, exit code, and
            // the raw JSON, which the server keeps as the scan's receipt and parses.
            dedup = OsvScannerRunReceipt.Attach(dedup, SecurityCveJsonFile.Value, SecurityCveRunFile.Value);
            // Receipts represent the build cycle, not the flavor. A single
            // OpenGrep run scans both src/ AND web/src/; splitting by
            // flavor (so ESLint went to web, OpenGrep went to net10)
            // makes the dashboard look like OpenGrep skipped the SPA.
            // All receipts attach to the canonical (default-flavor) CV;
            // the UI presents one row per commit aggregating all scanners.
            if (dedup.Count > 0)
            {
                var payload = new ScanRunIngestRequestDto(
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
                    Receipts: dedup,
                    Actor: ctx.Actor);
                var resp = await client.PostScanRunsAsync(payload);
                Console.WriteLine($"[ingest] ScanRuns   → {resp.GetProperty("receiptsUpserted")} receipt(s) ({string.Join(", ", dedup.Select(r => $"{r.Scanner}={r.FindingsCount}"))})");
                // What became of each run's raw output, as the server reports it — "too-large" or a
                // parse error here means the receipt view will have no package list for this scan.
                if (resp.TryGetProperty("runs", out var runs) && runs.ValueKind == JsonValueKind.Array)
                    foreach (var run in runs.EnumerateArray())
                        if (run.GetProperty("rawOutput").GetString() is { } raw && raw != "none")
                            Console.WriteLine($"[ingest] ScanRun    → {run.GetProperty("scanner")} raw output {raw}"
                                + (run.TryGetProperty("packagesScanned", out var p) && p.ValueKind == JsonValueKind.Number ? $", {p.GetInt32()} packages" : "")
                                + (run.TryGetProperty("rawParseError", out var e) && e.ValueKind == JsonValueKind.String ? $" — did not parse: {e.GetString()}" : ""));
            }
            else
            {
                Console.WriteLine("[ingest] ScanRuns   — no scan artifacts to receipt");
            }
        });

    // ----- Cluster deploy -------------------------------------------------
    //
    // Three-step roll, all driven by Tamp.* wrappers:
    //   1. DockerBuildImage — `docker buildx build` against repo root,
    //      tags <registry>/tamp-findings:{sha,latest}.
    //   2. DockerPushImage  — push both tags to the configured registry.
    //   3. Deploy           — `kubectl apply -f deploy/k8s/` then
    //      `kubectl set image deploy/tamp-findings-api api=<image>:<sha>`
    //      followed by `kubectl rollout status` to wait for healthy.
    //
    // The image registry is configurable via TAMP_FINDINGS_REGISTRY (below);
    // reference images by that registry's hostname so the cluster can pull them.
    //
    // KUBECONFIG flows as an env var through Tamp.Kubectl's posture —
    // never as a --kubeconfig CLI flag (keeps the path out of the process
    // table). The Build inherits the env from the user's shell.

    // The registry you PUSH to and the one the CLUSTER PULLS by can differ — a
    // NodePort / insecure registry the local docker daemon trusts for push,
    // versus the name the cluster's container runtime resolves for pull (same
    // backing store, different address). When that is your setup, set both;
    // otherwise ImageDeployRegistry falls back to the push registry.
    //
    // Configure per environment via TAMP_FINDINGS_REGISTRY /
    // TAMP_FINDINGS_DEPLOY_REGISTRY (repo-root .env, gitignored). The defaults
    // target a local registry so a fresh clone builds without extra config.
    [Parameter("Container image registry to build+push to", EnvironmentVariable = "TAMP_FINDINGS_REGISTRY")]
    readonly string ImageRegistry = "localhost:5000";

    [Parameter("Registry name the CLUSTER pulls by (k8s image ref); defaults to the push registry", EnvironmentVariable = "TAMP_FINDINGS_DEPLOY_REGISTRY")]
    readonly string? ImageDeployRegistry = null;

    [Parameter("Container image name (without registry prefix)", EnvironmentVariable = "TAMP_FINDINGS_IMAGE_NAME")]
    readonly string ImageName = "tamp-findings";

    [Parameter("Cluster namespace", EnvironmentVariable = "TAMP_FINDINGS_NAMESPACE")]
    readonly string DeployNamespace = "tamp-findings";

    string ImageTag => Git.Commit is { Length: >= 7 } ? Git.Commit[..7] : "dev";

    // One timestamp per build invocation, shared by the build arg and the OCI label.
    static readonly string BuildTimestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
    // Build/push/inspect tags use the push registry.
    string ImageRefShaTag => $"{ImageRegistry}/{ImageName}:{ImageTag}";
    string ImageRefLatestTag => $"{ImageRegistry}/{ImageName}:latest";
    // The k8s Deployment image ref uses the pull name (falls back to the push
    // registry when ImageDeployRegistry is not set).
    string ImageDeployShaTag => $"{ImageDeployRegistry ?? ImageRegistry}/{ImageName}:{ImageTag}";

    Target DockerBuildImage => _ => _
        .RequiresDocker()
        .Description("Build the multi-stage container image: pnpm build SPA → dotnet publish API → ASP.NET 10 alpine runtime. Tags both :<short-sha> and :latest.")
        .Executes(() =>
        {
            // Tamp.Docker.V27 resolves the docker binary internally — no
            // Tool parameter on the verb. We rely on `docker` being on
            // PATH; Docker Desktop / Rancher Desktop both put it there.
            var plan = DockerCli.Build(s => s
                .SetWorkingDirectory(RootDirectory)
                .SetDockerfile((RootDirectory / "Dockerfile").Value)
                .AddTag(ImageRefShaTag)
                .AddTag(ImageRefLatestTag)
                // TFND-267: stamp the commit and build time into the binary (GET /version reports them) and
                // onto the image as OCI labels, so a running instance can say exactly which build it is.
                .SetBuildArg("GIT_SHA", Git.Commit ?? "")
                .SetBuildArg("BUILD_TIMESTAMP", BuildTimestamp)
                .SetLabel("org.opencontainers.image.revision", Git.Commit ?? "")
                .SetLabel("org.opencontainers.image.created", BuildTimestamp)
                .SetLabel("org.opencontainers.image.source", "https://github.com/tamp-build/tamp-findings")
                // SetLoad puts the image in the local engine's image
                // store so the subsequent Push step has something to
                // tag-and-push. Push-direct skips local but blocks a
                // local smoke `docker run`.
                .SetLoad(true)
                .SetContext("."));
            var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
            if (rc != 0) throw new Exception($"docker build exited with {rc}");
            Console.WriteLine($"[deploy] built {ImageRefShaTag} (+ :latest)");
        });

    Target DockerPushImage => _ => _
        .RequiresDocker().RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .DependsOn(nameof(DockerBuildImage))
        .Description("Push both tags to the configured registry.")
        .Executes(() =>
        {
            foreach (var tag in new[] { ImageRefShaTag, ImageRefLatestTag })
            {
                var plan = DockerCli.Push(s => s
                    .SetWorkingDirectory(RootDirectory)
                    .SetImage(tag));
                var rc = ProcessRunner.Execute(plan, Console.Out, Console.Error);
                if (rc != 0) throw new Exception($"docker push {tag} exited with {rc}");
                Console.WriteLine($"[deploy] pushed {tag}");
            }
        });

    Target Deploy => _ => _
        .RequiresDocker().RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .DependsOn(nameof(DockerPushImage))
        .Description("Apply deploy/k8s/ then pin the api Deployment to the just-pushed image SHA and wait for rollout. KUBECONFIG flows from env.")
        .Executes(() =>
        {
            var kubectlTool = Tool.TryFromPath("kubectl", RootDirectory.Value)
                ?? throw new InvalidOperationException("kubectl not on PATH — install kubectl and point KUBECONFIG at your cluster.");

            // Apply ALL manifests under deploy/k8s/. Today that's just
            // api.yaml; future manifests (NetworkPolicy, HPA, etc.) drop
            // in here without changing the target.
            var applyPlan = KubectlCli.Apply(kubectlTool, s => s
                .SetWorkingDirectory(RootDirectory)
                .AddFile((RootDirectory / "deploy" / "k8s").Value)
                .SetRecursive(true)
                .SetNamespace(DeployNamespace));
            var applyRc = ProcessRunner.Execute(applyPlan, Console.Out, Console.Error);
            if (applyRc != 0) throw new Exception($"kubectl apply exited with {applyRc}");

            // Pin the api container to the just-pushed SHA tag. The apply
            // step uses whatever the YAML says (`:latest`); set-image
            // immediately overrides with the unique SHA so the pod
            // identifier matches the build that produced it. This is the
            // path that lets a fresh `:latest` push trigger a rollout
            // even when imagePullPolicy is honoured.
            var setImagePlan = KubectlCli.SetImage(kubectlTool, s => s
                .SetWorkingDirectory(RootDirectory)
                .SetNamespace(DeployNamespace)
                .SetResource("deployment/tamp-findings-api")
                .SetContainerImage("api", ImageDeployShaTag));
            var setRc = ProcessRunner.Execute(setImagePlan, Console.Out, Console.Error);
            if (setRc != 0) throw new Exception($"kubectl set image exited with {setRc}");

            // Wait for the rollout to finish so Ci/CD knows when the new
            // pod is serving. Default 5m timeout is plenty for a single-
            // replica deployment; bump via Tamp.Kubectl's timeout knob if
            // migrations grow.
            var statusPlan = KubectlCli.RolloutStatus(kubectlTool, s => s
                .SetWorkingDirectory(RootDirectory)
                .SetNamespace(DeployNamespace)
                .SetResource("deployment/tamp-findings-api"));
            var statusRc = ProcessRunner.Execute(statusPlan, Console.Out, Console.Error);
            if (statusRc != 0) throw new Exception($"kubectl rollout status exited with {statusRc}");

            Console.WriteLine($"[deploy] ✓ tamp-findings-api now running {ImageDeployShaTag} in ns/{DeployNamespace}");
        });

    // ScanAll runs nothing itself. It is an aggregate that pulls the scan legs
    // into one plan, and the one thing it must guarantee is that every leg runs
    // whether or not an earlier leg failed (TFND-318).
    //
    // It did not. On 2026-12-10 semgrep.dev started serving p/xss in a shape
    // OpenGrep 2.1.0 rejects (exit 7). SecurityScanOpenGrep threw, and the Tamp
    // executor did what it does after any failure: it went on through the plan
    // but ran ONLY the targets that declare AssuredAfterFailure(), and marked
    // every other one "not run: build already failed". The dogfood log of that
    // run (GitHub run 48594821943) says exactly this:
    //
    //   ==> SecurityScanOpenGrep threw Exception: opengrep exited with 7
    //   ==> SecurityScanRoslyn (not run: build already failed)
    //   ==> SecurityScanSecrets (not run: build already failed)
    //
    // So the secrets scan never ran, Ingest posted a build with no secrets
    // evidence, and tamp-findings sat Blocked on the lab for about three hours.
    // The Roslyn SAST leg was lost the same way, and nobody noticed that one.
    //
    // The legs that DID run are the instructive part. SecurityPipelineBuild
    // declares every one of its collect-stage targets AssuredAfterFailure (its
    // #151 collect stage: one scanner failing must not suppress the others'
    // evidence). SecurityScan and SecurityScanTrivy we inherit untouched, so
    // they kept it; SecurityScanCveSbom's override restates it. But overriding
    // a Tamp target replaces its WHOLE definition, modifiers included, so the
    // overrides of Sbom, SecurityScanOpenGrep and SecurityScanRoslyn silently
    // dropped it, and the two legs that are ours alone (SecurityScanGrype,
    // SecurityScanSecrets) never had it. Nothing warns about either.
    //
    // Tamp has the semantics we need; we were not asking for them. So the fix
    // is that EVERY target ScanAll reaches declares AssuredAfterFailure(). Two
    // rules follow, and only this comment and the ones at each leg keep them:
    //  - a new leg added to the DependsOn below must declare it; and
    //  - an override of a base scanner must restate it, because the override
    //    does not inherit it.
    // Restore (pulled in by SbomDependencies) is the exception: it runs first,
    // and if it fails the legs still run and fail on their own account, which
    // is the honest outcome.
    //
    // Why AssuredAfterFailure and not FailureMode.Continue, which reads like the
    // closer match ("run everything, then report")? Continue is declared on the
    // target that FAILS, so it would have to be on every leg, including the base
    // targets SecurityScan and SecurityScanTrivy, which are Fatal and which we
    // would have to override (copying their bodies) just to change that. A
    // Fatal failure in any of them would still skip every non-assured leg after
    // it. AssuredAfterFailure is declared on the target that must RUN, so a
    // failure anywhere, ours or the base's, cannot skip a leg. It is also what
    // the base already uses for exactly this purpose. Its one side effect: on
    // Ctrl+C, assured targets still run as cleanup within the shutdown grace
    // period (a second Ctrl+C forces the exit). The base's own legs already
    // behave that way.
    //
    // A failure is never turned into a success. The failed leg is recorded as
    // Failed, the build exits non-zero (the first failure's exit code), the
    // summary says "BUILD FAILED — first failed target: <leg>", and the
    // "FAILED (n):" block under it names every leg that failed, with its reason.
    // ScanAll itself is deliberately NOT assured: it reports NotRun when a leg
    // failed, because the aggregate did not succeed. The order is unchanged:
    // DependsOn still puts Sbom before Grype and osv-scanner, which read it.
    Target ScanAll => _ => _
        .DependsOn(nameof(Sbom), nameof(SecurityScanGrype), nameof(SecurityScan), nameof(SecurityScanCveSbom), nameof(SecurityScanTrivy), nameof(SecurityScanSecrets))
        .Description("Run every scan in artifacts/security/. The API process MUST be stopped first — the Roslyn scan rebuilds with /p:NoIncremental=true and will fight a running API for the DLL locks. Follow up with the Ingest target after the API is back up.");

    // Deliberately NOT part of ScanAll. ScanAll's own description says the API
    // process must be stopped first (the Roslyn leg rebuilds and fights the
    // running API for DLL locks) — and DAST needs the exact opposite: a
    // deployed, running target. They're mutually exclusive by nature, so the
    // dynamic scans get their own aggregate.
    Target ScanDast => _ => _
        .DependsOn(nameof(SecurityScanZap), nameof(SecurityScanNuclei))
        .Description("Run the dynamic scans (ZAP + Nuclei) against TAMP_FINDINGS_DAST_TARGET_URL. Requires a DEPLOYED, running target — unlike ScanAll, which requires the API stopped. Follow with Ingest.");

    // Posts ONLY the dynamic-scan artifacts. The full Ingest target sweeps
    // every artifact in artifacts/security — correct when scanning this repo,
    // wrong when the DAST target is somebody else's app, because it would file
    // this repo's SBOM, coverage and SAST findings under that hierarchy.
    // TFND-288: tamp build runs (the former tamp-beacon role). Each tamp invocation in the dogfood job writes its
    // own --events file under artifacts/tamp-events/ (the file is truncated per run, so every step needs its own
    // path); this posts them all as one concatenated NDJSON body. The server keys each run on tamp's runId, so a
    // re-post is idempotent and a re-run of the job adds history.
    AbsolutePath TampEventsDir => Artifacts / "tamp-events";

    Target IngestBuildRuns => _ => _
        .RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .Description("POST every tamp event stream under artifacts/tamp-events/*.ndjson to /ingest/build-run (build status + timing per tamp invocation).")
        .Executes(async () =>
        {
            var files = TampEventsDir.DirectoryExists()
                ? TampEventsDir.GlobFiles("*.ndjson").OrderBy(f => f.Name, StringComparer.Ordinal).ToList()
                : [];
            if (files.Count == 0)
            {
                Console.WriteLine($"[build-run] no event streams under {TampEventsDir}; nothing to post.");
                return;
            }
            if (string.IsNullOrWhiteSpace(IngestToken))
                throw new InvalidOperationException("TAMP_FINDINGS_INGEST_TOKEN is not set.");

            var ctx = BuildIngestContext();
            WarnIfRemote();
            var body = new StringBuilder();
            foreach (var f in files)
            {
                var text = File.ReadAllText(f);
                if (string.IsNullOrWhiteSpace(text)) continue;
                body.Append(text.TrimEnd('\n', '\r')).Append('\n');
            }

            // TFND-298: Tamp.Ingest.V1 0.8.0's PostBuildRunAsync sends the tuple as query parameters, the body
            // verbatim as application/x-ndjson, and returns the typed response.
            var hierarchy = new Tamp.Ingest.V1.IngestHierarchy
            {
                Client = ctx.Client, Project = ctx.Project, Component = ctx.Component, ComponentKind = ctx.ComponentKind,
                Flavor = ctx.Flavor, Version = ctx.Version, CommitSha = ctx.CommitSha, Branch = ctx.Branch,
                BuildId = ctx.BuildId, PullRequestRef = ctx.PullRequestRef,
            };
            using var ingest = new Tamp.Ingest.V1.TampIngestClient(new Uri(IngestUrl), new Secret("TAMP_FINDINGS_INGEST_TOKEN", IngestToken))
            {
                RequestTimeout = TimeSpan.FromSeconds(60),
            };
            Tamp.Ingest.V1.BuildRunIngestResponse result;
            try
            {
                result = await ingest.PostBuildRunAsync(hierarchy, body.ToString());
            }
            catch (Tamp.Http.ApiException ex)
            {
                throw new InvalidOperationException($"[build-run] {(int)ex.StatusCode} {ex.StatusCode}: {ex.ResponseBody}", ex);
            }

            var runs = result.Runs.Select(r => $"{r.Status}{(r.Replaced ? " (replaced)" : "")}");
            Console.WriteLine($"[build-run] {files.Count} stream(s) → {string.Join(", ", runs)}  lines={result.LinesRead} ignored={result.LinesIgnored}");
        });

    Target IngestDast => _ => _
        .RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .Description("POST only the DAST SARIF + scan receipts. Use with the INGEST_CLIENT/PROJECT/COMPONENT overrides when the scan target isn't this repo.")
        .Executes(async () =>
        {
            var ctx = BuildIngestContext() with { Flavor = "deployed" };
            WarnIfRemote();
            Console.WriteLine($"[ingest] target: {IngestUrl}  context: {ctx.Client}/{ctx.Project}/{ctx.Component} ({ctx.Flavor})");
            var client = new IngestClient(IngestUrl, IngestToken);

            await PostSarifAsync(client, ctx, SecuritySarifZapFile, "ZAP");
            await PostSarifAsync(client, ctx, SecuritySarifNucleiFile, "Nuclei");

            var receipts = new List<ScanRunReceiptDto>();
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifZapFile.Value));
            receipts.AddRange(ScanRunReceiptBuilder.FromSarif(SecuritySarifNucleiFile.Value));
            if (receipts.Count > 0)
            {
                var dedup = receipts
                    .GroupBy(r => r.Scanner)
                    .Select(g => g.OrderByDescending(r => r.CompletedAt).First())
                    .ToList();
                var payload = new ScanRunIngestRequestDto(
                    Client: ctx.Client,
                    Project: ctx.Project,
                    Component: ctx.Component,
                    ComponentKind: ctx.ComponentKind,
                    // Receipts attach to the canonical (default-flavor) CV so
                    // the build row aggregates every scanner for the commit.
                    Flavor: null,
                    Version: ctx.Version,
                    CommitSha: ctx.CommitSha,
                    Branch: ctx.Branch,
                    BuildId: ctx.BuildId,
                    PullRequestRef: ctx.PullRequestRef,
                    Receipts: dedup,
                    Actor: ctx.Actor);
                var resp = await client.PostScanRunsAsync(payload);
                Console.WriteLine($"[ingest] ScanRuns   → {resp.GetProperty("receiptsUpserted")} receipt(s) ({string.Join(", ", dedup.Select(r => $"{r.Scanner}={r.FindingsCount}"))})");
            }
        });

    // ----- SonarQube Cloud (TFND-227) --------------------------------------
    //
    // A two-phase scan: Begin before the build, End after the tests, so the scanner collects the MSBuild
    // inputs and the OpenCover coverage. Same shape as tamp-observer. dotnet-sonarscanner is a DLL-based
    // .NET tool that CI installs globally; it is Optional so targets that never scan do not need it.
    // Automatic Analysis must be OFF on the SonarCloud project (it conflicts with a CI-driven scan).

#pragma warning disable CS0649
    [FromPath("dotnet-sonarscanner", Optional = true)]
    readonly Tool SonarTool = null!;
#pragma warning restore CS0649

    [Secret("SonarCloud token", EnvironmentVariable = "SONAR_TOKEN")]
    readonly Secret SonarToken = null!;

    [Parameter("Sonar host URL", EnvironmentVariable = "SONAR_HOST_URL")]
    readonly string SonarHostUrl = "https://sonarcloud.io";

    [Parameter("SonarCloud organization")]
    readonly string SonarOrganization = "tamp-build";

    [Parameter("SonarCloud project key")]
    readonly string SonarProjectKey = "tamp-build_tamp-findings";

    // What SonarCloud is told to leave out. Build tooling is not shipped product code; EF migrations are generated.
    // Stated once because the analysis-coverage denominator (TFND-300) has to leave out the same directories:
    // otherwise build/tools/*.py, which nothing is configured to analyse, reads as an unanalysed language.
    const string SonarExclusions = "build/**,docs/**,**/Migrations/**,**/obj/**,**/bin/**";

    // Directory names the analysis-coverage inventory skips: AnalysisCoverageAccountant's own defaults (restated,
    // because passing a list replaces them), .sonarqube (the scanner's working directory on the nightly run), and
    // each directory in SonarExclusions. The accountant matches by name at any depth; in this repo build/ and docs/
    // exist only at the root and Migrations/ only under Tamp.Findings.Data, so that matches the globs exactly.
    static IReadOnlyList<string> AnalysisCoverageExcludedDirs() =>
        new[] { "bin", "obj", "node_modules", ".git", ".vs", "artifacts", "dist", "out", "packages", "TestResults", ".idea", ".sonarqube" }
            .Concat(SonarExclusions.Split(',').Select(glob => glob.Trim().Replace("**/", "").TrimEnd('*').TrimEnd('/')))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    [Parameter("Minutes IngestSonar waits for SonarCloud to finish analysing this commit before it skips")]
    readonly int SonarWaitMinutes = 10;

    // TFND-300. Returns this commit's analysis once it is the branch's latest; null (having said why) when there
    // is none, when a newer commit has been analysed since, or when SonarWaitMinutes runs out first.
    async Task<SonarAnalysis?> AwaitSonarAnalysisAsync(SonarCloudClient sonar, string branch, string? headSha)
    {
        var deadline = DateTimeOffset.UtcNow.AddMinutes(Math.Max(0, SonarWaitMinutes));
        var head = headSha?[..Math.Min(7, headSha.Length)];
        while (true)
        {
            var recent = await sonar.RecentAnalysesAsync(SonarProjectKey, branch);
            var latest = recent.Count > 0 ? recent[0].Revision?[..Math.Min(7, recent[0].Revision!.Length)] : null;
            switch (SonarAnalysisBinding.Decide(recent.Select(a => a.Revision).ToList(), headSha))
            {
                case SonarBinding.Ready:
                    return recent[0];
                case SonarBinding.NoAnalysis:
                    Console.WriteLine($"[ingest] Sonar      — no analysis for branch '{branch}' in {SonarProjectKey}; nothing to ingest");
                    return null;
                case SonarBinding.Superseded:
                    Console.WriteLine($"[ingest] Sonar      — {head} was analysed, but the latest analysis is now of {latest}; skipping (SonarCloud's results describe that newer commit)");
                    return null;
                case SonarBinding.NotYetAnalysed when DateTimeOffset.UtcNow < deadline:
                    Console.WriteLine($"[ingest] Sonar      — latest analysis is of {latest}, not {head}; waiting for SonarCloud ({(deadline - DateTimeOffset.UtcNow).TotalMinutes:0.0} min left)");
                    await Task.Delay(TimeSpan.FromSeconds(30));
                    break;
                default:
                    Console.WriteLine($"::warning::[ingest] Sonar — SonarCloud had not analysed {head} after {SonarWaitMinutes} min (latest is {latest}); skipping. Nothing from SonarCloud, analysis coverage included, is posted for this build.");
                    return null;
            }
        }
    }

    Target SonarBegin => _ => _
        .Description("Initialize the SonarCloud pre-build phase.")
        .Before(nameof(Compile))
        .Requires(() => SonarToken != null)
        .Executes(() => SonarScanner.Begin(SonarTool, s => s
            .SetProjectKey(SonarProjectKey)
            .SetOrganization(SonarOrganization)
            .SetHostUrl(SonarHostUrl)
            .SetToken(SonarToken)
            // Build tooling is not shipped product code; EF migrations are generated.
            .SetProperty("sonar.exclusions", SonarExclusions)
            // wwwroot/*.js is the browser-side glue (clipboard, <details> menus): the suite is .NET-only, so
            // nothing produces JS coverage and every new line reads as uncovered. It is still analysed for
            // bugs and vulnerabilities (sonar.exclusions does not list it); only the coverage metric skips it.
            .SetProperty("sonar.coverage.exclusions", "build/**,docs/**,**/Migrations/**,src/Tamp.Findings.Web/wwwroot/**/*.js")
            .SetProperty("sonar.cs.opencover.reportsPaths", $"{TestResults.Value}/**/coverage.opencover.xml")
            .SetProperty("sonar.cs.vstest.reportsPaths", $"{TestResults.Value}/**/*.trx")));

    Target SonarEnd => _ => _
        .After(nameof(Compile), nameof(Test))
        .DependsOn(nameof(SonarBegin))
        .Description("Finalize SonarCloud and submit results.")
        .Executes(() => SonarScanner.End(SonarTool, s => s.SetToken(SonarToken)));

    Target Sonar => _ => _
        .DependsOn(nameof(SonarBegin), nameof(Test), nameof(SonarEnd))
        .Description("Full SonarCloud analysis: begin, build + test with coverage, end.");

    // TFND-283: the nightly dogfood run has already tested (its Coverage step), and those TRX + OpenCover reports
    // are what get ingested. `Sonar` re-ran the whole suite under the scanner, costing ~7 minutes and leaving a
    // second set of reports in test-results before ingest, which hid TFND-273. This analyses the build and lets
    // SonarEnd read the reports already there (SonarBegin's reportsPaths globs). It still compiles, because the
    // scanner collects its analysis from the MSBuild run between Begin and End. ci.yml's sonar job has no earlier
    // test run, so it keeps `Sonar`.
    Target SonarReuseTestResults => _ => _
        .DependsOn(nameof(SonarBegin), nameof(Compile), nameof(SonarEnd))
        .Description("SonarCloud analysis reusing the TRX + coverage a previous Test/Coverage run left in artifacts/test-results (no re-test).");

    // Pulls the SonarQube Cloud analysis for THIS commit back into findings (TFND-227): open issues and
    // security hotspots as SonarQube findings (typed bug / code_smell / vulnerability / security_hotspot, so
    // findings routes smells to quality and vulnerabilities to SAST), the quality-gate verdict with its
    // conditions, and a scan-run receipt so the build shows SonarQube as having run. Run it after the Sonar
    // target. It binds to HEAD only: findings picks the latest build by creation order, so ingesting an
    // older analysis would make an older commit look like the newest build. If SonarCloud has not analysed
    // this commit yet it says so and exits cleanly.
    Target IngestSonar => _ => _
        .RequiresNetwork().Capability(CapabilityTier.SideEffectful)
        .Description("Ingest this commit's SonarQube Cloud issues, hotspots and quality-gate verdict into tamp.findings.")
        .Executes(async () =>
        {
            var ctx = BuildIngestContext();
            WarnIfRemote();
            if (string.IsNullOrWhiteSpace(IngestToken))
                throw new InvalidOperationException("TAMP_FINDINGS_INGEST_TOKEN is not set.");
            var branch = ctx.Branch ?? "main";
            var sonar = new SonarCloudClient(SonarHostUrl, Environment.GetEnvironmentVariable("SONAR_TOKEN"));

            // TFND-300: on a push, ci.yml's SonarCloud job analyses this same commit in parallel and may not have
            // finished yet. Wait for it (bounded); never fall back to another commit's analysis.
            var analysis = await AwaitSonarAnalysisAsync(sonar, branch, ctx.CommitSha);
            if (analysis is null) return;

            // Every read below describes the branch's LATEST analysis, so read everything first and confirm the
            // latest is still this commit's before posting any of it.
            var issues = await sonar.OpenIssuesAsync(SonarProjectKey, branch);
            var hotspots = await sonar.OpenHotspotsAsync(SonarProjectKey, branch);
            var gate = await sonar.QualityGateAsync(SonarProjectKey, branch);
            var measures = gate is null ? null : SonarCloudIngestMapper.MapMeasures(await sonar.MeasuresAsync(SonarProjectKey, branch));
            IReadOnlyList<string>? indexed = null;
            try
            {
                indexed = await sonar.IndexedFilesAsync(SonarProjectKey, branch);
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or TaskCanceledException or JsonException)
            {
                Console.WriteLine($"::warning::[ingest] AnalysisCov — could not read SonarCloud's file index ({ex.Message}); analysis coverage will not be posted");
            }
            if (await sonar.LatestAnalysisAsync(SonarProjectKey, branch) is not { } stillLatest || stillLatest.Key != analysis.Key)
            {
                Console.WriteLine($"[ingest] Sonar      — a newer analysis replaced {analysis.Key} while it was being read; skipping rather than mixing two commits' results");
                return;
            }

            var client = new IngestClient(IngestUrl, IngestToken);
            var findings = SonarCloudIngestMapper.MapIssues(issues, SonarProjectKey)
                .Concat(SonarCloudIngestMapper.MapHotspots(hotspots, SonarProjectKey)).ToList();

            var resp = await client.PostFindingsAsync(new IngestRequestDto(
                ctx.Client, ctx.Project, ctx.Component, ctx.ComponentKind, ctx.Flavor, ctx.Version,
                ctx.CommitSha, ctx.Branch, ctx.BuildId, ctx.PullRequestRef,
                ScannerKind.SonarQube, findings, ctx.Actor));
            Console.WriteLine($"[ingest] Sonar      → {findings.Count} finding(s) ({issues.Count} issues, {hotspots.Count} hotspots)  response={resp}");

            var receipts = new[]
            {
                new ScanRunReceiptDto(ScannerKind.SonarQube, ScanRunStatus.Succeeded, analysis.Date, analysis.Date,
                    findings.Count, "SonarQube Cloud", null, $"analysis {analysis.Key}"),
            };
            await client.PostScanRunsAsync(new ScanRunIngestRequestDto(
                ctx.Client, ctx.Project, ctx.Component, ctx.ComponentKind, ctx.Flavor, ctx.Version,
                ctx.CommitSha, ctx.Branch, ctx.BuildId, ctx.PullRequestRef, receipts, ctx.Actor));

            if (gate is { } g)
            {
                var (status, conditions) = SonarCloudIngestMapper.MapQualityGate(g);
                await client.PostQualityGateAsync(new QualityGateIngestRequestDto(
                    ctx.Client, ctx.Project, ctx.Flavor, ctx.Version, ctx.CommitSha, ctx.Branch, ctx.BuildId, ctx.PullRequestRef,
                    status, conditions, analysis.Key, measures, $"sonarcloud:{SonarProjectKey}", analysis.Date, ctx.Actor));
                Console.WriteLine($"[ingest] SonarGate  → {status} ({conditions.Count} condition(s))");
            }

            // TFND-300: analysis coverage. The numerator is every file SonarCloud indexed for this commit (indexed
            // means analysed, findings or not); the denominator is this checkout, inventoried by language. An
            // empty index is a failed read, not a measurement, so it posts nothing rather than "nothing analysed".
            if (indexed is { Count: > 0 })
            {
                var report = new AnalysisCoverageAccountant(RootDirectory, AnalysisCoverageExcludedDirs())
                    .Compute([new CoverageContribution("sonarqube", indexed)]);
                var coverageResp = await client.PostAnalysisCoverageAsync(AnalysisCoverageIngestMapper.Map(report, ctx, analysis.Date));
                var gaps = report.Overall.LanguagesWithFootprintNoAnalyzer;
                Console.WriteLine($"[ingest] AnalysisCov → {report.Languages.Count} language(s), {report.Overall.FilesAnalyzed}/{report.Overall.FilesTotal} files analysed "
                    + $"({string.Join(", ", report.Languages.Select(l => $"{l.LanguageName} {l.PercentAnalyzed}%"))}); gaps: {(gaps.Count == 0 ? "none" : string.Join(", ", gaps))}  response={coverageResp}");
            }
            else if (indexed is not null)
            {
                Console.WriteLine("::warning::[ingest] AnalysisCov — SonarCloud's file index for this analysis is empty; analysis coverage not posted");
            }
        });

    Target Ci => _ => _
        .DependsOn(nameof(Info), nameof(Compile), nameof(Test), nameof(Coverage))
        .Description("Local CI: build, test, coverage. Run ScanAll for the full ingestion sweep.");

    // ----- Helpers ---------------------------------------------------------

    IngestBuildContext BuildIngestContext()
    {
        // Walking up the solution → per-csproj decomposition is V2 work.
        // For now, treat the whole repo as one ingestable component named
        // "tamp.findings"; specific scanners can override at adapter time
        // if their output addresses individual projects.
        var sha = Git.Commit;
        var version = $"0.1.0-alpha+{(sha is null ? "local" : sha[..7])}";
        return new IngestBuildContext(
            Client: IngestClientOverride ?? "tamp-build",
            Project: IngestProjectOverride ?? "tamp-findings",
            Component: IngestComponentOverride ?? "tamp-findings",
            ComponentKind: "solution",
            Flavor: "net10",
            Version: version,
            CommitSha: sha,
            Branch: Git.Branch,
            BuildId: IsLocalBuild ? "local" : Environment.GetEnvironmentVariable("CI_BUILD_ID"),
            PullRequestRef: null,
            Actor: ResolveIngestActor());
    }

    // tamp 1.15.2 (#77) exposes the resolved worker identity on the build itself,
    // so we read TampBuild.WorkerActor directly rather than re-deriving it. This
    // closes our FRICTION #3 and removes any drift from tamp's own resolution
    // (precedence TAMP_WORKER_ID → CI actor → git author → human:<login>).
    // WorkerActor is (Id, Kind) with Kind "agent"|"human"; the ingest wire wants
    // "Agent"|"Human" (the API's IngestActorKind names), so title-case it.
    IngestActorDto? ResolveIngestActor()
    {
        var (id, kind) = WorkerActor;
        if (string.IsNullOrWhiteSpace(id)) return null;
        var actorKind = kind.Equals("agent", StringComparison.OrdinalIgnoreCase) ? "Agent" : "Human";
        return new IngestActorDto(id, actorKind);
    }

    async Task PostSarifAsync(IngestClient client, IngestBuildContext ctx, AbsolutePath path, string label)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine($"[ingest] {label,-10} — file not found at {path.Value}, skipping");
            return;
        }
        // TFND-136: only FAILURES are findings. axe-core reports what it
        // checked as well as what it found — a clean page produced 221 results,
        // 164 kind=pass and 57 kind=notApplicable, and every one of them was
        // ingested as an accessibility finding. That is the product's own
        // thesis inverted: a count of zero means nobody looked, and a count of
        // 221 that means everything passed sends a reader to the worst-looking
        // screen on the board to find nothing wrong.
        //
        // Filtered here rather than in the mapper so the receipt builder cannot
        // disagree with the findings about what the scan produced.
        var log = SarifResultKindFilter.LoadFailuresOnly(path, out var notFailures);
        if (notFailures > 0)
            Console.WriteLine($"[ingest] {label,-10} — {notFailures} passing/not-applicable result(s) are not findings, skipped");

        var totalPosted = 0;
        // TFND-276: fill in the flagged lines from this checkout where the SARIF
        // has no snippet. One reader per file so each source file is read once.
        var sources = new SourceSnippetReader(RootDirectory.Value);
        foreach (var payload in SarifIngestMapper.Map(log, ctx, sources))
        {
            var resp = await client.PostFindingsAsync(payload);
            totalPosted += resp.GetProperty("findingsInserted").GetInt32() + resp.GetProperty("findingsUpdated").GetInt32();
            Console.WriteLine($"[ingest] {label,-10} → scanner={payload.Scanner,-12} +{resp.GetProperty("findingsInserted")} ~{resp.GetProperty("findingsUpdated")} ↺{resp.GetProperty("findingsReopened")} ✓{resp.GetProperty("findingsClosed")} ⊘{resp.GetProperty("findingsSuppressed")}");
        }
        if (totalPosted == 0)
        {
            Console.WriteLine($"[ingest] {label,-10} — file present but no findings to post");
        }
    }
}
