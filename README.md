# tamp.findings

Self-hosted security/quality dashboard built on the [Tamp](https://github.com/tamp-build/tamp) ecosystem.

It ingests SARIF, SBOMs, coverage, and test results from any CI pipeline, scores each build against a configurable risk policy, and produces federal-ready evidence — CISA SSDF attestation, VEX, POA&M, KEV exposure, VDP, SLSA/in-toto provenance — for the work you ship.

> ## ⚠️ Status: Alpha
>
> tamp.findings is currently **Alpha**. We are still fleshing out the entity
> relationships, project structure, and overall data model — **expect the
> data/entity model to change**, including breaking schema, migration, and API
> changes, with no backward-compatibility guarantees between builds.
>
> Don't build anything load-bearing on the current shapes yet. We'll move to
> **Beta** once the entity model and project structure are solidified.

![tamp.findings project hub — the status strip (risk score, coverage, tests, ship gate), the score trend and per-category breakdown, and the ship-gate rail with a Pass/Fail/N-A verdict and observed value for every gate](docs/dashboard-overview.png)

> Tracked internally in YouTrack project **TFND** — epic **TFND-1**, federal-readiness epic **TFND-24**. GitHub Issues is disabled on this repo (the internal tracker is canonical).
>
> Tamp ecosystem gaps (missing wrapper, wrapper bug, framework feature) file as **TAM-NNN** against the canonical contract.

---

## What it does

| Surface | What you get |
|---|---|
| **Risk score** | 10-category weighted-sum against a configurable policy. Green ≤10 · Yellow ≤25 · Orange ≤50 · Red ≤100. |
| **Risk rings** | Concentric donut: coverage · code quality · SBOM · secrets · licenses · IaC. Click any segment to drill. |
| **Acceptance gates** | Four-valued (Pass/Fail/Unknown/N/A) blockers per build: `kevExposure`, `anyCves`, `criticalCves`, `highCves`, `criticalSast`, `highSast`, `criticalDast`, `highDast`, `criticalIac`, `verifiedSecrets`, `deniedLicenses`, `baseImageAge`, `testFailures`, `buildRunSucceeded`, `coverageRegression`, `coverageFloor`, `sbomAge`, `poamPastDue`, `noUnmapped`, `adrConformance`. A gate whose scan never ran is Unknown, not clean — the CVE/KEV gates need a dependency (SCA) scan, not just an SBOM. `buildRunSucceeded` (the latest tamp build run must have succeeded; no run posted is Unknown) is off in every shipped template. |
| **CISA KEV gate** | Daily sync of the [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (M-22-09 / BOD 22-01). |
| **VEX** | Per-project CycloneDX-VEX 1.5+ statements. Suppresses matching vulns from CVE counts and the KEV gate. |
| **POA&M** | NIST SP 800-53 CA-5 / FedRAMP Plan of Action & Milestones with lifecycle + past-due gate. |
| **SSDF attestation** | `/projects/{id}/ssdf-attestation` produces a print-ready CISA SSDF (NIST SP 800-218) doc with PO/PS/PW/RV practices auto-populated from ingest data. JSON export for FedRAMP packages. |
| **VDP** | Per-project Vulnerability Disclosure Policy metadata. Drives SSDF RV.3.1 evidence. |
| **SBOM provenance** | Accepts SLSA / in-toto / DSSE attestations. Drives SSDF PS.2.1 evidence. |
| **Hierarchical browse** | Overview → Client → Project → Build drill-down. Project gear opens settings dialog (policy, gates, VEX, POA&M, VDP). |

## Architecture

- **Backend** — .NET 10 ASP.NET Core minimal API · EF Core 10 · Npgsql (`EnableDynamicJson` for typed-POCO jsonb)
- **Frontend** — Blazor Server (.NET 10 Razor Components; per-page `@rendermode InteractiveServer`, static render for print targets like the SSDF attestation). Served **in-process by the API** via `MapRazorComponents<App>` — one deployable, no separate SPA. Styling is hand-authored CSS with design tokens (`tokens.css`); no CSS or JS framework. _(The prior React 19 / Vite SPA was retired in TFND-128.)_
- **Auth** — GitHub OAuth (cookie session) · bearer-token ingest (`cli_` / `prj_` prefixes, SHA-256 hashed)
- **DB** — PostgreSQL. Migrations applied on startup.
- **Built with the Tamp ecosystem** — `Tamp.Security.Pipeline`, `Tamp.Sarif`, `Tamp.Sbom`, `Tamp.OpenGrep`, `Tamp.Trivy`, `Tamp.OsvScanner.V2`, `Tamp.DotNetCoverage.V18`, `Tamp.Eslint.V9`, JetBrains ReSharper CLI. Dogfooded — `tamp.findings` ingests its own scan results via the same `/ingest/*` endpoints any other consumer would use.

## Hierarchy model

`Client → Project → Build`. A **build IS a ComponentVersion**, keyed on `(project, flavor, version)` — the `Flavor` is a case-insensitive string tag (e.g. `net10`, `web`), not its own tier. Risk policy, acceptance gates, VEX, POA&M, and VDP scope to **Project**. Per-build evaluation operates on the latest canonical build per `(project, flavor)`. _(The former Component tier was collapsed in TFND-205: evidence anchors straight to the project; ingest still accepts a `component` field for wire compatibility but no longer models it.)_

## Layout

```
src/
  Tamp.Findings.Domain/      POCOs + risk policy + gate evaluator (no I/O)
  Tamp.Findings.Data/        EF Core DbContext, migrations, Npgsql jsonb mapping
  Tamp.Findings.Application/ Authorization, queries, commands, audit — the one
                             place access is decided (ADR 0002)
  Tamp.Findings.Web/         Blazor Server RCL — every screen
  Tamp.Findings.Api/         Minimal API host — endpoints, auth, ingest; hosts Web.
                             Scheduled work runs here as hosted BackgroundService
                             workers; approvals are PendingApproval rows (ADR 0005,
                             which removed Elsa)
build/                       Nuke build (security pipeline + ingest target)
docker/                      docker-compose.dev.yml with bundled Postgres
docs/                        ADRs, the redesign hand-off, attestation artifacts
```

## Quick start (dev)

```powershell
# 1. Postgres (Docker compose, port 5544)
docker compose -f docker/docker-compose.dev.yml up -d

# 2. GitHub OAuth — register an OAuth app, then:
$env:GITHUB_CLIENT_ID = "<your-app-client-id>"
$env:GITHUB_CLIENT_SECRET = "<your-app-secret>"
$env:GITHUB_BOOTSTRAP_ADMIN_LOGIN = "<your-github-login>"

# 3. App + API on :5080 (migrations apply on startup)
dotnet run --project src/Tamp.Findings.Api/Tamp.Findings.Api.csproj
```

Open <http://localhost:5080/>. Sign in via GitHub. On a fresh instance the first sign-in claims the
administrator seat, and either credential does it: signing in as `GITHUB_BOOTSTRAP_ADMIN_LOGIN`, or
presenting the **setup token** printed at startup while the seat is unclaimed. The claim is
once-only — afterwards the token is disarmed and later arrivals need an administrator's approval.

There is no separate front-end dev server. The UI is Blazor Server, served by the same host as the API
— one process, one port. The React SPA that used to run at :5173 was retired by TFND-128; see
[docs/redesign/RETIREMENT.md](docs/redesign/RETIREMENT.md) for where each of its screens went.

## Ingest

The full egress contract is published as the **`tamp-ingest-v1`** spec via the [inter-agent](https://github.com/BrewingCoder/claude.interAgentComs) server so any Tamp ecosystem consumer can target it.

Eight endpoints, all bearer-token gated:

| Endpoint | Source |
|---|---|
| `POST /ingest/sbom` | CycloneDX 1.4 / 1.5 SBOM |
| `POST /ingest/sbom-snapshots/{id}/provenance` | SLSA / in-toto / DSSE attestation |
| `POST /ingest/findings` | SARIF 2.1.0 (any scanner) |
| `POST /ingest/coverage` | OpenCover · lcov · cobertura |
| `POST /ingest/test-results` | TRX · vitest junit |
| `POST /ingest/scan-runs` | Per-scanner receipts (ran clean vs never ran) |
| `POST /sbom-vulnerabilities/upsert` | OSV-Scanner CVE rows |
| `POST /ingest/container-image` | Image + base-image metadata (Tamp.Trivy `InspectImage`) |

There are more than the eight above (quality gate, analysis coverage, posture, conformance, diagnostics, scan usage, and raw `.trx` / JUnit / Cobertura / OpenCover variants); `/openapi/v1.json` is the complete, current list.

**Build identity is the commit.** Always send `commitSha`, and the same one for every piece of evidence from a build: one commit is one build whatever version string is stamped on it, and two commits are two builds even if they share a version string. **Every ingest response says what was stored and where** — counts, ids, and a `build` object (`componentVersionId`, `versionString`, `commitSha`, `flavor`, `branch`, `pullRequestRef`) naming the build the evidence landed on. Log that, not what you sent, and check its `commitSha` matches yours. Each route's response schema is declared in `/openapi/v1.json`.

**Read back what landed.** The token that posted a commit can ask what the server holds for it: `GET /ingest/builds/{commitSha}` (full sha or a 7+ character prefix) returns each build of that commit with a summary per kind of evidence — coverage (percentages plus how many modules, source files and classes were stored), test results (totals plus suites and cases stored), SBOM (components, vulnerabilities, provenance), findings per scanner (total, open, open by severity), scan receipts, quality gate, container image, analysis coverage and scan usage. A section that is `null` (or an empty list) was not stored. Summaries only — no finding bodies, file paths or source. A `prj_*` token reads its own project; a `cli_*` token names the project with `?project=`. `?flavor=` and `?pullRequestRef=` narrow to one build context. Anything outside the token's scope is a 404, and the read never creates a project.

```bash
curl -s -H "Authorization: Bearer $TAMP_FINDINGS_INGEST_TOKEN" \
  "$TAMP_FINDINGS_URL/ingest/builds/$(git rev-parse HEAD)?project=my-project"
```

A `cli_*` token authorizes ingest under any project beneath one client; a `prj_*` token is locked to one project. Mint on the project's Ingest tokens tab (Settings > Ingest tokens); store in repo-root `.env` as `TAMP_FINDINGS_INGEST_TOKEN=cli_...` (gitignored). The Nuke build picks it up automatically — copy [`.env.example`](.env.example) to get started.

**Leave `TAMP_FINDINGS_URL` unset locally.** Unset, the build defaults to `http://localhost:5080`, so an ingest target run by accident writes to the instance on your own machine rather than to a shared one — the safe target should be the one you get without thinking about it. Set it (with a matching token minted on *that* instance) only for a deliberate roll to the cluster, and comment it back out afterwards. The build prints a banner whenever it is posting anywhere that is not localhost, so a forgotten setting is visible rather than silent.

## Agent access (MCP)

The instance serves an [MCP](https://modelcontextprotocol.io) endpoint at `/mcp`, so an agent can pull findings and code context while it is fixing something instead of being pasted a screenshot of them. Seventeen of its nineteen tools are reads; the two that are not cannot touch evidence.

**Off by default.** An administrator turns it on under **System > Instance settings**, and that switch is the kill switch: turning it off closes the door in one action without revoking anything, so tokens survive a pause.

Tokens are minted per project under **Settings > Agent access**:

```
claude mcp add --transport http tamp-findings https://findings.example/mcp \
  --header "Authorization: Bearer mcp_..."
```

| Tool | Answers |
|---|---|
| `list_scope` | Which clients and projects this token reaches |
| `get_gate` | Whether the latest build is clear to ship, and which gates block it — with the evaluator's own reasons |
| `get_score` | The risk score, its band, and which categories are costing it |
| `get_score_category` | What is behind one category — the scorer's own worklist for the same build, with its figures beside it. Paged |
| `list_builds` | Recent canonical builds, each scored and gated, so a regression reads differently from a standing problem |
| `get_findings` | Open findings on the latest canonical build, worst first, filterable by severity / scanner / commit / path |
| `get_finding` | One finding in full, with surrounding source where the instance holds it |
| `get_dependencies` | A project's newest SBOM as packages plus flat parent→child edges, advisories attached — each package dev or runtime, direct or transitive, and what pulls it in. Paged |
| `get_outdated_rollup` | Outdated packages across every project in scope, grouped, with what an upgrade of each direct dependency could clear. Agrees with `get_score_category`. Paged |
| `get_suppressions` | What has already been muted and why — suppressions and VEX together |
| `get_suppression_sets` | The named suppression sets attached to a project or its client — justification, owner, review date, rule + path entries |
| `get_controls` | Which compliance controls the project owns, inherits or has ruled out — and which are still unmapped |
| `list_poams` | Open POA&M items, their owners and dates — the answer to "why is this still open" |
| `get_conformance` | ADR-conformance verdicts: claims checked against the project's own decision records |
| `get_quality` | Tests and coverage for the latest canonical build |
| `get_license_worklist` | Packages whose licence nobody could classify — the evidence-gathering an agent is good at |
| `get_posture` | Branch protection, required reviews, signed commits, org 2FA |
| `get_policy` | Gates, thresholds, enforcement — and which layer imposed each value |
| `create_project` | Create a project in the token's client (Architect-roled tokens; not reversible) |
| `harden_gate` | Tighten one gate — never loosen. Needs the instance to allow agent policy authoring |

Three properties worth stating, because they are the design:

- **Cannot touch evidence, and cannot make a build easier to ship.** An agent that could file a suppression could retire the finding it was asked to fix, so it cannot. The two writes it has are narrow: creating a project, and *tightening* a gate — never loosening one, disabling one, or lowering enforcement. Gate hardening is additionally off until an administrator allows it (**System > Instance settings**), and closed outright when the deployment locks enforcement through configuration.
- **Scoped down, never up.** A project token sees that project and its builds, never a sibling project; a client token sees that client's whole tree. Nothing reaches another client.
- **Same authorization as a person.** A token carries a `ProjectRole` and every read goes through the same `CapabilityEvaluator` a human's does — the tools do not have their own rules to get wrong. `InfoSecOfficer` cannot be minted, because it carries `AcceptRisk` and an agent must not be a route around an Authorizing Official's signature.

Tokens expire (90 days by default), the plaintext is shown once, and minting and revoking are both recorded as access-class audit entries.

**Putting agents on an instance for the first time?** [`docs/AGENT-ACCESS.md`](docs/AGENT-ACCESS.md) is the runbook — one token per agent, picking the scope and role, verifying the blast radius before you hand it over, and what not to ask an agent to do with it.

## Base-image age

A base image is usually the largest single source of inherited CVEs in a deployed artefact — and unlike a package it is one line in a Dockerfile, which makes it the highest leverage per fix available.

`POST /ingest/container-image` records what a build produced and what it was built on. The producer is `Tamp.Trivy`'s `InspectImage` (TAM-282), which reads an image's config with `--scanners ""` — no vulnerability database, no scan, just the metadata.

The age feeds a `baseImageAge` risk category (federal policy) and a `baseImageAge` gate, and shows on the project hub next to the scan receipts.

**Name your base image explicitly.** The OCI annotation that identifies it (`org.opencontainers.image.base.name`) is usually absent — neither the official .NET images nor Alpine carry it — so pass `baseImageReference` from your build and inspect that reference too, for its publish date. It is the string already in your `FROM` line.

It is never guessed from layer history. A guessed base image would arrive on this dashboard as a fact, and the gate reads **Unknown** instead — distinguishing "no image was inspected" (add the step) from "an image was inspected but its base could not be identified" (name it), because those call for different fixes.

Age is measured **at the build**, not against today, so the number does not drift upward every time the page is opened.

## Costs & licences

Per project, under **Costs & licences**: what the dependencies oblige you to, and what they cost.

**Licence obligations** classify every package in the newest SBOM of each component into permissive / weak copyleft / strong copyleft / denied, deduplicated by package — the same dependency in three components is one obligation, not three. Only the ones that place a condition on shipping are listed; permissive is the majority and is not the question. A blank licence field is **Unknown**, which is treated as an obligation rather than a pass: nobody looked is not the same as nothing to see.

**Paid components** match SBOM packages to a registry of commercial vendors by package prefix — `Telerik.`, `Syncfusion.`, `DevExpress.` and a dozen more ship built in, and administrators add their own under **System > Paid components**. A prefix rather than a package list, because these vendors ship dozens of packages under one subscription and the set changes every release. Matches also show as a `$` on the SBOM spine, so the "should we keep this dependency" decision includes "this one renews".

**Costs ship blank, deliberately.** A list price seeded here would be this product asserting something about your budget while having no idea what you negotiated — and list prices are famously not what anyone pays. An administrator enters the contract figure, and the screen says why it is empty until they do. What is seeded is only what is stable and checkable: vendor, product, package prefix, licensing model, and a link to the vendor's own pricing page.

Everything the totals do is bounded by what the product actually knows:

- Per developer seat, never multiplied by a team size it would have to guess.
- Unpriced products are **counted and excluded**, so the total reads as a floor rather than as complete.
- Currencies are reported separately, never converted at a rate this product invented.
- A figure older than a year is flagged stale, and re-saving it unchanged does not refresh the date.

## Operating it

[`docs/OPERATIONS.md`](docs/OPERATIONS.md) covers the operational surface: the two health probes and why liveness deliberately does not check the database, `pg_dump` cadence and restore (storage is BYO Postgres, so the image does not own the backup story), the retention window and what it refuses to delete, and which log lines are worth alerting on.

**Which build is running:** `GET /version` (anonymous) returns the product version, the git commit and the build time; every response also carries an `X-Tamp-Findings-Version` header, and the OpenAPI `info.version` matches. Quote it when reporting an issue. See [`docs/VERSIONING.md`](docs/VERSIONING.md), which also covers how the ingest contract stays compatible across server versions.

Two probes, and the difference matters: `GET /health` answers "is the process alive" and never touches the database — a failing liveness probe restarts the container, and restarting an application because Postgres is down turns an outage into a crash loop. `GET /ready` checks the database and returns 503 with a reason, so an orchestrator pulls the instance out of the load balancer instead.

## Federal-readiness coverage

| NIST SSDF (SP 800-218) practice | Evidence |
|---|---|
| **PO.3.1** Toolchains | Scan-run receipts — which scanners produced output |
| **PO.4.1** Security criteria | Acceptance gates + risk policy |
| **PS.2.1** Release integrity | SLSA / in-toto / DSSE provenance attestation |
| **PS.3.2** SBOM | CycloneDX ingest per build |
| **PW.5.1 / PW.7.1** Secure coding | SAST findings + severity gates |
| **PW.8.1** Test executable code | Test results + coverage |
| **PW.9.1** Secure defaults | IaC misconfiguration findings (Trivy) |
| **RV.1.1** Vuln detection | OSV-Scanner + KEV cross-reference |
| **RV.1.2** Triage + remediate | POA&M lifecycle |
| **RV.3.1** Coordinated disclosure | Per-project VDP metadata |
| **RV.3.2** Risk acceptance | VEX statements + POA&M RiskAccepted |

Organizational practices that aren't introspectable from automated evidence (PO.1.1, PO.2.1, PO.5.1, PS.1.1, PW.1.1, PW.2.1, PW.6.1, RV.2.1) are flagged **Manual** so a human signatory attests them from procedure artifacts outside the tool.

## Build runs (formerly `tamp-beacon`)

`tamp-beacon` was retired on 2026-12-09 ([ADR 0028](https://github.com/tamp-build/tamp/pull/184)). Its job, build status and timing, now lives here as evidence on the build. Tamp's `--events` NDJSON stream is posted raw to `POST /ingest/build-run` (TFND-288). Each tamp invocation becomes a build run with its outcome and per-target timings. An optional `ciRunUrl` query parameter (absolute https, at most 512 characters) links the run to the CI run that produced it, and the Build history page links each run to it. The project's **Build history** page shows pass/fail, the duration trend and the slowest targets. The optional `buildRunSucceeded` gate is off in every template.

## Repo conventions

- `.mcp.json` is gitignored — contains the shared inter-agent token. Each developer drops their own per [`AGENT_INSTRUCTIONS.md`](https://github.com/BrewingCoder/claude.interAgentComs/blob/main/AGENT_INSTRUCTIONS.md).
- `.env` is gitignored — holds the per-developer ingest token. [`.env.example`](.env.example) documents the shape; local is the default and the cluster is an explicit, temporary opt-in.
- Default branch `main`. CI workflow lands with TFND-40.

## License

[MIT](LICENSE), the same as the rest of the Tamp ecosystem.
