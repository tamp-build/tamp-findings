# Source hosts: implementation plan

**Status:** delivered, 2026-12-10. All four phases are merged and deployed to the lab; see *Delivery record* at the end for what shipped, what deviated from this plan, and which "done when" conditions are still open.
This document is the plan as approved. The decisions themselves are recorded in [ADR 0020](../adr/0020-source-hosts-never-read-registry-allowlist.md).
**Goal:** tamp-findings works with any source-control server, including private and fully air-gapped ones: GitHub, GitHub Enterprise Server, Forgejo/Gitea, GitLab, Azure DevOps Server, Bitbucket Data Center, and anything else through operator-supplied templates.

## Rule the design rests on

**Findings never reads from source control.** Code shown on a finding comes from the scanner's ingest context or the build's coverage report. Source hosts are used for two things only: links that open in the viewer's browser, and an optional status posted back to a commit. This is why private repos work, and it must stay true.

## Decisions taken

| # | Decision | Choice |
|---|---|---|
| 1 | Registry scope | Instance-level, managed by the instance admin. Per-client scoping can be added later. |
| 2 | Who sets a project's repo | A human only, as today. The field also decides where findings writes. |
| 3 | Generic template kind | Included in phase 1. |
| 4 | Records | A new ADR, plus this epic with one child per phase. |

## What is GitHub-only today

| Coupling | Where | Hardcoded |
|---|---|---|
| File links | `FindingCodeQuery.Permalink`, reused by `SecretProvenance.Permalink` | `https://github.com/{o}/{r}/blob/{sha}/…` |
| Compare links | `FindingHistory.razor` | `https://github.com/…/compare/a...b` |
| Path cleanup | `SecretProvenance.cs` | strips only `/home/runner/work/` |
| Project field | `Project.GitHubRepository` | exactly `owner/repo` |
| Write-back | `GitHubCheckPublisher`, `GitHubAppTokens`, `ApplicationServiceCollectionExtensions` | `https://api.github.com/`, one instance-wide GitHub App |
| CI run link | `CiRunUrlValidator` | https only |
| Sign-in | `AuthExtensions`, `DynamicSchemes` | GitHub OAuth endpoints fixed to github.com |
| Internet feeds | `KevFeedSyncService`, `MaliciousPackageFeedSyncService`, `SbomEnrichmentService` | cisa.gov, googleapis.com, api.nuget.org |

## Target model

### SourceHost (new entity, instance-level)
- `Id`, `Name`, `Kind`, `WebBaseUrl`, `ApiBaseUrl?`, `Enabled`
- `Kind`: `GitHub`, `GitHubEnterprise`, `Forgejo` (covers Gitea), `GitLab`, `AzureDevOps`, `BitbucketDataCenter`, `Generic`
- `Generic` only: `FileTemplate`, `CommitTemplate`, `CompareTemplate`, with placeholders `{repo}`, `{sha}`, `{path}`, `{line}`, `{endLine}`, `{from}`, `{to}`
- `RunnerRoots`: path prefixes stripped from absolute scanner paths; each kind has defaults
- Phase 3 adds `StatusCredentialProtected` and `StatusEnabled`
- `github.com` is seeded and cannot be deleted
- The registry is the allowlist: findings links to, and calls, registered hosts only
- Changes are audited as `AuditClass.Access`

### Project
- `SourceHostId?` + `RepoPath?` replace `GitHubRepository`
- `RepoPath` is free-form: `owner/repo`, `group/sub/project`, `collection/project/repo`, `KEY/repo`
- The settings UI accepts a pasted repo URL and resolves it by longest matching `WebBaseUrl`; an unregistered host is refused with a message naming the admin page
- Migration: every non-null `GitHubRepository` becomes host `github.com` + the same path

### Link builders
One `ISourceHostLinks` implementation per kind; pure functions with table-driven tests.

| Kind | File at commit | Compare |
|---|---|---|
| GitHub / Enterprise | `{base}/{repo}/blob/{sha}/{path}#L10-L20` | `{base}/{repo}/compare/{from}...{to}` |
| Forgejo / Gitea | `{base}/{repo}/src/commit/{sha}/{path}#L10-L20` | `{base}/{repo}/compare/{from}...{to}` |
| GitLab | `{base}/{repo}/-/blob/{sha}/{path}#L10-20` | `{base}/{repo}/-/compare/{from}...{to}` |
| Azure DevOps Server | `{base}/{coll}/{proj}/_git/{repo}?path=/{path}&version=GC{sha}&line=10&lineEnd=21` (end is the line *after* the range, as the web UI spells it) | `{repoUrl}/branchCompare?baseVersion=GC{from}&targetVersion=GC{to}` |
| Bitbucket Data Center | `{base}/projects/{key}/repos/{repo}/browse/{path}?at={sha}#10-20` | `{repoUrl}/compare/commits?sourceBranch={to}&targetBranch={from}` |

**Verification as shipped** (details in the doc comments of `Domain/SourceHosts/SourceHostLinks.cs`):

| Kind | Checked against | Result |
|---|---|---|
| GitHub / Enterprise | github.com public repo; byte-identity tests against the pre-307 function | verified; Enterprise assumed to share the web routes |
| Forgejo / Gitea | code.forgejo.org, then the lab Forgejo | verified, including a live PocketParlour finding |
| GitLab | gitlab.com, project two groups deep | verified |
| Bitbucket Data Center | a public 8.19 instance | file and commit verified; compare route exists, but raw commit ids could not be confirmed without an account |
| Azure DevOps Server | **nothing live** (no public repository reachable) | follows the GitLens provider's forms; **unverified** |

The plan required every builder to be verified before merge. Azure DevOps and the Bitbucket compare link fell short of that and shipped anyway: neither is used on the lab, and an operator who finds one wrong can register the host as Generic with templates.

## Phases

### Phase 1: registry, links, project field, http CI links
No credentials and no outbound calls. Fixes PocketParlour.
1. ADR: source hosts, the never-read rule, the registry as allowlist.
2. `SourceHost` entity, migration, seed of `github.com`.
3. Admin UI and API for hosts (System admin area), audited.
4. `Project.SourceHostId` + `RepoPath`; data migration from `GitHubRepository`; settings UI takes a pasted URL.
5. `ISourceHostLinks` for all seven kinds; replace the three hardcoded link sites.
6. Path cleanup uses the host's `RunnerRoots`.
7. `CiRunUrlValidator`: http allowed when the origin matches a registered host; otherwise https only, as today.
8. `GitHubCheckPublisher` reads the new fields and publishes only for kind `GitHub`. Behaviour for tamp-build is unchanged.

**Done when:** a PocketParlour finding links to the right file and line on the lab Forgejo; tamp-build links and checks are byte-identical to before; integration tests cover the migration.

### Phase 2: GitHub Enterprise Server
1. Check publisher uses the host's `ApiBaseUrl` (`{base}/api/v3`); GitHub App settings move from instance-wide to per host.
2. GitHub OAuth identity provider gets a base URL, so Enterprise Server users can sign in.

**Done when:** tests prove both against a stubbed Enterprise base URL. No live Enterprise Server is available on the lab.

### Phase 3: commit-status publishers
1. `ICommitStatusPublisher` per kind: Forgejo, GitLab, Azure DevOps Server, Bitbucket Data Center.
2. Common payload: state, name, short description, link back to findings. GitHub keeps its richer check run.
3. Credential per host, encrypted with the existing provider-secret key ring (the pattern `GitHubAppPrivateKeyProtected` uses). Never returned by any API.
4. Reuses `CheckPublishQueue`, so ingest never waits on the git server.
5. Private CAs are trusted through the container trust store. No "skip TLS verify" option.
6. Documented alternative for sites that forbid findings calling the git server: the pipeline runs the gate CLI (ADR 0004) and sets its own status.

**Done when:** a PocketParlour build shows a findings status on its commit in the lab Forgejo.

### Phase 4: offline feeds (air-gap, not source control)
1. Configurable URL for the KEV feed, the malicious-package feed and NuGet enrichment, so each can point at an internal mirror.
2. A switch to turn each off, with the affected gate reading "not measured", never "pass".
3. Offline import of a feed file by the admin.

**Done when:** the instance starts and scores with all outbound internet blocked, and says plainly which inputs are stale.

## Out of scope
- Reading or cloning source from any host.
- Auto-creating hosts or auto-setting a project's repo from ingest.
- Per-client host registries.

## Risks
- **Link formats differ by server version.** The Generic kind is the escape hatch; an operator can override any kind with templates.
- **Azure DevOps paths have three parts and optional collections.** `RepoPath` parsing needs its own tests.
- **Migration touches every project with a repo set.** Covered by an integration test and a before/after comparison on the lab.

## Delivery record

| Phase | Ticket | PR | Notes |
|---|---|---|---|
| 1 | TFND-307 | #180 | ADR 0020. `GitHubRepository` renamed to `RepoPath`, with existing rows mapped to github.com. Lab Forgejo registered and all 20 PocketParlour projects mapped. |
| 2 | TFND-308 | #182 | `ApiBaseUrl` arrived here, not in phase 3. The instance GitHub App moved onto the github.com host. Enterprise users are keyed `{server}#{id}`, and a login already taken by another account is refused (`login_taken`). |
| 3 | TFND-309 | #183 | Forgejo, GitLab, Azure DevOps, Bitbucket DC statuses. Token encrypted per host. "Could not measure" posts a failing state on every kind. |
| 4 | TFND-310 | #179 | KEV, malicious-package, NuGet and npm feeds configurable, switchable and importable offline. A disabled or stale feed turns a pass into Unknown. |
| — | TFND-311, 312, 313 | #178, #177, #181 | Found on the way: unstated quality-gate source, the .NET 10.0.16 restore pins, host-neutral link labels. |

**Done-when conditions still open:**
- **Phase 2:** never exercised against a live Enterprise Server; stubbed only, as planned.
- **Phase 3:** no status posted to the lab Forgejo yet. It needs a `write:repository` token and the instance URL set.
- **Phase 4:** "starts and scores with all outbound internet blocked" is covered by tests and configuration, not by a run with egress actually blocked.
