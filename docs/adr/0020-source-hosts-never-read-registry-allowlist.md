# ADR 0020: Source hosts — findings never reads source control, and the registry is the allowlist

* Status: Accepted (2026-12-10)
* Date: 2026-12-10
* Deciders: scott
* Tracking: TFND-307 (phase 1 of epic TFND-306, source hosts)
* Related: [0002](0002-blazor-hosting-and-the-authorization-boundary.md) (one authorization boundary),
  [0014](0014-raw-report-ingestion-and-server-side-parsing.md) (the producer sends; findings does not fetch)

## Context and Problem Statement

Until TFND-307, findings knew one source-control server: github.com. A project carried a
`GitHubRepository` (`owner/name`) and three places built links from it — the code view's
permalink (`FindingCodeQuery.Permalink`), the secret triage row (`SecretProvenance.Permalink`,
which knew GitHub's runner checkout path `/home/runner/work/`) and the history view's compare
link. `GitHubCheckPublisher` posted check runs to the same repository.

That shape fails every tenant that is not on github.com. The PocketParlour client is twenty
repositories on a Forgejo on a private network over plain http; a contractor's customer may be on
an air-gapped GitLab or an on-premises Azure DevOps Server. They got no links at all, and a
CI-run link to their own CI server was refused because it was not https.

Supporting them raises a question that is easy to answer badly: *what is findings allowed to do
with a source-control server?* A natural next step — "fetch the file to show context", "list the
repositories so the admin can pick one", "read the branch protection" — each turns findings into
a client of systems it holds no credentials for, has no business reaching on an air-gapped
network, and would have to be trusted not to leak.

## Decision

### 1. Findings never reads from source control

Findings makes no request to a source-control server to read anything: not files, not
repositories, not metadata, not to validate that a repository exists. Everything it shows about
code arrives through ingest, from the producer, which already has the checkout. This is the same
direction as ADR 0014: the producer sends, findings does not fetch.

A consequence the UI has to live with: findings cannot check that a pasted repository URL names a
repository that exists. It checks the URL's shape against the host's kind, and a person owns the
mapping (a human sets a project's repository; ingest never does).

### 2. A host exists for two things only

A registered source host is used for:

1. **Browser links** — URLs findings *renders* for the reader's browser to follow: a file at a
   commit and line, a commit, a compare between two commits, the repository home. Findings itself
   never requests them.
2. **Optional status write-back** — posting a verdict *to* the host (today a GitHub check run on
   github.com only; other kinds are TFND-308). Write-only, opt-in per instance, and the only
   outbound call a host can ever cause.

Nothing else is a reason to register a host, and no feature may use the registry for anything
else without amending this ADR.

### 3. The registry is the outbound allowlist

The instance-level registry (System > Source hosts, instance administrators only, every change
audited as `AuditClass.Access`) is the complete list of source-control origins findings will link
to or write to.

* A project's repository must be on an **enabled** registered host. A pasted URL resolves to the
  host with the longest matching web address (whole path segments); an unregistered or disabled
  host is refused with a pointer to the admin page, never guessed.
* Disabling a host is the off switch: every link to it disappears, and new mappings to it are
  refused, while existing mappings are kept so turning it back on restores them.
* A Generic host's link templates must be absolute http(s) URLs **on the host's own origin**, so
  a template cannot point a link anywhere the registry does not name.
* The `ciRunUrl` sent with a build run must be https, as before — except that plain http is
  accepted when the URL's origin is exactly an enabled registered host's origin. The registry is
  what makes a private http server trustworthy enough to link to, and nothing else does.

github.com is built in: seeded by the migration and at startup, it cannot be deleted, its name,
kind and address cannot be changed, and it is the only host of kind GitHub (an Enterprise Server
is GitHubEnterprise). Every project that had a `GitHubRepository` was mapped to it with the same
`owner/name`, so every github.com link is byte-identical to the one emitted before.

## Consequences

* Seven kinds ship with pure, table-tested link builders: GitHub, GitHub Enterprise Server,
  Forgejo/Gitea, GitLab (nested groups), Azure DevOps (`collection/project/repo`), Bitbucket Data
  Center, and Generic (operator templates with `{repo} {sha} {path} {line} {endLine} {from} {to}`,
  values URL-escaped).
* Secret findings report absolute CI paths; each host carries the runner checkout roots that make
  them repository-relative (`/home/runner/work/*/*/` on GitHub, `/workspace/*/*/` on Forgejo
  Runner, `/builds/{repo}/` on GitLab, and so on), editable per host because self-hosted runners
  are configured differently.
* No credentials are stored for any host in this phase, and none are needed. When write-back is
  generalised (TFND-308), credentials are scoped to writing a status, never to reading.
* A host's API base URL is not modelled yet; it belongs to write-back and arrives with it.
* A reader who follows a link to a private server needs their own access to it. Findings does not
  proxy, and does not know whether they have it.
