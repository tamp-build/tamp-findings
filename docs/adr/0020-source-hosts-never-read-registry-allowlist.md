# ADR 0020: Source hosts — findings never reads source control, and the registry is the allowlist

* Status: Accepted (2026-12-10); amended 2026-12-10 for write-back (TFND-308, TFND-309)
* Date: 2026-12-10
* Deciders: scott
* Tracking: TFND-307 (phase 1 of epic TFND-306, source hosts); amended by TFND-308 and TFND-309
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
2. **Optional status write-back** — posting a verdict *to* the host: a GitHub check run on
   github.com and GitHub Enterprise Server (TFND-308), a commit status on Forgejo/Gitea, GitLab,
   Azure DevOps and Bitbucket Data Center (TFND-309). Write-only, opt-in **per host**
   (`StatusEnabled`), and the only outbound call a host can ever cause. See *Write-back*, below.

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
* Links need no credentials. The only credentials a host holds are the write-back ones described
  under *Write-back*, and they are scoped to writing a status, never to reading.
* A reader who follows a link to a private server needs their own access to it. Findings does not
  proxy, and does not know whether they have it.

## Write-back (amendment, 2026-12-10: TFND-308, TFND-309)

The original decision left write-back to github.com only and modelled no API address and no
credentials. Phases 2 and 3 of the epic added them. Rule 1 (never read) and rule 3 (the registry
is the allowlist) are unchanged; this section records how write-back stays inside them.

### The API address is part of the registry entry

`SourceHost.ApiBaseUrl` is where write-back calls go. Each kind has a default derived from the web
address:

| Kind | Default API address |
|---|---|
| github.com | `https://api.github.com/` (fixed) |
| GitHub Enterprise Server | `{web}/api/v3/` |
| Forgejo/Gitea | `{web}/api/v1/` |
| GitLab | `{web}/api/v4/` |
| Azure DevOps | `{web}/` |
| Bitbucket Data Center | `{web}/rest/` |

An administrator may override the address. It may be http, and it may be on a different origin
from the web address; GitHub Enterprise Cloud's separate `api.` host needs that. This is still
inside rule 3: the address is set by an instance administrator, audited, and part of the
registered host. Nothing outside the registry can name a write-back target.

The cost of allowing http: a host configured with an http API address sends its token in clear
text. OPERATIONS.md says so (the admin dialog does not yet), and the choice is left to the
operator, whose network it is.

### Credentials: write-only, per host, encrypted

| Kinds | Credential | Stored as |
|---|---|---|
| GitHub, GitHub Enterprise Server | a GitHub App: id + private key | `GitHubAppId`, `GitHubAppPrivateKeyProtected` |
| Forgejo/Gitea, GitLab, Azure DevOps, Bitbucket DC | a token | `StatusCredentialProtected` |

* Secrets are encrypted with the instance key ring, each under its own purpose
  (`tamp.findings.github-app-key.v1`, `tamp.findings.source-host-status-token.v1`).
* No API or page ever returns a secret. A host row says only whether one is stored.
* Setting, rotating and removing a secret is audited as `AuditClass.Access`.
* A kind can hold only its own credential type. Changing a host's kind drops the stored one and
  switches publishing off.
* Publishing cannot be switched on without a credential.

The token scope operators are told to grant is the narrowest each server offers for writing a
status: Forgejo `write:repository`, GitLab `api` with the Developer role, Azure DevOps Code
(status), Bitbucket REPO_READ. The scope is the server's to enforce, so findings cannot hold an
operator to it.

### Write-back never reads, even to address the repository

Each publisher builds its request from the project's `RepoPath` alone.

**Azure DevOps** addresses the repository by name, not by its GUID, because looking up the GUID
would be a read.

**GitHub** check runs already worked this way. TFND-308 changed only which App and API address are
used. github.com check runs are byte-identical to before the amendment.

### Failure never reaches ingest

Publishing runs off the existing check-publish queue, after ingest has committed. A refusal, an
unreachable server or a timeout is logged and audited (`commit_status.failed`) and never retried
by itself; the next ingest of that commit posts again.

**A build findings could not measure posts a failing state on every kind.** A vendor's
neutral-looking state ("skipped", "unknown") can satisfy a merge check, and the gate must never
read as passed when it was not measured.

### Sign-in is not a host purpose

GitHub Enterprise Server sign-in (TFND-308) is configured on the identity provider
(`IdentityProvider.GitHubBaseUrl`), not on the source host. It is authentication, not source
control. Keeping it off the registry keeps rule 2 true: a host still exists for links and
write-back only.
