# Operating tamp.findings

Health probes, backup and restore, retention, air-gapped installs, the build's OpenGrep rule packs, and what shows up in the logs.

Storage is **bring-your-own Postgres**. The image does not own your backup story — it cannot, since it does not own the database — but it does depend on you having one, and this page says what that needs to cover.

---

## Probes

Two endpoints, and the difference between them matters.

| Endpoint | Answers | Checks the database | Failure means |
|---|---|---|---|
| `GET /health` | Is the process alive? | **No** | Restart the container |
| `GET /ready` | Can it serve a request? | Yes | Take it out of the load balancer |

`GET /version` is not a probe, but it is the first thing to check after a deploy: it names the commit the running binary was built from. See [VERSIONING.md](VERSIONING.md).

**Liveness never checks the database, on purpose.** A failing liveness probe restarts the container. Restarting an application because Postgres is down turns a database outage into a crash loop — one that recovers more slowly than the outage itself and destroys the logs that would have explained it. Point your liveness probe at `/health` and leave it that way.

**Readiness does check it**, with a three-second timeout, and returns `503` with a reason when it cannot connect. That is the probe that should gate traffic.

```yaml
livenessProbe:
  httpGet: { path: /health, port: 8080 }
  periodSeconds: 10
  failureThreshold: 3

readinessProbe:
  httpGet: { path: /ready, port: 8080 }
  periodSeconds: 5
  failureThreshold: 2
```

Both are anonymous. `GET /version` reports the running build.

---

## Backup

**Everything that matters is in Postgres.** There is no file storage, no object store, no local state worth keeping: SBOMs, findings, coverage, attestations, audit entries and the Data Protection key ring are all rows. Back up the database and you have backed up the instance.

### What to run

```bash
pg_dump \
  --format=custom \
  --no-owner \
  --no-privileges \
  --file "tamp-findings-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$TAMP_FINDINGS_DB"
```

`--format=custom` rather than plain SQL: it compresses, and it restores selectively with `pg_restore`, which is what you want at 3am when one table is wrong. `--no-owner --no-privileges` so the dump restores into a database with different role names — which is the normal case when restoring production into a staging instance to test the restore.

### Cadence

| Kind | Frequency | Keep |
|---|---|---|
| Full `pg_dump` | Daily | 30 days |
| Full `pg_dump` | Weekly | 12 weeks |
| Full `pg_dump` | Monthly | As long as your attestations must stay verifiable |

That last row is the one people get wrong. **An attestation signed three years ago cites findings from three years ago.** If somebody may ask you to substantiate a CISA SSDF attestation five years after you signed it, a 30-day backup retention does not support that claim — and neither does a monthly backup you deleted after a year. Set the monthly retention from your attestation obligations, not from your storage budget.

Daily is the floor rather than a recommendation. An ingest happens on every build, so the window between backups is the window of scan evidence you would lose — if you build fifty times a day, consider WAL archiving / point-in-time recovery instead of a nightly dump.

### Verify the restore, not the backup

A backup you have never restored is a hypothesis. Restore into a scratch database on a schedule you can actually keep — quarterly is a reasonable floor — and check that the instance comes up against it:

```bash
createdb tamp_findings_restore_test
pg_restore --dbname tamp_findings_restore_test --no-owner --no-privileges backup.dump

TAMP_FINDINGS_DB="Host=…;Database=tamp_findings_restore_test;…" \
  docker run --rm -p 8080:8080 -e TAMP_FINDINGS_DB ghcr.io/tamp-build/tamp-findings

curl -fsS localhost:8080/ready
```

`/ready` returning 200 means the schema is intact and the app can talk to it. Then open a project and check a build you recognise.

---

## Restore

```bash
pg_restore \
  --dbname "$TAMP_FINDINGS_DB" \
  --no-owner \
  --no-privileges \
  --clean --if-exists \
  backup.dump
```

Then start the instance. It runs any pending migrations on boot, so restoring an older dump into a newer image is expected to work — the app migrates it forward.

**Restoring a NEWER dump into an OLDER image is not supported.** The schema will be ahead of the code, and EF will not migrate backwards. Pin the image version alongside the dump, or keep the two together in whatever you archive.

### Two things that do not survive a naive restore

**1. The Data Protection key ring.** It lives in the database, so a full restore brings it back. But if you restore *selectively*, or move to a fresh database, and skip that table, every encrypted secret becomes unreadable: identity-provider client secrets, the GitHub App private keys and the source hosts' status tokens. Nothing is lost that cannot be re-entered, but sign-in stops working until somebody does. Symptom: a `CryptographicException` in the logs and a provider that will not authenticate.

**2. Ingest tokens are hashes.** Only the SHA-256 is stored, so a restore brings back the tokens as they were — including the one your CI is using. Restoring an *older* dump therefore re-activates tokens you revoked after it was taken. If you restore around a credential incident, re-check the token lists on every project afterwards.

---

## Wiping an instance

Emptying a test or demo instance to start clean. **This revokes credentials**, which is the
part that surprises people — the data goes, and so does the instance's ability to be talked
to.

### Take a dump first, even for data you do not want

```bash
kubectl exec -n <ns> <postgres-pod> --   pg_dump -U <user> -d <db> --clean --if-exists > preclaim-backup.sql
grep -c "PostgreSQL database dump complete" preclaim-backup.sql   # must print 1
```

Costs seconds and makes the wipe reversible. Check the terminator: a dump that was cut off
mid-write still looks like a file.

### The wipe

```sql
DO $$
DECLARE tables text;
BEGIN
    SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
      INTO tables FROM pg_tables
     WHERE schemaname = 'public' AND tablename <> '__EFMigrationsHistory';
    EXECUTE format('TRUNCATE TABLE %s RESTART IDENTITY CASCADE', tables);
END $$;
```

`__EFMigrationsHistory` is kept deliberately: the schema then still matches the running image
and startup migrations stay a no-op. Dropping it instead makes the app re-run every migration
against tables that already exist.

Restart the app afterwards. The setup token is armed at startup and only when the user count
is zero, so an instance wiped while running stays unclaimable until it restarts.

### What a wipe revokes

Each of these is a table, so `TRUNCATE` takes it. None of them announce themselves.

| Table | What stops working |
|---|---|
| `IngestTokens` | **Every CI pipeline posting to this instance starts returning 401.** The token is stored as a SHA-256 hash; wiping the row does not invalidate the secret your pipeline holds, it just makes it match nothing. |
| `Clients`, `Projects`, `Components` | The hierarchy tokens are scoped to. A token cannot be re-minted until its client exists again. |
| `DataProtectionKeys` | Every existing session cookie. Also every encrypted identity-provider secret — though after a full wipe there are none left to decrypt. |
| `IdentityProviders` | Google/Entra/other configured sign-in methods. The built-in GitHub scheme survives because it is configured through environment variables, not the database — which is the only reason a wiped instance is still reachable at all. |
| `Users` | The admin seat. This is usually the point: the instance becomes claimable again. |

### Checklist after a wipe

1. **Restart** the deployment so the setup token arms, and read it from the startup log.
2. **Claim the admin seat** — sign in and enter that token. It disarms the moment it succeeds.
3. **Recreate the client** the pipeline posts under.
4. **Mint a new ingest token** and update wherever CI keeps it. Mint it through the API or the
   settings screen rather than with SQL, so it goes through the authorization path and is
   recorded:

   ```bash
   # as an authenticated admin
   curl -X POST "$URL/clients/$CLIENT_ID/tokens"         -H 'Content-Type: application/json'         -d '{"Name":"ci · <what it is for>"}'
   # plaintext is in the response ONCE and is never recoverable
   gh secret set TAMP_FINDINGS_INGEST_TOKEN < token.txt && rm token.txt
   ```

5. **Re-add identity providers** if the instance had any beyond the built-in GitHub scheme.
6. **Run the pipeline** and confirm the ingest returns 2xx rather than 401.

Skipping step 4 is the common one. The scans all still run and pass — it is only the step that
*reports* them that fails, so the pipeline looks broken in a way that has nothing to do with
scanning, and the receipts silently stop arriving.

---

## Pointing a build at an instance

`TAMP_FINDINGS_URL` decides where the Nuke ingest targets post. **Leave it unset locally** — the build then defaults to `http://localhost:5080`.

That default is deliberate. It used to be set to the cluster in the repo-root `.env`, which made production the target of every local run: an ingest invoked while trying something out wrote to the shared instance, and succeeded, so nothing said otherwise. The safe target should be the one you get without thinking about it.

Set it only for a deliberate roll, together with a token minted **on that instance** — tokens are per-instance and a cluster token just 401s against localhost. Comment both back out afterwards. The build prints a banner whenever the target is not localhost, so a forgotten setting is visible rather than silent.

---

## Retention

Off by default. **Keeping everything is the honest default** for the reason above — evidence you deleted is evidence you cannot produce.

Under **System > Instance settings**:

- **Finding retention (days)** — deletes findings not seen in a build since that cutoff. Measured on last-seen, not first-seen: a finding raised two years ago and still present on last night's build is a current problem, and deleting it because it is old would remove the most overdue items first.
- **Build retention (days)** — deletes component versions older than the cutoff.

The sweep runs daily and **refuses to delete evidence something still refers to**:

- A build an attestation covers.
- A finding a POA&M item links.
- A finding with a suppression against it, or one marked Accepted.

Everything it declines to delete is counted, logged and recorded in the audit log, so a window that is keeping more than you configured is visible rather than a surprise during an audit.

It does not run at startup — a destructive job should not fire on every restart of a crash-looping container.

---

## Advisory feeds and air-gapped installs

Three things reach out to the internet by default (TFND-310):

| Feed | Default source | What reads it |
|---|---|---|
| **KEV** — CISA Known Exploited Vulnerabilities | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, daily | the **kevExposure** gate |
| **Malicious packages** — OSV / OpenSSF `MAL-*` advisories, NuGet and npm | `https://osv-vulnerabilities.storage.googleapis.com/{NuGet,npm}/all.zip`, daily | the **unauthorizedComponent** gate |
| **Registry enrichment** — latest version and licence of SBOM components | `azuresearch-usnc.nuget.org`, `api.nuget.org`, `registry.npmjs.org`, when a build calls `/sbom-components/enrich-versions` | nothing gated; the SBOM "outdated" share and licence fill-in |

Each is configured in the `Feeds` section of `appsettings.json`, or by environment variable with `__` for `:`. Unset keys keep the defaults above, so an instance that sets nothing behaves as it always has.

| Key | Default | Meaning |
|---|---|---|
| `Feeds:Kev:Enabled` | `true` | `false` = the instance does not use KEV: no sync, imports refused, and kevExposure reads **Unknown** on any build without a KEV match. |
| `Feeds:Kev:Url` | the CISA URL | Where the daily sync downloads the catalog — the public file or an internal mirror of it. **Empty = no sync at all**; the catalog changes only by an admin's import. |
| `Feeds:Kev:MaxAgeDays` | `30` | How old the last successful sync or import may be before kevExposure stops trusting "no matches". `0` turns the age rule off. |
| `Feeds:Kev:MaxFileMegabytes` | `64` | Largest catalog the sync will download or an admin may upload (the real one is ~1.5 MB). |
| `Feeds:MaliciousPackages:Enabled` | `true` | As for KEV, for the unauthorizedComponent gate. |
| `Feeds:MaliciousPackages:BaseUrl` | `https://osv-vulnerabilities.storage.googleapis.com` | The root of an OSV bucket layout; the sync fetches `{BaseUrl}/NuGet/all.zip` and `{BaseUrl}/npm/all.zip`. **Empty = no sync at all.** |
| `Feeds:MaliciousPackages:MaxAgeDays` | `30` | As for KEV. Applied per ecosystem: the feed is only as current as its oldest one. |
| `Feeds:MaliciousPackages:MaxFileMegabytes` | `512` | Largest archive the sync will download or an admin may upload. npm's is ~200 MB; it is staged in the temp directory (a 1 GiB emptyDir on k8s), one sync or import at a time. |
| `Feeds:Enrichment:Enabled` | `true` | `false` = enrichment makes no calls and reports every component skipped. |
| `Feeds:Enrichment:NuGetSearchUrl` | `https://azuresearch-usnc.nuget.org/query` | A NuGet v3 `SearchQueryService` endpoint (from the mirror's `index.json`). Empty skips NuGet. |
| `Feeds:Enrichment:NuGetRegistrationUrl` | `https://api.nuget.org/v3/registration5-semver1` | A NuGet v3 `RegistrationsBaseUrl` (the **uncompressed** one). Leaf URLs are `{this}/{id}/{version}.json`. Empty skips the licence/release-date follow-ups. |
| `Feeds:Enrichment:NpmRegistryUrl` | `https://registry.npmjs.org` | An npm registry root (Verdaccio, Artifactory, Nexus). Empty skips npm. |

### When a gate trusts a feed

A gate that matches against a feed only **passes** when the feed is current: enabled, updated successfully at least once, and no older than `MaxAgeDays`. Otherwise a build with no matches reads **Unknown** ("0 KEV-listed CVEs · feed not current") and the reason names the feed and why — turned off, never synced, or N days old. A build that *does* match still fails, whatever the feed's age. On an instance whose feeds sync normally nothing changes.

**Unknown blocks a build on an enforcing instance.** So an instance that turns a feed off, or lets it go stale, should expect kevExposure / unauthorizedComponent to block until it imports, or should disable those gates deliberately in policy.

A successful update is: a sync that downloaded and loaded the file (or got `304 Not Modified` for an archive), or an admin's import. KEV's is read from the catalog rows themselves; the malicious-package feed's from `feed.synced` / `feed.imported` entries in the audit log, one per ecosystem.

### Fully air-gapped

Set, for no outbound call at all:

```
Feeds__Kev__Url=
Feeds__MaliciousPackages__BaseUrl=
Feeds__Enrichment__Enabled=false
```

(or, instead of empty URLs, point them at internal mirrors that are reachable). Then, on a connected machine, download CISA's `known_exploited_vulnerabilities.json` and OSV's `NuGet/all.zip` and `npm/all.zip`, carry them across, and import each under **System > Scanners & ingest > Advisory feeds** as an instance administrator. Repeat inside `MaxAgeDays` (30 by default), or the two gates go to Unknown. Each import is audited (`feed.imported`, Risk class) with the file name, size and SHA-256.

The same panel shows each feed's configured URL, whether it is on, when it last updated successfully, and whether the gates are currently trusting it. The unauthorized-components page shows the malicious-package feed's state too.

To turn a feed off entirely instead, set `Feeds__Kev__Enabled=false` / `Feeds__MaliciousPackages__Enabled=false` — and accept that the matching gate cannot pass.

---

## OpenGrep rule packs

This section is about **this repository's own build**, the SAST leg of `ScanAll`. It does not affect the app.

The OpenGrep scan runs a fixed set of rule packs from semgrep.dev's registry (TFND-316). `build/opengrep-rules.lock.json` pins each pack by URL, fetch time and SHA-256. That file is also the scan's list of packs, with a line on why each is there.

The scan reads the packs from a local directory and **refuses any file that does not match the lock**. OpenGrep is never pointed at the registry, so the scan itself makes no network call.

### Why only the lock is in git

The registry's rules are under the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license):

> You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service.

This repository is public, so committing the packs would distribute them.

- **Never commit the pack files**, here or in any public repository.
- **Never upload them as a CI artifact.** Anyone can download a public repository's artifacts.
- **Never edit them.** The hash would stop matching, and the licence requires that the licensor's notices (each rule's `metadata.license`) survive in every copy.

### Where the packs live

| | Directory |
|---|---|
| **Default** | `<LocalApplicationData>/tamp-findings/opengrep-rules`: `%LOCALAPPDATA%\tamp-findings\opengrep-rules` on Windows, `~/.local/share/tamp-findings/opengrep-rules` on Linux |
| **Override** | `TAMP_FINDINGS_OPENGREP_RULES_DIR` |
| **Dogfood CI** | `$RUNNER_TEMP/opengrep-rules`, held in an `actions/cache` entry keyed on the lock's hash |

The default is outside the checkout on purpose. TruffleHog walks every top-level directory of the repository and Trivy's filesystem scan reads the tree. Rule files full of secret-shaped regexes would be scanned as though they were our code.

### What a scan does

1. **Packs present and matching the lock:** used as they are, with no network call at all.
2. **A pack missing locally:** fetched from the URL in the lock. It is written to the directory **only if it hashes to the pinned value**.
3. **semgrep.dev has changed the pack since it was pinned:** the leg fails. The error names the pack, the new and pinned hashes and their rule counts, and both ways out.

The scan also logs how many rules OpenGrep loaded against the count the lock recorded, and warns if it loaded fewer. It warns too when the OpenGrep on PATH is not the version that validated the packs.

The dogfood job pins OpenGrep itself, and every other scanner binary, by version in `.github/workflows/dogfood.yml`.

### Refreshing the packs (deliberate)

```
dotnet run --project build -- OpenGrepRulesRefresh
```

Run this on purpose, never as part of a scan. It:

1. re-downloads every pack in the lock;
2. validates each one alone, then all together, by running OpenGrep against an empty directory, so a pack OpenGrep rejects is named;
3. rewrites the pack directory and the lock's `url`, `file`, `sha256`, `bytes` and `rules` fields, plus `validatedWith` and `totalRules`. `fetched` changes only for a pack whose bytes changed, so it records when the current bytes were pinned.

If any pack fails, **nothing changes**.

Review the lock diff, chiefly the rule counts, and commit it. That diff is the review of what the build's SAST now runs.

To add or drop a pack, edit `packs` in the lock (a `name` and a `why`) and refresh.

`p/xss` is out until an OpenGrep release includes opengrep#959. When one does:

1. bump `OPENGREP_VERSION` in `dogfood.yml`;
2. add `p/xss` back to the lock;
3. refresh with that OpenGrep on PATH.

When the dogfood leg fails because the registry has moved on, the fix is the same refresh, committed.

### On an air-gapped machine

Each organisation fetches the packs itself under the licence. They cannot come from this repository.

1. **On a machine that can reach semgrep.dev**, at the same commit, fill a directory with the packs the lock pins. `OpenGrepRulesRestore` needs no OpenGrep; it fetches only what is missing and verifies everything:

   ```
   TAMP_FINDINGS_OPENGREP_RULES_DIR=/path/to/opengrep-rules dotnet run --project build -- OpenGrepRulesRestore
   ```

   If it reports that the registry has changed a pack, you cannot get the pinned bytes any more. Run `OpenGrepRulesRefresh` there instead, and carry the updated `build/opengrep-rules.lock.json` across with the directory.

2. **Carry the directory across**, keeping the file names as they are (`p-default.yaml`, ...). Keep it within your organisation.

3. **On the air-gapped machine**, set `TAMP_FINDINGS_OPENGREP_RULES_DIR` to it and run `ScanAll`, or `SecurityScanOpenGrep` on its own. Every file is checked against the lock, and nothing is fetched.

   A missing or altered file fails the leg with the pack's name. Nothing falls back to the network.

---

## Writing a status back to the commit

Each source host under **System > Source hosts** can have findings post the build's gate verdict back to the commit it scanned, so a merge check can block on it. Off by default, per host, and the only outbound call a source host can cause: findings never reads from a git server (ADR 0020).

| Host kind | What findings posts | Credential |
|---|---|---|
| github.com, GitHub Enterprise Server | a **check run**, with the full gate table (TFND-23 / TFND-308) | that server's GitHub App: id + private key |
| Forgejo / Gitea, GitLab, Azure DevOps, Bitbucket Data Center | a **commit status**: pass or fail, one line, a link (TFND-309) | a **status token** issued on that server |

Both are mapped from the same verdict. Anything that blocks the build never reads as passing:

| Build | GitHub check | Forgejo / Gitea | GitLab | Azure DevOps | Bitbucket DC |
|---|---|---|---|---|---|
| nothing blocking | `success` | `success` | `success` | `succeeded` | `SUCCESSFUL` |
| a gate fails | `failure` | `failure` | `failed` | `failed` | `FAILED` |
| a gate could not be answered (Unknown / Error) | `action_required` | `error` | `failed` | `error` | `FAILED` |

The status's description is the check run's title, with the risk score and its policy when they fit (140 characters). Its link is the build's page on this instance, so **set System > Instance settings > Instance URL**. Without it, statuses carry no link, and Bitbucket refuses them, because its API requires one.

### Setting up a commit status (Forgejo, GitLab, Azure DevOps, Bitbucket)

1. Issue a token on the git server, with the scope for its kind (next section). Use a dedicated bot account where the server allows one, so the statuses are attributed to it and the token can be revoked alone.
2. Under **System > Source hosts**, edit the host:
   - **API address:** leave it blank for the default. Change it only if the API is behind a different address.
   - **Status token:** paste the token.
   - **Status name:** what the status is called on the commit. Branch protection and merge checks match this name. The default is `tamp.findings`.
   - **Publish commit statuses:** turn it on. It cannot be turned on without a token.
3. Set each project's repository on that host under the project's settings. A project gets statuses only once its repository is set.

The token is encrypted under the provider-secret key ring, like identity-provider secrets and the GitHub App key. It is never shown again or returned by any API; a host only reports whether one is stored. To rotate it, paste a new one. To remove it, tick **Remove the stored token**, which needs publishing turned off. Every set, rotation and removal is recorded as an Access-class audit entry. Changing a host's kind drops its token and turns publishing off.

### Token scope per kind

| Kind | Default API address | Token to issue | Sent as |
|---|---|---|---|
| **Forgejo / Gitea** | `{web}/api/v1/` | An access token (*Settings > Applications > Generate new token*) with **`write:repository`** and no other scope, from an account with write access to the repositories. | `Authorization: token …` |
| **GitLab** | `{web}/api/v4/` | A project or group access token (or a bot user's personal token) with the **`api`** scope and at least the **Developer** role. `api` is the only scope that writes through the REST API; `write_repository` cannot authenticate API calls. | `PRIVATE-TOKEN: …` |
| **Azure DevOps** | `{web}/` (`https://dev.azure.com/`, or the collection server's root such as `https://server/tfs/`) | A personal access token with the **Code (status)** scope (`vso.code_status`: "read and write commit and pull-request status"). On Azure DevOps Server, IIS Basic Authentication must stay disabled or PATs are refused. | HTTP Basic, empty user name |
| **Bitbucket Data Center** | `{web}/rest/` | An HTTP access token, preferably repository- or project-scoped, with **read** permission on the repositories. Bitbucket's API requires only REPO_READ to store a build status. | `Authorization: Bearer …` |

What each posts:

| Kind | Request |
|---|---|
| Forgejo / Gitea | `POST {api}repos/{owner}/{repo}/statuses/{sha}` with `state`, `target_url`, `description`, `context` |
| GitLab | `POST {api}projects/{url-encoded path}/statuses/{sha}` with `state`, `name`, `description`, `target_url` (no `ref`: GitLab finds the commit's pipeline itself) |
| Azure DevOps | `POST {api}{collection}/{project}/_apis/git/repositories/{repo}/commits/{sha}/statuses?api-version=6.0` with `state`, `description`, `targetUrl`, `context.name` (no `genre`, so a branch policy's status name is just the status name). The repository is addressed by name; api-version 6.0 works on Azure DevOps Server 2020 and later and on Services. |
| Bitbucket DC | `POST {api}api/latest/projects/{KEY}/repos/{slug}/commits/{sha}/builds` with `key` and `name` (the status name), `state`, `url`, `description`. Bitbucket keeps one result per key per commit, so a re-ingest replaces it. |

### When the git server says no

A status is posted from the same out-of-band queue as GitHub checks, after the ingest has already been accepted. **A failure never fails an ingest.** A refusal (401, 403, 404, any non-2xx), a timeout (20 s), an unreachable server or an undecryptable token is:
- logged at Warning, with the server's own error text;
- recorded as a `commit_status.failed` audit entry on the project, naming the host, repository, commit and the HTTP status;
- otherwise dropped. Nothing retries it; the next ingest of that commit posts again.

A published status is recorded as `commit_status.published`.

### Private certificate authorities

Findings trusts a git server's certificate through the **container's trust store** and nothing else. There is no option to skip verification: a token sent to an unverified server is a token handed to whoever answered. For a server behind an internal CA, add the CA to the image's trust store, for example in a derived image:

```dockerfile
FROM <the tamp-findings image>
USER root
COPY corp-root-ca.crt /usr/local/share/ca-certificates/corp-root-ca.crt
RUN apk add --no-cache ca-certificates && update-ca-certificates
USER 1654:1654
```

A server on plain `http` (the lab Forgejo, for one) needs no CA, but its token then crosses the network unencrypted. Keep such a server on a network you trust, and keep its token's scope as narrow as the table above.

### When findings must not call the git server

Some sites forbid an application calling into source control at all. Leave **Publish commit statuses** off on that host and let the pipeline report the verdict itself, with the gate CLI (ADR 0004):

```
tamp-findings-gate --url https://findings.internal --token "$FINDINGS_TOKEN" \
  --project <project-id> --commit "$COMMIT_SHA"
```

Run it after the ingest step. It waits for this commit's verdict and exits non-zero when an enforcing gate blocks: 10 for a failing gate, 11 for an unknown one, 12 for an evaluation error, 20 when no verdict could be reached. The failed step fails the job, and the CI server already reports the job's result on the commit, so no call from findings is needed. To also post a separately named status, the pipeline posts it with its own CI token, using the request in the table above for its kind.

---

## Logs

Structured throughout, via `ILogger` with named properties rather than interpolated strings, so a log aggregator can filter on them.

Configure levels the usual ASP.NET way, in `appsettings.json` or via `Logging__LogLevel__Default`. For JSON output to a collector, set the console formatter:

```
Logging__Console__FormatterName=json
```

Lines worth alerting on:

| Message | Why |
|---|---|
| `Check-run queue is full` | Ingests are outrunning GitHub; check runs are being dropped, and a missing check looks identical to a passing one |
| `The GitHub App private key cannot be decrypted` | Key ring lost — checks have silently stopped appearing on pull requests |
| `The status token for … cannot be decrypted` | Key ring lost — commit statuses have silently stopped appearing on that host (TFND-309) |
| `Commit status to … refused` | The git server refused a status (expired token, missing scope, repository not found); the `commit_status.failed` audit entry has the HTTP status |
| `The retention sweep threw` | Data is being kept beyond its window; a data-handling commitment is quietly going unmet |
| `Could not read whether the MCP endpoint is enabled` | The agent surface is failing closed, which is correct, but something is wrong underneath |
| `KEV feed fetch failed` / `malicious-package sync failed for` | The feed is not updating; after `MaxAgeDays` its gate reads Unknown on every clean build |
| `Reopened N finding(s) whose suppression expired` | Not a problem — this is the line that explains a score moving overnight |

**Telemetry is off and there is no switch.** Self-hosted means self-hosted; a compliance tool that phoned home would be reporting its customers' security posture to a third party. Nothing leaves the instance except what you configure: GitHub check runs and commit statuses, outbound SMTP if you set it, and the advisory feeds and registry lookups above — each of which can be pointed at a mirror or turned off.
