# ADR 0021: Suppression sets — named, reviewed rule + path bundles that never cover what matters most

* Status: Accepted (2026-12-10)
* Date: 2026-12-10
* Deciders: scott
* Tracking: TFND-314
* Related: [0002](0002-blazor-hosting-and-the-authorization-boundary.md) (one authorization boundary),
  [0019](0019-agent-proposals-not-decisions.md) (agents read; people decide)

## Context and Problem Statement

A suppression in findings has always been one row at one scope: a single finding, a rule in a
file, a rule in a project. That is right for a decision about *one* finding, and wrong for noise
that has been explained once and recurs everywhere the same code is copied.

The PocketParlour client made the gap concrete. Eighteen games ship the same card-animation
module; SonarQube flags its `Math.random()` (S2245) in every one of them. The justification is
identical every time — outcomes are dealt server-side, the client randomness only picks which
confetti falls — but expressing it took eighteen `RuleOnFile` rows, each with its own copy of the
reason, its own expiry and no link to the others. When the explanation changes, someone has to
find all eighteen. When a nineteenth game appears, nobody remembers to add a row. And on the lab,
those rows left 581 existing findings open because a new suppression only applies at the next
ingest.

The obvious shortcut — let a suppression name a rule with no path — is the one thing that must not
happen: "S2245 everywhere" also hides the one place a weak random number generator *does* seed
something that matters.

## Decision

### The model

A **suppression set** is an instance-level, named bundle:

* **Name** (unique, case-insensitively), **Justification** (required — the argument an assessor
  reads), **Owner** (an approved user who answers for it) and an optional **ReviewBy** date.
* **Entries**, each one or more exact **rule ids**, a required **path glob**, and an optional
  **scanner**. An entry matches a finding when the scanner matches (if given), the rule id is one
  of the entry's (ordinal comparison) and the finding's path matches the glob.
* **Attachments**: the set applies to a *client* (every project beneath it) or to one *project*,
  with a reason, who attached it and when. Detaching soft-expires the row; it is never deleted, so
  the record of where a set applied, and for how long, survives.

Sets are authored, edited and re-confirmed by instance administrators (`AssignRoles` at
`Instance`), because one set's entries reach every tenant it is attached to. Attaching and
detaching need `AuthorSuppression` at the attachment's scope, resolved from the database through
`PrincipalResolver` exactly as a plain suppression is — never from a header, never from the
caller's claim about which client a project is in. A Lead Dev on project A can attach to A, not to
its sibling B and not to the client.

### No rule-everywhere entries

Every entry has a path glob, and the glob must *name* something: a directory segment with a
literal character, or a file whose stem has one. `**/celebration.ts`, `src/legacy/**`,
`**/*.test.ts` and `**/Dockerfile` are accepted; `**`, `**/*`, `**/*.ts` and `*.*` are refused as
rule-everywhere entries in disguise. Rule ids are exact, with no wildcards. The glob semantics —
`**`, `*`, `?`, `{a,b}`, repo-relative, `/`-separated, case-sensitive — are in
[docs/SUPPRESSION-SETS.md](../SUPPRESSION-SETS.md).

### What a set never dismisses

The matcher refuses a set, whatever its entries say, for:

* a **verified secret** — a TruffleHog finding, or a Trivy finding sub-categorised `secret`, at
  Critical severity — the same rule the scorer counts as `SecretsVerified` in
  `RiskInputsBuilder`, where an unverified pattern match is High;
* a **KEV-listed vulnerability** — a finding whose rule id is a CVE in `KevAdvisories`
  (case-insensitive);
* anything **Critical**.

These stay per-finding decisions by a named person: a `SingleFinding` suppression, a triage
verdict or an acceptance. The exclusions bind sets, not people.

### The review lifecycle

A set whose `ReviewBy` has passed stops applying, everywhere, at once. It does not quietly roll
forward: an edit may not move a lapsed set's date, and re-confirming — an administrator saying the
justification still holds and setting the next date — is its own audited act.

### Applying a change to findings that already exist

A plain suppression applies at ingest, and the hourly expiry sweep reopens what an expired one
covered. Sets join that path rather than running beside it: `SuppressionMatcher` evaluates sets
and plain suppressions from one `SuppressionPool`, so ingest, the sweep, the triage view and the
history view all agree on what is covered and by what.

Sets also apply **immediately**, through `SuppressionReevaluationService`: attaching, editing or
re-confirming a set suppresses the open findings it now covers (Open → Suppressed), and detaching
or editing reopens what it no longer covers (Suppressed → Open), across every build of the projects
the change reaches. Only findings whose rule ids the change involves are loaded. A finding held by
a triage verdict is left alone, and so is anything already decided (Accepted, Fixed). Each changed
project gets one system audit row with the counts, and its stored status (TFND-304) is refreshed —
sequentially, one project at a time, because the lab pod has one core. Lapse is the one transition
left to the hourly sweep, which already reopens what a lapsed set covered and names the set in its
audit row.

The service is reusable on purpose. Plain suppression creation was not changed by TFND-314, but it
could apply its rows immediately the same way.

### Visibility

* A dismissed finding names the set and the entry that dismissed it, in the triage list and in
  finding history — never an anonymous "suppressed".
* The set page lists its attachments with covered and excluded counts per project, on each
  project's newest build. Attachments the viewer cannot see are counted, not listed.
* Every create, edit, attach, detach and re-confirm writes a risk-class audit row. A create, edit or
  re-confirm row names every client and project the set reaches, with before → after for an edit.
* Agents read sets through the `get_suppression_sets` MCP tool, which lists only what reaches the
  project asked about. They cannot author or attach (ADR 0019).

## Consequences

* Explained, recurring noise is one decision with one justification, one owner and one review
  date, instead of one row per repository.
* A set cannot hide a live secret, a known-exploited CVE or a Critical finding, so a wide set is
  annoying at worst, not dangerous.
* A set that nobody reviews stops working and its findings reopen. That is deliberate: a decision
  nobody will stand behind any more should not keep dismissing findings.
* Set matching costs a glob evaluation per candidate finding. Globs are compiled once, cached and
  run with `RegexOptions.NonBacktracking`, and candidate findings are pre-filtered by rule id.
* Not built: instance-wide attachments, deleting a set (detach everywhere instead; the history
  stays), and immediate re-evaluation for plain suppressions.
