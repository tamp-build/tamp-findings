# Suppression sets

A suppression set is a named bundle of *rule + path* entries with one justification, an owner and
a review date. You attach it to a client (every project beneath it) or to one project, and it
dismisses the findings its entries match there. It is meant for noise that has been explained
once and recurs wherever the same code is copied. The design and its reasons are in
[ADR 0021](adr/0021-suppression-sets.md).

* **Library:** System > Suppression sets. Instance administrators create, edit and re-confirm sets;
  everyone signed in can read them.
* **Attach / detach:** a project's settings (*Suppression sets* tab), or the client page. Either
  needs `AuthorSuppression` at that client or project.
* **HTTP:** `GET/POST /suppression-sets`, `GET/PUT /suppression-sets/{id}`,
  `POST /suppression-sets/{id}/reconfirm`, `POST /suppression-sets/{id}/attachments`,
  `DELETE /suppression-sets/attachments/{attachmentId}`,
  `GET /suppression-sets/attached?projectId=…|clientId=…`.
* **Agents:** the read-only `get_suppression_sets` MCP tool.

## What an entry matches

An entry matches a finding when all three hold:

1. **Scanner** — the entry's scanner, if it names one (blank means any scanner).
2. **Rule id** — the finding's rule id is one of the entry's, compared exactly and
   case-sensitively. No wildcards: name each rule (`typescript:S2245, javascript:S2245`).
3. **Path** — the finding's file path matches the entry's glob (see below). A finding with no path
   matches no entry.

A set applies to a finding only when it is attached to the finding's project or that project's
client, the attachment has not been detached, and the set's review date has not passed.

### What a set never dismisses

Whatever the entries say, a set leaves these open, because they need a decision by a named person
about the one finding (a triage verdict, a single-finding suppression or a risk acceptance):

* a **verified secret** — TruffleHog, or Trivy's `secret` category, at Critical severity (an
  unverified pattern match is High, and a set may cover it);
* a **KEV-listed vulnerability** — a rule id that is a CVE in the CISA KEV catalogue;
* anything **Critical**.

The set page shows these as *excluded* next to the *covered* count, so you can see what a set
matches but won't dismiss.

## Path globs

A glob is matched against the finding's path **relative to the repository root**, with `/` as the
separator, **case-sensitively**, and must match the **whole** path.

| Syntax  | Meaning | Example | Matches | Does not match |
|---------|---------|---------|---------|----------------|
| `*`     | Any run of characters within one segment, including none. Never crosses `/`. | `src/*.ts` | `src/a.ts` | `src/sub/a.ts` |
| `?`     | Exactly one character, not `/`. | `src/?.ts` | `src/a.ts` | `src/ab.ts` |
| `**`    | Zero or more whole directories. Must be a segment of its own. | `src/**/x.ts` | `src/x.ts`, `src/a/b/x.ts` | `lib/src/x.ts` |
| `dir/**`| Everything beneath `dir`. | `src/legacy/**` | `src/legacy/a/b.cs` | `src/legacy` |
| `{a,b}` | Either alternative. Alternatives may be empty, may nest and may contain `/`. | `cardfx/src/{sounds,ticks}.ts` | `cardfx/src/ticks.ts` | `cardfx/src/celebration.ts` |
| anything else | Literal, including `.`, `[`, `]`, `(`, `+` and a `,` outside braces. | `app/[id].tsx` | `app/[id].tsx` | `app/i.tsx` |

`**/celebration.ts` is the usual way to name one file wherever it sits:
it matches `celebration.ts`, `renderer/src/celebration.ts` and
`games/hearts/renderer/src/celebration.ts`, but not `renderer/src/my-celebration.ts`.

### How finding paths are read

Scanners report paths in several shapes, so the path is normalised before matching:

* backslashes become `/`, and a leading `./` is dropped;
* a **relative** path is matched whole, from the repository root;
* an **absolute** path or `file://` URI (`/home/runner/work/app/app/src/x.ts`,
  `C:\agent\_work\1\s\src\x.ts`) matches if the glob matches any whole-segment tail of it. So
  `src/x.ts` matches `/home/runner/work/app/app/src/x.ts` but not `/home/runner/work/app/app/mysrc/x.ts`.

### What is refused

A set has **no rule-everywhere entries**. Every entry needs a glob, and the glob must name
something: at least one directory segment with a literal character in it, or a final segment
whose file stem has one (the stem is everything before its last dot, unless the name starts with
the dot).

| Accepted | Refused |
|----------|---------|
| `**/celebration.ts`, `src/legacy/**`, `**/*.test.ts`, `**/{a,b}.ts`, `**/.eslintrc`, `**/Dockerfile`, `Makefile` | `**`, `*`, `**/*`, `**/*.ts`, `*/*.{ts,js}`, `**/?.ts`, `*.*` |

A glob is also refused if it:

* is blank, longer than 512 characters, or starts or ends with whitespace;
* contains a control character or a `\`;
* starts with `/` (use a repo-relative path) or ends with `/` (use `dir/**`);
* has an empty segment (`a//b`) or a `.` or `..` segment;
* uses `**` inside a segment (`a**`, `***`) or inside braces;
* has unbalanced `{` `}`.

## The review date

When a set's review date passes it stops applying everywhere, and the hourly expiry sweep reopens
what it covered. The sweep's audit row names the set and says its review date passed. An edit
cannot move a lapsed set's date. An administrator **re-confirms** it instead, which says the
justification still holds, sets the next date and applies the set again immediately. A set with
no review date never lapses.

## When changes take effect

Attaching, editing and re-confirming a set apply to the findings already stored, straight away:
what the set now covers moves from Open to Suppressed, and what an edit or a detach no longer
covers moves back to Open. Findings held by a triage verdict, and findings already Accepted or
Fixed, are left alone. Each project that changes gets a `finding.suppression_reevaluated` audit
row with the counts, and its stored portfolio status is refreshed. New builds pick the set up at
ingest like any suppression.

## Audit

Every create, edit, attach, detach and re-confirm writes a risk-class audit row. The rows for
create, edit and re-confirm name every client and project the set reaches; an edit shows
*before → after*. A dismissed finding names the set and the entry that dismissed it in the triage
list and in finding history.
