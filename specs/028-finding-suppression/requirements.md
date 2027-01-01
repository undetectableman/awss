---
feature: Finding suppression — false positives marked as suppressed, single-finding and global-fingerprint scopes, append-only history, labeled in the dashboard and in all four Web reports
status: done
date: 2026-12-09
related:
  - 002-web-api/design.md
  - 003-web-ui/design.md
  - 025-safe-output/requirements.md
  - 027-security-regression-gates/requirements.md
origin: conception
---

# 028 — Finding suppression

## Context and problem

Every real scan produces false positives: a `Set-Cookie` that the team knows is
benign, a `.env` path that is a red herring, a reflected input that was already fixed
elsewhere. Today there is no way to say that to the tool. The user re-opens the same
finding on every re-scan and re-explains it, and the report still carries it at full
severity. There is no triage, no disposition, no "this one we have decided about."

This spec adds **suppression**: a user marks a finding as a false positive and, from
then on, it stays **visible but clearly labeled** — in the dashboard and in every
downloadable report — until they change their mind. Suppression is reversible, it is
audited, and it works two ways:

- **single-finding** scope: one specific finding row of one scan;
- **global-fingerprint** scope: every finding, in any scan, whose 16-hex `fingerprint`
  matches — the same stable identity the engine already computes for deduplication
  (spec `001`, `core/findings.py`).

## Requirements

- **RF-01.** Marking a finding suppressed **never modifies or deletes** the original
  finding row, its evidence, or the stored scan result. Suppression is recorded in a
  separate, dedicated table.
- **RF-02.** The history is **append-only**: every suppress *and* every unsuppress
  inserts a new event row; no code path updates or deletes an event. Reversible in the
  sense that the effective state can always be turned back, with the whole trail kept.
- **RF-03.** Exactly two scopes exist: single-finding (keyed by the finding row) and
  global fingerprint (keyed by the finding's `fingerprint`, independent of any scan).
  A global event is always created **from a real finding's fingerprint** (`?scope=global`
  on the finding's endpoint), never from free-typed input.
- **RF-04.** One unambiguous precedence rule decides the effective state: the **most
  recent valid event across both scopes** — the event with the highest `id` among the
  single-scope events of the finding and the global-scope events of its fingerprint.
  Ordering must be deterministic under concurrent writes and must not rely on
  timestamps.
- **RF-05.** Global events **survive deletion of the scan** that exposed their
  fingerprint (and deletion of the finding itself); single-scope events lose their
  reference and become inert history. No cascade deletes an event row.
- **RF-06.** Suppression state lives **only in the Web/API layer**. The engine's
  `Finding` model, the engine reporters, the CLI, and `SCHEMA_VERSION` are untouched.
- **RF-07.** A suppressed finding is **labeled by default** in the dashboard and in all
  four downloadable Web report formats (JSON, SARIF, HTML, Markdown), via a Web-layer
  enrichment that keeps the engine-produced report content byte-identical.
- **RF-08.** Every event records: scope, action (`suppress` / `unsuppress`), the
  target (finding reference and/or fingerprint), `username` (the acting account, NOT
  NULL), `reason` (optional bounded free text), and a creation timestamp. An audit-log
  line is written per action in the established `webvigil.api.events` style.
- **RF-09.** `reason` is bounded by the project's existing `Text` ceiling (16 Ki,
  truncate-and-mark, never refuse — `core/bounded.py`); hostile text in a reason is
  neutralized before it reaches the log and is escaped before it reaches a report.
- **RF-10.** Suppression is only possible on a scan that has finished: non-terminal
  scans get a `409`; an unknown scan or finding gets a `404`.
- **RF-11.** The schema, migration and downgrade are complete and SQLite-compatible:
  every field's type and nullability, the CHECK constraints, the indexes, and the
  retention behavior of a scan deletion are pinned; no PostgreSQL-only argument.
- **RF-12.** The dashboard shows the label without making color the only signal
  (spec `003`'s rule carries over), offers a "show suppressed" toggle that is **on by
  default**, and exposes the two actions per finding; the API contract is regenerated
  into the frontend types.
- **RF-13.** No rebranding, no package renaming, no new "create a rule out of thin
  air" endpoint, no server-side status filter, and no `user_id` multi-user model in
  this spec; those are deferred.

## Consequences

- A new table `suppression_event` and migration `0003_suppression_event` (additive;
  downgrade drops the table).
- Two new API endpoints (or one endpoint with a `scope` parameter, as the design
  settles): suppress / unsuppress on a finding, single- or global-scope.
- `FindingOut` in the API responses gains its effective status; the four report
  downloads gain an additive `webvigil`-namespaced suppression annotation.
- The dashboard's finding list gains a "Suppressed (Single|Global)" label, the toggle,
  and the actions; the audit log gains its four suppression event lines.
