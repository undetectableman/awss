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

# 028 — Finding suppression — design

## Overview of the approach

Suppression is a **Web-layer concern** (RF-06): the engine, its `Finding` model, its
reporters, the CLI, and `SCHEMA_VERSION` are all untouched. The design has five
independent pieces, each in its own module, wired together only at the API and
dashboard boundaries:

1. **The event table** (`suppression_event`) — one append-only row per action
   (suppress or unsuppress), in single- or global-scope.
2. **The precedence rule** — a pure function over the event rows that computes each
   finding's effective status; deterministic under concurrency by construction.
3. **The API routes** — two POST endpoints that write events and read back the
   winning event; `list_findings` gains the effective state per finding.
4. **The report enrichment** — a Web-only, post-render, additive annotation layer
   that labels suppressed findings in all four report formats without changing any
   engine-produced byte.
5. **The dashboard** — a badge, a "show suppressed" toggle, and the two actions per
   finding, driven by the new `FindingOut` fields.

## 1. Event model (append-only, RF-01, RF-02)

One table, `suppression_event`. Every suppress **and** every unsuppress action
inserts one new row; no code path updates or deletes a row.

The table's columns:

| Column | Type / constraint | Notes |
|---|---|---|
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | the deterministic order key |
| `action` | `VARCHAR(16) NOT NULL CHECK (action IN ('suppress','unsuppress'))` | explicit verb; unsuppress is distinguishable from suppress |
| `scope` | `VARCHAR(8) NOT NULL CHECK (scope IN ('single','global'))` | exactly two shapes (RF-03) |
| `scan_id` | `INTEGER NULL REFERENCES scan(id) ON DELETE SET NULL` | set for `single`, NULL for `global` |
| `finding_id` | `INTEGER NULL REFERENCES finding(id) ON DELETE SET NULL` | set for `single`, NULL for `global` |
| `fingerprint` | `VARCHAR(16) NULL CHECK (fingerprint IS NULL OR length(fingerprint) = 16)` | the engine's 16-hex identity; set for `global`, NULL for `single` |
| `reason` | `TEXT NULL` | bounded `Text` (16 Ki) at the API boundary; no DB length constraint (SQLite does not enforce it; the API layer is the enforcement point, consistent with every other bounded field) |
| `username` | `VARCHAR(64) NOT NULL` | `CurrentUser.username`; NOT NULL, no default (RF-08) |
| `created_at` | `DATETIME NOT NULL` | display/audit metadata only; never the order key |

One more table-level CHECK keeps the two scopes' shapes disjoint:

```sql
CHECK (
    (scope = 'single' AND fingerprint IS NULL)
 OR (scope = 'global' AND fingerprint IS NOT NULL AND finding_id IS NULL AND scan_id IS NULL)
)
```

Note the `single` branch only requires `fingerprint IS NULL` — **not** the non-null
refs. This is the corrected constraint: SQLite re-evaluates table CHECKs on an
`ON DELETE SET NULL` path, so a strict `finding_id IS NOT NULL AND scan_id IS NOT
NULL` for `single` would make `DELETE FROM scan` fail with `IntegrityError` instead
of NULLing the refs. The write path (the API layer) guarantees the refs are set on
every INSERT for `single` scope; the CHECK only has to survive the NULLed read-back
after a scan deletion. Disjointness of the two shapes is preserved by the API-layer
validation, not by a strict CHECK.

There is **no** UNIQUE constraint on `(scan_id, finding_id)` or on
`fingerprint`: repeated actions on the same target must accumulate history (RF-02);
"the latest event is the effective one" is a property of the *read* path, not the
schema.

Indexes: plain (non-unique) indexes on `finding_id`, `fingerprint`, and
`created_at` — no dialect-specific kwargs, no conditional/partial indexes.

## 2. Precedence rule (RF-04)

**The most recent event across both scopes, in `id` order, wins.**

For a finding `f` (with fingerprint `fp`) in a scan, collect:

```
pool := { rows where scope='single' AND finding_id = f.id }
       ∪ { rows where scope='global' AND fingerprint = fp }

effective_state := pool.max(id).action   if pool is non-empty, else 'open'

status := 'suppressed' if effective_state = 'suppress' else 'open'
```

Both override directions fall out of the same comparison: a single-scope event
committed after a global-scope event has the higher `id` and wins; a global-scope
event committed later wins the same way. There is exactly one rule; no
timestamp-based tie-breaker.

**Why `id`, not `created_at`.** SQLite is single-writer (WAL): the write lock is
acquired at the first write of a transaction; the row's `id` is allocated at INSERT
time (inside the still-open transaction); the transaction commits at the API
`session_scope` exit. A second writer blocks on the first writer's lock until it
commits, then allocates the next `id`. So commit order equals `id` order, and
max-`id` is deterministic under concurrency. `created_at` is monotonic-enough for
display but not the order key.

## 3. Retention / deletion semantics (RF-05)

The API exposes **no** delete endpoint for events. The only paths that touch rows
after INSERT are:

- `DELETE FROM scan WHERE id = :id` → `ON DELETE SET NULL` on `scan_id` (and, via
  `finding`'s own cascade to `scan`, on `finding_id`). Single-scope rows survive
  with their refs NULLed: they match **neither** pool of §2 (single pool keys on
  `finding_id`, global pool keys on `fingerprint`), so they are inert history.
- Global-scope rows reference neither `scan` nor `finding`; they are untouched.
- No cascade path ever deletes an event row. "Append-only" holds literally.

## 4. API routes (RF-08, RF-10)

New module `api/routes/suppression.py`, mounted in the app alongside `scans` and
`reports`. One route function, one scope:

| Method & path | Scope written | Success | Errors |
|---|---|---|---|
| `POST /scans/{scan_id}/findings/{finding_id}/suppression` (body `{"action": "suppress"\|"unsuppress", "reason"?: str}`) | `single` (`scan_id`/`finding_id` set, `fingerprint` NULL) | `201` `SuppressionEventOut` | `404` unknown scan or finding; `409` scan not terminal (same `{COMPLETED, INTERRUPTED}` guard as report downloads); `422` `action` not in `{'suppress','unsuppress'}`, or `reason` non-string |
| `POST /scans/{scan_id}/findings/{finding_id}/suppression?scope=global` | `global` (`fingerprint` = the finding row's fingerprint; refs NULL) | `201` `SuppressionEventOut` | same; the scan/finding still exist for the 404/409 check but are not stored in the event |

The global scope is only reachable **through a real finding** (RF-03): the
fingerprint is read from the finding row, never accepted as free-typed client input.

Response schema `SuppressionEventOut`:
`{id, scope, action, scan_id: int|None, finding_id: int|None, fingerprint:
str|None, reason: str|None, username, created_at}`.

**`FindingOut`** (the `list_findings` response item) gains three additive fields:

- `id: int` — the finding row's key. A new field, no existing field renamed or
  reshaped; backward-compatible. Needed because the suppression POST names its
  finding by this id in the path.
- `status: "open" | "suppressed"` — the effective state per §2.
- `suppression: {event_id, scope, action, reason, username, created_at} | None` —
  the winning event's metadata; `None` when `status == "open"`.

The page's effective states are computed by one batch load: two queries per page
(`finding_id IN (page ids)` for single-scope, `fingerprint IN (page fingerprints)`
for global-scope), merged in Python — no N+1, served by the two indexes.

## 5. Report enrichment (RF-07)

New module `api/report_enrichment.py`. The existing `routes/reports.py` download
handler calls `enrich(format, body, suppression_payload)` **after** the engine
render step; the engine reporters and `rows_to_result` are not modified. The
payload is:

```json
{"suppressions": { <fingerprint>: {"status", "reason", "username", "created_at", "event_id"} }}
```

for every finding of the scan whose effective status is `suppressed`, keyed by the
finding's `fingerprint` (single- and global-scope events produce the same key).

Per format, the annotation is injected **post-render and additively only**:

| Format | Injection |
|---|---|
| **JSON** | The engine document is a single JSON object; a root key `"webvigil": {"suppressions": …}` is appended (byte-surgical: insert before the final `}`, values serialized with the engine's `\uNNNN` escape profile from `core.text`). No re-serialization of engine bytes, so finding content is byte-identical. `SCHEMA_VERSION` stays `1` — the key is outside the engine schema document contract, so no stability impact. |
| **SARIF** | JSON-aware injection into the existing `tool.driver.properties`: a `webvigil.suppressions` map is added (SARIF permits vendor data in `properties`); each result's `partialFingerprints["webvigil/v1"]` is the join key. |
| **HTML** | A `Suppressed findings` `<section>` is injected immediately before `</body>`; reason text is escaped with the engine's HTML escaping helper. The section is absent when zero findings are suppressed. |
| **Markdown** | A `## Suppressed findings` section is appended after the last finding (a table: fingerprint, reason, by, at); reason is rendered with the engine's Markdown escaping rules (backtick fencing, control-char `\uNNNN`). |

When no finding is suppressed, JSON/SARIF get an **empty**
`webvigil.suppressions: {}` object and HTML/MD get no section — the annotation key's
presence is stable for consumers. CLI standalone report downloads are untouched
(no DB in that path; RF-06).

## 6. Dashboard behavior (RF-12)

- `findings-table.tsx`: a new "Suppressed" badge (a `status-badge.tsx` variant,
  distinct color from severity/confidence, and text alongside it so color is never
  the only signal) driven by `FindingOut.status`; the expanded detail view shows the
  winning event's reason, by, and when.
- `findings-filters.tsx`: a "Show suppressed" toggle, **default on** (suppressed
  findings are visible by default, per RF-07); a client-side filter over the
  already-loaded page (the status is already in each `FindingOut`; no server-side
  filter parameter is added — RF-13).
- The scan detail page's per-finding actions: "Suppress", "Suppress globally", and
  "Unsuppress" — the two POST endpoints of §4 (with `?scope=global` for the latter's
  "g" variant).

`web/openapi.json` and the generated TypeScript types are regenerated
(`scripts/dump-openapi.py` → `pnpm gen:api`) after the API change.

## 7. Audit log (RF-08)

`api/events.py` gains four dotted event names mirroring the `AuthEvent` pattern:

```python
class SuppressionEvent(StrEnum):
    SINGLE_SUPPRESSED   = "suppression.single.suppressed"
    SINGLE_UNSUPPRESSED = "suppression.single.unsuppressed"
    GLOBAL_SUPPRESSED   = "suppression.global.suppressed"
    GLOBAL_UNSUPPRESSED = "suppression.global.unsuppressed"
```

Accepted action → one INFO line via `record_suppression(event, *, username,
client, scan_id, finding_id, fingerprint, reason)`, in the established
`suppression event=%s user=%r client=%s scan_id=%s finding_id=%s fingerprint=%s
reason=%s` format; `reason` passes through `safe_text(Sink.MESSAGE)` first
(spec `025`). A new `OUTPUT_SINKS` entry is registered for the `reason` log field;
`reason` is user text, not a credential — no `Secret` wrapping, no `reveal` point
(spec `024`'s inventory is unaffected).

## 8. Migration `0003_suppression_event` (RF-11)

- `upgrade()`: `op.create_table("suppression_event", …)` exactly as §1 (indexes
  via `op.create_index` in the same upgrade). SQLite syntax only.
- `downgrade()`: drop the three indexes, then `op.drop_table("suppression_event")`
  (the FKs drop with it).
- Backward compatible: no engine change, no `SCHEMA_VERSION` bump; existing findings
  read as `status="open"` (empty event table ⇒ empty pool ⇒ `open`).

## 9. `reason` bound (RF-09)

`reason` is paragraph-shaped free text: it uses the project's existing `Text`
bound (`core/bounded.py`: `TEXT_MAX_CHARS = 16 Ki`, truncate-and-mark with
`...[truncated]`, never refuse). The API Pydantic model applies `bounded(Text)`;
the DB column is unconstrained `TEXT` — the API layer is the enforcement point,
consistent with every other bounded field in the codebase. No new limit is
invented; the `safe_text` neutralization on the log path and the engine's escaping
on the report paths still apply.

## 10. Affected files (RF-13)

| File | Change |
|---|---|
| `src/webvigil/api/db.py` | Add `SuppressionEvent` model |
| `src/webvigil/api/migrations/versions/0003_suppression_event.py` | New migration + downgrade (§8) |
| `src/webvigil/api/schemas.py` | Extend `FindingOut` (`id`, `status`, `suppression`); new `SuppressionEventOut`, `SuppressionRequest` |
| `src/webvigil/api/routes/suppression.py` | New — the two POST endpoints (§4) |
| `src/webvigil/api/routes/scans.py` | Modify `list_findings` — batch-load events, compute effective state (§2/§4) |
| `src/webvigil/api/routes/reports.py` | Modify `download_report` — call the enrichment after render (§5) |
| `src/webvigil/api/report_enrichment.py` | New — per-format additive injectors (§5) |
| `src/webvigil/api/events.py` | Extend with `SuppressionEvent` + `record_suppression` (§7) |
| `tests/api/test_suppression.py` | New — the full §11 test plan |
| `tests/api/test_reports.py` | Extend — enriched output of all four formats; engine bytes unchanged |
| `tests/api/test_scans.py` | Extend — `status`/`suppression` fields in `list_findings`; 404/409 guards |
| `tests/api/test_mapping.py` | Extend — regression: `rows_to_result` still engine-pure (no suppression leak into `ScanResult`) |
| `tests/unit/test_suppression_resolve.py` | New — the pure precedence function (§2), incl. both override directions and concurrency = max-`id` |
| `tests/unit/test_output_inventory.py` | Extend — register the `reason` log sink line |
| `web/src/components/findings-table.tsx` | Modify — badge, expanded detail, actions (§6) |
| `web/src/components/findings-filters.tsx` | Modify — "Show suppressed" toggle (§6) |
| `web/src/app/(app)/scans/[id]/page.tsx` | Modify — wire the two actions (§6) |
| `web/openapi.json`, `web/src/lib/api-types.ts` | Regenerate |
| `specs/028-finding-suppression/{requirements,design,tasks}.md` | New — this spec |
| `specs/README.md` | Extend the roadmap table with the 028 row |
| `CHANGELOG.md` | Extend `[Unreleased]` |

Out of scope, explicitly (RF-13): rebranding, package renaming, a
"create a rule without a finding" endpoint, a server-side `status=` filter
parameter, multi-user `user_id`, and any `suppressed` flag inside engine schemas.

## 11. Test strategy (RF-04, RF-05, RF-07, RF-10)

`tests/api/test_suppression.py` (attached to the shared completed-scan fixture, per
`specs/README.md`'s testing rules) and `tests/unit/test_suppression_resolve.py`
(the pure precedence function, unit-testable without a DB):

| Case | Asserts |
|---|---|
| `test_suppress_single` | `201`; event row `(single, suppress, finding_id, scan_id, fingerprint=None)`; `list_findings` → `status="suppressed"`, `suppression` = the winning event's metadata |
| `test_unsuppress_single` | Second event `(single, unsuppress)`; status back to `open`; **both** rows retained (history), no row mutated |
| `test_repeated_suppress` | Two `suppress` events on the same finding accumulate (no UNIQUE constraint); state stays `suppressed` |
| `test_suppress_global` | `?scope=global` writes `(global, suppress, fingerprint=<finding's>, scan/finding refs NULL)`; a *different* scan's finding with the same fingerprint reports `suppressed` |
| `test_precedence_single_after_global` | Global suppress → single unsuppress (later `id`) → finding `open` |
| `test_precedence_global_after_single` | Single suppress → global unsuppress (later `id`) → finding `open` (and any other finding of that fingerprint, `open`) |
| `test_concurrent_actions` | Two concurrent POSTs: both `201`, distinct `id`s, effective state = the higher `id`'s action (deterministic; no timestamp tie-break) |
| `test_unknown_finding_404` / `test_unknown_scan_404` | `404` |
| `test_non_terminal_scan_409` | `409` on a `QUEUED`/`RUNNING` scan |
| `test_scan_deletion_retention` | `DELETE /scans/{id}` (terminal) → single events survive with `scan_id`/`finding_id` NULL, global events byte-identical; a new scan exposing the same fingerprint is still governed by the surviving global event (§3) |
| `test_report_json` / `test_report_sarif` / `test_report_html` / `test_report_md` | All four default downloads carry the `webvigil` suppression annotation; finding content byte-identical to the engine-only render; empty annotation object / absent section when nothing is suppressed |
| `test_reason_bounded` | A 16 Ki+ `reason` truncates with `...[truncated]`; hostile bidi/control content reaches the log escaped (`safe_text`), and the report sections escaped per format |
| `test_audit_log` | One `suppression` line per action on `webvigil.api.events`; accepted actions logged at INFO |

Dashboard (vitest, `web/`): the badge renders only when `status === "suppressed"`
and shows scope + reason (color is not the only signal); the "Show suppressed"
toggle default-on state, and that hiding it removes the row from the visible table
without re-fetching; the three actions round-trip against a mocked API call and
update the badge on success.

Dashboard e2e (Playwright, `web/e2e/`): a suppressed finding renders its badge in
the live scan detail page; the toggle hides/shows it; suppress → the badge appears
without a page reload; unsuppress → it disappears.
