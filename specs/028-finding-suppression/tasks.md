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

# 028 — Finding suppression — tasks

The tasks are small and ordered, and each cites the requirement it satisfies.
Stages 1–4 are backend, stage 5 is the dashboard, stage 6 is the docs. The spec
itself landed first.

## Stage 1 — Schema and migration (RF-01, RF-02, RF-05, RF-11)

- [x] `src/webvigil/api/db.py`: add the `SuppressionEvent` SQLModel table
  (§1 of the design: columns, the two CHECKs, `ON DELETE SET NULL` on both
  refs, the three plain indexes).
- [x] `src/webvigil/api/migrations/versions/0003_suppression_event.py`:
  `upgrade()` creates the table + indexes; `downgrade()` drops indexes then
  table. SQLite syntax only, no dialect kwargs.
- [x] Verify on a fresh DB through `webvigil.api.db.run_alembic_upgrade` —
  all tables present, `alembic_version` = `0003`, the `suppression_event`
  column set matches the design.

## Stage 2 — Precedence rule, API routes, response schemas (RF-03, RF-04, RF-08, RF-10)

- [x] A pure `resolve_effective_state` function (single-scope pool by
  `finding_id`, global-scope pool by `fingerprint`, max-`id` wins; empty pool
  ⇒ `open`) with unit tests for both override directions and the
  deterministic max-`id` tie-break.
- [x] `src/webvigil/api/schemas.py`: `FindingOut` gains `id`, `status`,
  `suppression`; new `SuppressionEventOut` and `SuppressionRequest`
  (`action` constrained to the two verbs, `reason` bounded `Text`).
- [x] `src/webvigil/api/routes/suppression.py`: the two POST endpoints
  (default `single`; `?scope=global` reads the fingerprint from the finding
  row, refs NULL). `404` unknown scan/finding, `409` non-terminal scan.
- [x] `src/webvigil/api/routes/scans.py`: `list_findings` batch-loads the
  two event pools per page and attaches the effective state.
- [x] `src/webvigil/api/events.py`: the four `SuppressionEvent` values +
  `record_suppression` (INFO on accept, `safe_text` on `reason`), registered
  in `OUTPUT_SINKS`.
- [x] `tests/api/test_suppression.py`: the full §11 test table (suppress /
  unsuppress / repeated / global / both precedence directions / concurrent /
  404 / 409 / scan-deletion retention).
- [x] `tests/api/test_mapping.py`: `rows_to_result` regression — no
  suppression leaks into an engine `ScanResult` (RF-06).

## Stage 3 — Report enrichment, all four formats (RF-07, RF-09)

- [x] `src/webvigil/api/report_enrichment.py`: per-format additive injectors
  (JSON root-map, SARIF `tool.driver.properties.webvigil`, HTML section,
  Markdown appended table); empty annotation / absent section when nothing
  is suppressed.
- [x] `src/webvigil/api/routes/reports.py`: call the enrichment after the
  engine render step.
- [x] `tests/api/test_reports.py`: all four default downloads carry the
  annotation; finding bytes unchanged; empty case.
- [x] `tests/unit/test_output_inventory.py`: register the `reason` sink.

## Stage 4 — Dashboard: badge, toggle, actions (RF-12)

- [x] `web/src/components/findings-table.tsx`: the "Suppressed (Single|
  Global)" badge (text alongside color, RF-12), the expanded detail shows
  the winning event's reason/by/when, and the three actions
  ("Suppress", "Suppress globally", "Unsuppress") wired to the hook.
- [x] `web/src/components/findings-filters.tsx`: "Show suppressed" toggle,
  default on, client-side.
- [x] `web/src/components/suppression-badge.tsx` + `web/src/hooks/use-suppression.ts`
  (the mutation with `action`/`scope`).
- [x] `web/src/components/findings-table.test.tsx`: the suppression
  assertions (badge on/off, toggle default, round-trip against a mocked API,
  the RNF-05 color-is-not-the-only-signal rule).
- [ ] `web/e2e/`: a suppressed-finding badge + toggle + round-trip smoke.
  **Not written / not runnable in this environment** — the Playwright harness
  (`web/playwright.config.ts`) drives the API through `uv run webvigil-web`,
  `uv` is not installed and the Playwright browsers are not downloaded, so the
  whole e2e layer (the pre-existing `smoke.spec.ts` / `security-headers.spec.ts`
  included) cannot be executed here. The *runnable* dashboard coverage for this
  feature is the vitest component suite above; a Playwright spec remains an open
  follow-up for an environment where `uv` + `pnpm exec playwright install` are
  available.
- [x] Regenerate `web/openapi.json` + `web/src/lib/api-types.ts`.

## Stage 5 — Docs (RF-13)

- [x] `specs/028-finding-suppression/{requirements,design,tasks}.md` — this
  spec.
- [x] `specs/README.md`: the 028 roadmap row.
- [x] `CHANGELOG.md`: the `[Unreleased]` entry (new migration, two new API
  endpoints, the four report annotations, the dashboard badge/toggle/actions;
  backward-compatible).

## Quality gate

Per stage, from the repo root (backend) and from `web/` (dashboard):

```bash
# backend
.venv/Scripts/python -m pytest tests/unit -q
.venv/Scripts/python -m pytest tests/api -q
.venv/Scripts/python -m pytest tests/integration -q
# dashboard
cd web && pnpm lint && pnpm format:check && pnpm typecheck && pnpm test && pnpm build
```

Every new test was seen failing once before its implementation landed
(`specs/README.md`, "Testing a spec").
