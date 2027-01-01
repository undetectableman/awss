# Scan profiles

Profiles are named, reusable presets that decide which of AWSS's checks
may execute in a scan. They are a restriction layer on top of the existing
mode-based check selection: a profile can turn checks **off**, it can never
turn a check on that its own rules do not already allow.

The three profiles, from least to most permissive:

| Profile id | Check set | When to use |
|---|---|---|
| `passive_only` | The passive checks only. No attack payloads are sent. | Production and any target where writes are not acceptable. |
| `safe_active` | Passive checks plus the safe active checks (injection detection against a baseline, in-band SSRF, and the other active-mode checks). | Staging and development, with an explicit authorization attestation. |
| `advanced_authorized` | Everything in `safe_active`, plus the stored-XSS opt-in and per-check limits for the XSS checks. | Authorized engagements where a marker is deliberately written to the target and crawled back. |

The check sets are built live from the check registry (split by each
check's declared mode), so plugins that register new checks are classified
into the correct profile sets automatically.

## A profile restricts, it never re-enables

When a profile is active, checks outside its permitted set stay disabled.
Manual disabling (`disabled_checks` in the API, or the equivalent switches)
only narrows the permitted set further; it cannot bring a check back that the
profile excludes. Without a profile, the usual mode-based selection applies.

## Authorization

- Active Mode still requires the attestation it always required: an active
  scan without `authorized_by` is refused (exit code `5` in the CLI; a
  validation error in the API).
- `passive_only` cannot be combined with active mode at all: it runs
  passive checks only.
- `advanced_authorized` carries `auth_required_on_active`: an active scan
  under it is refused without `authorized_by`.

## The stored-XSS opt-in, and what can never be opt-in enabled

Under `advanced_authorized`, `injection.xss.stored` is the **only** check
that can be enabled by opt-in. The CLI exposes it with `--stored-xss`;
requesting it under any other profile is a usage error (the engine treats
opt-out as harmless, so *not* enabling it is always allowed). It has a
bounded budget (50 marker submissions; reflected XSS is bounded at 100).

Command-injection checks (`injection.cmdi.os`) can **never** be enabled by
opt-in, by profile, or by settings. They are hard-filtered out of every
opt-in set. This is a deliberate safety rule, not a limitation.

## Using profiles in the CLI

```bash
# Passive-only scan
awss scan https://your-app.example --profile passive_only

# Safe active checks in an authorized engagement
awss scan https://your-app.example \
  --profile safe_active --mode active --authorized-by "you / engagement #123"

# Advanced profile with the stored-XSS opt-in
awss scan https://your-app.example \
  --profile advanced_authorized --mode active \
  --authorized-by "you / engagement #123" --stored-xss
```

Invalid combinations are usage errors (exit code `2`):

- `--profile bogus` → `unknown --profile 'bogus'; choose from passive_only,
  safe_active, advanced_authorized`
- `--profile passive_only --mode active` → the profile runs passive checks
  only; it cannot be used with `--mode active`
- `--profile safe_active --stored-xss` (or `passive_only`) → the stored-XSS
  opt-in is carried only by the `advanced_authorized` profile

Full exit codes: `0` clean · `3` findings at or above `--fail-on` ·
`4` operational error · `5` Active Mode without `--authorized-by`.

## Using profiles through the Web API

- `POST /api/scans` accepts `"profile": "passive_only" | "safe_active" |
  "advanced_authorized"` (or omits it). The selected profile is validated
  against `mode` and `authorized_by` with the same rules as the CLI, and
  stored in the scan's `options` JSON as the lowercase id (`options["profile"]`);
  no database migration is involved.
- `GET /api/config/profiles` returns the three profiles with their
  descriptions, permitted check sets, enabled injection kinds, limits and
  authorization flag — the same data the dashboard uses to render its
  profile selector.
- Downloaded reports (JSON, SARIF, HTML, Markdown) carry a **Scan profile**
  annotation with the profile id, its authorization flag, opt-in checks,
  enabled kinds and limits. When no profile was selected, or the id is no
  longer known, the annotation is empty and the report is byte-identical to
  a pre-profile report.

## Where profiles are enforced

Check selection happens in one place: the orchestrator's
`_select_checks`, which consults the profile policy module
([src/webvigil/profiles/policy.py](../src/webvigil/profiles/policy.py)).
The CLI, the Web API and the runner all build the same `ScanConfig` and
reach that single enforcement point; no interface duplicates the check
selection logic.
