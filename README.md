# AWSS — Automated Web Security Assessment Framework

<p align="center">
  <img src="https://raw.githubusercontent.com/undetectableman/awss/main/image/readme-banner.jpeg" alt="AWSS cybersecurity banner" width="100%">
</p>

<p align="center">
  <strong>Practical, scope-aware web security assessment for applications you own or are authorised to test.</strong>
  <br>
  A Python scanning engine, command-line interface, API, and web dashboard — built around safe defaults and bounded verification.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/Next.js-16-black?logo=next.js" alt="Next.js 16">
  <img src="https://img.shields.io/badge/License-Apache--2.0-blue" alt="Apache 2.0 license">
  <img src="https://img.shields.io/badge/Use-Authorised%20testing-success" alt="Authorised testing only">
</p>

---

## Overview

AWSS is a local-first Dynamic Application Security Testing (DAST) framework for developers and security teams. It assesses web applications using a shared scanning engine exposed through a CLI, a FastAPI service, and a Next.js dashboard.

The default scan mode is passive: it inspects the target's responses and configuration without sending exploit payloads. Active checks are deliberately opt-in and require an explicit authorisation statement. Findings are evidence-based, scoped to the authorised target, and accompanied by remediation guidance.

AWSS is designed to help teams identify common web security weaknesses early, review results in a dashboard, export reports, and integrate repeatable checks into development workflows.

## Key capabilities

- **Passive security assessment** — HTTP security headers, TLS/HTTPS posture, cookie attributes, CORS, content security signals, technology disclosure, and information exposure.
- **Bounded active verification** — selected input-handling checks can run in Active Mode with an explicit authorisation attestation. Detection is based on the target's own responses and compares results with a baseline.
- **Scope and request controls** — host or subdomain scope, crawl limits, request budgets, concurrency and rate controls, redirect validation, and destination checks.
- **Scan profiles** — `passive_only`, `safe_active`, and `advanced_authorized` constrain which checks may run. A profile can restrict checks; it cannot override the engine's safety policy.
- **Web dashboard** — first-run setup, authentication, scan creation, scan history, finding filters, evidence and remediation details, suppression management, and report downloads.
- **Reports and automation** — JSON, SARIF 2.1.0, HTML, and Markdown output, plus CI-friendly exit codes and a `--fail-on` threshold.
- **API-driven architecture** — the CLI and Web API use the same Python engine; the dashboard communicates with the API rather than calling scanner internals.

See the [scan profiles guide](https://github.com/undetectableman/awss/blob/main/docs/scan-profiles.md), [web UI guide](https://github.com/undetectableman/awss/blob/main/docs/web-ui.md), and [architecture overview](https://github.com/undetectableman/awss/blob/main/docs/architecture.md) for implementation details.

## Safety model

AWSS is intended for **systems you own or have explicit permission to assess**. Running the tool does not grant permission to test a target.

- **Passive Mode is the default.** It performs read-oriented checks and does not send injection payloads.
- **Active Mode requires an explicit authorisation statement.** Use both `--mode active` and `--authorized-by`. The attestation is recorded with the scan.
- **Profiles are restrictive.** `passive_only` does not permit Active Mode. `safe_active` enables the permitted active checks; `advanced_authorized` adds the separately gated stored-XSS check.
- **State-changing checks are separately gated.** Stored-XSS, upload, CSRF-confirmation, and POST-form submission options can write to the target or change server state. They are not part of a routine passive scan and should only be used in a controlled environment with permission.
- **Command-injection checks are hard-disabled.** They cannot be enabled through a profile or an opt-in switch.
- **Requests remain bounded.** Scope enforcement, request budgets, concurrency limits, delays, and timeouts constrain scan behaviour.

Stored-XSS markers are not automatically removed from the target. Do not enable state-changing checks against production data or shared systems unless you have a tested cleanup plan.

For the full policy and boundaries, read [Responsible use](https://github.com/undetectableman/awss/blob/main/docs/active-injection.md) and [Scan profiles](https://github.com/undetectableman/awss/blob/main/docs/scan-profiles.md).

## Quick start

### Requirements

- Windows 10/11: run the included bootstrap installer; it can install missing Python, Node.js, uv and pnpm prerequisites through Windows Package Manager (winget).
- Other operating systems: Python 3.12+, [uv](https://docs.astral.sh/uv/), Node.js 26+ and pnpm 12.21.0.
- Docker and Docker Compose are optional; the containerised stack installs its dependencies during image builds.

### Install on Windows

From the repository root, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-awss.ps1
```

The installer checks the supported toolchain, installs missing prerequisites through winget, and restores the exact Python and dashboard dependency versions from the committed lockfiles. A fresh install receives runtime dependencies only; an existing development environment keeps its test and lint tools. It does not download prebuilt dependency folders into the repository. You can then start the local API and dashboard with `start-awss.bat`; the startup script runs the same setup checks before launching the services, so missing dependencies are restored automatically.

### Install on macOS / Linux

From the repository root:

```bash
uv sync --locked --extra web --no-dev
npm install --global pnpm@12.21.0
cd web
pnpm install --frozen-lockfile
```

For development and tests, use `uv sync --locked --extra web` and install the dashboard's development dependencies with `pnpm install --frozen-lockfile`.

To verify the Python CLI:

```bash
uv run --no-sync awss version
```

### Run a passive scan

Use a domain or application that you own or are authorised to test:

```bash
uv run awss scan https://your-authorised-target.example
```

Save an HTML report:

```bash
uv run awss scan https://your-authorised-target.example \
  --format html --output report.html
```

Export SARIF for a CI workflow:

```bash
uv run awss scan https://your-authorised-target.example \
  --format sarif --output results.sarif --fail-on high
```

### Run an authorised active scan

Active Mode is intended for controlled development or staging targets. It is refused unless an authorisation statement is provided:

```bash
uv run awss scan https://your-staging-target.example \
  --profile safe_active \
  --mode active \
  --authorized-by "Your name / authorised engagement"
```

For a passive-only scan, make the policy explicit:

```bash
uv run awss scan https://your-authorised-target.example \
  --profile passive_only
```

List the available checks:

```bash
uv run awss list-checks
```

## Run the web dashboard

The simplest way to run the API and dashboard together is Docker Compose:

```bash
docker compose up --build
```

Then open:

- **Dashboard:** http://localhost:3000
- **API documentation:** http://localhost:8000/docs

Complete the first-run account setup in the dashboard. The Compose configuration binds the services to loopback by default. Keep them behind an appropriately secured deployment configuration before making them reachable from another machine or the public internet.

To stop the stack:

```bash
docker compose down
```

The named database volume is retained by this command. Do not use `docker compose down -v` unless you intentionally want to delete the database volume.

### Run the dashboard in development

Start the API in one terminal:

```bash
uv run awss-web serve --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
cd web
pnpm install
pnpm dev
```

Open http://localhost:3000. The dashboard proxies same-origin API requests to the Web API; see [web UI documentation](https://github.com/undetectableman/awss/blob/main/docs/web-ui.md).

## Scan profiles

| Profile               | Purpose                                                              | Active payloads                                      |
| --------------------- | -------------------------------------------------------------------- | ---------------------------------------------------- |
| `passive_only`        | Passive assessment only                                              | Not permitted                                        |
| `safe_active`         | Bounded active checks for authorised development and staging targets | Permitted checks only; authorisation required        |
| `advanced_authorized` | Adds the separately gated stored-XSS workflow                        | Stored-XSS remains opt-in and requires authorisation |

Profiles are enforced by the scanning engine, not merely by the user interface. They cannot enable a check that the engine's policy disallows.

## Reports and exit codes

AWSS can produce:

| Format      | Typical use                                      |
| ----------- | ------------------------------------------------ |
| JSON        | Programmatic processing and integrations         |
| SARIF 2.1.0 | Static-analysis and CI security result workflows |
| HTML        | Shareable, self-contained assessment report      |
| Markdown    | Review notes and documentation                   |

CLI exit codes:

| Code | Meaning                                                              |
| ---: | -------------------------------------------------------------------- |
|  `0` | Scan completed without findings at or above the configured threshold |
|  `3` | Findings meet or exceed `--fail-on`                                  |
|  `4` | Operational error or incomplete scan                                 |
|  `5` | Active Mode requested without `--authorized-by`                      |

A successful process exit does not mean an application is secure. Review scan coverage, warnings, errors, and the evidence for each finding.

## Development and testing

Install the full Python development environment:

```bash
uv sync --all-extras
```

Run the Python checks:

```bash
uv run ruff check .
uv run black --check .
uv run mypy src
uv run lint-imports
uv run pytest
```

Run the web checks from `web/`:

```bash
pnpm install
pnpm lint
pnpm format:check
pnpm typecheck
pnpm test
pnpm build
```

Run the browser end-to-end suite:

```bash
pnpm test:e2e
```

The repository includes a deliberately vulnerable local fixture for controlled testing. Keep it bound to localhost and never expose it to an untrusted network.

## Project structure

```text
.
|-- src/                 # Python scanning engine, CLI, and Web API
|-- web/                 # Next.js dashboard
|-- tests/               # Python tests and fixtures
|-- specs/               # Product and engineering specifications
|-- docs/                # Architecture, usage, and security documentation
|-- docker/              # Optional local test-target image
|-- image/               # Approved AWSS visual assets
|-- assets/              # Brand assets
|-- Dockerfile           # Python engine/API image
`-- docker-compose.yml   # API + dashboard stack
```

## Documentation

- [Architecture](https://github.com/undetectableman/awss/blob/main/docs/architecture.md)
- [Scan profiles](https://github.com/undetectableman/awss/blob/main/docs/scan-profiles.md)
- [Web API](https://github.com/undetectableman/awss/blob/main/docs/web-api.md)
- [Web dashboard](https://github.com/undetectableman/awss/blob/main/docs/web-ui.md)
- [Active checks and limitations](https://github.com/undetectableman/awss/blob/main/docs/active-injection.md)
- [Authenticated scanning](https://github.com/undetectableman/awss/blob/main/docs/authenticated-scanning.md)
- [API scanning](https://github.com/undetectableman/awss/blob/main/docs/api-scanning.md)
- [Technology stack](https://github.com/undetectableman/awss/blob/main/docs/stack.md)
- [Security policy](https://github.com/undetectableman/awss/blob/main/SECURITY.md)
- [Changelog](https://github.com/undetectableman/awss/blob/main/CHANGELOG.md)

## Security

If you believe you have found a vulnerability in AWSS, please follow the instructions in [SECURITY.md](https://github.com/undetectableman/awss/blob/main/SECURITY.md). Do not include real credentials, session cookies, private scan reports, or sensitive target information in a public issue.

Only assess systems for which you have explicit authorisation. You are responsible for complying with applicable laws, contracts, and testing rules.

## License

AWSS is distributed under the [Apache License 2.0](https://github.com/undetectableman/awss/blob/main/LICENSE).

