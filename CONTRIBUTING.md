# Contributing to AWSS

Thanks for your interest in improving AWSS. By taking part you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Development

AWSS is managed with [uv](https://docs.astral.sh/uv/). `uv sync --all-extras` installs the
project, the `web` extra (the tests and `mypy` need it) and the `dev` dependency group, which
pins the tooling (`ruff`, `black`, `mypy`, `import-linter`) and the test-only libraries
(`pytest*`, `starlette`, `jsonschema`, `trustme`) — each line in `pyproject.toml` says why it
is there. `uv lock` only takes releases at least a week old, so a version published in the last
seven days does not resolve yet; the CI installs with `uv sync --locked`, so commit `uv.lock`
with any change to the dependencies.

The full command list, for the engine and the web UI, is in the README's
[Development and testing](README.md#development-and-testing) section.

## Before opening a pull request

Run the full quality gate and make sure it is green — CI runs the same checks. The
commands are in [README → Development and testing](README.md#development-and-testing).

## Conventions

- **Language:** all code, comments, docstrings, commit messages, and documentation are in
  English. See `pyproject.toml` and `web/package.json` for the project quality gates and tooling.
- **Commits:** [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- **Issues and PRs:** a bug or a feature starts as an issue (forms in
  `.github/ISSUE_TEMPLATE/`); the PR that resolves it says `Closes #N`, so the issue
  closes on merge. A trivial fix can go straight to a PR.
- **Design changes:** non-trivial features are designed as specs under `specs/` before
  implementation (requirements → design → tasks).

## Writing a new check

Checks currently live in `src/webvigil/checks/` (the retained Python import namespace). Each check subclasses `Check`, declares its metadata
(`id`, `category`, `mode`, `default_severity`, `cwe`, `references`), and implements
`async run(ctx) -> list[Finding]`. Register it with the `@register` decorator.

Every check must ship with unit tests that include both a **vulnerable** fixture (the finding
is reported) and a **hardened** fixture (nothing is reported) to guard against false positives.

See [docs/writing-checks.md](docs/writing-checks.md).

## Reporting security issues

Do not open public issues for vulnerabilities in AWSS itself — see [SECURITY.md](SECURITY.md).
