# Releasing

> **Current status:** AWSS is being prepared for its first independent public release.
> No GitHub repository, PyPI project, TestPyPI publisher, or public GHCR package has been
> configured for AWSS in this workspace. Do not publish from this checkout until the maintainer
> has selected the destination accounts, confirmed the distribution name, and completed the
> repository setup.

## Current package identity

- Python distribution candidate: `awss-security` (provisional; availability and ownership must
  be confirmed before the first upload).
- Product-facing commands: `awss` and `awss-web`.
- Internal Python import namespace: `webvigil`, retained for compatibility with the inherited
  codebase. This is not the public product name.
- Version: `1.9.1`, inherited from the current codebase. The first independent AWSS release
  version must be deliberately selected before publishing.
- PyPI and TestPyPI publishing jobs are disabled in
  [`.github/workflows/release.yml`](../.github/workflows/release.yml).
- The container image job uses `ghcr.io/${{ github.repository }}`; it has no hard-coded upstream
  account. It must only be enabled by a release in the new AWSS repository after package visibility
  and permissions are checked.

## Before the first release

1. Create the AWSS GitHub repository under the maintainer's account and confirm its canonical URL.
2. Confirm that `awss-security` is an available and appropriate PyPI distribution name. If it is
   not, choose a different name and update `pyproject.toml`, `uv.lock`, install instructions,
   and package tests together.
3. Set the repository's public homepage, documentation, issue tracker, and security reporting
   route. Add those verified URLs to `[project.urls]` in `pyproject.toml`.
4. Configure GitHub Actions environments and PyPI Trusted Publishers for the new repository and
   workflow. Do not reuse credentials or publisher settings from the inherited project.
5. Confirm the intended first AWSS version and update the changelog. Verify the source distribution
   and wheel in a clean environment.
6. Review the image workflow's permissions and package visibility before enabling any release
   publication.

## Local release validation

Run the quality checks from the repository root:

```bash
uv lock --check
uv run pytest tests/unit -q
uv run pytest tests/api -q
uv build
uv run --no-project python scripts/check-package.py dist
```

For a web-enabled local environment, install the optional extra:

```bash
uv sync --extra web
awss version
awss list-checks
awss-web --help
```

Do not run a publish command as part of local validation. A successful build is not authorization
to upload a package or container image.

## Release workflow

After the new repository, package identity, and trusted publisher configuration have been verified:

1. Update the version in `pyproject.toml` and `uv.lock`, and prepare the matching changelog entry.
2. Run the full CI and package validation in the new repository.
3. Create a version tag and GitHub Release only after the maintainer approves the release contents.
4. Enable the TestPyPI job only after its publisher is configured, and verify installation in a
   clean environment.
5. Enable the PyPI job only after TestPyPI verification and explicit maintainer approval.
6. Verify the published package metadata, CLI entry points, container tags, provenance, and SBOM.

## Security and authorized use

Scan only systems you own or have explicit permission to test. Active Mode requires the
authorization attestation described in [SECURITY.md](../SECURITY.md). A release must not weaken
the scan-scope, request-budget, or active-check safety controls.
