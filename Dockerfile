# AWSS engine + CLI (and, with EXTRAS="--extra web", the Web API).
#   docker build -t awss .
#   docker run --rm awss scan https://example.com
#   docker run --rm -v "$PWD:/work" awss report /work/scan.json --format html
# The Web API image is built by docker-compose (EXTRAS + an awss-web entrypoint).
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

ARG EXTRAS=""
COPY --from=ghcr.io/astral-sh/uv:0.11@sha256:77280f2f771df71f90786c314fe1bbc1e023feac652969bbf139c280babf2eb7 /uv /bin/uv
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app
# Only what the wheel build and the lockfile need — see .dockerignore.
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# --locked: the build fails if uv.lock no longer matches pyproject.toml, so the image never
# installs a graph the CI did not test.
RUN uv sync --locked --no-dev --no-editable ${EXTRAS}

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
LABEL org.opencontainers.image.title="AWSS" \
      org.opencontainers.image.source="https://github.com/undetectableman/awss" \
      org.opencontainers.image.description="Automated Web Security Assessment Framework — authorized web security assessment, safe by default." \
      org.opencontainers.image.licenses="Apache-2.0"

# Debian's security updates that the base image does not carry yet: Debian publishes a fix before
# the official Python image is rebuilt, and the release refuses an image with a fixable HIGH or
# CRITICAL vulnerability. A rebuild picks up whatever Debian has fixed since. The release passes a
# value of its own run here, so the build cache never hands it the upgrade layer of an earlier
# build, from before Debian's latest fix; a build without it keeps using the cache.
ARG OS_UPDATES_REFRESH
# Use HTTPS for Debian mirrors; plain HTTP is unreliable on restricted/proxied networks.
RUN python -c "from pathlib import Path; p=Path('/etc/apt/sources.list.d/debian.sources'); p.write_text(p.read_text().replace('http://deb.debian.org','https://deb.debian.org'))" \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
# Run as an unprivileged user; /work holds reports, /data the Web API's SQLite volume.
RUN useradd --create-home --uid 10001 awss \
    && mkdir /work /data \
    && chown awss:awss /work /data
# The runtime never calls pip (the venv comes from the build stage), and the base image's pip vendors
# its own certifi, which scanners flag until the base image is rebuilt. Dropping it removes both.
RUN python -m pip uninstall -y pip
COPY --from=build --chown=awss:awss /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:${PATH}"

USER awss
WORKDIR /work
ENTRYPOINT ["awss"]
CMD ["--help"]
