# The fixture image: the same shape as the calling repositories' images, so the
# release workflow's build, check and scan steps run against something real.
# The base is pinned by digest and pulled through mirror.gcr.io (same digest as Docker Hub), not Docker Hub, whose blob
# redirect to a shared S3 host the block-mode egress list refuses (issue 482). Dependabot moves it.
FROM mirror.gcr.io/library/python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

LABEL org.opencontainers.image.title="fixture-app"
LABEL org.opencontainers.image.source="https://github.com/ChiefGyk3D/git-your-ship-together"

# Debian security fixes land in the archive before a new python:3.13-slim is
# published, so Trivy can flag the pinned base for a package that already has
# a fix (liblzma5, DSA-6549-1, on 2026-10-08). Upgrade in place, then drop the
# apt lists so the layer stays small. Trivy still scans the result.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# No third-party dependencies: --no-deps proves that, and there is nothing to hash.
# pip is removed after the install: the image never installs anything again,
# and pip's vendored setuptools and msgpack are what Trivy otherwise reports
# against an image that ships neither.
RUN pip install --no-cache-dir --no-deps . \
    && pip uninstall -y pip \
    && useradd --create-home --uid 1000 app
USER app
ENTRYPOINT ["fixture-app"]
