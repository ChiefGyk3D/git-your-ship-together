# The fixture image: the same shape as the calling repositories' images, so the
# release workflow's build, check and scan steps run against something real.
# The base is pinned by digest and pulled through mirror.gcr.io (same digest as Docker Hub), not Docker Hub, whose blob
# redirect to a shared S3 host the block-mode egress list refuses (issue 482). Dependabot moves it.
FROM mirror.gcr.io/library/python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

ARG SOURCE_DATE_EPOCH

LABEL org.opencontainers.image.title="fixture-app"
LABEL org.opencontainers.image.source="https://github.com/ChiefGyk3D/git-your-ship-together"

# Debian security fixes land in the archive before a new python:3.13-slim is
# published, so Trivy can flag the pinned base for a package that already has
# a fix (liblzma5, DSA-6549-1, on 2026-10-08). Upgrade in place, then drop the
# apt lists and build-time log/cache files so the layer stays small and
# reproducible across rebuilds. Trivy still scans the result.
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /var/cache/apt/*.bin \
       /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log /var/cache/ldconfig/aux-cache

WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
# No third-party dependencies: --no-deps proves that, and there is nothing to hash.
# pip is removed after the install: the image never installs anything again,
# and pip's vendored setuptools and msgpack are what Trivy otherwise reports
# against an image that ships neither. Disable pip's cache and selfcheck (which
# writes wall-clock timestamps under /root/.cache/pip), skip bytecode, and fix
# the shadow date so probe-reproducible-build compares equal digests.
RUN PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 \
       pip install --no-cache-dir --no-compile --no-deps . \
    && PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 \
       pip uninstall -y pip \
    && rm -rf /root/.cache /app/build /app/src/*.egg-info \
    && find /tmp -mindepth 1 -delete \
    && useradd --no-log-init --create-home --uid 1000 app \
    && chage -d 1 app \
    && rm -f /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- \
       /etc/subuid- /etc/subgid- /var/log/lastlog /var/log/faillog
USER app
ENTRYPOINT ["fixture-app"]
