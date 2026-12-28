# The image fixture verify and fixture rescan in ci.yml check: signed, SBOM-attested and provenance-attested through
# container-release.yml by .github/workflows/fixture-image.yml, and pinned by digest in the DIGEST file next to this one.
# It does one thing, prints its version, so no network is touched at build and no secret is needed. The base is pinned
# by digest and pulled through mirror.gcr.io, not Docker Hub (issue 482); Dependabot moves it (.github/dependabot.yml).
FROM mirror.gcr.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

LABEL org.opencontainers.image.title="gyst-fixture"
LABEL org.opencontainers.image.source="https://github.com/ChiefGyk3D/git-your-ship-together"

COPY VERSION /VERSION
USER 10001
ENTRYPOINT ["cat", "/VERSION"]
