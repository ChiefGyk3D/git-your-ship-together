# Never built. It exists so Dependabot's docker ecosystem tracks the digest of moby/buildkit:buildx-stable-1,
# which setup-buildx pulls from mirror.gcr.io by the same digest (issue 472). A bump of this digest is a signal to
# update BUILDKIT_DIGEST in tests/test_workflows.py and every `driver-opts: image=...` line to match; the
# test fails until all of them agree.
FROM moby/buildkit:buildx-stable-1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
# Trivy's configuration scan reads every Dockerfile (DS-0002), so the file names a non-root user although it is never run.
USER 65534
