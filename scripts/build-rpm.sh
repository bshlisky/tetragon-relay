#!/bin/bash
# scripts/build-rpm.sh [OUT]: build the tetragon-relay RPMs (production,
# SELinux and lab) from the committed tree in a rockylinux:9 container.
# Needs docker. Output: OUT/rpms/*.rpm, OUT/payload/{prod,lab}, OUT/SHA256SUMS.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
OUT=$(realpath -m "${1:-dist/rpm}")
IMAGE=${RPM_IMAGE:-docker.io/library/rockylinux:9}
VERSION=0.8.0
rm -rf "${OUT}"
mkdir -p "${OUT}"
COMMIT=$(git rev-parse --short=12 HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
# The committed tree only: git archive is deterministic for a commit.
git archive --format=tar --prefix="tetragon-relay-${VERSION}/" HEAD | gzip -n >"${OUT}/tetragon-relay-${VERSION}.tar.gz"
docker pull -q "${IMAGE}"
docker image inspect --format 'image {{index .RepoDigests 0}}' "${IMAGE}"
docker run --rm -e COMMIT="${COMMIT}" -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
	-v "${PWD}:/src:ro" -v "${OUT}:/out" "${IMAGE}" bash /src/scripts/rpm-in-container.sh
(cd "${OUT}/rpms" && sha256sum ./*.rpm | tee ../SHA256SUMS)
