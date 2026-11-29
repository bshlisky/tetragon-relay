#!/bin/bash
# scripts/rpm-in-container.sh: runs INSIDE a rockylinux:9 container
# (scripts/build-rpm.sh starts it). /src is the repository (read only),
# /out the output directory holding the source tarball. Builds the
# production RPMs twice (fresh topdir and Go cache each time) and the lab
# RPM once, then checks (C1, C4):
#   - the two production payloads are identical, file by file;
#   - production relayd has no build tags and no testca/testenroll symbol;
#   - lab relayd is the testca build.
set -euo pipefail

GO_VERSION=1.27.4
GO_SHA256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
VERSION=0.8.0
: "${COMMIT:?}" "${SOURCE_DATE_EPOCH:?}"
export SOURCE_DATE_EPOCH

log() { printf '\n== %s ==\n' "$*"; }

log "build dependencies"
dnf -y -q install rpm-build rpmdevtools systemd-rpm-macros systemd-devel selinux-policy-devel bzip2 cpio diffutils findutils >/dev/null
cat /etc/rocky-release
rpm -q rpm-build systemd-rpm-macros selinux-policy-devel

log "Go ${GO_VERSION} (sha256-pinned toolchain)"
curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c -
tar -C /usr/local -xzf /tmp/go.tgz
export PATH=/usr/local/go/bin:${PATH}
go version

# build TOPDIR [rpmbuild args...]
build() {
	local top="$1"
	shift
	mkdir -p "${top}"/{SOURCES,SPECS,BUILD,RPMS,SRPMS,BUILDROOT}
	cp "/out/tetragon-relay-${VERSION}.tar.gz" /src/packaging/rpm/tetragon-relay.sysusers "${top}/SOURCES/"
	rpmbuild -ba --define "_topdir ${top}" --define "commit ${COMMIT}" "$@" /src/packaging/rpm/tetragon-relay.spec
}

log "production build 1"
build /tmp/rb1
log "production build 2 (fresh topdir and Go cache)"
build /tmp/rb2
log "lab build"
build /tmp/rblab --with lab

log "C1: the production payload is reproducible (rpm --dump: path size mtime sha256 mode owner group ...)"
fail=0
for rpm1 in /tmp/rb1/RPMS/*/*.rpm; do
	rpm2="/tmp/rb2/RPMS/${rpm1#/tmp/rb1/RPMS/}"
	if diff <(rpm -qp --dump "${rpm1}") <(rpm -qp --dump "${rpm2}"); then
		echo "REPRO OK $(basename "${rpm1}")"
	else
		echo "REPRO FAIL $(basename "${rpm1}")" >&2
		fail=1
	fi
done

extract() { # extract RPM DIR
	mkdir -p "$2"
	(cd "$2" && rpm2cpio "$1" | cpio -idm --quiet)
}
prod=$(ls /tmp/rb1/RPMS/x86_64/tetragon-relay-${VERSION}-*.x86_64.rpm)
lab=$(ls /tmp/rblab/RPMS/x86_64/tetragon-relay-lab-${VERSION}-*.x86_64.rpm)
extract "${prod}" /tmp/payload-prod
extract "${lab}" /tmp/payload-lab

log "C4: production relayd is tagless and has no test symbol (verify-no-test-symbols, on the RPM payload)"
bin=/tmp/payload-prod/usr/libexec/tetragon-relay/relayd
go version -m "${bin}" | grep -E '^\s*build\s' || true
if go version -m "${bin}" | grep -qE '^\s*build\s+-tags='; then
	echo "SYMBOLS FAIL: production relayd was built with -tags" >&2
	fail=1
fi
if go tool nm "${bin}" | grep -iE 'testca|testenroll|TestCA|NewTestEnroller'; then
	echo "SYMBOLS FAIL: production relayd has a test symbol" >&2
	fail=1
else
	echo "SYMBOLS OK: no testca/testenroll/TestCA/NewTestEnroller symbol in the production RPM's relayd"
fi
for b in relay-probe; do
	if go version -m "/tmp/payload-prod/usr/libexec/tetragon-relay/${b}" | grep -qE '^\s*build\s+-tags='; then
		echo "SYMBOLS FAIL: ${b} built with -tags" >&2
		fail=1
	fi
done

log "C6: lab relayd is the testca build"
go version -m /tmp/payload-lab/usr/libexec/tetragon-relay/relayd | grep -E '^\s*build\s+-tags=testca$' || { echo "LAB FAIL: lab relayd is not -tags testca" >&2; fail=1; }
rpm -qp --conflicts "${lab}" | grep -x 'tetragon-relay' || { echo "LAB FAIL: no Conflicts: tetragon-relay" >&2; fail=1; }
rpm -qp --info "${lab}" | grep -E '^(Name|Summary)'

log "contents"
for r in /tmp/rb1/RPMS/*/*.rpm "${lab}"; do
	echo "--- $(basename "${r}")"
	rpm -qp --qf '[%{FILEMODES:perms} %-14{FILEUSERNAME} %-14{FILEGROUPNAME} %{FILEFLAGS:fflags} %{FILENAMES}\n]' "${r}"
done
log "scriptlets (production)"
rpm -qp --scripts "${prod}"

mkdir -p /out/rpms
cp /tmp/rb1/RPMS/*/*.rpm /tmp/rb1/SRPMS/*.rpm "${lab}" /out/rpms/
mkdir -p /out/payload
cp -a /tmp/payload-prod /out/payload/prod
cp -a /tmp/payload-lab /out/payload/lab
exit "${fail}"
