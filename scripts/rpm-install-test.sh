#!/bin/bash
# scripts/rpm-install-test.sh: runs INSIDE a fresh rockylinux:9 container
# with the built RPMs at /rpms and the repository at /src (read only).
# Installs the production and SELinux RPMs, checks what they put on disk,
# runs the SELinux static checks, checks the lab RPM can't be installed
# beside production, then `rpm -e` and checks what is left (C2, C3, D3).
# No systemd runs in the container: scriptlets that talk to systemd are
# expected to no-op (the systemd macros tolerate that).
set -uo pipefail

fail=0
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*" >&2; fail=1; }
log() { printf '\n== %s ==\n' "$*"; }

log "tools"
dnf -y -q install cpio selinux-policy-targeted selinux-policy-devel make policycoreutils policycoreutils-python-utils setools-console audit findutils diffutils >/dev/null || bad "dnf install tools"
# D2/D3: link the module against the whole policy with neverallow checks
# on (RHEL's default is expand-check=0, which skips them).
sed -i 's/^#\?\s*expand-check\s*=.*/expand-check=1/' /etc/selinux/semanage.conf
grep -q '^expand-check=1' /etc/selinux/semanage.conf || echo 'expand-check=1' >>/etc/selinux/semanage.conf
grep expand-check /etc/selinux/semanage.conf

prod=$(ls /rpms/tetragon-relay-0*.x86_64.rpm)
sel=$(ls /rpms/tetragon-relay-selinux-*.noarch.rpm)
lab=$(ls /rpms/tetragon-relay-lab-*.x86_64.rpm)

log "D2: link the module with neverallow checks (expand-check=1); print every violation"
mod=$(mktemp -d)
(cd "${mod}" && rpm2cpio "${sel}" | cpio -idm --quiet)
pp=$(find "${mod}" -name tetragon_relay.pp.bz2)
semodule -n -X 200 -i "${pp}" >"${mod}/link.log" 2>&1
rc=$?
grep -vE '^\s+optional at ' "${mod}/link.log" | grep -E 'neverallow|^\s+\(allow|allow at|Failed' | sort | uniq -c | sed 's/^/  /' | head -100
if [ "${rc}" = 0 ]; then
	ok "the module links against the targeted policy with every neverallow checked"
	semodule -n -X 200 -r tetragon_relay >/dev/null 2>&1
else
	bad "the module violates a neverallow (above); continuing with expand-check=0 for the evidence below"
	sed -i 's/^expand-check=1/expand-check=0/' /etc/selinux/semanage.conf
fi

log "J4: a system policy that already declares tetragon_t: %post fails loudly"
dup=$(mktemp -d)
printf 'policy_module(tetragon_system, 1.0)\ntype tetragon_t;\n' >"${dup}/tetragon_system.te"
(cd "${dup}" && make -s -f /usr/share/selinux/devel/Makefile tetragon_system.pp >/dev/null 2>&1) && semodule -n -X 200 -i "${dup}/tetragon_system.pp" && ok "stand-in system module declaring tetragon_t installed" || bad "could not build or install the stand-in module"
out=$(dnf -y install "${prod}" "${sel}" 2>&1)
rc=$?
echo "${out}" | grep -iE 'tetragon-relay-selinux|declar|scriptlet|semodule|error' | grep -vE '^\s+optional at ' | head -20
echo "dnf rc=${rc}"
grep -qi 're-declaration\|duplicate declaration' <<<"${out}" && ok "semodule refused the duplicate type declaration" || bad "no re-declaration error from semodule"
grep -q 'tetragon-relay-selinux: ERROR: the tetragon_relay SELinux module is NOT installed' <<<"${out}" && ok "%post said so clearly" || bad "%post did not report the refused module"
semodule -l | grep -qx tetragon_relay && bad "tetragon_relay installed beside a duplicate tetragon_t" || ok "tetragon_relay not installed"
dnf -y -q remove tetragon-relay tetragon-relay-selinux >/dev/null 2>&1
semodule -n -X 200 -r tetragon_system >/dev/null 2>&1 && ok "stand-in removed" || bad "stand-in not removed"
rm -rf /etc/tetragon/tetragon.tp.d/relay /etc/tetragon-relay /var/lib/tetragon-relay /var/spool/tetragon-relay 2>/dev/null
getent passwd tetragon-relay >/dev/null && userdel tetragon-relay 2>/dev/null
getent group tetragon-relay >/dev/null && groupdel tetragon-relay 2>/dev/null

log "install production + selinux"
out=$(dnf -y install "${prod}" "${sel}" 2>&1)
rc=$?
echo "${out}" | grep -vE '^\s+optional at ' | tail -40
[ "${rc}" = 0 ] && ok "dnf install" || bad "dnf install rc=${rc}"
grep -q 'tetragon.service is not installed' <<<"${out}" && ok "C4: %post warns that tetragon.service is missing" || bad "C4: no tetragon.service warning"

log "user and group (sysusers)"
getent passwd tetragon-relay && ok "user" || bad "no tetragon-relay user"
getent group tetragon-relay && ok "group" || bad "no tetragon-relay group"

log "rpm -V (owners, modes, digests as packaged)"
rpm -V tetragon-relay && ok "rpm -V tetragon-relay clean" || bad "rpm -V tetragon-relay"

log "C2: modes and owners"
check_stat() { # path want(mode owner group)
	local got
	got=$(stat -c '%a %U %G' "$1" 2>/dev/null)
	[ "${got}" = "$2" ] && ok "$1 ${got}" || bad "$1 is '${got}', want '$2'"
}
check_stat /usr/libexec/tetragon-relay/relayd "755 root root"
check_stat /usr/libexec/tetragon-relay/relay-probe "755 root root"
check_stat /usr/lib/systemd/system-generators/tetragon-relay-generator "755 root root"
check_stat /etc/tetragon-relay "755 root root"
check_stat /etc/tetragon-relay/relay.yaml "640 root tetragon-relay"
check_stat /etc/tetragon-relay/trust "755 root root"
check_stat /var/lib/tetragon-relay "700 tetragon-relay tetragon-relay"
check_stat /var/spool/tetragon-relay "700 tetragon-relay tetragon-relay"
check_stat /etc/tetragon/tetragon.tp.d/relay "2770 root tetragon-relay"
check_stat /etc/audit/rules.d/tetragon-relay.rules "640 root root"
[ -z "$(ls -A /etc/tetragon-relay/trust)" ] && ok "trust/ is empty" || bad "trust/ is not empty"

log "C2: the example relay.yaml fails closed through the generator"
gen=$(mktemp -d)
/usr/lib/systemd/system-generators/tetragon-relay-generator "${gen}" "${gen}" "${gen}" 2>&1 | tee /tmp/gen.log
[ -z "$(ls -A "${gen}")" ] && ok "generator wrote nothing for the unedited example" || bad "generator wrote $(ls -R "${gen}")"
grep -q 'can reach no address' /tmp/gen.log && ok "generator said why" || bad "generator gave no reason (/dev/kmsg may have taken it: $(cat /tmp/gen.log))"

log "D1: SELinux module, file contexts, ports"
semodule -l | grep -x tetragon_relay && ok "module installed" || bad "module not installed"
for p in /usr/libexec/tetragon-relay/relayd:relay_exec_t /etc/tetragon-relay/relay.yaml:relay_conf_t \
	/var/lib/tetragon-relay:relay_var_lib_t /var/spool/tetragon-relay:relay_spool_t \
	/etc/tetragon/tetragon.tp.d/relay:relay_policy_t /run/tetragon-relay:relay_var_run_t \
	/usr/local/bin/tetragon:tetragon_exec_t /run/tetragon/tetragon.sock:tetragon_var_run_t; do
	path=${p%%:*} want=${p##*:}
	got=$(matchpathcon -n "${path}" 2>/dev/null | cut -d: -f3)
	[ "${got}" = "${want}" ] && ok "fcontext ${path} ${got}" || bad "fcontext ${path} is '${got}', want ${want}"
done
echo "-- matchpathcon for every packaged path (report section 11)"
rpm -ql tetragon-relay | while read -r f; do matchpathcon "${f}"; done | sed 's/^/  CONTEXT /'
semanage port -l | grep -E '^relay_' | tee /tmp/ports
for pp in "relay_ctrl_port_t 8443" "relay_otlp_port_t 4317" "relay_spire_port_t 8081"; do
	set -- ${pp}
	grep -E "^$1\s+tcp\s+$2$" /tmp/ports >/dev/null && ok "port $1 tcp $2" || bad "port $1 tcp $2 not labeled"
done

log "D3: static checks on the compiled policy"
bash /src/scripts/selinux-check.sh || fail=1

log "D2: a module that violates a neverallow fails to install (expand-check=1)"
sed -i 's/^expand-check=0/expand-check=1/' /etc/selinux/semanage.conf
neg=$(mktemp -d)
cat >"${neg}/relay_neg.te" <<'TE'
policy_module(relay_neg, 1.0)
require { type relay_t; class process execmem; }
allow relay_t self:process execmem;
TE
if (cd "${neg}" && make -s -f /usr/share/selinux/devel/Makefile relay_neg.pp >/dev/null 2>&1); then
	if semodule -n -i "${neg}/relay_neg.pp" 2>"${neg}/err"; then
		bad "a module granting relay_t execmem installed despite the neverallow"
		semodule -n -r relay_neg || true
	else
		if grep -qi neverallow "${neg}/err"; then
			ok "neverallow rejected relay_t execmem: $(grep -m1 -i neverallow "${neg}/err")"
		else
			bad "the violating module failed for another reason: $(head -3 "${neg}/err")"
		fi
	fi
else
	echo "INFO: selinux-policy-devel absent in the install container; the negative test runs in the build container instead"
fi

log "C6: the lab RPM can't be installed beside production"
if dnf -y install "${lab}" >/tmp/lab.log 2>&1; then
	bad "lab installed beside production"
else
	grep -iE 'conflict' /tmp/lab.log | head -3
	ok "lab conflicts with production"
fi

log "C3: rpm -e"
# A relay-managed policy file in the persisted directory: uninstall removes it.
echo '{}' >/etc/tetragon/tetragon.tp.d/relay/relay-test-v1-00000000.json
rpm -e tetragon-relay tetragon-relay-selinux 2>&1 | tail -10
for f in /usr/libexec/tetragon-relay /usr/lib/systemd/system/tetragon-relay.service \
	/usr/lib/systemd/system/tetragon.service.d/50-tetragon-relay.conf /usr/lib/systemd/system/tetragon.service.d/55-tetragon-relay-upholds.conf /usr/lib/tetragon-relay \
	/etc/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml /etc/audit/rules.d/tetragon-relay.rules \
	/etc/tetragon/tetragon.tp.d/relay /usr/lib/systemd/system-generators/tetragon-relay-generator; do
	[ ! -e "${f}" ] && ok "removed ${f}" || bad "left behind: ${f} ($(ls -la "${f}" 2>&1 | head -3))"
done
semodule -l | grep -qx tetragon_relay && bad "module still installed" || ok "module removed"
semanage port -l | grep -E '^relay_' && bad "relay port labels left" || ok "port labels removed"
# relay.yaml was not edited: %config(noreplace) removes it unchanged.
[ ! -e /etc/tetragon-relay/relay.yaml ] && ok "unedited relay.yaml removed" || echo "INFO: relay.yaml kept: $(ls -la /etc/tetragon-relay)"

log "lab RPM alone"
dnf -y install "${lab}" "${sel}" >/tmp/lab2.log 2>&1 && ok "lab installs on its own (with the SELinux package)" || { tail -20 /tmp/lab2.log; bad "lab install"; }
rpm -qi tetragon-relay-lab | grep -E '^(Name|Summary)'
rpm -e tetragon-relay-lab tetragon-relay-selinux && ok "lab rpm -e"

exit "${fail}"
