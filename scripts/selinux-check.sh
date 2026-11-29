#!/bin/bash
# scripts/selinux-check.sh: D3's static checks with sesearch (setools) on
# the compiled targeted policy, after the tetragon_relay module is
# installed. Asserts architecture 8.8's not-granted list for every rule
# whose source is relay_t itself: the module's own rules and the
# interfaces it calls. Rules RHEL's base policy grants to a whole
# attribute (every domain, every daemon) are printed as evidence, not
# failed: the module can't revoke them (report section 12). Runtime
# denials are 8b's (lab VM).
set -uo pipefail
POLICY=${POLICY:-$(ls -1 /etc/selinux/targeted/policy/policy.* | sort -V | tail -1)}
fail=0
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*" >&2; fail=1; }
echo "policy: ${POLICY}"

echo "-- every allow rule with source relay_t (including attribute rules)"
sesearch -A -s relay_t "${POLICY}" 2>/dev/null | tee /tmp/relay_t.rules | sed 's/^/  /'
echo "($(wc -l </tmp/relay_t.rules) rules; $(grep -c '^allow relay_t ' /tmp/relay_t.rules) with source relay_t itself)"

# check DESCRIPTION ALLOWED-TARGET-REGEX SESEARCH-ARGS...: rules with
# source relay_t whose target does not match the regex fail; attribute
# rules are listed.
check() {
	local d="$1" allowed="$2"
	shift 2
	local all own base
	all=$(sesearch -A -s relay_t "$@" "${POLICY}" 2>/dev/null)
	own=$(grep '^allow relay_t ' <<<"${all}" | { if [ -n "${allowed}" ]; then grep -vE "^allow relay_t (${allowed}):"; else cat; fi; } || true)
	base=$(grep -v '^allow relay_t ' <<<"${all}" || true)
	if [ -z "${own}" ]; then ok "${d}"; else bad "${d}:"$'\n'"${own}"; fi
	[ -n "${base}" ] && echo "  (granted by the base policy to an attribute relay_t is in; not revocable here)"$'\n'"$(sed 's/^/    /' <<<"${base}")"
	return 0
}

check "no execmem/execstack/execheap" "" -c process -p execmem,execstack,execheap
check "no ptrace" "" -c process -p ptrace
check "no bpf" "" -c bpf
check "no sys_admin, sys_ptrace, sys_module, net_admin, dac_override, dac_read_search, setuid, setgid" "" -c capability -p sys_admin,sys_ptrace,sys_module,net_admin,dac_override,dac_read_search,setuid,setgid
check "no bpf/perfmon capability2" "" -c capability2 -p bpf,perfmon
check "no execute_no_trans" "" -c file -p execute_no_trans
check "execute only relay_exec_t" "relay_exec_t" -c file -p execute
# systemd_socket_proxyd_t: allowed only if every init_daemon_domain()
# daemon gets it too (then it comes from that interface, which relay_t
# needs to be started by systemd at all). chronyd_t is the reference.
proxyd=""
if sesearch -A -s chronyd_t -t systemd_socket_proxyd_t -c unix_stream_socket -p connectto "${POLICY}" 2>/dev/null | grep -q '^allow chronyd_t '; then
	proxyd="|systemd_socket_proxyd_t"
	echo "  note: chronyd_t has the same connectto systemd_socket_proxyd_t rule: it comes with init_daemon_domain()"
fi
check "unix stream connectto only Tetragon, init and the journal" "tetragon_t|init_t|syslogd_t|relay_t${proxyd}" -c unix_stream_socket -p connectto
check "file writes only in relay_var_lib_t, relay_spool_t, relay_policy_t (and its own /proc)" "relay_var_lib_t|relay_spool_t|relay_policy_t|relay_t" -c file -p write,append,create,unlink,rename,setattr
check "name_connect only to the relay ports" "relay_ctrl_port_t|relay_otlp_port_t|relay_spire_port_t" -c tcp_socket -p name_connect

sesearch -A -s relay_t -t tetragon_t -c unix_stream_socket -p connectto "${POLICY}" | grep -q . && ok "relay_t may connect to tetragon_t" || bad "relay_t cannot connect to tetragon_t"
sesearch -A -s tetragon_t -t relay_policy_t -c file -p read "${POLICY}" | grep -q . && ok "tetragon_t reads relay_policy_t" || bad "tetragon_t cannot read relay_policy_t"

echo "-- every rule that lets a domain write relay_policy_t files (8b: confined admins)"
sesearch -A -t relay_policy_t -c file -p write "${POLICY}" 2>/dev/null | sed 's/^/  /'

exit "${fail}"
