#!/bin/bash
# scripts/selinux-check.sh: D3's static checks with sesearch (setools) on
# the compiled targeted policy, after the tetragon_relay module is
# installed. Prints every rule it looks at, then asserts architecture
# 8.8's not-granted list. Runtime denials are 8b's (lab VM).
set -uo pipefail
POLICY=${POLICY:-$(ls -1 /etc/selinux/targeted/policy/policy.* | sort -V | tail -1)}
fail=0
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*" >&2; fail=1; }
echo "policy: ${POLICY}"

# rules ARGS...: sesearch allow rules, one per line, for the evidence.
rules() { sesearch -A "$@" "${POLICY}" 2>/dev/null | sed 's/^/  /'; }

echo "-- every allow rule with source relay_t"
rules -s relay_t | tee /tmp/relay_t.rules
echo "($(wc -l </tmp/relay_t.rules) rules)"

none() { # description sesearch-args...
	local d="$1"
	shift
	local r
	r=$(sesearch -A "$@" "${POLICY}" 2>/dev/null)
	if [ -z "${r}" ]; then ok "${d}"; else bad "${d}:"$'\n'"${r}"; fi
}

none "no execmem/execstack/execheap for relay_t" -s relay_t -c process -p execmem,execstack,execheap
none "no ptrace by relay_t" -s relay_t -c process -p ptrace
none "no bpf for relay_t" -s relay_t -c bpf
none "no sys_admin, sys_ptrace, sys_module, net_admin, dac_override, dac_read_search, setuid, setgid" -s relay_t -c capability -p sys_admin,sys_ptrace,sys_module,net_admin,dac_override,dac_read_search,setuid,setgid
none "no bpf/perfmon capability2" -s relay_t -c capability2 -p bpf,perfmon
none "no execute_no_trans by relay_t" -s relay_t -c file -p execute_no_trans

# execute only on relayd's own binary (the kernel maps the entrypoint).
exe=$(sesearch -A -s relay_t -c file -p execute "${POLICY}" 2>/dev/null | grep -v ' relay_exec_t:' || true)
[ -z "${exe}" ] && ok "relay_t executes only relay_exec_t" || bad "relay_t may execute other files:"$'\n'"${exe}"

# unix stream connectto: Tetragon, and the journal/init sockets only.
conn=$(sesearch -A -s relay_t -c unix_stream_socket -p connectto "${POLICY}" 2>/dev/null | grep -vE ' (tetragon_t|init_t|syslogd_t|relay_t):unix_stream_socket' || true)
[ -z "${conn}" ] && ok "relay_t connects only to tetragon_t (and init/journal) unix stream sockets" || bad "other unix stream peers:"$'\n'"${conn}"
sesearch -A -s relay_t -t tetragon_t -c unix_stream_socket -p connectto "${POLICY}" | grep -q . && ok "relay_t may connect to tetragon_t" || bad "relay_t cannot connect to tetragon_t"

# file writes: only its own state, spool and policy types.
w=$(sesearch -A -s relay_t -c file -p write,append,create,unlink,rename,setattr "${POLICY}" 2>/dev/null | grep -vE ' (relay_var_lib_t|relay_spool_t|relay_policy_t):file' || true)
[ -z "${w}" ] && ok "relay_t writes files only in relay_var_lib_t, relay_spool_t, relay_policy_t" || bad "relay_t writes other files:"$'\n'"${w}"

# name_connect: the three relay ports only.
nc=$(sesearch -A -s relay_t -c tcp_socket -p name_connect "${POLICY}" 2>/dev/null | grep -vE ' relay_(ctrl|otlp|spire)_port_t:tcp_socket' || true)
[ -z "${nc}" ] && ok "relay_t name_connects only to the relay ports" || bad "relay_t connects to other ports:"$'\n'"${nc}"

# Who may write the persisted relay policies (evidence for 8b).
echo "-- domains that may write relay_policy_t files"
sesearch -A -t relay_policy_t -c file -p write "${POLICY}" 2>/dev/null | sed 's/^/  /'

# Tetragon reads them.
sesearch -A -s tetragon_t -t relay_policy_t -c file -p read "${POLICY}" | grep -q . && ok "tetragon_t reads relay_policy_t" || bad "tetragon_t cannot read relay_policy_t"

exit "${fail}"
