#!/bin/bash
# scripts/tetragon-host-test.sh TARBALL_DIR RPM: step 8a C3/C4/C5
# on a real systemd host (a GitHub runner), with Tetragon v1.8.0 installed
# by the pinned tarball's own install.sh (its real unit) and the
# production RPM's payload unpacked over / as root (rpm2cpio | cpio).
# Verifies on the real binary and host, never by assumption:
#   V1 the flags this step depends on exist in `tetragon --help`;
#   V2 install.sh's unit name and path;
#   V3 the relay's option directory overrides install.sh's conf.d;
#   V4 no TCP listener (health and metrics off, gRPC on the unix socket);
#   V5 the socket is root:tetragon-relay 0660 after every start;
#   V6 MemoryHigh and OOMScoreAdjust;
#   V7 the baseline self-protection policy loads and reports;
#   V8 keep-sensors-on-exit: a kill policy keeps killing while Tetragon is
#      down after kill -9; a persisted relay policy loads once at restart;
#   V9 what systemd does to a BindsTo=tetragon.service unit then;
#   V10 the auditd rules load (auditctl -R) and fire.
# Exit status: non-zero if any check fails.
set -uo pipefail
TARDIR=$1
RPM=$(realpath "$2")
SOCK=/var/run/tetragon/tetragon.sock
# The socket is root:tetragon-relay 0660 and the runner user is in neither:
# every tetra call runs as root.
TETRA="sudo /usr/local/bin/tetra --server-address unix://${SOCK}"
CANARY=/usr/local/bin/relay-canary
fail=0
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*" >&2; fail=1; }
info() { echo "INFO: $*"; }
log() { printf '\n== %s ==\n' "$*"; }

wait_active() {
	for _ in $(seq 1 60); do
		systemctl is-active --quiet tetragon.service && [ -S "${SOCK}" ] && return 0
		sleep 1
	done
	return 1
}
wait_policy() { # name
	for _ in $(seq 1 60); do
		${TETRA} tracingpolicy list 2>/dev/null | grep -q "$1" && return 0
		sleep 1
	done
	return 1
}

log "V1: tetragon --help (v1.8.0)"
help=$("${TARDIR}/usr/local/bin/tetragon" --help 2>&1)
"${TARDIR}/usr/local/bin/tetragon" --version 2>&1 | head -2
for f in keep-sensors-on-exit release-pinned-bpf config-dir server-address health-server-address metrics-server enable-process-environment-variables; do
	line=$(grep -E -- "--${f}[ =]" <<<"${help}" | head -1)
	if [ -n "${line}" ]; then ok "flag --${f}: $(echo "${line}" | sed 's/^ *//')"; else bad "no --${f} in --help"; fi
done
sockopts=$(grep -iE -- '--[a-z-]*(sock|socket)[a-z-]*' <<<"${help}" | grep -iE 'perm|mode|group|owner' || true)
[ -z "${sockopts}" ] && ok "no socket permission option in --help (architecture 8.9: ExecStartPost)" || info "socket permission options: ${sockopts}"

log "V2: install.sh (the pinned tarball's own installer)"
sudo groupadd -f tetragon-relay
sudo bash "${TARDIR}/install.sh" >/tmp/install.log 2>&1 || { cat /tmp/install.log; bad "install.sh failed"; }
grep -E "tetragon.service|conf.d|installed" /tmp/install.log | tail -5
systemctl show tetragon.service -p FragmentPath -p Id --no-pager
[ "$(systemctl show tetragon.service -p FragmentPath --value)" = /usr/lib/systemd/system/tetragon.service ] && ok "unit tetragon.service at /usr/lib/systemd/system/tetragon.service" || bad "unexpected unit path"
ls -la /etc/tetragon/tetragon.conf.d/
wait_active && ok "Tetragon active from install.sh's unit" || bad "Tetragon not active after install.sh"

log "create the user, then unpack the production RPM payload over / as root (as rpm would)"
rpm2cpio "${RPM}" | cpio -i --quiet --to-stdout ./usr/lib/sysusers.d/tetragon-relay.conf | sudo systemd-sysusers -
(cd / && rpm2cpio "${RPM}" | sudo cpio -idmu --quiet)
rpm2cpio "${RPM}" | cpio -t --quiet | head -40
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/tetragon-relay.conf
getent passwd tetragon-relay
sudo systemctl daemon-reload
systemctl cat tetragon.service --no-pager | grep -vE '^\s*#|^\s*$'
since=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl restart tetragon.service
wait_active && ok "Tetragon active with the relay drop-in" || { sudo journalctl -u tetragon.service --since "${since}" --no-pager | tail -40; bad "Tetragon not active with the drop-in"; }
sleep 3
J=$(sudo journalctl -u tetragon.service --since "${since}" --no-pager)

log "V3: the relay's option directory is read last"
grep -E 'Loaded config from directory' <<<"${J}" | tail -1
grep -q 'Loaded config from directory.*/usr/lib/tetragon-relay/tetragon.conf.d' <<<"${J}" && ok "TETRAGON_CONFIG_DIR read" || bad "no 'Loaded config from directory' for the relay's directory"
grep -E 'Not unloading sensors on exit|release-pinned-bpf' <<<"${J}" | tail -2
grep -q 'Not unloading sensors on exit' <<<"${J}" && ok "keep-sensors-on-exit in effect" || bad "keep-sensors-on-exit not in effect"
grep -q 'Options --release-pinned-bpf and --keep-sensors-on-exit enabled together' <<<"${J}" && bad "release-pinned-bpf still on" || ok "release-pinned-bpf off"
pid=$(systemctl show tetragon.service -p MainPID --value)
sudo tr '\0' ' ' <"/proc/${pid}/cmdline"; echo
sudo tr '\0' '\n' <"/proc/${pid}/environ" | grep -E '^TETRAGON_' || true

log "V4: no TCP listener"
sudo ss -ltnpH | grep -E "pid=${pid}," && bad "Tetragon listens on TCP" || ok "Tetragon has no TCP listener (gRPC on the unix socket, health and metrics off)"
sudo ss -lxpH | grep -E "pid=${pid}," | head -3

log "V5: socket permissions"
st=$(sudo stat -c '%F %U %G %a' "${SOCK}")
[ "${st}" = "socket root tetragon-relay 660" ] && ok "socket ${st}" || bad "socket is '${st}'"

log "V6: memory and OOM bounds"
mh=$(systemctl show tetragon.service -p MemoryHigh --value)
osa=$(systemctl show tetragon.service -p OOMScoreAdjust --value)
adj=$(sudo cat "/proc/${pid}/oom_score_adj")
[ "${mh}" = 2147483648 ] && ok "MemoryHigh=${mh}" || bad "MemoryHigh=${mh}"
[ "${osa}" = -900 ] && [ "${adj}" = -900 ] && ok "OOMScoreAdjust=${osa}, oom_score_adj=${adj}" || bad "OOMScoreAdjust=${osa} oom_score_adj=${adj}"

log "V7: the baseline self-protection policy"
wait_policy tetragon-relay-self-protection && ok "loaded from /etc/tetragon/tetragon.tp.d" || { ${TETRA} tracingpolicy list; sudo journalctl -u tetragon.service --since "${since}" --no-pager | grep -iE 'policy|error' | tail -20; bad "baseline policy not loaded"; }
${TETRA} tracingpolicy list
sudo timeout 25 /usr/local/bin/tetra --server-address unix://${SOCK} getevents -o json >/tmp/events.json 2>/dev/null &
gpid=$!
sleep 4
sudo kill -CONT "${pid}"                               # a signal to tetragon
sudo timeout 2 strace -p "${pid}" -o /dev/null 2>/dev/null || true # a ptrace attach
sudo bash -c 'echo probe >>/etc/tetragon-relay/selfprotect-probe'  # a write to the relay's config
sudo rm -f /etc/tetragon-relay/selfprotect-probe
sleep 6
sudo kill "${gpid}" 2>/dev/null; wait "${gpid}" 2>/dev/null
grep -c 'tetragon-relay-self-protection' /tmp/events.json | sed 's/^/self-protection events: /'
for fn in security_task_kill security_ptrace_access_check security_file_permission; do
	if grep 'tetragon-relay-self-protection' /tmp/events.json | grep -q "\"${fn}\""; then
		ok "event from ${fn}"
		grep 'tetragon-relay-self-protection' /tmp/events.json | grep "\"${fn}\"" | head -1 | cut -c1-600
	else
		bad "no event from ${fn}"
	fi
done
grep 'tetragon-relay-self-protection' /tmp/events.json | grep -o '"action":"[A-Z_]*"' | sort | uniq -c

log "V8: keep-sensors-on-exit"
sudo install -o root -g root -m 0755 /usr/bin/bash "${CANARY}"
cat >/tmp/relay-canary-kill.yaml <<POLICY
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "relay-canary-kill"
spec:
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    selectors:
      - matchBinaries:
        - operator: "In"
          values:
          - "${CANARY}"
        matchActions:
        - action: "Sigkill"
POLICY
# The canary must exec two external commands: the hook reports the exec's
# caller, and bash tail-calls a single trailing command (ADR 0020).
canary() { local rc=0; timeout 10 "${CANARY}" -c '/usr/bin/true; /usr/bin/true' || rc=$?; echo "${rc}"; }
# pins: what is pinned under /sys/fs/bpf and what the kernel has attached
# (the tarball's own bpftool), as root (the runner can't list bpffs).
BPFTOOL=/usr/local/lib/tetragon/bpftool
pins() {
	sudo bash -c 'l=$(find /sys/fs/bpf -path "*tetragon*" -name "link*" 2>/dev/null | wc -l); o=$(find /sys/fs/bpf -path "*tetragon*" -type f 2>/dev/null | wc -l); echo "pins: ${l} pinned links, ${o} pinned objects; bpffs: $(ls /sys/fs/bpf | tr "\n" " ")"'
	echo "kernel: $(sudo "${BPFTOOL}" link show 2>/dev/null | grep -cE 'kprobe|perf_event') kprobe links, $(sudo "${BPFTOOL}" prog show 2>/dev/null | grep -c 'kprobe') kprobe programs"
}

log "V8.0: graceful stop (SIGTERM) with keep-sensors-on-exit"
${TETRA} tracingpolicy add /tmp/relay-canary-kill.yaml
sleep 3
rc=$(canary)
[ "${rc}" = 137 ] && ok "canary killed while Tetragon runs (137)" || bad "canary rc=${rc} while Tetragon runs"
pins
sudo systemctl stop tetragon.service
pins
rc=$(canary)
info "V8.0: after systemctl stop (SIGTERM): canary rc=${rc} (137 = sensors kept and enforcing)"
sudo journalctl -u tetragon.service -n 15 --no-pager | grep -iE 'unload|sensor|keep|pin' | tail -6
sudo systemctl start tetragon.service
wait_active
sleep 3
pins
${TETRA} tracingpolicy list
${TETRA} tracingpolicy add /tmp/relay-canary-kill.yaml 2>&1 | tail -1
sleep 3

log "V8.1: kill -9"
rc=$(canary)
[ "${rc}" = 137 ] && ok "canary killed before the kill -9 (137)" || bad "canary rc=${rc} before the kill -9"
pins
pid=$(systemctl show tetragon.service -p MainPID --value)
sudo kill -9 "${pid}"
sleep 1
if pgrep -x tetragon >/dev/null; then info "tetragon already back: $(pgrep -x tetragon)"; fi
rc=$(canary)
alive=$(pgrep -x tetragon || echo none)
echo "canary rc=${rc} with tetragon pid: ${alive}"
[ "${alive}" = none ] || info "Tetragon restarted before the canary ran (RestartSec=5)"
pins
# Report section 13 F7 / Q4: recorded, not failed.
[ "${rc}" = 137 ] && ok "V8.1: canary still killed with Tetragon down" || echo "FINDING: V8.1: canary rc=${rc} with Tetragon down after kill -9 (report F7/Q4)"
wait_active && ok "Tetragon restarted by its unit (Restart=on-failure)" || bad "Tetragon did not restart"
sleep 5
st=$(sudo stat -c '%U %G %a' "${SOCK}")
[ "${st}" = "root tetragon-relay 660" ] && ok "socket permissions re-applied after restart" || bad "socket after restart: ${st}"
${TETRA} tracingpolicy list
rc=$(canary)
info "after the restart, a policy added over gRPC (not persisted) is gone; canary rc=${rc} (0 = no longer enforced: relayd's reconcile re-adds relay policies)"
sudo ls /sys/fs/bpf/ | head

log "V8.2: a persisted relay policy loads once at Tetragon's start (tetragon.tp.d/relay/)"
sudo cp /tmp/relay-canary-kill.yaml /etc/tetragon/tetragon.tp.d/relay/relay-canary-kill.yaml
sudo systemctl restart tetragon.service
wait_active
wait_policy relay-canary-kill && ok "loaded from tetragon.tp.d/relay/" || bad "persisted relay policy not loaded at start"
sleep 5 # listed is not yet attached (run 46222581750)
n=$(${TETRA} tracingpolicy list 2>/dev/null | grep -c relay-canary-kill)
[ "${n}" = 1 ] && ok "loaded once" || bad "loaded ${n} times"
rc=$(canary)
[ "${rc}" = 137 ] && ok "persisted policy enforces after restart" || bad "canary rc=${rc} after restart with the persisted policy"

log "V8.3: kill -9 with the persisted (tp.d/relay) policy"
pins
sudo kill -9 "$(systemctl show tetragon.service -p MainPID --value)"
sleep 1
rc=$(canary)
pins
info "V8.3: canary 1 s after kill -9, policy loaded from tetragon.tp.d/relay: rc=${rc}; tetragon: $(pgrep -x tetragon || echo none)"
# Report section 13 F7 / Q4: recorded, not failed.
[ "${rc}" = 137 ] && ok "V8.3: canary still killed with Tetragon down" || echo "FINDING: V8.3: canary rc=${rc} with Tetragon down after kill -9 (report F7/Q4)"
wait_active
sleep 5
st=$(sudo stat -c '%U %G %a' "${SOCK}")
[ "${st}" = "root tetragon-relay 660" ] && ok "socket permissions re-applied after a kill -9 restart" || bad "socket after the kill -9 restart: ${st}"
sudo rm -f /etc/tetragon/tetragon.tp.d/relay/relay-canary-kill.yaml

log "V9: a BindsTo=tetragon.service unit when Tetragon is killed and auto-restarted"
sudo tee /etc/systemd/system/bindsto-probe.service >/dev/null <<UNIT
[Unit]
After=tetragon.service
BindsTo=tetragon.service
[Service]
ExecStart=/usr/bin/sleep infinity
Restart=always
RestartSec=2s
UNIT
sudo systemctl daemon-reload
sudo systemctl start bindsto-probe.service
sleep 2
systemctl is-active bindsto-probe.service
sudo kill -9 "$(systemctl show tetragon.service -p MainPID --value)"
sleep 3
info "2-3 s after kill -9: bindsto-probe is $(systemctl is-active bindsto-probe.service), tetragon is $(systemctl is-active tetragon.service)"
wait_active
sleep 10
state=$(systemctl is-active bindsto-probe.service)
info "V9: after Tetragon's automatic restart, the BindsTo= unit is '${state}'"
sudo journalctl -u bindsto-probe.service --no-pager | tail -6
sudo systemctl stop bindsto-probe.service
sudo rm -f /etc/systemd/system/bindsto-probe.service
sudo systemctl daemon-reload

log "V10: auditd rules"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd >/dev/null
sudo systemctl start auditd || true
auditctl -v 2>/dev/null || sudo auditctl -v
systemctl is-active auditd || sudo journalctl -u auditd --no-pager | tail -5
sudo auditctl -s
# auditd's own start may already have loaded rules.d: start from empty.
sudo auditctl -D >/dev/null
if sudo auditctl -R /etc/audit/rules.d/tetragon-relay.rules; then ok "auditctl -R loads every rule"; else bad "auditctl -R failed"; fi
sudo auditctl -l | grep -E 'tetragon|bpf'
# Tetragon's own bpf() calls: restart it.
sudo systemctl restart tetragon.service
wait_active
sudo python3 -c 'import ctypes; ctypes.CDLL(None).syscall(321, 0, 0, 0)' || true
sudo bash -c 'echo x >>/etc/tetragon-relay/audit-probe; rm -f /etc/tetragon-relay/audit-probe'
sleep 2
echo "audit.log lines with a tetragon-relay key: $(sudo grep -c 'tetragon-relay' /var/log/audit/audit.log)"
sudo grep -E 'tetragon-relay-(bpf|config)' /var/log/audit/audit.log | head -4 | cut -c1-300
sudo ausearch -k tetragon-relay-bpf 2>&1 | head -8 | cut -c1-300
sudo ausearch -k tetragon-relay-config 2>&1 | head -8 | cut -c1-300
# On the GitHub runner the kernel accepts the rules (CONFIG_CHANGE
# add_rule res=1) but emits no syscall record at all, not even for a
# plain directory watch (runs 46222958368, 46223326115): whether they fire
# is checked on the lab VM (docs/lab.md), as C5 allows.
sudo ausearch -k tetragon-relay-bpf -i 2>/dev/null | grep -m1 -E 'type=SYSCALL' && ok "bpf() by python3 audited" || info "no tetragon-relay-bpf record on this runner (8b, docs/lab.md)"
sudo ausearch -k tetragon-relay-bpf -i 2>/dev/null | grep -q 'exe=/usr/local/bin/tetragon' && bad "Tetragon's own bpf() was audited" || info "Tetragon's own bpf() not audited (vacuous while this runner records nothing)"
sudo ausearch -k tetragon-relay-config -i 2>/dev/null | grep -m1 -E 'type=SYSCALL' && ok "write under /etc/tetragon-relay audited" || info "no tetragon-relay-config record on this runner (8b, docs/lab.md)"
sudo grep -c 'op=add_rule key="tetragon-relay' /var/log/audit/audit.log | sed 's/^/kernel accepted rules (CONFIG_CHANGE add_rule res=1): /'
sudo auditctl -D >/dev/null

exit "${fail}"
