#!/usr/bin/env bash
# docs/prompts/step-06a-e3-prompt.md: runs relayd as the REAL systemd
# unit (packaging/systemd/tetragon-relay.service, installed unmodified
# into /etc/systemd/system/), against a real Tetragon and the E3 test
# controller (cmd/e3controller), for every one of S1-S6. Every directive,
# including both ExecStartPre=+relay-probe lines, Type=notify,
# WatchdogSec, Restart and RestartSec, comes from that file. The only
# differences are drop-ins under /etc/systemd/system/
# tetragon-relay.service.d/ (write_dropins below; every line and its
# reason is listed in docs/reports/step-06a.md). S1/S2 run with none.
#
# Run by .github/workflows/ci.yml's "e3" job on ubuntu-24.04, after that
# job has: installed swtpm, installed Tetragon at /usr/local/bin/tetragon
# (the path the unit's host-facts ExecStartPre hashes) and started it as
# the transient unit tetragon.service (the unit's BindsTo=), and built
# every binary this script invokes: relayd (no tags) at the unit's own
# ExecStart path, relayd-e3 (-tags testca), relay-probe (no
# tags), plus cmd/testenroll, cmd/e3root, cmd/e3controller, cmd/e3tetra
# with their own tags. REPO_ROOT, BIN_DIR and TETRAGON_BIN must be set.
#
# Every scenario runs regardless of an earlier one's outcome (so a single,
# ~15-20 minute CI round trip shows every scenario's result, not just the
# first failure); this script's own exit code is non-zero if any scenario
# failed. Each scenario function prints "E3 RESULT: <name> PASS|FAIL" as
# its own last line, grepped by the job summary step.
set -uo pipefail
set -x

: "${REPO_ROOT:?}"
: "${BIN_DIR:?}"
: "${TETRAGON_BIN:?}"

# RELAYD_DIR: the two relayd binaries (production and the testca
# E3 build) MUST live outside /home and /root -- packaging/systemd/
# tetragon-relay.service's own ProtectHome=yes/InaccessiblePaths=/root
# /home (reproduced verbatim for every scenario below) would make a
# binary placed under $GITHUB_WORKSPACE (/home/runner/work/...)
# unreadable/un-exec'able to the sandboxed unit itself. /usr/libexec/
# tetragon-relay is the real production path (packaging/systemd/
# tetragon-relay.service's own ExecStart); BIN_DIR (the E3-only harness
# tools: e3controller/e3tetra/e3root/testenroll) is not exec'd under
# this sandbox at all, so it has no such constraint.
RELAYD_DIR=/usr/libexec/tetragon-relay

RELAY_YAML=/etc/tetragon-relay/relay.yaml
STORE_DIR=/var/lib/tetragon-relay
SPOOL_DIR=/var/spool/tetragon-relay
TRUST_DIR=/etc/tetragon-relay/trust
CA_CERT=${TRUST_DIR}/enrollment-ca.pem
ROOT_JSON=${TRUST_DIR}/root.json
TETRAGON_TP_DIR=/etc/tetragon/tetragon.tp.d/relay
TETRAGON_SOCKET=/var/run/tetragon/tetragon.sock

CONTROLLER_ADDR=127.0.0.1:18443
# The E3 test controller's own certificate and private key. They belong
# to cmd/e3controller, which runs as this script's (runner) user, not to
# relayd, so they live in a runner-owned directory outside
# /etc/tetragon-relay: E3 run 45817131291 (S3, S4, S6) failed with
# "open .../trust/controller-key.pem: permission denied" when the key was
# root-owned 0600 under relayd's trust directory. relayd never needs the
# controller's private key; under the unit's PrivateTmp=yes it cannot
# even see this directory.
CONTROLLER_DIR=/tmp/e3-controller
CONTROLLER_CERT=${CONTROLLER_DIR}/controller-cert.pem
CONTROLLER_KEY=${CONTROLLER_DIR}/controller-key.pem
CONTROLLER_SPIFFE=spiffe://e3.tetragon-relay.internal/mgmt/controller
# Step 7a: cmd/e3collector, the test collector (runner-owned, like the
# controller). Its endpoint is inside the e3 drop-in's IPAddressAllow
# (127.0.0.1/32) and matches relay.yaml's collector.endpoints.
COLLECTOR_ADDR=127.0.0.1:18444
COLLECTOR_DIR=/tmp/e3-collector
COLLECTOR_CERT=${COLLECTOR_DIR}/collector-cert.pem
COLLECTOR_KEY=${COLLECTOR_DIR}/collector-key.pem
COLLECTOR_SPIFFE=spiffe://e3.tetragon-relay.internal/mgmt/collector
TRUST_DOMAIN=e3.tetragon-relay.internal
HOST_UUID=11111111-1111-1111-1111-111111111111
BASELINE_POLICY_NAME=e3-baseline

SWTPM_CHARDEV_STATE_DIR=/var/lib/tetragon-relay-swtpm-chardev
PROD_TPM_DEVICE=/dev/tpmrm0

UNIT=tetragon-relay
UNIT_FILE=/etc/systemd/system/${UNIT}.service
DROPIN_DIR=/etc/systemd/system/${UNIT}.service.d

RESULTS=()
record_result() {
	RESULTS+=("$1:$2")
	echo "E3 RESULT: $1 $2"
}

log() { echo "== $* =="; }

# ---------------------------------------------------------------------
# One-time setup: users/groups, directories, swtpm, relay.yaml, baseline
# policy.
# ---------------------------------------------------------------------

setup_users_and_dirs() {
	log "disabling swtpm's AppArmor profile"
	# Ubuntu's swtpm package ships an AppArmor profile that only
	# allow-lists /var/lib/libvirt/swtpm/** for NVRAM/lock file access
	# (github.com/stefanberger/swtpm/issues/852,
	# bugs.launchpad.net/ubuntu/+source/swtpm/+bug/2072524): any other
	# --tpmstate dir=... path -- including both of this script's own --
	# fails with "SWTPM_NVRAM_Lock_Dir: Could not open lockfile:
	# Permission denied" regardless of the directory's actual Unix
	# ownership/mode, which is what the first two E3 runs (45809746645,
	# 45813954637) both hit. Unloading the profile (rather than
	# relocating both state directories under /var/lib/libvirt/swtpm/,
	# a libvirt-owned path this project has no other reason to touch)
	# is a CI-environment accommodation, not a production security
	# change: relayd's own sandbox (reproduced verbatim below) is
	# completely unaffected.
	sudo apparmor_parser -R /etc/apparmor.d/usr.bin.swtpm 2>/dev/null || true

	# Step 6b (S7, S12): enforce bundles need host facts with
	# usrmerge_ok (internal/agent BundleDeps.EnforceAllowed). relay-probe
	# requires RHEL 9's /var/run -> ../run; Ubuntu 24.04 ships
	# /var/run -> /run (integration job run 45929721297: "usrmerge_detail":
	# "/var/run: symlink target is \"/run\", want \"../run\""). Both name
	# the same directory. The runner is made to match the production
	# platform rather than the check being relaxed; this is CI-environment
	# scaffolding like the AppArmor change above, and relayd's sandbox is
	# untouched.
	log "making /var/run the RHEL-style relative symlink to ../run"
	sudo ln -sfn ../run /var/run
	readlink /var/run

	log "users and groups"
	sudo groupadd -f tetragon-relay
	getent group tss >/dev/null || sudo groupadd tss
	if ! id tetragon-relay >/dev/null 2>&1; then
		sudo useradd --system --no-create-home --gid tetragon-relay --groups tss --shell /usr/sbin/nologin tetragon-relay
	fi

	log "directories"
	sudo mkdir -p "${TRUST_DIR}"
	sudo chown root:root /etc/tetragon-relay "${TRUST_DIR}"
	sudo chmod 0755 /etc/tetragon-relay "${TRUST_DIR}"

	sudo mkdir -p "${STORE_DIR}" "${SPOOL_DIR}"
	sudo chown tetragon-relay:tetragon-relay "${STORE_DIR}" "${SPOOL_DIR}"
	sudo chmod 0700 "${STORE_DIR}" "${SPOOL_DIR}"


	# SWTPM_CHARDEV_STATE_DIR is used only by a root-run swtpm (sudo
	# swtpm chardev, below -- vtpm-proxy's /dev/vtpmx ioctl needs root
	# regardless), so it stays root-owned.
	sudo mkdir -p "${SWTPM_CHARDEV_STATE_DIR}"
}

# start_swtpm_chardev provides /dev/tpmrm0, the one TPM every scenario
# uses. The kernel's tpm_vtpm_proxy driver
# (docs.kernel.org/security/tpm/tpm_vtpm_proxy.html) creates a real
# /dev/tpmN character device backed by a userspace emulator -- the
# kernel's own in-kernel TPM resource manager then creates the matching
# /dev/tpmrmN automatically, the same pairing a real TPM 2.0 device's
# /dev/tpmrm0 comes from, so this is not a shortcut around DeviceAllow=
# /dev/tpmrm0 rw: the production unit's actual device-access rule is
# exercised against a real character device. All six scenarios share
# this TPM: the store and host-signer blobs S1/S2 create are bound to it,
# and E3 run 45854346976 showed a second (TCP) swtpm rejecting them with
# TPM_RC_INTEGRITY. It is not provisioned here: the real unit's
# ExecStartPre=+relay-probe --provision-tpm does that on every start.
start_swtpm_chardev() {
	log "starting swtpm (chardev/vtpm-proxy, for /dev/tpmrm0)"
	sudo modprobe tpm_vtpm_proxy || true
	if [ ! -e /dev/vtpmx ]; then
		echo "tpm_vtpm_proxy did not create /dev/vtpmx; cannot provide /dev/tpmrm0 in this environment" >&2
		return 1
	fi
	# shellcheck disable=SC2024 # log file owned by this script's own
	# user, which is fine; nothing downstream needs it root-owned.
	sudo swtpm chardev --vtpm-proxy --tpm2 \
		--tpmstate "dir=${SWTPM_CHARDEV_STATE_DIR}" \
		--flags not-need-init >/tmp/swtpm-chardev.log 2>&1 &
	for _ in $(seq 1 50); do
		if [ -e "${PROD_TPM_DEVICE}" ]; then
			# Group "tss" (SupplementaryGroups=tss in the real unit) is
			# this project's convention for TPM device access; the
			# kernel creates the device root:root, so it is re-grouped
			# here, the same thing a real system's udev TPM rule does.
			sudo chgrp tss "${PROD_TPM_DEVICE}"
			sudo chmod 0660 "${PROD_TPM_DEVICE}"
			return 0
		fi
		sleep 0.2
	done
	echo "${PROD_TPM_DEVICE} did not appear" >&2
	cat /tmp/swtpm-chardev.log >&2 || true
	return 1
}

write_relay_yaml() {
	log "writing ${RELAY_YAML}"
	sudo tee "${RELAY_YAML}" >/dev/null <<EOF
host:
  uuid: "${HOST_UUID}"
  allowed_scopes: ["e3-scope"]
controller:
  endpoints: ["${CONTROLLER_ADDR}"]
  spiffe_id: "${CONTROLLER_SPIFFE}"
  heartbeat_interval: "15s"
collector:
  endpoints: ["127.0.0.1:18444"]
  spiffe_id: "${COLLECTOR_SPIFFE}"
identity:
  trust_domain: "${TRUST_DOMAIN}"
  trust_bundle: "${CA_CERT}"
tetragon:
  socket: "${TETRAGON_SOCKET}"
  persist_dir: "${TETRAGON_TP_DIR}"
  allow_selinux_disabled: true
EOF
	sudo chown root:tetragon-relay "${RELAY_YAML}"
	sudo chmod 0640 "${RELAY_YAML}"
}

write_throwaway_ca() {
	# S1/S2 (C5: run before testenroll exists) still need SOME readable
	# PEM at identity.trust_bundle -- cmd/relayd's main() reads it
	# unconditionally before the UNENROLLED/no-production-Enroller
	# branch, even though no identity is ever built from it in those two
	# scenarios. A throwaway, unrelated self-signed cert satisfies the
	# "readable PEM file" requirement without needing cmd/testenroll's
	# TPM-backed identity flow at all.
	log "writing a throwaway CA cert for S1/S2 (overwritten by testenroll before S3)"
	tmpdir=$(mktemp -d)
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
		-keyout "${tmpdir}/key.pem" -out "${tmpdir}/cert.pem" \
		-days 1 -nodes -subj "/CN=e3 throwaway placeholder" >/dev/null 2>&1
	sudo cp "${tmpdir}/cert.pem" "${CA_CERT}"
	sudo chmod 0644 "${CA_CERT}"
	rm -rf "${tmpdir}"
}

# E3_KEYS: the E3 test root's private keys (step 6b F2), kept by e3root
# in a runner-owned directory relayd never reads (it runs under
# PrivateTmp=yes and cannot see /tmp at all). v1/targets.key signs the
# S7-S9 bundles.
E3_KEYS=/tmp/e3-keys
BUNDLE_DIR=/tmp/e3-bundles
SCOPE=e3-scope
CANARY=/usr/local/bin/e3-canary-sh

write_root_json() {
	log "writing ${ROOT_JSON}"
	mkdir -p "${E3_KEYS}" "${BUNDLE_DIR}"
	chmod 0700 "${E3_KEYS}"
	"${BIN_DIR}/e3root" --out /tmp/e3-root.json --keys-out "${E3_KEYS}/v1"
	sudo cp /tmp/e3-root.json "${ROOT_JSON}"
	sudo chmod 0644 "${ROOT_JSON}"
}

preload_baseline_policy() {
	log "preloading the baseline ('pre-applied LKG') policy"
	"${BIN_DIR}/e3tetra" --mode=preload --tetragon-binary "${TETRAGON_BIN}" --policy-name "${BASELINE_POLICY_NAME}"
}

check_baseline_unchanged() {
	"${BIN_DIR}/e3tetra" --mode=check --tetragon-binary "${TETRAGON_BIN}" --expect-names "${BASELINE_POLICY_NAME}"
}

run_testenroll() {
	log "running cmd/testenroll"
	sudo -u tetragon-relay "${BIN_DIR}/testenroll" \
		--tpm-device "${PROD_TPM_DEVICE}" \
		--store-dir "${STORE_DIR}" \
		--trust-domain "${TRUST_DOMAIN}" \
		--host-uuid "${HOST_UUID}" \
		--ca-cert-out /tmp/e3-ca.pem \
		--controller-cert-out /tmp/e3-controller-cert.pem \
		--controller-key-out /tmp/e3-controller-key.pem \
		--controller-spiffe-id "${CONTROLLER_SPIFFE}" \
		--collector-cert-out /tmp/e3-collector-cert.pem \
		--collector-key-out /tmp/e3-collector-key.pem \
		--collector-spiffe-id "${COLLECTOR_SPIFFE}" &&
		sudo cp /tmp/e3-ca.pem "${CA_CERT}" &&
		sudo chmod 0644 "${CA_CERT}" &&
		mkdir -p "${CONTROLLER_DIR}" &&
		chmod 0700 "${CONTROLLER_DIR}" &&
		sudo install -o "$(id -u)" -g "$(id -g)" -m 0644 /tmp/e3-controller-cert.pem "${CONTROLLER_CERT}" &&
		sudo install -o "$(id -u)" -g "$(id -g)" -m 0600 /tmp/e3-controller-key.pem "${CONTROLLER_KEY}" &&
		sudo rm -f /tmp/e3-controller-key.pem &&
		mkdir -p "${COLLECTOR_DIR}" &&
		chmod 0700 "${COLLECTOR_DIR}" &&
		sudo install -o "$(id -u)" -g "$(id -g)" -m 0644 /tmp/e3-collector-cert.pem "${COLLECTOR_CERT}" &&
		sudo install -o "$(id -u)" -g "$(id -g)" -m 0600 /tmp/e3-collector-key.pem "${COLLECTOR_KEY}" &&
		sudo rm -f /tmp/e3-collector-key.pem
}

# ---------------------------------------------------------------------
# The real unit, plus drop-ins. install_unit copies packaging/systemd/
# tetragon-relay.service byte for byte; nothing in this script edits it.
# write_dropins replaces the whole drop-in directory with exactly the
# files a scenario needs (none for S1/S2), so no scenario inherits
# another's override. Every drop-in line is listed, with its reason, in
# docs/reports/step-06a.md.
# ---------------------------------------------------------------------

install_unit() {
	log "installing the real unit file, unmodified"
	sudo install -o root -g root -m 0644 "${REPO_ROOT}/packaging/systemd/tetragon-relay.service" "${UNIT_FILE}"
	cmp "${REPO_ROOT}/packaging/systemd/tetragon-relay.service" "${UNIT_FILE}"
	sudo mkdir -p "${DROPIN_DIR}"
}

# e3_dropin: S3-S6 only. Two directives, each the minimum a test-only
# difference needs:
#  - ExecStart: the testca build (C4) instead of the production
#    binary, same arguments. "ExecStart=" first clears the unit's own
#    value (systemd.service(5): a drop-in must reset ExecStart before
#    setting it for a Type= other than oneshot). ExecStartPre is NOT
#    touched: both root relay-probe lines run as in production.
# The network allow-list is not here since step 8a (ADR 0043): the
# installed tetragon-relay-generator derives it from relay.yaml at every
# daemon-reload (127.0.0.1/32: the E3 controller and collector).
# IPAddressDeny=any stays from the unit.
e3_dropin() {
	cat <<EOF
[Service]
ExecStart=
ExecStart=${RELAYD_DIR}/relayd-e3 --config ${RELAY_YAML}
EOF
}

GENERATOR=/usr/lib/systemd/system-generators/tetragon-relay-generator
GEN_DROPIN=/run/systemd/generator/${UNIT}.service.d/50-network.conf

# scenario_gen (step 8a B2): the generator, installed at its packaged
# path, writes the allow-list from relay.yaml at daemon-reload; with an
# invalid or missing relay.yaml it writes nothing (relayd reaches no
# address) and logs why to the kernel log; restoring relay.yaml restores
# the list.
scenario_gen() {
	log "GEN: the network allow-list comes from relay.yaml through ${GENERATOR}"
	ok=true
	sudo systemctl daemon-reload
	sudo cat "${GEN_DROPIN}" || { echo "no generated drop-in" >&2; ok=false; }
	allow=$(systemctl show "${UNIT}" -p IPAddressAllow --value)
	echo "IPAddressAllow=${allow}"
	[ "${allow}" = "127.0.0.1/32" ] || { echo "IPAddressAllow is '${allow}', want 127.0.0.1/32" >&2; ok=false; }
	deny=$(systemctl show "${UNIT}" -p IPAddressDeny --value)
	echo "IPAddressDeny=${deny}"
	# systemd prints `any` as both prefixes, in no fixed order (run 46227831149: "::/0 0.0.0.0/0").
	case " ${deny} " in *" 0.0.0.0/0 "*) ;; *) echo "IPAddressDeny is '${deny}', want any (no 0.0.0.0/0)" >&2; ok=false ;; esac
	case " ${deny} " in *" ::/0 "*) ;; *) echo "IPAddressDeny is '${deny}', want any (no ::/0)" >&2; ok=false ;; esac
	# Fail closed: an invalid config (a host name) leaves no allow-list.
	sudo cp -p "${RELAY_YAML}" /tmp/relay.yaml.gen-save
	sudo sed -i 's/127.0.0.1:18444/collector.e3.invalid:18444/' "${RELAY_YAML}"
	sudo systemctl daemon-reload
	if sudo test -e "${GEN_DROPIN}"; then echo "the generator wrote a drop-in for an invalid relay.yaml" >&2; ok=false; fi
	allow=$(systemctl show "${UNIT}" -p IPAddressAllow --value)
	echo "invalid relay.yaml: IPAddressAllow='${allow}'"
	[ -z "${allow}" ] || { echo "IPAddressAllow is '${allow}' with an invalid relay.yaml, want empty" >&2; ok=false; }
	sudo dmesg | grep 'tetragon-relay-generator' | tail -3
	sudo dmesg | grep -q 'tetragon-relay-generator: .*can reach no address' || { echo "no kernel log line from the generator" >&2; ok=false; }
	# A missing relay.yaml: the same.
	sudo mv "${RELAY_YAML}" /tmp/relay.yaml.gen-moved
	sudo systemctl daemon-reload
	if sudo test -e "${GEN_DROPIN}"; then echo "the generator wrote a drop-in with no relay.yaml" >&2; ok=false; fi
	sudo rm -f /tmp/relay.yaml.gen-moved
	sudo cp -p /tmp/relay.yaml.gen-save "${RELAY_YAML}"
	sudo systemctl daemon-reload
	[ "$(systemctl show "${UNIT}" -p IPAddressAllow --value)" = "127.0.0.1/32" ] || { echo "allow-list not restored" >&2; ok=false; }
	if "${ok}"; then record_result GEN PASS; else record_result GEN FAIL; fi
}

# write_dropins NAME=CONTENT...: replace the drop-in directory's contents
# with exactly these files, then daemon-reload.
write_dropins() {
	sudo find "${DROPIN_DIR}" -maxdepth 1 -type f -name '*.conf' -delete
	local arg name
	for arg in "$@"; do
		name="${arg%%=*}"
		printf '%s\n' "${arg#*=}" | sudo tee "${DROPIN_DIR}/${name}" >/dev/null
		sudo chmod 0644 "${DROPIN_DIR}/${name}"
	done
	sudo systemctl daemon-reload
	# Evidence: the effective unit, and the directives S6 depends on.
	sudo systemctl cat "${UNIT}" --no-pager | grep -vE '^\s*#|^\s*$' || true
	systemctl show "${UNIT}" -p Type -p WatchdogUSec -p Restart -p RestartUSec -p IPAddressAllow -p Environment --no-pager
}

# start_unit: Type=notify, so `systemctl start` returns only after
# READY=1 (or fails if the ExecStartPre lines or relayd fail first).
start_unit() {
	SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	sudo systemctl reset-failed "${UNIT}" 2>/dev/null || true
	sudo systemctl start "${UNIT}"
}

stop_unit() {
	sudo systemctl stop "${UNIT}" 2>/dev/null || true
	sleep 1
}

scenario_journal() {
	sudo journalctl -u "${UNIT}" --since "${SCENARIO_SINCE}" --no-pager
}

# no_sandbox_read_failures: ADR 0034 / step-06a-e3-decisions.md D3
# evidence. Under the real unit (ProcSubset=pid, ProtectProc=invisible,
# ProtectSystem=strict) relayd must have accepted the host facts
# (no "host_facts" fail-closed record: the file is root-owned 0640 on the
# /run tmpfs) and read /proc/self/exe (no "agent_build_digest" record).
no_sandbox_read_failures() {
	local j
	j=$(scenario_journal)
	if grep -E '"step":"(host_facts|host_facts_boot_id|agent_build_digest)"' <<<"${j}"; then
		echo "relayd reported a host-facts or /proc read failure under the unit" >&2
		return 1
	fi
}

# host_facts_written: the second ExecStartPre=+ line wrote host facts
# for this start (RuntimeDirectory= is removed on stop, so a file here
# is from the current start).
host_facts_written() {
	sudo test -s /run/tetragon-relay/host-facts.json
}

# ---------------------------------------------------------------------
# S1: production build starts under the real unit, stays UNENROLLED,
# sends READY=1, and Tetragon's pre-applied baseline is unchanged.
# ---------------------------------------------------------------------
scenario_s1() {
	log "S1: production build starts, stays UNENROLLED, baseline unchanged"
	write_dropins
	ok=true
	if ! start_unit; then
		echo "${UNIT} did not start (ExecStartPre failure, or no READY=1)" >&2
		ok=false
	else
		sleep 3
		sudo systemctl is-active --quiet "${UNIT}" || ok=false
		host_facts_written || { echo "host facts missing" >&2; ok=false; }
		no_sandbox_read_failures || ok=false
	fi
	check_baseline_unchanged || ok=false
	scenario_journal
	stop_unit
	record_result S1 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S2: SIGTERM; relayd exits cleanly; Tetragon's loaded policies unchanged.
# ---------------------------------------------------------------------
scenario_s2() {
	log "S2: SIGTERM leaves Tetragon's loaded policies unchanged"
	write_dropins
	ok=true
	if ! start_unit; then
		ok=false
	else
		sudo systemctl stop "${UNIT}" # KillSignal defaults to SIGTERM
		sleep 1
		sudo systemctl is-active --quiet "${UNIT}" && ok=false
		# Clean exit: systemd records Result=success after SIGTERM.
		[ "$(systemctl show "${UNIT}" -p Result --value)" = success ] || ok=false
	fi
	check_baseline_unchanged || ok=false
	scenario_journal
	record_result S2 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

start_controller() {
	local name="$1"
	shift
	"${BIN_DIR}/e3controller" --listen "${CONTROLLER_ADDR}" --ca-cert "${CA_CERT}" \
		--cert "${CONTROLLER_CERT}" --key "${CONTROLLER_KEY}" --trust-domain "${TRUST_DOMAIN}" \
		"$@" >"/tmp/e3controller-${name}.log" 2>&1 &
	ctrl_pid=$!
	sleep 1
}

# ---------------------------------------------------------------------
# S3: clean start to STEADY; the test controller observes Hello, then
# heartbeats roughly every 15s (at least 3).
# ---------------------------------------------------------------------
scenario_s3() {
	log "S3: clean start to STEADY with heartbeats"
	write_dropins "e3.conf=$(e3_dropin)"
	start_controller s3 --mode steady --min-heartbeats 3 --heartbeat-deadline 90s
	ok=true
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s3.log
	# G2: relayd reads Tetragon's cgroup memory.current under the real
	# unit's sandbox (no added privilege), and the heartbeat carries it.
	grep -qE 'tetragon_memory_current=[1-9]' /tmp/e3controller-s3.log || { echo "G2: no heartbeat carries Tetragon's memory.current" >&2; ok=false; }
	sudo cat /sys/fs/cgroup/system.slice/tetragon.service/memory.current /sys/fs/cgroup/system.slice/tetragon.service/memory.high 2>&1 | sed 's/^/G2 tetragon.service cgroup: /'
	no_sandbox_read_failures || ok=false
	check_baseline_unchanged || ok=false
	# J4: relay-probe's effective-exposure fact on a real Tetragon: metrics
	# on 127.0.0.1:2112 (explained), gRPC on the unix socket.
	sudo python3 -c 'import json,sys; f=json.load(open(sys.argv[1])); print("J4 host facts: tetragon_exposed=%s listeners=%s detail=%s" % (f.get("tetragon_exposed"), f.get("tetragon_tcp_listeners"), f.get("tetragon_exposed_detail", ""))); sys.exit(0 if f.get("tetragon_exposed") == "no" and f.get("tetragon_tcp_listeners") == ["127.0.0.1:2112"] else 1)' /run/tetragon-relay/host-facts.json || { echo "J4: want tetragon_exposed=no with exactly the loopback metrics listener" >&2; ok=false; }
	scenario_journal
	stop_unit
	record_result S3 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S4: Terminate{REVOKED} stops reconnecting; Tetragon keeps enforcing.
# Runs LAST: the REVOKED marker is persisted in the store (ADR 0035) and
# only operator re-enrollment clears it, so any scenario after S4 would
# start parked. Mid-scenario relayd is restarted to prove the marker
# survives a restart (D2), and the parked runner must keep the watchdog
# fed (D1): no "Watchdog timeout" in S4's journal.
# ---------------------------------------------------------------------
wait_journal_step() {
	local step="$1" timeout="$2"
	for _ in $(seq 1 "${timeout}"); do
		if scenario_journal | grep -q "\"step\":\"${step}\""; then
			return 0
		fi
		sleep 1
	done
	echo "no ${step} record within ${timeout}s" >&2
	return 1
}

scenario_s4() {
	log "S4: Terminate{REVOKED} stops reconnecting, across a restart"
	write_dropins "e3.conf=$(e3_dropin)"
	start_controller s4 --mode revoke --reconnect-assert-for 65s
	ok=true
	# S7 left relay-managed policies loaded, so S4 compares against what
	# is loaded when it starts rather than against the baseline alone.
	loaded_before=$(loaded_names)
	start_unit || ok=false
	wait_journal_step revocation_persisted 20 || ok=false
	sudo systemctl restart "${UNIT}" || ok=false
	wait_journal_step revocation_restored 20 || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s4.log
	journal=$(scenario_journal)
	echo "${journal}"
	sudo systemctl is-active --quiet "${UNIT}" || { echo "relayd not running (parked) at the end of S4" >&2; ok=false; }
	if grep -q 'Watchdog timeout' <<<"${journal}"; then
		echo "systemd watchdog fired while REVOKED (D1)" >&2
		ok=false
	fi
	check_loaded_unchanged "${loaded_before}" || ok=false
	stop_unit
	record_result S4 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S5: controller unavailable -> DEGRADED after the threshold, shortened
# through the testca-tagged override RELAYD_E3_DEGRADED_TIMEOUT (the E3
# prompt permits exactly this, under C4). No controller is started.
# ---------------------------------------------------------------------
scenario_s5() {
	log "S5: controller unavailable; Tetragon keeps enforcing"
	write_dropins "e3.conf=$(e3_dropin)" \
		"e3-s5.conf=$(printf '[Service]\nEnvironment=RELAYD_E3_DEGRADED_TIMEOUT=10s')"
	ok=true
	start_unit || ok=false
	sleep 20
	sudo systemctl is-active --quiet "${UNIT}" || ok=false # relayd itself must not have crashed
	check_baseline_unchanged || ok=false
	scenario_journal
	stop_unit
	record_result S5 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S6: a stalled session runner (testca hook RELAYD_E3_STALL_COMPONENT)
# withholds WATCHDOG=1; the audit record (internal/audit.JSONAuditor ->
# stderr -> journal, ADR 0033) names the stale component; systemd's own
# watchdog (WatchdogSec=30s from the real unit) kills relayd and its own
# Restart=always/RestartSec=2s restarts it. Both are checked in the
# journal ("Watchdog timeout"), not inferred.
# ---------------------------------------------------------------------
scenario_s6() {
	log "S6: stalled session runner withholds the watchdog; systemd restarts relayd"
	write_dropins "e3.conf=$(e3_dropin)" \
		"e3-s6.conf=$(printf '[Service]\nEnvironment=RELAYD_E3_STALL_COMPONENT=session_runner')"
	start_controller s6 --mode steady --min-heartbeats 1 --heartbeat-deadline 30s
	ok=true
	start_unit || ok=false
	wait "${ctrl_pid}" || true # only needs to observe the first heartbeat
	cat /tmp/e3controller-s6.log

	restarts_before=$(systemctl show "${UNIT}" -p NRestarts --value)
	# sessionLivenessMaxInterval (20s) until session_runner is stale, then
	# WatchdogSec (30s) without a ping, then RestartSec (2s): margin.
	sleep 90
	restarts_after=$(systemctl show "${UNIT}" -p NRestarts --value)
	echo "NRestarts: before=${restarts_before} after=${restarts_after}"

	journal=$(scenario_journal)
	echo "${journal}"
	[ "${restarts_after}" -gt "${restarts_before}" ] || ok=false
	grep -q 'Watchdog timeout' <<<"${journal}" || { echo "no systemd watchdog timeout in the journal" >&2; ok=false; }
	grep -q '"step":"watchdog_withheld"' <<<"${journal}" || ok=false
	grep '"step":"watchdog_withheld"' <<<"${journal}" | grep -q 'session_runner' || ok=false
	check_baseline_unchanged || ok=false
	stop_unit
	record_result S6 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# Step 6b: bundles delivered over the stream (S7-S9). Bundles are signed
# here, at scenario time, by cmd/bundlesign-test e3-bundle (testtools
# tag) with the E3 test root's targets key.
# ---------------------------------------------------------------------

# loaded_names: Tetragon's loaded policies, without relayd's freshness
# sentinel (ADR 0042: relay-managed but outside LKG and loaded_digest;
# relayd loads it at startup, so it is not a change a scenario made).
loaded_names() {
	"${BIN_DIR}/e3tetra" --mode=list --tetragon-binary "${TETRAGON_BIN}" | { grep -v '^relay-sentinel-' || true; } | tr '\n' ',' | sed 's/,$//'
}

check_loaded_unchanged() {
	local before="$1" after
	after=$(loaded_names)
	echo "loaded before: ${before}"
	echo "loaded after:  ${after}"
	[ "${before}" = "${after}" ]
}

# sign_bundle OUT KEY EPOCH MODE NAME=YAMLFILE...
sign_bundle() {
	local out="$1" key="$2" epoch="$3" mode="$4"
	shift 4
	local args=() p
	for p in "$@"; do args+=(--policy "${p}"); done
	"${BIN_DIR}/bundlesign-test" e3-bundle --key "${key}" --out "${out}" \
		--scope "${SCOPE}" --epoch "${epoch}" --mode "${mode}" --host-uuid "${HOST_UUID}" "${args[@]}"
}

# canary_policy NAME BINARY: Sigkill on security_bprm_check for BINARY as
# the exec caller (ADR 0020: the hook reports the caller, so the canary
# is killed when it execs its next command).
canary_policy() {
	cat <<POLICY
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "$1"
spec:
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    selectors:
      - matchBinaries:
        - operator: "In"
          values:
          - "$2"
        matchActions:
        - action: "Sigkill"
POLICY
}

# run_canary: a private copy of bash (never the real /usr/bin/bash) that
# execs two external commands, so it is the caller of an exec (ADR 0020;
# two commands, because bash tail-calls a single trailing one). Prints
# the exit status: 137 (128+SIGKILL) means the canary was killed.
run_canary() {
	local rc=0
	timeout 20 "${CANARY}" -c "/usr/bin/true; /usr/bin/true" || rc=$?
	echo "${rc}"
}

prepare_s7_bundles() {
	sudo install -o root -g root -m 0755 /usr/bin/bash "${CANARY}"
	canary_policy e3-canary "${CANARY}" >"${BUNDLE_DIR}/e3-canary.yaml"
	sign_bundle "${BUNDLE_DIR}/s7-monitor.json" "${E3_KEYS}/v1/targets.key" 1 monitor "e3-canary=${BUNDLE_DIR}/e3-canary.yaml" &&
		sign_bundle "${BUNDLE_DIR}/s7-enforce.json" "${E3_KEYS}/v1/targets.key" 2 enforce "e3-canary=${BUNDLE_DIR}/e3-canary.yaml"
}

# ---------------------------------------------------------------------
# S7: a monitor bundle, then an enforce bundle, over the stream. Both
# APPLIED (each after its 60 s health window, with heartbeats throughout);
# the canary is killed under the enforce bundle; after a restart the
# persisted epoch (2) is reported in a StateReport.
# ---------------------------------------------------------------------
scenario_s7() {
	log "S7: monitor then enforce bundle over the stream; canary killed; epoch persists"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	prepare_s7_bundles || ok=false
	echo "canary before any bundle: rc=$(run_canary)"
	start_controller s7 --mode bundles --overall-timeout 420s --apply-timeout 180s \
		--min-heartbeats-during-apply 3 \
		--bundle "${BUNDLE_DIR}/s7-monitor.json" --expect APPLIED \
		--bundle "${BUNDLE_DIR}/s7-enforce.json" --expect APPLIED
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s7.log
	echo "loaded after S7's bundles: $(loaded_names)"
	rc=$(run_canary)
	echo "canary under the enforce bundle: rc=${rc}"
	[ "${rc}" = 137 ] || { echo "canary was not killed (rc=${rc}, want 137)" >&2; ok=false; }
	scenario_journal
	stop_unit

	log "S7: restart; the persisted epoch survives"
	start_controller s7-restart --mode state --expect-epoch "${SCOPE}=2"
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s7-restart.log
	scenario_journal
	stop_unit
	record_result S7 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S14 (step 8a C3; step-08a-decisions.md J1, J2): a Tetragon crash with
# the shipped Upholds= drop-in on Tetragon's unit, and relayd adopting the
# directory-loaded copy of its policy instead of loading it twice.
# 1. A monitor bundle (epoch 20), then an enforce bundle (epoch 21; G5
#    needs the monitor history) with S14's own canary policy: both APPLIED,
#    the canary is killed, the policy is relay-managed and persisted.
# 2. kill -9 Tetragon. Its unit restarts it (RestartSec=1); BindsTo=
#    stops relayd and Upholds= starts it again, with no operator. Every
#    step is timed. relayd settles, then adopts the directory copy:
#    exactly one copy (domain static), no drift, the canary killed again.
#    The canary run while Tetragon is down is recorded (F7/Q4, ADR 0046).
# 3. A later bundle (epoch 22) without the policy: APPLIED, and the
#    adopted copy is unloaded and its persisted file removed.
# Runs before S4 (revocation is terminal). The drop-in is removed before
# relayd is stopped: with it, a stop is undone at once (ADR 0045).
# ---------------------------------------------------------------------
S14_CANARY=/usr/local/bin/e3-s14-canary-sh
UPHOLDS_SRC=packaging/tetragon/tetragon.service.d/55-tetragon-relay-upholds.conf
UPHOLDS_DST=/etc/systemd/system/tetragon.service.d/55-tetragon-relay-upholds.conf
s14_canary() {
	local rc=0
	timeout 20 "${S14_CANARY}" -c "/usr/bin/true; /usr/bin/true" || rc=$?
	echo "${rc}"
}
s14_copies() { "${BIN_DIR}/e3tetra" --mode=list-domains --tetragon-binary "${TETRAGON_BIN}" | grep '^e3-s14-canary-v' || true; }
now_ms() { date +%s%3N; }
# journal_ms STEP T0_MS: ms from T0 to relayd's first STEP record after it.
journal_ms() {
	local ts
	ts=$(sudo journalctl -u "${UNIT}" --since "@$(($2 / 1000))" -o short-unix --no-pager | grep "\"step\":\"$1\"" | awk -v t0="$2" '$1 * 1000 >= t0 { print $1; exit }')
	[ -n "${ts}" ] && awk -v a="${ts}" -v b="$2" 'BEGIN { printf "%d", a * 1000 - b }' || echo never
}
scenario_s14() {
	log "S14: kill -9 Tetragon; Upholds= restarts relayd; the directory copy is adopted (one copy), enforcing, and removable"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	sudo install -o root -g root -m 0755 /usr/bin/bash "${S14_CANARY}"
	canary_policy e3-s14-canary "${S14_CANARY}" >"${BUNDLE_DIR}/e3-s14-canary.yaml"
	canary_policy e3-s14-after /usr/local/bin/e3-s14-not-a-binary >"${BUNDLE_DIR}/e3-s14-after.yaml"
	sign_bundle "${BUNDLE_DIR}/s14-monitor.json" "${E3_KEYS}/v3/targets.key" 20 monitor "e3-s14-canary=${BUNDLE_DIR}/e3-s14-canary.yaml" || ok=false
	sign_bundle "${BUNDLE_DIR}/s14-enforce.json" "${E3_KEYS}/v3/targets.key" 21 enforce "e3-s14-canary=${BUNDLE_DIR}/e3-s14-canary.yaml" || ok=false
	sign_bundle "${BUNDLE_DIR}/s14-drop.json" "${E3_KEYS}/v3/targets.key" 22 monitor "e3-s14-after=${BUNDLE_DIR}/e3-s14-after.yaml" || ok=false

	log "S14.1: monitor, then enforce bundle with the S14 canary policy"
	start_controller s14a --mode bundles --overall-timeout 600s --apply-timeout 240s \
		--bundle "${BUNDLE_DIR}/s14-monitor.json" --expect APPLIED \
		--bundle "${BUNDLE_DIR}/s14-enforce.json" --expect APPLIED
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s14a.log
	before=$(s14_copies)
	echo "S14.1: loaded: ${before}"
	name=$(awk '{print $1}' <<<"${before}" | head -1)
	[ "$(wc -l <<<"${before}")" = 1 ] && [ "$(awk '{print $2}' <<<"${before}")" = relay-managed ] || { echo "S14.1: want one relay-managed copy" >&2; ok=false; }
	sudo test -f "/etc/tetragon/tetragon.tp.d/relay/${name}.json" || { echo "S14.1: ${name} not persisted" >&2; ok=false; }
	rc=$(s14_canary)
	[ "${rc}" = 137 ] || { echo "S14.1: canary rc=${rc}, want 137" >&2; ok=false; }

	log "S14.2: kill -9 Tetragon"
	# J1: the shipped drop-in, verbatim, on e3's Tetragon unit. Installed
	# only now, with relayd running: with it, a daemon-reload starts relayd
	# at once, before S14.1's controller would be listening.
	sudo install -D -o root -g root -m 0644 "${REPO_ROOT}/${UPHOLDS_SRC}" "${UPHOLDS_DST}"
	cmp "${REPO_ROOT}/${UPHOLDS_SRC}" "${UPHOLDS_DST}" || ok=false
	sudo systemctl daemon-reload
	systemctl show tetragon.service -p Upholds -p RestartUSec --no-pager
	[ "$(systemctl show tetragon.service -p RestartUSec --value)" = 1s ] || { echo "S14: the drop-in's RestartSec=1 is not in effect" >&2; ok=false; }
	inv0=$(systemctl show "${UNIT}" -p InvocationID --value)
	t_down="" t_relay_down="" t_active="" t_relay="" t_enf="" down_rc=""
	t0=$(now_ms)
	SCENARIO_SINCE=$(date -d "@$((t0 / 1000))" '+%Y-%m-%d %H:%M:%S')
	sudo kill -9 "$(systemctl show tetragon.service -p MainPID --value)"
	while [ $(($(now_ms) - t0)) -lt 90000 ]; do
		t=$(($(now_ms) - t0))
		ts=$(systemctl is-active tetragon.service)
		rs=$(systemctl is-active "${UNIT}")
		[ -z "${t_down}" ] && [ "${ts}" != active ] && t_down=${t}
		[ -z "${t_relay_down}" ] && [ "${rs}" != active ] && t_relay_down=${t}
		[ -n "${t_down}" ] && [ -z "${t_active}" ] && [ "${ts}" = active ] && t_active=${t}
		if [ -n "${t_relay_down}" ] && [ -z "${t_relay}" ] && [ "${rs}" = active ] && [ "$(systemctl show "${UNIT}" -p InvocationID --value)" != "${inv0}" ]; then t_relay=${t}; fi
		if [ -n "${t_down}" ] && [ -z "${t_enf}" ]; then
			rc=$(s14_canary)
			[ -z "${down_rc}" ] && [ -z "${t_active}" ] && down_rc=${rc}
			[ "${rc}" = 137 ] && t_enf=$(($(now_ms) - t0))
		fi
		[ -n "${t_active}" ] && [ -n "${t_relay}" ] && [ -n "${t_enf}" ] && break
		sleep 0.05
	done
	wait_journal_step policy_adopted 60 || ok=false
	echo "S14 TIMINGS (ms after kill -9): tetragon not active ${t_down:-never}, relayd stopped (BindsTo) ${t_relay_down:-never}, tetragon active again ${t_active:-never}, relayd started again (Upholds) ${t_relay:-never}, canary killed again ${t_enf:-never}, relayd settled $(journal_ms tetragon_settled "${t0}"), adopted $(journal_ms policy_adopted "${t0}")"
	[ "${down_rc:-none}" = 137 ] || echo "S14.2 FINDING: canary rc=${down_rc:-not run} while Tetragon was down (F7/Q4, ADR 0046)"
	[ -n "${t_relay}" ] || { echo "S14.2: relayd was not started again by Upholds= (state $(systemctl is-active "${UNIT}"))" >&2; ok=false; }
	[ -n "${t_enf}" ] || { echo "S14.2: canary not killed again within 90 s" >&2; ok=false; }
	sleep 70 # a periodic reconcile cycle after the adoption
	after=$(s14_copies)
	echo "S14.2: loaded after the restart: ${after}"
	[ "${after}" = "${name} static" ] || { echo "S14.2: want exactly one copy, '${name} static' (adopted)" >&2; ok=false; }
	journal=$(scenario_journal)
	grep -E '"step":"(tetragon_settled|tetragon_settle_timeout|policy_adopted|reconcile_[a-z_]*|drift_[a-z_]*|foreign_policy_with_relay_name)"' <<<"${journal}" | cut -c1-400
	drifts=$(grep -c '"step":"drift_detected"' <<<"${journal}" || true)
	foreign=$(grep -c '"step":"foreign_policy_with_relay_name"' <<<"${journal}" || true)
	[ "${drifts}" = 0 ] && [ "${foreign}" = 0 ] || { echo "S14.2: drift_detected=${drifts} foreign=${foreign} after the restart, want 0 and 0" >&2; ok=false; }
	rc=$(s14_canary)
	[ "${rc}" = 137 ] || { echo "S14.2: canary rc=${rc} after the adoption, want 137" >&2; ok=false; }

	log "S14.3: a later bundle without the adopted policy unloads it"
	start_controller s14b --mode bundles --overall-timeout 360s --apply-timeout 240s \
		--bundle "${BUNDLE_DIR}/s14-drop.json" --expect APPLIED
	sudo systemctl restart "${UNIT}" || ok=false # connect now, not after the reconnect backoff
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s14b.log
	gone=$(s14_copies)
	[ -z "${gone}" ] || { echo "S14.3: still loaded: ${gone}" >&2; ok=false; }
	sudo test -e "/etc/tetragon/tetragon.tp.d/relay/${name}.json" && { echo "S14.3: ${name}.json still persisted" >&2; ok=false; }
	rc=$(s14_canary)
	[ "${rc}" = 0 ] || { echo "S14.3: canary rc=${rc} after the drop, want 0" >&2; ok=false; }
	echo "S14.3: loaded: $(loaded_names)"

	sudo rm -f "${UPHOLDS_DST}"
	sudo systemctl daemon-reload
	stop_unit
	record_result S14 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S8: a bundle signed by a key outside the trust root gets
# REJECTED_SIGNATURE, and nothing changes in Tetragon.
# ---------------------------------------------------------------------
scenario_s8() {
	log "S8: bad signature -> REJECTED_SIGNATURE, Tetragon unchanged"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	"${BIN_DIR}/e3root" --out /tmp/e3-bogus-root.json --keys-out "${E3_KEYS}/bogus" || ok=false
	canary_policy e3-bogus /tmp/e3-never-run >"${BUNDLE_DIR}/e3-bogus.yaml"
	sign_bundle "${BUNDLE_DIR}/s8-badsig.json" "${E3_KEYS}/bogus/targets.key" 3 monitor "e3-bogus=${BUNDLE_DIR}/e3-bogus.yaml" || ok=false
	before=$(loaded_names)
	start_controller s8 --mode bundles --overall-timeout 120s --apply-timeout 60s \
		--bundle "${BUNDLE_DIR}/s8-badsig.json" --expect REJECTED_SIGNATURE
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s8.log
	check_loaded_unchanged "${before}" || ok=false
	scenario_journal
	stop_unit
	record_result S8 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S9: replaying S7's enforce bundle (epoch 2, already persisted) gets
# REJECTED_EPOCH, and nothing changes in Tetragon.
# ---------------------------------------------------------------------
scenario_s9() {
	log "S9: replay of S7's bundle -> REJECTED_EPOCH, Tetragon unchanged"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	before=$(loaded_names)
	start_controller s9 --mode bundles --overall-timeout 120s --apply-timeout 60s \
		--bundle "${BUNDLE_DIR}/s7-enforce.json" --expect REJECTED_EPOCH
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s9.log
	check_loaded_unchanged "${before}" || ok=false
	scenario_journal
	stop_unit
	record_result S9 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}
# ---------------------------------------------------------------------
# S10: a TrustUpdate carrying root versions 2 and 3 (each signed by its
# predecessor's root key and its own) is adopted and persisted; a bundle
# signed under root 3's targets key is APPLIED. After a restart (the
# RPM-shipped root.json is still version 1) a second bundle under root 3
# is APPLIED too, which proves version 3 was persisted and restored.
# ---------------------------------------------------------------------
scenario_s10() {
	log "S10: trust update chain v2, v3 over the stream; persisted across a restart"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	"${BIN_DIR}/e3root" --version 2 --prev-keys "${E3_KEYS}/v1" --keys-out "${E3_KEYS}/v2" --out "${BUNDLE_DIR}/root-v2.json" || ok=false
	"${BIN_DIR}/e3root" --version 3 --prev-keys "${E3_KEYS}/v2" --keys-out "${E3_KEYS}/v3" --out "${BUNDLE_DIR}/root-v3.json" || ok=false
	canary_policy e3-s10 /tmp/e3-never-run >"${BUNDLE_DIR}/e3-s10.yaml"
	sign_bundle "${BUNDLE_DIR}/s10-a.json" "${E3_KEYS}/v3/targets.key" 3 monitor "e3-s10=${BUNDLE_DIR}/e3-s10.yaml" || ok=false
	sign_bundle "${BUNDLE_DIR}/s10-b.json" "${E3_KEYS}/v3/targets.key" 4 monitor "e3-s10=${BUNDLE_DIR}/e3-s10.yaml" || ok=false
	start_controller s10 --mode bundles --overall-timeout 300s --apply-timeout 180s \
		--trust-update "${BUNDLE_DIR}/root-v2.json" --trust-update "${BUNDLE_DIR}/root-v3.json" \
		--bundle "${BUNDLE_DIR}/s10-a.json" --expect APPLIED
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s10.log
	journal=$(scenario_journal)
	echo "${journal}"
	grep '"step":"trust_root_adopted"' <<<"${journal}" | grep -q 'version 3' || { echo "no trust_root_adopted for version 3" >&2; ok=false; }
	stop_unit

	log "S10: restart; root version 3 is restored from the store"
	start_controller s10-restart --mode bundles --overall-timeout 300s --apply-timeout 180s \
		--bundle "${BUNDLE_DIR}/s10-b.json" --expect APPLIED
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s10-restart.log
	scenario_journal
	stop_unit
	record_result S10 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}
# ---------------------------------------------------------------------
# S11: an out-of-band delete of a relay-managed policy (S10's e3-s10,
# domain "relay-managed") through Tetragon's own socket. The next
# reconcile cycle (at most 60 s) finds the drift: Alert DRIFT, LKG
# re-asserted once, and the policy is loaded again.
# ---------------------------------------------------------------------
scenario_s11() {
	log "S11: out-of-band delete of a relay-managed policy -> Alert DRIFT, re-assert"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	start_controller s11 --mode bundles --overall-timeout 240s --expect-alert DRIFT --alert-timeout 180s
	start_unit || ok=false
	# relayd's startup reconcile runs first and finds Tetragon in sync.
	wait_journal_step session_connected 30 || ok=false
	sleep 10
	victim=$(loaded_names | tr ',' '\n' | grep '^e3-s10-v' | head -1)
	echo "loaded before the delete: $(loaded_names); victim: ${victim}"
	if [ -z "${victim}" ]; then
		echo "no relay-managed e3-s10 policy is loaded" >&2
		ok=false
	else
		"${BIN_DIR}/e3tetra" --mode=delete --tetragon-binary "${TETRAGON_BIN}" --policy-name "${victim}" --domain relay-managed || ok=false
		echo "loaded after the delete: $(loaded_names)"
	fi
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s11.log
	reloaded=false
	for _ in $(seq 1 30); do
		if [ -n "${victim}" ] && loaded_names | tr ',' '\n' | grep -qx "${victim}"; then
			reloaded=true
			break
		fi
		sleep 1
	done
	echo "loaded after the re-assert: $(loaded_names)"
	[ "${reloaded}" = true ] || { echo "${victim} was not loaded again" >&2; ok=false; }
	# The policy is back within milliseconds of the re-assert's add, before
	# relayd's own check-and-audit completes (run 45941496156 grepped too
	# early), so wait for the records rather than reading the journal once.
	wait_journal_step drift_detected 30 || ok=false
	wait_journal_step drift_reasserted 30 || ok=false
	scenario_journal
	stop_unit
	record_result S11 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S12: an enforce bundle that SIGKILLs an admin-path process (the real
# /usr/bin/bash, apply's compiled-in admin-path list) inside this
# scenario's own process tree (matchPIDs, followForks; never any other
# bash on the runner) fails the health window and rolls back:
# ApplyResult ROLLED_BACK. G5 needs the same policy name in monitor mode
# first (APPLIED). The trigger shell only uses builtins until told to go,
# 35 s after the enforce bundle was sent, so heartbeats are seen during
# the health window before the kill.
# ---------------------------------------------------------------------
admin_kill_policy() {
	cat <<POLICY
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "e3-admin-kill"
spec:
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    selectors:
      - matchBinaries:
        - operator: "In"
          values:
          - "/usr/bin/bash"
        matchPIDs:
        - operator: "In"
          followForks: true
          isNamespacePID: false
          values:
          - $1
        matchActions:
        - action: "Sigkill"
POLICY
}

scenario_s12() {
	log "S12: enforce bundle kills an admin-path process -> ROLLED_BACK, heartbeats continue"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	go_file=/tmp/e3-s12-go
	fifo=/tmp/e3-s12-fifo
	rm -f "${go_file}" "${fifo}"
	mkfifo "${fifo}"
	# Builtins only (read -t on a FIFO nobody writes; [ -e ]) until the go
	# file exists, then two external commands: this /usr/bin/bash becomes
	# the caller of an exec (ADR 0020) and is killed by the enforce policy.
	/usr/bin/bash -c "exec 9<>'${fifo}'; until [ -e '${go_file}' ]; do read -r -t 1 -u 9 _ || :; done; /usr/bin/true; /usr/bin/true" &
	trigger_pid=$!
	echo "S12 trigger shell pid: ${trigger_pid}"
	admin_kill_policy "${trigger_pid}" >"${BUNDLE_DIR}/e3-admin-kill.yaml"
	sign_bundle "${BUNDLE_DIR}/s12-monitor.json" "${E3_KEYS}/v3/targets.key" 5 monitor "e3-admin-kill=${BUNDLE_DIR}/e3-admin-kill.yaml" || ok=false
	sign_bundle "${BUNDLE_DIR}/s12-enforce.json" "${E3_KEYS}/v3/targets.key" 6 enforce "e3-admin-kill=${BUNDLE_DIR}/e3-admin-kill.yaml" || ok=false
	start_controller s12 --mode bundles --overall-timeout 420s --apply-timeout 180s \
		--min-heartbeats-during-apply 2 \
		--bundle "${BUNDLE_DIR}/s12-monitor.json" --expect APPLIED \
		--bundle "${BUNDLE_DIR}/s12-enforce.json" --expect ROLLED_BACK
	start_unit || ok=false
	for _ in $(seq 1 200); do
		grep -q 'sent bundle 2' /tmp/e3controller-s12.log && break
		sleep 1
	done
	sleep 35
	touch "${go_file}"
	trigger_rc=0
	wait "${trigger_pid}" || trigger_rc=$?
	echo "S12 trigger shell exit status: ${trigger_rc} (137 = SIGKILL)"
	[ "${trigger_rc}" = 137 ] || { echo "the admin-path shell was not killed" >&2; ok=false; }
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s12.log
	journal=$(scenario_journal)
	echo "${journal}"
	grep '"step":"health_window_failed"' <<<"${journal}" | grep -q 'admin_path_enforcement_event' || { echo "no admin-path health-window failure in the journal" >&2; ok=false; }
	grep -q '"step":"rolled_back"' <<<"${journal}" || ok=false
	stop_unit
	rm -f "${fifo}"
	record_result S12 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# Step 7a telemetry scenarios (T-S1..T-S5). relayd runs the real unit
# with the e3 drop-in, talking to cmd/e3collector on 127.0.0.1:18444
# (inside the drop-in's IPAddressAllow). The collector appends every batch
# to a store file before acking it; `e3collector report` re-runs the
# reference verifier over that file.
# ---------------------------------------------------------------------
start_collector() {
	local name="$1" store="$2"
	shift 2
	"${BIN_DIR}/e3collector" serve --listen "${COLLECTOR_ADDR}" --ca-cert "${CA_CERT}" \
		--cert "${COLLECTOR_CERT}" --key "${COLLECTOR_KEY}" --trust-domain "${TRUST_DOMAIN}" \
		--store "${store}" "$@" >>"/tmp/e3collector-${name}.log" 2>&1 &
	coll_pid=$!
	sleep 1
}

stop_collector() {
	# coll_pid is unset when no collector ran yet (E3_SCENARIOS=p5).
	[ -n "${coll_pid:-}" ] || return 0
	kill "${coll_pid}" 2>/dev/null || true
	wait "${coll_pid}" 2>/dev/null || true
}

collector_report() {
	"${BIN_DIR}/e3collector" report --store "$1" --host-uuid "${HOST_UUID}" "${@:2}"
}

spool_batches() {
	sudo find "${SPOOL_DIR}" -maxdepth 1 -name '*.batch' | wc -l
}

# wait_spool_empty SECONDS: every spooled batch acked and deleted.
wait_spool_empty() {
	for _ in $(seq 1 "$1"); do
		[ "$(spool_batches)" = 0 ] && return 0
		sleep 1
	done
	echo "spool still holds $(spool_batches) batch(es)" >&2
	return 1
}

# events_for SECONDS: exec events (non_security) every 0.3 s, plus a
# kprobe event (security) every second through the baseline policy's
# Post action on /tmp/e3-baseline-placeholder.
events_for() {
	local end=$((SECONDS + $1))
	while [ "${SECONDS}" -lt "${end}" ]; do
		/usr/bin/true
		/tmp/e3-baseline-placeholder -c '/usr/bin/true; /usr/bin/true' 2>/dev/null || true
		sleep 0.3
	done
}

TS_STORE=${COLLECTOR_DIR}/ts123.jsonl

# T-S1: events arrive with a valid chain; a canary exec shows up with argv
# redacted, no environment, and a hashed ~/.ssh path. The spool is emptied
# first (harness setup, like S13's store restore) so the collector sees
# the chain from seq 1.
scenario_ts1() {
	log "T-S1: valid chain; canary exec redacted (argv, env, ~/.ssh)"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	stop_unit
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	rm -f "${TS_STORE}"
	sudo install -o root -g root -m 0755 /usr/bin/bash /tmp/e3-baseline-placeholder
	sudo mkdir -p /home/e3canary/.ssh
	sudo chmod 0755 /home/e3canary /home/e3canary/.ssh
	start_collector ts "${TS_STORE}"
	start_controller ts1 --mode steady --min-heartbeats 3 --heartbeat-deadline 90s
	start_unit || ok=false
	sleep 3
	# The canary: cwd under ~/.ssh, a ~/.ssh path, a password and a token
	# in argv, and secrets in the environment.
	# (The environment variables are set without sudo/env, so the secrets
	# are in the process environment only, never in anyone's argv.)
	# Step 7b V2: Tetragon runs with V1's environment flag, and
	# SECRET_TOKEN is fresh per run. e3tetra's env-probe, a separate
	# GetEvents client with no field filter, is the positive control: it
	# must see SECRET_TOKEN in the canary's exec event, so the absence
	# checks below are not vacuous.
	# The token never appears in any argv (the harness's own greps would
	# otherwise be exec events carrying it: run 46121973985): it lives in
	# a 0600 pattern file, and every search uses grep -f.
	local secret_token probe_pid tokfile=/tmp/e3-ts1-token
	secret_token=e3st-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
	(umask 077; printf '%s\n' "${secret_token}" >"${tokfile}")
	"${BIN_DIR}/e3tetra" --mode=env-probe --tetragon-binary "${TETRAGON_BIN}" --binary /usr/bin/cat --env-name SECRET_TOKEN --duration 12s >/tmp/e3-ts1-envprobe.log 2>&1 &
	probe_pid=$!
	sleep 2
	(set +x; SECRET_TOKEN="${secret_token}" E3_SECRET_ENV=e3-env-secret sh -c 'cd /home/e3canary/.ssh && /usr/bin/cat /home/e3canary/.ssh/id_e3 --password=hunter2 token=e3tok >/dev/null 2>&1') || true
	wait "${probe_pid}" || ok=false
	cat /tmp/e3-ts1-envprobe.log
	grep -qE 'ENVPROBE .* with_SECRET_TOKEN=[1-9]' /tmp/e3-ts1-envprobe.log || { echo "V2 positive control: Tetragon did not send SECRET_TOKEN to a client without field filters" >&2; ok=false; }
	# The spool before it drains: raw files (events payloads are zstd, so
	# this alone proves little; the collector's decoded output below covers
	# every spooled batch, since the chain is verified contiguous and the
	# spool empties).
	if sudo grep -rqFf "${tokfile}" "${SPOOL_DIR}"; then
		echo "V2: SECRET_TOKEN found in the spool" >&2
		ok=false
	fi
	/tmp/e3-baseline-placeholder -c '/usr/bin/true; /usr/bin/true' || true
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-ts1.log
	wait_spool_empty 60 || ok=false
	rep=$(collector_report "${TS_STORE}" --decode) || ok=false
	echo "${rep}"
	grep -q 'event .*ProcessExec.*binary="/usr/bin/cat"' <<<"${rep}" || { echo "canary exec not in telemetry" >&2; ok=false; }
	grep -q 'ProcessKprobe' <<<"${rep}" || { echo "no security (kprobe) event in telemetry" >&2; ok=false; }
	grep 'binary="/usr/bin/cat"' <<<"${rep}" | grep -q '\[REDACTED\]' || { echo "argv not redacted" >&2; ok=false; }
	grep 'binary="/usr/bin/cat"' <<<"${rep}" | grep -q 'sha256:' || { echo "~/.ssh path not hashed" >&2; ok=false; }
	if grep -E 'hunter2|e3tok|/home/e3canary/\.ssh|e3-env-secret' <<<"${rep}"; then
		echo "a secret or ~/.ssh path reached the collector" >&2
		ok=false
	fi
	# V2: the fresh token, in the decoded events, the collector's raw
	# store and relayd's journal.
	if grep -qFf "${tokfile}" <<<"${rep}" || grep -qFf "${tokfile}" "${TS_STORE}" || grep -qFf "${tokfile}" <<<"$(scenario_journal)"; then
		echo "V2: SECRET_TOKEN reached the collector or relayd's log" >&2
		ok=false
	else
		echo "V2: SECRET_TOKEN (fresh, ${#secret_token} chars) absent from the decoded events, the collector store, the spool and relayd's journal"
	fi
	grep -c 'binary="/usr/bin/cat"' <<<"${rep}" | sed 's/^/V2: canary events decoded at the collector: /'
	if grep -E 'event .* env=[1-9]' <<<"${rep}"; then
		echo "an event carries environment variables" >&2
		ok=false
	fi
	grep -qE 'telemetry_last_seq=[1-9]' /tmp/e3controller-ts1.log || { echo "heartbeat telemetry_last_seq never set" >&2; ok=false; }
	# F4 (step-07b-decisions-3.md): e3's Tetragon runs with the
	# environment flag, so relay-probe's host fact is "on" (from the flag)
	# and relayd raises TETRAGON_ENV_COLLECTION once per connection.
	sudo grep -o '"tetragon_env_collection[a-z_]*":"[^"]*"' /run/tetragon-relay/host-facts.json | sed 's/^/F4 host fact: /'
	sudo grep -q '"tetragon_env_collection":"on"' /run/tetragon-relay/host-facts.json || { echo "F4: host fact is not tetragon_env_collection=on" >&2; ok=false; }
	grep -q 'kind=TETRAGON_ENV_COLLECTION' <<<"$(scenario_journal)" || { echo "F4: no TETRAGON_ENV_COLLECTION alert" >&2; ok=false; }
	scenario_journal
	record_result T-S1 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# T-S2: the collector is down for 30 s while events flow: the spool grows
# and the heartbeat's telemetry_backlog rises; after it is back, everything
# drains in order, the verifier reports no gap, and the spool empties.
# relayd keeps running from T-S1.
scenario_ts2() {
	log "T-S2: collector outage of 30 s; spool grows, backlog rises, drains in order"
	ok=true
	start_controller ts2 --mode steady --min-heartbeats 4 --heartbeat-deadline 120s
	stop_collector
	before=$(spool_batches)
	events_for 30
	during=$(spool_batches)
	echo "T-S2 spool batches: before outage=${before} after 30 s down=${during}"
	[ "${during}" -gt "${before}" ] || { echo "spool did not grow during the outage" >&2; ok=false; }
	start_collector ts "${TS_STORE}"
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-ts2.log
	grep -qE 'telemetry_backlog=([2-9]|[1-9][0-9]+)' /tmp/e3controller-ts2.log || { echo "telemetry_backlog never rose in a heartbeat" >&2; ok=false; }
	wait_spool_empty 90 || ok=false
	rep=$(collector_report "${TS_STORE}") || ok=false
	grep -E 'REPORT (chain|CLEAN|chain_gap)' <<<"${rep}"
	grep -q 'chain_reorder\|chain_gap' <<<"${rep}" && { echo "reorder or gap after the outage" >&2; ok=false; }
	grep -q 'telemetry_stream_ended' <<<"$(scenario_journal)" || { echo "the outage was not visible in the journal" >&2; ok=false; }
	sudo systemctl is-active --quiet "${UNIT}" || { echo "relayd stopped during the collector outage" >&2; ok=false; }
	[ "$(systemctl show "${UNIT}" -p NRestarts --value)" = 0 ] || { echo "relayd restarted during the collector outage" >&2; ok=false; }
	record_result T-S2 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# T-S3: restart relayd mid-stream: the chain continues (same chain_id,
# seq + 1, prev_hash matches), which the verifier checks over the whole
# store: one chain, contiguous, clean.
scenario_ts3() {
	log "T-S3: relayd restart mid-stream continues the chain"
	ok=true
	events_for 5 &
	gen_pid=$!
	sleep 2
	SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	sudo systemctl restart "${UNIT}" || ok=false
	wait "${gen_pid}"
	events_for 5
	wait_spool_empty 60 || ok=false
	stop_collector
	rep=$(collector_report "${TS_STORE}") || ok=false
	grep -E 'REPORT (chain|CLEAN|chain_)' <<<"${rep}"
	[ "$(grep -c '^REPORT chain [0-9a-f]' <<<"${rep}")" = 1 ] || { echo "the restart started a new chain" >&2; ok=false; }
	grep -q '"step":"telemetry_chain_continued"' <<<"$(scenario_journal)" || { echo "no telemetry_chain_continued record after the restart" >&2; ok=false; }
	stop_unit
	record_result T-S3 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# P4-RSS (step 7b P4/Z4): relayd under the real unit at a sustained event
# rate. P4_LOOPS (3; 2 gave about 5.6k events/s in session 1) shell loops exec /usr/bin/true for 60 s (each exec is an
# exec and an exit event). Records relayd's VmRSS every second (max must stay
# < 96 MiB, warning at 64 MiB, with the unit's MemoryMax untouched), relayd's own CPU per event
# (utime+stime from /proc, so this includes gRPC decode and TLS, which the
# benchmark does not), the events the collector received, and the
# compression ratio on these real events. It runs after T-S5, which leaves
# the unit and the collector stopped with the e3 drop-in in place: P4
# starts both and stops both again at the end. The load loops run with xtrace off (the job runs under set -x, which
# would otherwise throttle them and flood the log).
P4_LOOPS=${P4_LOOPS:-3}
E3_OUT=${E3_OUT:-${REPO_ROOT:-.}/e3-out}
scenario_p4_rss() {
	log "P4-RSS: relayd RSS and CPU at a sustained event rate (${P4_LOOPS} exec loops, 60 s)"
	ok=true
	local store=${COLLECTOR_DIR}/p4.jsonl pid clk t0 t1 c0 c1 maxrss=0 rss n1 sent decoded zb gen counts=/tmp/e3-p4-counts
	stop_collector
	rm -f "${store}"
	# A fresh chain (harness setup, as in T-S1/T-S4), so the collector
	# sees it from seq 1 and the verifier can check it whole.
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	start_collector p4 "${store}"
	start_unit || ok=false
	sleep 5
	wait_spool_empty 60 || true
	pid=$(systemctl show "${UNIT}" -p MainPID --value)
	if [ "${pid}" = 0 ] || [ ! -r "/proc/${pid}/stat" ]; then
		echo "relayd is not running (MainPID=${pid})" >&2
		stop_collector
		record_result P4-RSS FAIL
		return
	fi
	clk=$(getconf CLK_TCK)
	echo "P4-RSS unit MemoryMax=$(systemctl show "${UNIT}" -p MemoryMax --value) MainPID=${pid}"
	grep -E 'VmRSS|VmHWM' "/proc/${pid}/status"
	c0=$(awk '{print $14 + $15}' "/proc/${pid}/stat")
	t0=$(date +%s.%N)
	flood_pids=()
	flood_shell 60 "${P4_LOOPS}" "${counts}"
	for i in $(seq 1 60); do
		rss=$(awk '/^VmRSS:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo 0)
		[ "${rss:-0}" -gt "${maxrss}" ] && maxrss=${rss}
		# Step 7b D1: a 50 s CPU profile of relayd itself (testca build,
		# SIGUSR1), from 5 s into the load.
		[ "${i}" = 5 ] && sudo kill -USR1 "${pid}"
		sleep 1
	done
	# Only the load loops: a bare wait would also wait for the collector
	# and controller, which never exit.
	wait "${flood_pids[@]}"
	gen=$(flood_events "${counts}")
	t1=$(date +%s.%N)
	c1=$(awk '{print $14 + $15}' "/proc/${pid}/stat")
	wait_spool_empty 120 || ok=false
	scenario_journal | grep -o 'GOMAXPROCS [0-9]*' | head -1
	grep -E 'VmRSS|VmHWM' "/proc/${pid}/status"
	rep=$(collector_report "${store}" --decode) || ok=false
	grep -E 'REPORT (chain|CLEAN)' <<<"${rep}"
	n1=$(grep -o '"kind":"events","class":"[a-z_]*","count":[0-9]*' <<<"${rep}" | awk -F: '{s += $NF} END {print s + 0}')
	read -r sent decoded zb < <(grep '^REPORT   events enc=' <<<"${rep}" | awk '{for (i = 1; i <= NF; i++) {split($i, kv, "="); v[kv[1]] = kv[2]} s += v["sent"]; d += v["decoded"]; if (v["enc"] == "zstd") z++} END {print s + 0, d + 0, z + 0}')
	awk -v c0="${c0}" -v c1="${c1}" -v clk="${clk}" -v t0="${t0}" -v t1="${t1}" -v n="${n1}" -v m="${maxrss}" -v s="${sent}" -v d="${decoded}" -v z="${zb}" -v g="${gen}" 'BEGIN {
		cpu = (c1 - c0) / clk; wall = t1 - t0
		printf "P4-RSS generated=%d (%.0f/s) events=%d wall=%.1fs rate=%.0f/s relayd_cpu=%.2fs (%.2f%% of one core) cpu_per_event=%.0fns cpu_per_generated=%.0fns max_vmrss=%.1fMiB\n", g, g / wall, n, wall, n / wall, cpu, 100 * cpu / wall, (n > 0 ? 1e9 * cpu / n : 0), (g > 0 ? 1e9 * cpu / g : 0), m / 1024
		if (s > 0) printf "P4-RSS payload sent=%d decoded=%d ratio=%.2f zstd_batches=%d sent_B/event=%.0f decoded_B/event=%.0f\n", s, d, d / s, z, s / n, d / n
	}'
	# Step 7b decisions-2 E1.2 (ADR 0041 section 9): relayd's CPU here is
	# report-only. At the unit's quota relayd uses ~25 % of a core whatever
	# the code does, so cpu_per_generated is about quota / generator rate:
	# identical code measured 51.2 us (4.7k/s) and 35.5 us (6.8k/s) in two
	# runs, a 1.44x swing that a 1.25x regression gate would flag. The
	# binding gate for D0 is P5 at saturation. The 15 % gate is retired.
	read -r gen_rate cpu_pct cpg < <(awk -v c0="${c0}" -v c1="${c1}" -v clk="${clk}" -v t0="${t0}" -v t1="${t1}" -v g="${gen}" 'BEGIN { w = t1 - t0; c = (c1 - c0) / clk; printf "%.0f %.2f %.0f\n", g / w, 100 * c / w, (g > 0 ? 1e9 * c / g : 0) }')
	echo "P4-RSS CPU (report only): ${cpu_pct}% of one core at ${gen_rate} generated events/s, cpu_per_generated=${cpg}ns"
	# The cost of one message Tetragon delivered (admitted + rate_limited):
	# the number E1.3 is measured by (P4-TUNING).
	local rl
	rl=$(grep -o '"reason":"rate_limited","events":[0-9]*' <<<"${rep}" | awk -F: '{s += $NF} END {print s + 0}')
	awk -v c0="${c0}" -v c1="${c1}" -v clk="${clk}" -v n="${n1}" -v rl="${rl}" 'BEGIN { d = n + rl; printf "P4-RSS delivered=%d (admitted %d, rate_limited %d) cpu_per_delivered=%.0fns\n", d, n, rl, (d > 0 ? 1e9 * (c1 - c0) / clk / d : 0) }'
	[ "${gen_rate}" -ge 5000 ] || echo "P4-RSS note: the runner generated ${gen_rate} events/s (< 5000)"
	# The relayd CPU profile (D1), for the artifact and a summary here.
	mkdir -p "${E3_OUT}"
	if sudo cp /run/tetragon-relay/e3-cpu.pprof "${E3_OUT}/relayd-cpu.pprof" 2>/dev/null; then
		sudo chown "$(id -u)" "${E3_OUT}/relayd-cpu.pprof"
		cp "${RELAYD_DIR}/relayd-e3" "${E3_OUT}/relayd-e3"
		(cd "${REPO_ROOT}" && go tool pprof -top -nodecount=40 "${E3_OUT}/relayd-e3" "${E3_OUT}/relayd-cpu.pprof" 2>/dev/null | tee "${E3_OUT}/relayd-cpu-top.txt" | head -50) || true
		(cd "${REPO_ROOT}" && go tool pprof -top -cum -nodecount=60 "${E3_OUT}/relayd-e3" "${E3_OUT}/relayd-cpu.pprof" 2>/dev/null >"${E3_OUT}/relayd-cpu-cum.txt") || true
	else
		echo "no relayd CPU profile at /run/tetragon-relay/e3-cpu.pprof" >&2
		scenario_journal | grep e3_cpu_profile >&2 || true
	fi
	[ "${n1}" -gt 10000 ] || { echo "too few events (${n1}) for a sustained-rate measurement" >&2; ok=false; }
	# E2 (ADR 0041): fail at >= 96 MiB, warn at >= 64 MiB; MemoryMax=256M
	# stays the hard bound. The peak is in the report line either way.
	awk -v m="${maxrss}" 'BEGIN { printf "P4-RSS peak VmRSS=%.1fMiB (fail >= 96, warn >= 64)\n", m / 1024 }'
	if [ "${maxrss}" -ge $((96 * 1024)) ]; then
		echo "relayd VmRSS reached ${maxrss} KiB (>= 96 MiB)" >&2
		ok=false
	elif [ "${maxrss}" -ge $((64 * 1024)) ]; then
		echo "P4-RSS WARN: relayd VmRSS reached ${maxrss} KiB (>= 64 MiB, < 96 MiB)"
	fi
	[ "$(systemctl show "${UNIT}" -p MainPID --value)" = "${pid}" ] || { echo "relayd restarted under load" >&2; ok=false; }
	# Observation for T-S6 (not a pass criterion): does Tetragon still
	# deliver events to this relayd 10 s after the flood, and to a fresh
	# one? In run 46051067160 the next scenarios received none.
	local before after
	before=$(grep -c . "${store}" 2>/dev/null || echo 0)
	events_for 10
	sleep 3
	after=$(grep -c . "${store}" 2>/dev/null || echo 0)
	echo "P4-RSS after the flood: collector store lines ${before} -> ${after} over 10 s of events (same relayd)"
	sudo systemctl restart "${UNIT}" || true
	sleep 5
	before=${after}
	events_for 10
	sleep 3
	after=$(grep -c . "${store}" 2>/dev/null || echo 0)
	echo "P4-RSS after the flood: collector store lines ${before} -> ${after} over 10 s of events (restarted relayd)"
	stop_unit
	stop_collector
	record_result P4-RSS "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# T-S6 (step 7b V3; observation in this form, report only): Tetragon's
# behaviour toward a slow client. relayd reads at most TS6_READ_RATE
# messages/s from Tetragon (testca RELAYD_E3_SOURCE_RATE, a test drop-in)
# while cmd/e3execflood generates TS6_EXECS execs/s (2 events each) for
# 60 s; relayd keeps reading for TS6_DRAIN s after. Recorded: Tetragon's
# VmRSS before, during (max) and after; Tetragon's own metrics naming
# drop/lost/overflow/queue (its --metrics-server on 127.0.0.1:2112)
# before and after; RateLimitInfo as relayd saw it; Tetragon's log lines
# about queues or drops; generated versus received.
TS6_READ_RATE=${TS6_READ_RATE:-100}
TS6_EXECS=${TS6_EXECS:-1000}
TS6_DRAIN=${TS6_DRAIN:-60}
tetragon_rss() { awk '/^VmRSS:/ {print $2}' "/proc/$(systemctl show tetragon.service -p MainPID --value)/status" 2>/dev/null || echo 0; }
tetragon_metrics() { curl -fsS --max-time 5 http://127.0.0.1:2112/metrics 2>/dev/null | grep -iE '^tetragon_[a-z_]*(drop|lost|overflow|queue|missed)[a-z_]*' | grep -v '^#' || echo "(no metrics)"; }
scenario_ts6() {
	log "T-S6: slow client (${TS6_READ_RATE} msgs/s) under ${TS6_EXECS} execs/s for 60 s (observation)"
	local store=${COLLECTOR_DIR}/ts6.jsonl counts=/tmp/e3-ts6-counts rss0 rss1 rss2 rssmax=0 r gen n tsince m0 m1
	write_dropins "e3.conf=$(e3_dropin)" "ts6.conf=$(printf '[Service]\nEnvironment=RELAYD_E3_SOURCE_RATE=%s' "${TS6_READ_RATE}")"
	rm -f "${store}"
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	start_collector ts6 "${store}"
	SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	tsince=${SCENARIO_SINCE}
	start_unit || true
	sleep 5
	scenario_journal | grep -o 'source_rate=[0-9]*' | head -1
	rss0=$(tetragon_rss)
	m0=$(tetragon_metrics)
	flood_pids=()
	flood 60 2 "${counts}" "${TS6_EXECS}"
	for _ in $(seq 1 12); do
		sleep 5
		r=$(tetragon_rss)
		[ "${r:-0}" -gt "${rssmax}" ] && rssmax=${r}
	done
	wait "${flood_pids[@]}" || true
	rss1=$(tetragon_rss)
	cat "${counts}"
	gen=$(flood_events "${counts}")
	sleep "${TS6_DRAIN}"
	rss2=$(tetragon_rss)
	m1=$(tetragon_metrics)
	stop_unit
	wait_spool_empty 30 || true
	n=$(collector_report "${store}" | grep -o '"kind":"events","class":"[a-z_]*","count":[0-9]*' | awk -F: '{s += $NF} END {print s + 0}')
	echo "T-S6 tetragon VmRSS: before=${rss0} KiB, max during=${rssmax} KiB, at flood end=${rss1} KiB, ${TS6_DRAIN} s after=${rss2} KiB"
	echo "T-S6 generated=${gen} received=${n} (relayd read at most ${TS6_READ_RATE}/s for $((60 + TS6_DRAIN)) s = $(((60 + TS6_DRAIN) * TS6_READ_RATE)))"
	echo "T-S6 tetragon metrics before:"; echo "${m0}"
	echo "T-S6 tetragon metrics after:"; echo "${m1}"
	echo "T-S6 RateLimitInfo seen by relayd: $(scenario_journal | grep -c '"step":"telemetry_tetragon_rate_limited"')"
	echo "T-S6 relayd ingest stream ends: $(scenario_journal | grep -c '"step":"telemetry_ingest_stream_ended"')"
	echo "T-S6 tetragon log lines about queues, drops or slow clients:"
	sudo journalctl -u tetragon.service --since "${tsince}" --no-pager | grep -iE 'drop|queue|full|slow|overflow|lost|discard' | head -20 || true
	stop_collector
	write_dropins "e3.conf=$(e3_dropin)"
	record_result T-S6 INFO
}

# P4-TUNING (report only; step-07b-decisions-2.md E1.3, ADR 0041): P4-RSS's
# load, once per setting, back to back on the same runner. Each setting is
# testca-only environment (cmd/relayd/e3tuning_testca.go) in a test
# drop-in: no privilege. Per setting it prints relayd's CPU (its unit
# cgroup), the messages Tetragon delivered (admitted + rate_limited) and
# cpu_per_delivered, the cost of one message from Tetragon: at the quota
# that is the number that falls when relayd gets cheaper, where
# cpu_per_generated only tracks the generator. Not a pass criterion.
# (P4-GOMAXPROCS1 is retired: GOMAXPROCS=1 was not a lever, ADR 0041
# section 8.)
# Rounds alternate, and P4-TUNING runs before the other floods: in run
# 46121973985, run after P4-RSS, Tetragon itself became the bottleneck
# from the second round on (relayd ~1 % CPU), which confounded the A/B.
P4_TUNING=${P4_TUNING:-"per-event=RELAYD_E3_HANDOFF_CHUNK=1 chunked=RELAYD_E3_HANDOFF_CHUNK=64 per-event=RELAYD_E3_HANDOFF_CHUNK=1 chunked=RELAYD_E3_HANDOFF_CHUNK=64"}
scenario_p4_tuning() {
	log "P4-TUNING: P4-RSS's load per setting (report only): ${P4_TUNING}"
	local setting label envs store counts=/tmp/e3-p4t-counts u0 u1 th0 th1 tu0 tu1 t0 t1 gen n rl rep
	for setting in ${P4_TUNING}; do
		label=${setting%%=*}
		envs=${setting#*=}
		store=${COLLECTOR_DIR}/p4t-${label}.jsonl
		write_dropins "e3.conf=$(e3_dropin)" "tuning.conf=$(printf '[Service]\nEnvironment=%s' "${envs//,/ }")"
		rm -f "${store}"
		sudo find "${SPOOL_DIR}" -mindepth 1 -delete
		start_collector p4t "${store}"
		SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
		start_unit || true
		sleep 5
		scenario_journal | grep -o 'handoff_chunk=[^"]*' | head -1
		read -r u0 th0 < <(unit_cpu_stat)
		read -r tu0 _ < <(unit_cpu_stat tetragon.service)
		t0=$(date +%s.%N)
		flood_pids=()
		flood_shell 60 "${P4_LOOPS}" "${counts}"
		wait "${flood_pids[@]}"
		t1=$(date +%s.%N)
		read -r u1 th1 < <(unit_cpu_stat)
		read -r tu1 _ < <(unit_cpu_stat tetragon.service)
		gen=$(flood_events "${counts}")
		awk -v l="${label}" -v a="${tu0}" -v b="${tu1}" -v t0="${t0}" -v t1="${t1}" 'BEGIN { printf "P4-TUNING %s tetragon.service CPU: %.1f%% of one core\n", l, 100 * (b - a) / 1e6 / (t1 - t0) }'
		wait_spool_empty 120 || true
		rep=$(collector_report "${store}" --decode)
		n=$(grep -o '"kind":"events","class":"[a-z_]*","count":[0-9]*' <<<"${rep}" | awk -F: '{s += $NF} END {print s + 0}')
		rl=$(grep -o '"reason":"rate_limited","events":[0-9]*' <<<"${rep}" | awk -F: '{s += $NF} END {print s + 0}')
		awk -v l="${label}" -v u0="${u0}" -v u1="${u1}" -v th="$((th1 - th0))" -v t0="${t0}" -v t1="${t1}" -v n="${n}" -v rl="${rl}" -v g="${gen}" 'BEGIN {
			wall = t1 - t0; cpu = (u1 - u0) / 1e6; d = n + rl
			printf "P4-TUNING %s generated=%d (%.0f/s) delivered=%d (%.0f/s) admitted=%d rate_limited=%d relayd_cpu=%.2fs (%.2f%% of one core) nr_throttled=+%d cpu_per_delivered=%.0fns\n", l, g, g / wall, d, d / wall, n, rl, cpu, 100 * cpu / wall, th, (d > 0 ? 1e9 * cpu / d : 0)
		}'
		stop_unit
		stop_collector
	done
	write_dropins "e3.conf=$(e3_dropin)"
	record_result P4-TUNING INFO
}

# flood_shell SECONDS LOOPS OUTFILE: LOOPS shell loops exec /usr/bin/true
# for SECONDS (each exec is an exec and an exit event), with xtrace off (the
# job runs under set -x). P4-RSS keeps this load so its numbers stay
# comparable across step 7b. Each loop appends "generated=2n" to OUTFILE.
flood_shell() {
	local secs="$1" nloops="$2" out="$3"
	: >"${out}"
	for _ in $(seq 1 "${nloops}"); do
		(set +x; n=0; end=$((SECONDS + secs)); while [ "${SECONDS}" -lt "${end}" ]; do /usr/bin/true; n=$((n + 1)); done; echo "shell generated=$((2 * n)) " >>"${out}") &
		flood_pids+=($!)
	done
}

# flood SECS WORKERS OUT [RATE]: cmd/e3execflood (decisions-2 E1.1), WORKERS
# fork/execve loops of /usr/bin/true for SECS, in the background (its pid
# appended to flood_pids). OUT gets its summary line. RATE caps the total
# execs per second (0 or absent: as fast as the runner can).
flood() {
	local secs="$1" nworkers="$2" out="$3" rate="${4:-0}"
	: >"${out}"
	"${BIN_DIR}/e3execflood" --workers "${nworkers}" --duration "${secs}s" --rate "${rate}" >"${out}" &
	flood_pids+=($!)
}

# flood_events OUT: the events (exec + exit) the generator produced.
flood_events() {
	sed -n 's/.* generated=\([0-9]*\) .*/\1/p' "$1" | awk '{s += $1} END {print s + 0}'
}

# unit_cpu_stat [UNIT]: "usage_usec nr_throttled" of a unit's cgroup
# (default: relayd's).
unit_cpu_stat() {
	local cg
	cg=$(systemctl show "${1:-${UNIT}}" -p ControlGroup --value)
	awk '$1 == "usage_usec" {u = $2} $1 == "nr_throttled" {t = $2} END {print u + 0, t + 0}' "/sys/fs/cgroup${cg}/cpu.stat" 2>/dev/null || echo "0 0"
}

# ---------------------------------------------------------------------
# P5-CONTROL-UNDER-LOAD (docs/reviews/step-07b-decisions.md D0; the
# binding gate since step-07b-decisions-2.md E1.1): the control plane keeps
# its timing while relayd is at its CPU quota. With relayd under the real
# unit (CPUQuota=25%) and the default admission budget (2000 non_security
# events/s), cmd/e3execflood (P5_WORKERS fork/execve loops) floods exec
# events from before the connection until the controller is done. During
# the flood the controller delivers:
#   1. a monitor bundle (S7's canary policy, epoch 7): APPLIED (after the
#      health window extended) or ROLLED_BACK_UNVERIFIABLE;
#   2. an enforce bundle (S12's admin-path kill policy, epoch 8), whose
#      health window sees the admin-path kill: ROLLED_BACK (the kill was
#      observed once the path caught up) or ROLLED_BACK_UNVERIFIABLE.
#      Never APPLIED (step-07b-decisions-3.md F0.3; ADR 0042).
# Pass:
#   - relayd was at its quota during the flood: the unit cgroup's
#     nr_throttled grew, or its usage was >= 23 % of one core. Otherwise
#     the saturated case was not tested and P5 FAILs as "not evaluated";
#   - no heartbeat gap above 20 s at the controller over the connection,
#     both applies included;
#   - both results as above within the controller's apply timeout (a
#     window may extend to 600 s);
#   - ROLLED_BACK carries the admin-path reason; ROLLED_BACK_UNVERIFIABLE
#     carries a health_window_unverifiable record and Alert
#     HEALTH_UNVERIFIABLE;
#   - every health window's sentinel statistics are printed (F0.2);
#   - no "Watchdog timeout" and no restart;
#   - rate_limited dropped records in the chain;
#   - if the monitor bundle was APPLIED: the canary runs (rc 0) and its
#     kprobe event (security) is delivered.
# Runs after P4-RSS (unit and collector stopped).
#
# P5_CASES (step-07b-decisions-4.md G3): "enforce" (the default; ci, every
# push) sends only the enforce bundle; "monitor" (the nightly) only the
# monitor bundle; "both" sends both, monitor first. With only the monitor
# case there is no admin-path shell and no enforce expectation.
# ---------------------------------------------------------------------
P5_CASES=${P5_CASES:-enforce}
P5_WORKERS=${P5_WORKERS:-4}
P5_MAX_SECS=${P5_MAX_SECS:-1800} # killed when the controller is done
scenario_p5() {
	log "P5-CONTROL-UNDER-LOAD: P5_CASES=${P5_CASES} during a ${P5_WORKERS}-worker exec flood"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	local store=${COLLECTOR_DIR}/p5.jsonl counts=/tmp/e3-p5-counts pid t0 t1 u0 u1 th0 th1 tu0 tu1 gen n rc
	local go_file=/tmp/e3-p5-go fifo=/tmp/e3-p5-fifo trigger_pid="" trigger_rc=0 sat
	local mon_idx=0 enf_idx=0 overall=900s
	local -a bundles=()
	case "${P5_CASES}" in
	enforce) enf_idx=1 ;;
	monitor) mon_idx=1 ;;
	both) mon_idx=1 enf_idx=2 overall=1600s ;;
	*)
		echo "P5_CASES=${P5_CASES}: want enforce, monitor or both" >&2
		record_result P5-CONTROL-UNDER-LOAD FAIL
		return
		;;
	esac
	stop_collector
	rm -f "${store}" "${go_file}" "${fifo}"
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	if [ "${mon_idx}" != 0 ]; then
		sudo install -o root -g root -m 0755 /usr/bin/bash "${CANARY}"
		canary_policy e3-canary "${CANARY}" >"${BUNDLE_DIR}/e3-canary.yaml"
		sign_bundle "${BUNDLE_DIR}/p5-monitor.json" "${E3_KEYS}/v3/targets.key" 7 monitor "e3-canary=${BUNDLE_DIR}/e3-canary.yaml" || ok=false
		bundles+=(--bundle "${BUNDLE_DIR}/p5-monitor.json" --expect 'APPLIED|ROLLED_BACK_UNVERIFIABLE')
	fi
	if [ "${enf_idx}" != 0 ]; then
		# The enforce case's admin-path process, as in S12: builtins only
		# until the go file exists, then an exec the enforce policy kills.
		# e3-admin-kill is in the monitor history from S12 (G5).
		mkfifo "${fifo}"
		/usr/bin/bash -c "exec 9<>'${fifo}'; until [ -e '${go_file}' ]; do read -r -t 1 -u 9 _ || :; done; /usr/bin/true; /usr/bin/true" &
		trigger_pid=$!
		admin_kill_policy "${trigger_pid}" >"${BUNDLE_DIR}/e3-p5-admin-kill.yaml"
		sign_bundle "${BUNDLE_DIR}/p5-enforce.json" "${E3_KEYS}/v3/targets.key" 8 enforce "e3-admin-kill=${BUNDLE_DIR}/e3-p5-admin-kill.yaml" || ok=false
		bundles+=(--bundle "${BUNDLE_DIR}/p5-enforce.json" --expect 'ROLLED_BACK|ROLLED_BACK_UNVERIFIABLE')
	fi
	start_collector p5 "${store}"
	# The first bundle goes out 30 s after the connection, with the flood
	# running.
	start_controller p5 --mode bundles --overall-timeout "${overall}" --apply-timeout 720s \
		--bundle-delay 30s --max-heartbeat-gap 20s --min-heartbeats-during-apply 2 \
		"${bundles[@]}"
	SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	start_unit || ok=false
	sleep 3
	pid=$(systemctl show "${UNIT}" -p MainPID --value)
	read -r u0 th0 < <(unit_cpu_stat)
	read -r tu0 _ < <(unit_cpu_stat tetragon.service)
	echo "P5 tetragon before: VmRSS=$(tetragon_rss) KiB $(tetragon_metrics | grep -E 'notify_overflowed|ringbuf_events_lost|ringbuf_queue_events_lost' | tr '\n' ' ')"
	t0=$(date +%s.%N)
	flood_pids=()
	flood "${P5_MAX_SECS}" "${P5_WORKERS}" "${counts}"
	if [ "${enf_idx}" != 0 ]; then
		# The enforce bundle's health window: trigger the admin-path kill
		# 35 s after it was sent (S12's timing: the policy is loaded by
		# then). With both cases it follows the monitor window, which may
		# extend to 600 s (ADR 0042): wait up to 900 s for it (run
		# 46149776060 waited only 300 s and triggered too early).
		for _ in $(seq 1 900); do
			grep -q "sent bundle ${enf_idx}" /tmp/e3controller-p5.log && break
			sleep 1
		done
		grep -q "sent bundle ${enf_idx}" /tmp/e3controller-p5.log || echo "P5: the enforce bundle was never sent" >&2
		sleep 35
		touch "${go_file}"
		wait "${trigger_pid}" || trigger_rc=$?
		echo "P5 admin-path shell exit status: ${trigger_rc} (137 = SIGKILL)"
		[ "${trigger_rc}" = 137 ] || { echo "the admin-path shell was not killed under load" >&2; ok=false; }
	fi
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-p5.log
	local st1="" st2=""
	[ "${mon_idx}" != 0 ] && st1=$(sed -n "s/.*bundle ${mon_idx} OK: \([A-Z_]*\).*/\1/p" /tmp/e3controller-p5.log)
	[ "${enf_idx}" != 0 ] && st2=$(sed -n "s/.*bundle ${enf_idx} OK: \([A-Z_]*\).*/\1/p" /tmp/e3controller-p5.log)
	echo "P5 outcome: monitor=${st1:-none} enforce=${st2:-none}"
	[ "${st2}" = APPLIED ] && { echo "the enforce bundle was APPLIED under the flood" >&2; ok=false; }
	if [ "${st1}" = APPLIED ]; then
		# The monitor bundle is loaded (again, after an enforce rollback):
		# the canary's exec hook posts a kprobe event instead of killing it.
		rc=$(run_canary)
		echo "canary under the monitor bundle, during the flood: rc=${rc}"
		[ "${rc}" = 0 ] || { echo "canary rc=${rc} under a monitor bundle (want 0)" >&2; ok=false; }
	else
		echo "P5 INFO: the monitor bundle was ${st1:-not reported}; the canary checks are skipped"
	fi
	read -r u1 th1 < <(unit_cpu_stat)
	read -r tu1 _ < <(unit_cpu_stat tetragon.service)
	t1=$(date +%s.%N)
	awk -v a="${tu0}" -v b="${tu1}" -v t0="${t0}" -v t1="${t1}" 'BEGIN { printf "P5 tetragon.service CPU: %.2fs (%.1f%% of one core)\n", (b - a) / 1e6, 100 * (b - a) / 1e6 / (t1 - t0) }'
	echo "P5 load average: $(cat /proc/loadavg); nproc=$(nproc)"
	echo "P5 tetragon after: VmRSS=$(tetragon_rss) KiB $(tetragon_metrics | grep -E 'notify_overflowed|ringbuf_events_lost|ringbuf_queue_events_lost' | tr '\n' ' ')"
	kill -TERM "${flood_pids[@]}" 2>/dev/null || true
	wait "${flood_pids[@]}" || true
	cat "${counts}"
	gen=$(flood_events "${counts}")
	wait_spool_empty 120 || ok=false
	rep=$(collector_report "${store}" --decode) || ok=false
	grep -E 'REPORT (chain|CLEAN)' <<<"${rep}"
	n=$(grep -o '"kind":"events","class":"[a-z_]*","count":[0-9]*' <<<"${rep}" | awk -F: '{s += $NF} END {print s + 0}')
	read -r sat < <(awk -v u0="${u0}" -v u1="${u1}" -v th0="${th0}" -v th1="${th1}" -v t0="${t0}" -v t1="${t1}" -v n="${n}" -v g="${gen}" 'BEGIN {
		wall = t1 - t0; cpu = (u1 - u0) / 1e6; pct = 100 * cpu / wall
		printf "P5 generated=%d (%.0f/s) received=%d (%.0f/s) wall=%.1fs relayd_cpu=%.2fs (%.2f%% of one core) nr_throttled=+%d\n", g, g / wall, n, n / wall, wall, cpu, pct, th1 - th0 > "/dev/stderr"
		print ((th1 > th0 || pct >= 23) ? "yes" : "no")
	}')
	if [ "${sat}" = yes ]; then
		echo "P5 saturation: relayd was at its CPU quota during the flood"
	else
		echo "P5 not evaluated: relayd was not at its CPU quota during the flood (no throttling, usage < 23 % of one core)" >&2
		ok=false
	fi
	grep -E 'reason=rate_limited' <<<"${rep}" | head -3
	grep -q 'reason=rate_limited' <<<"${rep}" || { echo "no rate_limited dropped record in the chain" >&2; ok=false; }
	grep -E "event .*ProcessKprobe binary=\"${CANARY}\"" <<<"${rep}" | head -2
	if [ "${st1}" = APPLIED ]; then
		grep -qE "event .*ProcessKprobe binary=\"${CANARY}\"" <<<"${rep}" || { echo "the canary's kprobe event was not delivered" >&2; ok=false; }
	fi
	echo "P5 sentinel events in telemetry: $(grep -c 'ProcessKprobe .*/var/lib/tetragon-relay/sentinel/' <<<"${rep}" || true)"
	# G1: security events Tetragon sent with no process binary (its event
	# cache gave up on the process lookup, ADR 0042).
	echo "P5 kprobe/lsm events in telemetry with an empty binary: $(grep -cE 'event .*Process(Kprobe|Lsm|Uprobe) binary=""' <<<"${rep}" || true) of $(grep -cE 'event .*Process(Kprobe|Lsm|Uprobe) ' <<<"${rep}" || true)"
	journal=$(scenario_journal)
	if grep -i 'watchdog timeout' <<<"${journal}"; then
		echo "systemd watchdog timeout during the flood" >&2
		ok=false
	fi
	# F0.2: each window's sentinel latencies, relayd's throttling and the
	# window stream's receive rate.
	grep -o '"step":"health_window_stats"[^}]*' <<<"${journal}" | sed 's/^/P5 /'
	grep -q '"step":"health_window_stats"' <<<"${journal}" || { echo "no health_window_stats record" >&2; ok=false; }
	case "${st2}" in
	ROLLED_BACK)
		# G1: an attribution-less kill from the enforce policy is an
		# admin-path hit too.
		grep '"step":"health_window_failed"' <<<"${journal}" | grep -qE 'admin_path_enforcement_event|unattributed_enforcement_event' || { echo "ROLLED_BACK without an admin-path health-window failure" >&2; ok=false; }
		grep -q '"step":"rolled_back"' <<<"${journal}" || { echo "no rolled_back record in the journal" >&2; ok=false; }
		;;
	ROLLED_BACK_UNVERIFIABLE)
		grep -q '"step":"health_window_unverifiable"' <<<"${journal}" || { echo "ROLLED_BACK_UNVERIFIABLE without a health_window_unverifiable record" >&2; ok=false; }
		;;
	esac
	if [ "${st1}" = ROLLED_BACK_UNVERIFIABLE ] || [ "${st2}" = ROLLED_BACK_UNVERIFIABLE ]; then
		grep -q 'kind=HEALTH_UNVERIFIABLE' <<<"${journal}" || { echo "no HEALTH_UNVERIFIABLE alert" >&2; ok=false; }
	fi
	grep -c '"step":"telemetry_rate_limited"' <<<"${journal}" || true
	[ "$(systemctl show "${UNIT}" -p MainPID --value)" = "${pid}" ] || { echo "relayd restarted under load" >&2; ok=false; }
	stop_unit
	stop_collector
	rm -f "${fifo}" "${go_file}"
	record_result P5-CONTROL-UNDER-LOAD "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# T-S4: a tiny spool cap. 64 KiB since step 7b: events are now
# zstd-compressed (about 4.5x), and 43 s of E3 events fit in 90,776 bytes
# (run 46039848254), so 7a's 512 KiB never overflowed. The only difference
# is collector.spool_max_bytes = 65536, in a copy of relay.yaml that a
# second drop-in line points ExecStart at. With the collector down, non_security batches are
# dropped first, a dropped record appears in the chain, and security
# events survive.
scenario_ts4() {
	log "T-S4: tiny spool cap; non_security dropped first, declared, security survives"
	ok=true
	local small=/etc/tetragon-relay/relay-ts4.yaml store="${COLLECTOR_DIR}/ts4.jsonl"
	sudo sed 's/^collector:$/collector:\n  spool_max_bytes: 65536/' "${RELAY_YAML}" | sudo tee "${small}" >/dev/null
	sudo chown root:tetragon-relay "${small}"
	sudo chmod 0640 "${small}"
	diff "${RELAY_YAML}" "${small}" || true
	write_dropins "e3.conf=$(e3_dropin)" "ts4.conf=$(printf '[Service]\nExecStart=\nExecStart=%s/relayd-e3 --config %s' "${RELAYD_DIR}" "${small}")"
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	rm -f "${store}"
	start_unit || ok=false
	events_for 3 # a few security events first: they must survive
	events_for 40
	echo "T-S4 spool: $(spool_batches) batches, $(sudo du -sb "${SPOOL_DIR}" | cut -f1) bytes"
	start_collector ts4 "${store}"
	wait_spool_empty 90 || ok=false
	stop_collector
	rep=$(collector_report "${store}" --decode) || ok=false
	grep -E 'REPORT (chain|CLEAN|chain_)|dropped' <<<"${rep}" | head -40
	grep -q 'dropped(class=non_security' <<<"${rep}" || { echo "no non_security dropped record in the chain" >&2; ok=false; }
	grep -q 'dropped(class=security' <<<"${rep}" && { echo "security batches were dropped" >&2; ok=false; }
	grep -q 'ProcessKprobe' <<<"${rep}" || { echo "no security event survived" >&2; ok=false; }
	grep -q '"step":"telemetry_batches_dropped"' <<<"$(scenario_journal)" || ok=false
	stop_unit
	write_dropins "e3.conf=$(e3_dropin)"
	sudo rm -f "${small}"
	record_result T-S4 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# T-S5: the collector acks a seq never sent. relayd audits the protocol
# error, reconnects and resends; it deletes nothing early, which shows as
# the hostilely acked batch arriving again (an identical duplicate).
scenario_ts5() {
	log "T-S5: hostile ack -> audited, reconnect, resend, nothing deleted early"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	local store="${COLLECTOR_DIR}/ts5.jsonl"
	rm -f "${store}"
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	start_collector ts5 "${store}" --hostile-ack-once
	start_unit || ok=false
	events_for 10
	wait_spool_empty 60 || ok=false
	stop_collector
	cat /tmp/e3collector-ts5.log | grep -E 'HOSTILE|stream #' || true
	grep -q 'HOSTILE ack' /tmp/e3collector-ts5.log || ok=false
	grep -q 'stream #2' /tmp/e3collector-ts5.log || { echo "relayd did not reconnect after the hostile ack" >&2; ok=false; }
	grep -q '"step":"telemetry_protocol_error"' <<<"$(scenario_journal)" || { echo "hostile ack not audited" >&2; ok=false; }
	rep=$(collector_report "${store}") || ok=false
	grep -E 'REPORT (chain|CLEAN|chain_)' <<<"${rep}"
	grep -q 'duplicate(identical resend)' <<<"${rep}" || { echo "nothing was resent: the hostile ack may have deleted batches" >&2; ok=false; }
	stop_unit
	record_result T-S5 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# T-S7 (step 7b S5, ADR 0039 section 11): a signed telemetry policy. Epoch
# 1 drops process_exec from the allow-list and adds the argv pattern
# (--e3-tsseven=)\S+. Pass:
#   - the controller sees APPLIED, then REJECTED_EPOCH for the same policy
#     again, then REJECTED_GUARDRAIL for an epoch-2 policy without
#     process_kprobe;
#   - batches built before carry telemetry_policy_epoch 0 and contain exec
#     events; batches with epoch 1 contain no exec event, still contain
#     kprobe (security) events, and the kprobe events whose argv carried
#     --e3-tsseven=<secret> arrive redacted; the secret is nowhere in the
#     decoded events or the collector's store;
#   - after the restart, a StateReport carries epochs telemetry:1;
#   - after a relayd restart the persisted policy still applies (new
#     batches are epoch 1, still no exec);
#   - no TELEMETRY_LOSS alert (F2's estimate is off without exec).
# Runs after P5 (the policy persists, and P4-RSS, T-S6 and P5 need exec
# events) and before S13.
# ---------------------------------------------------------------------
TS7_STORE=${COLLECTOR_DIR}/ts7.jsonl
ts7_counts() {
	# The decoded report, per telemetry_policy_epoch of the batch each
	# event came in: exec and kprobe events, and redacted kprobe events.
	awk '
		/^REPORT batch / { e = ($0 ~ /"telemetry_policy_epoch":1,/) ? 1 : ($0 ~ /"telemetry_policy_epoch":0,/ ? 0 : -1); if (e == 1) b1++; if (e == 0) b0++ }
		/^REPORT   event / {
			if (e == 1) { if (/ProcessExec/) x1++; if (/ProcessKprobe/) { k1++; if (/\[REDACTED\]/) r1++ } }
			if (e == 0) { if (/ProcessExec/) x0++; if (/ProcessKprobe/) k0++ }
		}
		END { printf "batches0=%d exec0=%d kprobe0=%d batches1=%d exec1=%d kprobe1=%d kprobe1_redacted=%d\n", b0, x0, k0, b1, x1, k1, r1 }'
}
scenario_ts7() {
	log "T-S7: signed telemetry policy: exec dropped, pattern added; replay REJECTED_EPOCH; no kprobe REJECTED_GUARDRAIL"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	stop_unit
	stop_collector
	sudo find "${SPOOL_DIR}" -mindepth 1 -delete
	rm -f "${TS7_STORE}"
	local secret counts1 counts2 rep
	secret=e3s7-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')
	local tp=(--key "${E3_KEYS}/v3/targets.key" --host-uuid "${HOST_UUID}")
	"${BIN_DIR}/bundlesign-test" e3-telemetry "${tp[@]}" --out "${BUNDLE_DIR}/ts7-tp1.json" --epoch 1 \
		--event-type process_exit --event-type process_kprobe --event-type process_tracepoint --event-type process_uprobe --event-type process_lsm \
		--argv-pattern '(--e3-tsseven=)\S+' || ok=false
	"${BIN_DIR}/bundlesign-test" e3-telemetry "${tp[@]}" --out "${BUNDLE_DIR}/ts7-tp2-nokprobe.json" --epoch 2 \
		--event-type process_exec --event-type process_exit --event-type process_tracepoint --event-type process_uprobe --event-type process_lsm || ok=false
	start_collector ts7 "${TS7_STORE}"
	start_controller ts7 --mode bundles --overall-timeout 300s --apply-timeout 120s --bundle-delay 15s \
		--telemetry-policy "${BUNDLE_DIR}/ts7-tp1.json" --expect-telemetry APPLIED \
		--telemetry-policy "${BUNDLE_DIR}/ts7-tp1.json" --expect-telemetry REJECTED_EPOCH \
		--telemetry-policy "${BUNDLE_DIR}/ts7-tp2-nokprobe.json" --expect-telemetry REJECTED_GUARDRAIL
	SCENARIO_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	start_unit || ok=false
	events_for 8 # under the built-in default, epoch 0
	for _ in $(seq 1 120); do
		grep -q 'telemetry policy 1 OK' /tmp/e3controller-ts7.log && break
		sleep 1
	done
	grep -q 'telemetry policy 1 OK' /tmp/e3controller-ts7.log || { echo "T-S7: the policy was not APPLIED" >&2; ok=false; }
	sleep 3 # the GetEvents stream reopens with the new allow-list
	(
		set +x
		end=$((SECONDS + 8))
		while [ "${SECONDS}" -lt "${end}" ]; do
			/usr/bin/true
			/tmp/e3-baseline-placeholder -c '/usr/bin/true; /usr/bin/true' e3ts7 "--e3-tsseven=${secret}" 2>/dev/null || true
			sleep 0.3
		done
	)
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-ts7.log
	wait_spool_empty 60 || ok=false
	rep=$(collector_report "${TS7_STORE}" --decode) || ok=false
	grep -E 'REPORT (chain|CLEAN)' <<<"${rep}"
	counts1=$(ts7_counts <<<"${rep}")
	echo "T-S7 before restart: ${counts1}"
	# shellcheck disable=SC2086
	eval "local ${counts1}"
	[ "${batches0}" -gt 0 ] && [ "${exec0}" -gt 0 ] || { echo "T-S7: no exec events under epoch 0 (the before half is vacuous)" >&2; ok=false; }
	[ "${batches1}" -gt 0 ] || { echo "T-S7: no batch carries telemetry_policy_epoch 1" >&2; ok=false; }
	[ "${exec1}" = 0 ] || { echo "T-S7: ${exec1} exec event(s) under epoch 1" >&2; ok=false; }
	[ "${kprobe1}" -gt 0 ] || { echo "T-S7: no kprobe event under epoch 1" >&2; ok=false; }
	[ "${kprobe1_redacted}" -gt 0 ] || { echo "T-S7: the new pattern redacted nothing" >&2; ok=false; }
	if grep -qF "${secret}" <<<"${rep}" || grep -qF "${secret}" "${TS7_STORE}"; then
		echo "T-S7: the --e3-tsseven value reached the collector" >&2
		ok=false
	fi
	grep -o 'telemetry_policy_epochs=map\[[^]]*\]' <<<"${rep}" | sed 's/^/T-S7 chain: /'

	log "T-S7: restart; the persisted policy still applies"
	start_controller ts7-state --mode state --expect-epoch telemetry=1 --overall-timeout 120s
	sudo systemctl restart "${UNIT}" || ok=false
	sleep 3
	events_for 6
	wait "${ctrl_pid}" || { echo "T-S7: no StateReport with epochs telemetry:1" >&2; ok=false; }
	cat /tmp/e3controller-ts7-state.log
	wait_spool_empty 60 || ok=false
	rep=$(collector_report "${TS7_STORE}" --decode) || ok=false
	counts2=$(ts7_counts <<<"${rep}")
	echo "T-S7 after restart: ${counts2}"
	local b1_before=${batches1}
	eval "local ${counts2}"
	[ "${batches1}" -gt "${b1_before}" ] || { echo "T-S7: no new epoch-1 batch after the restart" >&2; ok=false; }
	[ "${exec1}" = 0 ] || { echo "T-S7: exec events after the restart" >&2; ok=false; }
	journal=$(scenario_journal)
	grep -E '"step":"telemetry_policy_(applied|result|stream_reopened)"|telemetry_policy_stream_reopened' <<<"${journal}" | head -5
	grep -q '"step":"telemetry_policy_applied"' <<<"${journal}" || { echo "T-S7: no telemetry_policy_applied record" >&2; ok=false; }
	if grep -q 'kind=TELEMETRY_LOSS' <<<"${journal}"; then
		echo "T-S7: TELEMETRY_LOSS raised with exec dropped (F2's estimate must be off)" >&2
		ok=false
	fi
	stop_unit
	stop_collector
	record_result T-S7 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# ---------------------------------------------------------------------
# S13 (step 7a A4, ADR 0038): tampered mode. With relayd stopped, one
# hex digit of the store index's HMAC is changed in place (same file,
# owner and mode), so store.Open reports HMAC mismatch -> TAMPERED.
# relayd must start (READY=1, no restart loop), send Alert{TAMPER} as its
# first message, heartbeat with an empty epochs map, answer a bundle
# REJECTED_TAMPERED, a telemetry policy (T-S7's) REJECTED_TAMPERED (D3)
# and a TrustUpdate with TRUST_UPDATE_REJECTED, leave
# Tetragon's loaded set unchanged, and never die of SIGSYS. The original
# index is restored afterwards so S4 runs on an intact store.
# ---------------------------------------------------------------------
scenario_s13() {
	log "S13: store index tampered while stopped -> tampered mode: TAMPER, empty epochs, REJECTED_TAMPERED"
	write_dropins "e3.conf=$(e3_dropin)"
	ok=true
	stop_unit
	sudo cp -p "${STORE_DIR}/index" /var/tmp/e3-s13-index.bak || ok=false
	sudo python3 - "${STORE_DIR}/index" <<'PY' || ok=false
import sys
p = sys.argv[1]
s = open(p).read()
i = s.index('"hmac":"') + len('"hmac":"')
s = s[:i] + ('1' if s[i] != '1' else '2') + s[i + 1:]
with open(p, 'r+') as f:  # same inode, owner and mode
    f.write(s)
PY
	sudo ls -l "${STORE_DIR}/index"
	before=$(loaded_names)
	start_controller s13 --mode tampered --min-heartbeats 2 --overall-timeout 150s --apply-timeout 30s --alert-timeout 30s \
		--bundle "${BUNDLE_DIR}/s12-monitor.json" --expect REJECTED_TAMPERED \
		--telemetry-policy "${BUNDLE_DIR}/ts7-tp1.json" --expect-telemetry REJECTED_TAMPERED \
		--trust-update "${BUNDLE_DIR}/root-v2.json"
	start_unit || ok=false
	wait "${ctrl_pid}" || ok=false
	cat /tmp/e3controller-s13.log
	check_loaded_unchanged "${before}" || ok=false
	journal=$(scenario_journal)
	echo "${journal}"
	grep -q '"step":"tampered_mode"' <<<"${journal}" || { echo "no tampered_mode record" >&2; ok=false; }
	grep -q 'HMAC mismatch' <<<"${journal}" || { echo "tamper reason is not the HMAC mismatch" >&2; ok=false; }
	if grep -E 'status=31/SYS|code=dumped' <<<"${journal}"; then
		echo "relayd died (SIGSYS or core dump) in tampered mode" >&2
		ok=false
	fi
	restarts=$(systemctl show "${UNIT}" -p NRestarts --value)
	echo "S13 NRestarts=${restarts}"
	[ "${restarts}" = 0 ] || { echo "relayd restarted in tampered mode" >&2; ok=false; }
	stop_unit
	sudo cp -p /var/tmp/e3-s13-index.bak "${STORE_DIR}/index" || ok=false
	record_result S13 "$([ "${ok}" = true ] && echo PASS || echo FAIL)"
}

# no_sigsys_in_job: step 7a: no SIGSYS anywhere in the job. Every
# syscall relayd makes must be allowed by the unit as shipped.
no_sigsys_in_job() {
	local j
	j=$(sudo journalctl -u "${UNIT}" --since "${JOB_SINCE}" --no-pager)
	if grep -E 'status=31/SYS' <<<"${j}"; then
		record_result NO_SIGSYS FAIL
	else
		record_result NO_SIGSYS PASS
	fi
}

main() {
	JOB_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
	setup_users_and_dirs
	write_relay_yaml
	write_throwaway_ca
	write_root_json
	preload_baseline_policy
	install_unit
	scenario_gen

	if ! start_swtpm_chardev; then
		echo "no /dev/tpmrm0; every scenario needs it" >&2
		for s in S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11 S12 S13 T-S1 T-S2 T-S3 P4-RSS P5-CONTROL-UNDER-LOAD T-S4 T-S5 T-S7; do record_result "${s}" FAIL; done
	else
		# C5: the two identity-free scenarios first, then testenroll,
		# then the identity scenarios.
		if [ "${E3_SCENARIOS:-all}" = p5 ]; then
			# P5 alone (the nightly's monitor case, G3; one-off report-only
			# runs, G1). S1/S2's unit starts provision the SRK testenroll
			# needs (run 46182641396: "SRK not provisioned"); S10 adopts the
			# v3 root that signs P5's bundles, and S12 puts e3-admin-kill
			# into the monitor history (G5).
			scenario_s1
			scenario_s2
			if run_testenroll; then
				scenario_s10
				scenario_s12
				scenario_p5
			else
				for s in S10 S12 P5-CONTROL-UNDER-LOAD; do record_result "${s}" FAIL; done
			fi
			print_summary_and_exit
		fi
		scenario_s1
		scenario_s2
		if run_testenroll; then
			scenario_s3
			scenario_s5
			scenario_s6
			scenario_s7
			scenario_s8
			scenario_s9 # needs S7's bundle and persisted epoch
			scenario_s10
			scenario_s11 # needs S10's relay-managed e3-s10
			scenario_s12
			scenario_ts1
			scenario_ts2 # needs T-S1's relayd and collector store
			scenario_ts3 # needs T-S2's
			scenario_ts4
			scenario_ts5
			# Last of the telemetry scenarios: after its flood, Tetragon
			# delivered no events to T-S4/T-S5 (run 46051067160).
			scenario_p4_tuning # report only (E1.3), first of the floods
			scenario_p4_rss
			scenario_ts6 # observation (V3)
			scenario_p5  # after P4-RSS: its own bundle at epoch 7
			scenario_ts7 # after P5: its telemetry policy persists and drops exec
			scenario_s13 # needs S10's root-v2.json and S12's bundle; restores the index
			scenario_s14 # step 8a C3; late, so a duplicate it may leave can't affect other scenarios
			scenario_s4  # last: revocation is terminal for this store (ADR 0035)
		else
			for s in S3 S4 S5 S6 S7 S8 S9 S10 S11 S12 S13 T-S1 T-S2 T-S3 P4-RSS P5-CONTROL-UNDER-LOAD T-S4 T-S5 T-S7 S14; do record_result "${s}" FAIL; done
		fi
		write_dropins
		no_sigsys_in_job
	fi

	print_summary_and_exit
}

# The summary, also written to the job summary when GitHub provides one.
# E3_REPORT_ONLY=1 always exits 0 (one-off measurement runs, G1).
print_summary_and_exit() {
	echo
	echo "== E3 summary =="
	fail=0
	for r in "${RESULTS[@]}"; do
		echo "${r}"
		case "${r}" in
		*:FAIL) fail=1 ;;
		esac
	done
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		{
			echo "### E3 (E3_SCENARIOS=${E3_SCENARIOS:-all}, P5_CASES=${P5_CASES})"
			printf -- '- %s\n' "${RESULTS[@]}"
		} >>"${GITHUB_STEP_SUMMARY}"
	fi
	if [ "${E3_REPORT_ONLY:-0}" = 1 ]; then
		echo "E3_REPORT_ONLY=1: exit 0 (fail=${fail})"
		exit 0
	fi
	exit "${fail}"
}

main "$@"
