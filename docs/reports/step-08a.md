# Step 8a report: packaging (RPM, SELinux module, Tetragon and host configuration)

Prompt: docs/prompts/step-08a.md. Binding: docs/reviews/step-07b-closing-review.md
(H2, H3, H5, H6), the working agreement in docs/prompts/step-04b.md Part 0.
Base: `9ebb1d7` (step 7b closed; run 46198360891 all green).

Run numbers and the final state are in section 3 and the progress log.

## 1. Summary

- **Part A (step 7b carry-overs).** H2: config refuses a `collector.event_types` that
  drops a security type. H3: in the health window, a kill whose parent (or an ancestor
  link) is missing is an admin-path hit (`parentless_enforcement_event`, ROLLED_BACK). A
  `Post` with a missing parent is counted (`missing_parent=` in the window summary) but
  doesn't extend the window. H5: `policy_epoch_regression` in chainverify and the
  telemetry contract. H6: the store records the root version that verified the telemetry
  policy; startup re-verifies its signature under that root with the provenance verifier,
  ignoring expiry, as for the LKG. Run 46215579568 (Part A alone): every job green.
- **Part B.** B1: endpoints are IP literals only (IPv4 or bracketed IPv6; no zones,
  v4-mapped, unspecified, multicast or port 0); ADR 0043. B2:
  `tetragon-relay-generator`, a systemd generator built on `internal/config`, writes
  one `IPAddressAllow=` per endpoint. It fails closed: an invalid or missing config writes
  nothing and logs to `/dev/kmsg`. The unit lost its `10.20.0.0/24`. e3 installs the
  generator at its packaged path and runs a GEN scenario (generated list, fail closed,
  restore); the hand-written allow line is gone from every e3 drop-in.
- **Part C.** `packaging/rpm/tetragon-relay.spec` builds `tetragon-relay`,
  `tetragon-relay-selinux` and (with `--with lab`) `tetragon-relay-lab` in a
  `rockylinux:9` container, with the sha256-pinned go1.27.4, `-trimpath`,
  `CGO_ENABLED=0` and SOURCE_DATE_EPOCH. The production payload is built twice and
  compared file by file (identical). The C4 symbol check runs on the RPM's own relayd
  (no tags, no testca symbol). The lab relayd is checked to be `-tags=testca`. RPMs, an
  SPDX SBOM and SHA256SUMS are the packaging workflow's artifact. Installed and removed
  with `rpm -e` in a fresh container.
- **Tetragon configuration (C3)**, drop-ins only, verified on the real v1.8.0 binary
  and on a real systemd host with the tarball's own `install.sh` (packaging workflow,
  `tetragon-host`). Tetragon's option files are named after the option, and install.sh
  already puts `server-address` and `metrics-server` in `/etc/tetragon/tetragon.conf.d/`.
  So the relay's options live in `/usr/lib/tetragon-relay/tetragon.conf.d/`, read last
  through `TETRAGON_CONFIG_DIR` (ADR 0044, deviation 1). The `tetragon.service` drop-in:
  `MemoryHigh=2G`, `OOMScoreAdjust=-900`, and socket permissions by `ExecStartPost`
  (v1.8.0 has no socket-permission option). Keep sensors on exit: the flag exists
  (verified), it is shipped on together with `release-pinned-bpf=false`, and it is
  tested twice: the host test (V8) and e3 S14 (relayd reconciles after `kill -9`). A
  baseline self-protection policy (Post only) and auditd rules ship too.
- **C4.** install.sh puts the unit at exactly `/usr/lib/systemd/system/tetragon.service`
  (verified). `%post` warns when it is missing. relay-probe reports a new host fact,
  `tetragon_unit_present`, and relayd refuses enforcement without it.
- **C6.** `build_flavor` (`production`/`lab`), audited first at every start and sent in
  `Hello` (proto field 15, additive). The server contract says production controllers
  reject anything but `production`, with the digest allow-list as the authoritative check.
- **Part D.** `tetragon_relay.{te,fc,if}`: `relay_t` and its file, port and Tetragon
  types, each rule commented with its reason. CI links the module with
  `expand-check=1`, so every `neverallow` is checked against the whole targeted policy,
  and a deliberately violating module is shown to be refused. `sesearch` then checks the
  not-granted list.
- **Part E.** docs/install.md (operator guide) and docs/lab.md (8b checklist).
- **Finding for the architect (section 9, Q1).** When Tetragon is killed and systemd
  restarts it, a unit with `BindsTo=tetragon.service` is stopped and is **not** started
  again (host test V9, measured). relayd's unit has `BindsTo=` (architecture 8.7). After
  a Tetragon crash, relayd stays down until someone starts it. Enforcement survives
  through keep-sensors-on-exit and the persisted policies, but there is no reconcile,
  heartbeat or telemetry. I have not changed the unit; that is a design change.

## 2. Files added or changed (since `9ebb1d7`; vendor/ and generated code excluded)

```
(filled from `git diff --stat 9ebb1d7..HEAD` at the final commit; see section 3)
```

## 3. Command output

(filled at the end)

## 4. Mapping: item → functions → tests

| Item | Code | Tests |
| --- | --- | --- |
| A1 / H2 | `internal/config/validate.go` `validateCollector`; `ErrMissingSecurityEventType` | `TestParse_*` table: "event types without process_kprobe/lsm/tracepoint/uprobe"; `TestParse_EventTypesSubset` |
| A2 / H3 | `internal/apply/health.go` `parentMissing`, `reasonParentlessEnforcement`, `windowStats.MissingParent`; `engine.go` detail | `TestRunHealthWindow_ParentlessSigkill_RolledBack` (6 cases), `TestRunHealthWindow_ParentlessPost_CountedNotUnverifiable`, `TestParentMissing_Scope`, `TestApply_ParentlessSigkill_RolledBack` |
| A3 / H5 | `internal/telemetry/chainverify` `PolicyEpochRegression`, `chain.checkEpoch`; telemetry contract section 4 | `TestVerify_PolicyEpochRegression`, `..._Reordered`, `TestVerify_PolicyEpochAcrossChainsIsNotRegression` |
| A4 / H6 | `internal/store` `telemetryPolicyEntry.RootVersion`, retention in `prunedRootHistory`, zero = tamper; `internal/agent/reverify.go` `reverifyTelemetryPolicy`, called from `Startup` | `TestStartup_ReverifyTelemetryPolicy_HappyPath` (expired policy still verifies), `..._ForgedSignatureIsTampered`, `..._FailureCases` (5), `TestTelemetryPolicy_RootVersionRequired`, `TestPrunedRootHistory_KeepsTelemetryPolicyRoot`, `TestVerifyIndexLimits_TelemetryPolicyConsistency` |
| B1 | `config.ParseEndpoint`, `ErrInvalidSPIREServer`; ADR 0043 | 12 new `TestParse_*` rows; `TestParse_IPLiteralEndpoints` |
| B2 | `cmd/tetragon-relay-generator`; unit without `IPAddressAllow=` | `TestGenerator_*` (4), `TestLogf_OneLine`, `TestProductionUnit_NetworkAllowListIsGenerated`; e3 GEN |
| C1, C2 | `packaging/rpm/*`, `scripts/build-rpm.sh`, `scripts/rpm-in-container.sh` | packaging/rpm: REPRO, SYMBOLS, LAB; rpm-install: modes, owners, `rpm -V`, `rpm -e`; `TestExampleRelayYAMLFailsValidation` |
| C3 | `packaging/tetragon/*`; ADR 0044 | `TestTetragonOptions`, `TestTetragonServiceDropIn`, `TestBaselinePolicyIsPostOnly`; host test V3–V8; e3 S14 |
| C4 | spec `%post`; `relay-probe` `findTetragonUnit`; `HostFacts.TetragonUnitPresent`; relayd `EnforceAllowed` | `TestFindTetragonUnit`; capabilities tests; host test V2; rpm-install "C4: %post warns" |
| C5 | `packaging/audit/tetragon-relay.rules` | host test V10 (`auditctl -R`, records fire) |
| C6 | `cmd/relayd/flavor*.go`, `Hello.build_flavor`, spec `--with lab` | `TestHelloFields_BuildFlavor`; packaging/rpm LAB; rpm-install lab conflict |
| D1–D3 | `packaging/selinux/*`, `scripts/selinux-check.sh` | rpm-install: link with expand-check=1, negative module, fcontexts, ports, sesearch |
| E1, E2 | docs/install.md, docs/lab.md | review |

## 5. Invariants and threats addressed

- **INV-2 (only relayd talks to Tetragon):** the socket stays root:tetragon-relay 0660
  after every Tetragon start (host test V5, and after the V8 restart). Tetragon has no TCP
  listener at all (V4): gRPC on the unix socket, health and metrics servers off.
- **Fail-open class (step 1):** an unconfigured install can't connect anywhere. The
  example relay.yaml fails validation, so the generator writes no allow-list and relayd
  refuses to start. An invalid config later does the same (e3 GEN).
- **H3:** a missing ancestry link can no longer clear the admin-path rule for a kill.
- **H5:** a replayed or downgraded telemetry policy within a chain is visible to the
  collector.
- **H6:** an attacker who can forge the store's HMAC still can't plant a telemetry
  policy (signature checked at every start).
- **Supply chain (8.12):** reproducible payload, no test symbol in production relayd,
  the lab build unmistakable (name, summary, Conflicts, `build_flavor`, digest).
- **T-14/T-15 (enforcement during agent or Tetragon failure):** kept sensors keep
  killing while Tetragon is down (V8.1, S14.1).

## 6. Deviations from this prompt or the architecture

1. **C3: the relay's Tetragon options are not in `/etc/tetragon/tetragon.conf.d/`**
   but in `/usr/lib/tetragon-relay/tetragon.conf.d/`, read through
   `TETRAGON_CONFIG_DIR`. The file names would collide with install.sh's copies, and
   uninstalling would delete `server-address`, sending Tetragon back to TCP. ADR 0044
   (Proposed).
2. **`enable-process-environment-variables` is shipped as an explicit `false`** rather
   than absent. That is stricter: it overrides a stray `/etc/tetragon` file.
3. **`release-pinned-bpf=false` is shipped** with keep-sensors-on-exit. v1.8.0 removes
   the previous instance's pins early when both are on (its own warning); with it off,
   the old sensors are dropped only after the new instance has loaded its policies.
4. **Health server disabled** (empty `health-server-address`) rather than
   `127.0.0.1:6789`; relayd uses the gRPC `GetHealth`.
5. **The module defines `tetragon_t`, `tetragon_exec_t` and `tetragon_var_run_t`**
   (unconfined domain). relayd's dial has required those names since step 3a, and RHEL
   has no Tetragon policy. ADR 0044.
6. **`neverallow` exclusions.** RHEL 9's base policy grants some rules to every domain
   or daemon, which the 8.8 not-granted list would forbid (section 12). The neverallows
   exclude exactly those types, each named, and everything else is asserted.
   `relay_policy_t` is made a security file type so the base policy's
   `non_security_file_type` write grants don't reach it.
7. **relay-probe is not confined**; it runs as `unconfined_service_t` under the unit's
   `ExecStartPre=+`. Confining it needs its own domain (8b candidate).
8. **e3 still runs its own `tetragon.service`**, not the tarball's (C4 says "if
   possible"). e3 needs per-run Tetragon flags (the metrics server for P5's counters, the
   event-cache flags of the report-only runs), and a drop-in that replaces `ExecStart=`
   would no longer be the real unit either. The real unit is exercised instead by the
   packaging workflow's host test, which installs Tetragon with install.sh and the
   RPM's drop-in on top. e3's unit gained the shipped keep-sensors flags and
   `Restart=on-failure`/`RestartSec=5` (as the tarball's unit), for S14.
9. **The `tetragon.service` drop-in and option directory are under `/usr/lib`**
   (package-owned, `rpm -V`-checked), not `/etc`; a site overrides with its own drop-in
   in `/etc/systemd/system/tetragon.service.d/`.
10. **The persisted telemetry-policy index entry gained `root_version`** (required).
    No deployed store exists. A step 7b store holding a telemetry policy would open as
    tampered, which is the documented downgrade/upgrade rule.

## 7. Dependencies added

None (Go). Build-time only, in the container: `rpm-build`, `systemd-rpm-macros`,
`systemd-devel`, `selinux-policy-devel`, the pinned go1.27.4 tarball (sha256 in
`scripts/rpm-in-container.sh`). The workflow uses `actions/download-artifact` v8.0.2
pinned by commit (`9000827…`, from the GitHub API).

## 8. Known limitations

- SELinux is checked statically only (GitHub runners have none). Runtime denials are
  8b's; section 12 lists the rules I expect to move.
- The self-protection policy matches targets by `comm` (16 bytes), so it also reports a
  process merely named `relayd` or `tetragon`. Its file hook covers writes, not
  unlink/rename (auditd watches cover those).
- `semanage port -m` re-labels tcp/8443 away from `http_port_t` on the host. A host
  that also runs a web server on 8443 must use another controller port.
- The payload is reproducible. The RPM files themselves are not byte-identical (the
  header carries a build time and signatures); that was not attempted.

## 9. Open questions for the architect

1. **relayd after a Tetragon crash (V9).** With `BindsTo=tetragon.service`, systemd
   stops relayd when Tetragon dies and does not start it again when Tetragon's
   `Restart=on-failure` brings Tetragon back. Options: (a) `Requires=` + `After=`
   instead of `BindsTo=`, with relayd's own reconnect loop handling the gap (relayd
   already redials Tetragon); (b) keep `BindsTo=` and add `Upholds=tetragon-relay.service`
   to the relay's tetragon.service drop-in (systemd 249+, RHEL 9 has 252), so relayd is
   started whenever Tetragon is up; (c) keep it, and alert from the controller on a
   missing heartbeat. I recommend (b): it keeps "relayd never runs without Tetragon" and
   restores reconcile automatically. Not implemented: it changes architecture 8.7.
2. ADR 0044: the options directory and the module naming Tetragon's domain.
3. Should the module confine relay-probe (its own domain), or is `unconfined_service_t`
   acceptable for the root `ExecStartPre` lines?

## 10. Self-review: the 5 places a reviewer is most likely to find a bug

1. `chain.checkEpoch` (H5) is exact for in-order chains and checks only immediate
   neighbours for a reordered batch. A regression hidden behind both a gap and a reorder
   goes unreported (the reorder is still a finding).
2. `parentMissing` (H3) treats a nil or binary-less ancestor entry as a missing link,
   but an empty ancestors list as complete. If a lab policy asks for ancestors and
   Tetragon omits them under load, kills would still pass the parent check.
3. The generator's `/dev/kmsg` line is the only trace of a fail-closed boot. If kmsg is
   rate-limited, the operator sees only an empty `IPAddressAllow`.
4. The spec's `%preun` deletes everything under `tetragon.tp.d/relay/` on erase. A site
   that put its own files there (it shouldn't) loses them.
5. `tetragon-socket-perms` checks `-S` and `! -L`, then `chown`s by path. A local root
   could swap the path in between, but local root is out of scope (relayd re-checks the
   socket's owner, mode and label before every dial anyway).

## 11. RPM contents

From `rpm -qp --qf '[%{FILEMODES:perms} %{FILEUSERNAME} %{FILEGROUPNAME} %{FILEFLAGS:fflags} %{FILENAMES}\n]'`
on the CI-built RPMs (packaging/rpm job). SELinux type from `tetragon_relay.fc`, checked
with `matchpathcon` after install (rpm-install job).

**tetragon-relay** (production; `tetragon-relay-lab` is the same list, with the lab relayd and docs under `/usr/share/doc/tetragon-relay-lab/`):

| Path | Owner:group | Mode | Flags | SELinux type | Why |
| --- | --- | --- | --- | --- | --- |
| `/usr/libexec/tetragon-relay/` | root:root | 0755 | | `bin_t` | binaries' directory |
| `/usr/libexec/tetragon-relay/relayd` | root:root | 0755 | | `relay_exec_t` | relayd; entrypoint of `relay_t`. Production build: no tags (C4 check on this file) |
| `/usr/libexec/tetragon-relay/relay-probe` | root:root | 0755 | | `bin_t` | root `ExecStartPre` lines: TPM provisioning, host facts (now including `tetragon_unit_present`) |
| `/usr/libexec/tetragon-relay/tetragon-socket-perms` | root:root | 0755 | | `bin_t` | tetragon.service `ExecStartPost`: socket root:tetragon-relay 0660 (8.9) |
| `/usr/lib/systemd/system-generators/tetragon-relay-generator` | root:root | 0755 | | `systemd_generator_exec_t`¹ | B2: `IPAddressAllow=` from relay.yaml |
| `/usr/lib/systemd/system/tetragon-relay.service` | root:root | 0644 | | `systemd_unit_file_t`¹ | the unit (8.7), no `IPAddressAllow=` |
| `/usr/lib/systemd/system/tetragon.service.d/` | root:root | 0755 | | `systemd_unit_file_t`¹ | Tetragon drop-in directory (owned: removed with the package) |
| `/usr/lib/systemd/system/tetragon.service.d/50-tetragon-relay.conf` | root:root | 0644 | | `systemd_unit_file_t`¹ | `TETRAGON_CONFIG_DIR`, `MemoryHigh=2G`, `OOMScoreAdjust=-900`, stale-socket removal, socket permissions |
| `/usr/lib/sysusers.d/tetragon-relay.conf` | root:root | 0644 | | `lib_t`¹ | user and group `tetragon-relay` |
| `/usr/lib/tmpfiles.d/tetragon-relay.conf` | root:root | 0644 | | `lib_t`¹ | state, spool, `tp.d/relay`, `/run/tetragon` with owners and modes; tmpfiles labels them from the fc |
| `/usr/lib/tetragon-relay/tetragon.conf.d/` and its 6 files | root:root | 0755 / 0644 | | `lib_t`¹ | the relay's Tetragon options (ADR 0044) |
| `/etc/tetragon-relay/` | root:root | 0755 | | `relay_conf_t` | config directory; relayd requires root-owned, not group/other-writable (config.Load B7) |
| `/etc/tetragon-relay/relay.yaml` | root:tetragon-relay | 0640 | config(noreplace) | `relay_conf_t` | example that fails validation until edited |
| `/etc/tetragon-relay/trust/` | root:root | 0755 | | `relay_conf_t` | empty; the operator installs root.json and the SPIRE bundle |
| `/etc/tetragon/tetragon.tp.d/relay/` | root:tetragon-relay | 2770 | | `relay_policy_t` | persisted relay-managed policies (8.5) |
| `/etc/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml` | root:root | 0644 | | `etc_t` | baseline self-protection policy, not relay-managed (8.11) |
| `/etc/audit/rules.d/tetragon-relay.rules` | root:root | 0640 | | `auditd_etc_t`¹ | 9.2 rules |
| `/var/lib/tetragon-relay/` | tetragon-relay:tetragon-relay | 0700 | | `relay_var_lib_t` | store, identity, sentinel |
| `/var/spool/tetragon-relay/` | tetragon-relay:tetragon-relay | 0700 | | `relay_spool_t` | telemetry spool |
| `/usr/share/doc/tetragon-relay/{install.md,server-contract.md,telemetry-contract.md}` | root:root | 0644 | doc | `usr_t`¹ | operator docs and contracts |
| `/usr/share/licenses/tetragon-relay/README.md` | root:root | 0644 | license | `usr_t`¹ | |

Not in the package, created at run time: `/run/tetragon-relay/` (the unit's
`RuntimeDirectory`, `relay_var_run_t`), `/run/tetragon/` (tmpfiles, `tetragon_var_run_t`) and
the generator's drop-in in `/run/systemd/generator/`.

**tetragon-relay-selinux** (noarch):

| Path | Owner:group | Mode | Why |
| --- | --- | --- | --- |
| `/usr/share/selinux/packages/targeted/tetragon_relay.pp.bz2` | root:root | 0644 | the module; `%post` installs it (`%selinux_modules_install`) and labels the ports |
| `/usr/share/selinux/devel/include/distributed/tetragon_relay.if` | root:root | 0644 | interfaces for other modules |
| `/var/lib/selinux/targeted/active/modules/200/tetragon_relay` | | ghost | the installed module in the policy store |

¹ The base policy's type for that path; not set by this module.

## 12. The SELinux rules

`packaging/selinux/tetragon_relay.te` (each rule's reason is also a comment there). "8b?"
marks the rules I expect the lab VM to move, and why.

| Rule (relay_t unless noted) | Reason (what relayd does) | 8b? |
| --- | --- | --- |
| `init_daemon_domain(relay_t, relay_exec_t)` | started by systemd from `/usr/libexec/tetragon-relay/relayd` | |
| `self:process { signal_perms getsched }`, `self:fifo_file rw` | Go runtime: SIGURG preemption, thread scheduling, internal pipes | maybe `setsched`/`setrlimit` if the runtime asks |
| `self:dir/file/lnk_file read`, `relay_exec_t:file read` | `/proc/self/exe` (agent_build_digest), `/proc/self/cgroup` | |
| `dev_read_sysfs` | the Go runtime reads `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size` | |
| `fs_getattr_cgroup`, `fs_search_cgroup_dirs`, `fs_read_cgroup_files` | its own `cpu.stat` (F0.2), Tetragon's `memory.current` (G2), the socket peer's `cgroup.procs` | |
| read `relay_conf_t` | relay.yaml, trust root, enrollment trust bundle | |
| read `passwd_file_t` | `/etc/group` for the `tetragon-relay` group checks (pure Go, no NSS) | `/etc/passwd` labels on RHEL; possibly `nsswitch` |
| manage `relay_var_lib_t` dirs/files | store, identity, sentinel files | |
| manage `relay_spool_t` dirs/files | telemetry spool | |
| manage `relay_policy_t` dirs/files | persisted policies: staging dir, rename, delete stale | `setattr` on the setgid directory |
| read `relay_var_run_t` | `/run/tetragon-relay/host-facts.json` | the RuntimeDirectory label when systemd creates it |
| `tpm_device_t:chr_file rw`, `dev_list_all_dev_nodes` | `/dev/tpmrm0`: store key sealing, NV counter, host key | **likely**: real vTPM ioctls |
| `tetragon_var_run_t:dir search`, `:sock_file { getattr write }`, `tetragon_t:unix_stream_socket connectto`, `self:unix_stream_socket` | the Tetragon socket: lstat, label check, connect | **likely**: `getattr` on the socket's xattr; `SO_PEERSEC` |
| `self:unix_dgram_socket`, `init_var_run_t:sock_file write`, `init_t:unix_dgram_socket sendto` | sd_notify READY=1 / WATCHDOG=1 | **likely**: the notify socket's label on RHEL 9 |
| `syslogd_t:unix_stream_socket { getattr read write ioctl }` | stderr to journald's stream | **likely**: journald's stdout socket may be `init_t`/`kernel_t` |
| `self:tcp_socket`, `name_connect` to `relay_ctrl_port_t`, `relay_otlp_port_t`, `relay_spire_port_t`; generic if/node | the controller, the collector, SPIRE, IP literals only | |
| `miscfiles_read_localization` | Go's time zone data | |
| `tetragon_t`: `unconfined_domain`, `files_pid_filetrans(tetragon_t, tetragon_var_run_t, { dir sock_file })` | names Tetragon's domain and socket so relayd's peer and label checks mean something (ADR 0044) | **likely**: the transition when `/run/tetragon` already exists from tmpfiles |
| `tetragon_t`: read `relay_policy_t` | Tetragon loads persisted relay policies at start | covered by unconfined anyway |

Not granted, and asserted. Two mechanisms:

- **Neverallows**, checked when CI links the module against the whole targeted policy
  with `expand-check=1`. Run 46222185337: "PASS: the module links against the targeted
  policy with every neverallow checked", and a module that grants `relay_t execmem` is
  refused with a neverallow error.
- **sesearch checks** (`scripts/selinux-check.sh`): no rule *sourced from relay_t* grants
  any of the following.

The not-granted list: `execmem`/`execstack`/`execheap`; `ptrace` of anything; any `bpf`
permission; the capabilities `sys_admin sys_ptrace sys_module net_admin dac_override
dac_read_search setuid setgid` and `bpf perfmon`; `execute_no_trans`; `execute` of
anything but `relay_exec_t`; file writes outside its own three types; `name_connect`
outside the three relay ports; unix-stream `connectto` outside Tetragon, init and the
journal. Also: nothing but relayd writes `relay_policy_t`, apart from the unconfined
domains.

What RHEL 9's base policy grants **to every domain or every daemon** (so to relay_t too),
which this module can't revoke and the neverallows therefore exclude by name (links of runs
46221393153, 46221793157; `sesearch`):

| Granted to | What | Base module |
| --- | --- | --- |
| every domain | execute `lib_t`, `ld_so_t`, `textrel_shlib_t` (shared libraries) | base |
| every domain | execute (and execute_no_trans) `prelink_exec_t` (under `fips_mode`), `abrt_helper_exec_t` | base, abrt |
| every daemon | execute (and execute_no_trans) `systemd_notify_exec_t` | init |
| every domain | append `tmpfile`, `abrt_var_cache_t`, `rkhunter_var_lib_t`; write `afs_cache_t`, `puppet_tmp_t`; create `ica_tmpfs_t` | base |
| every daemon | append `logfile`, `user_home_t`; write `initrc_tmp_t`, `user_cron_spool_t`; under `daemons_enable_cluster_mode` the cluster types, under `daemons_dump_core` `root_t` | init |
| every daemon | connectto `abrt_t`, `nscd_t`, `init_t`; every daemon under `daemons_enable_cluster_mode`; every domain: `setrans_t`, `systemd_resolved_t`; syslog clients: `kernel_t` | init, base, logging |
| an interface relay_t needs | connectto `systemd_socket_proxyd_t` (the check accepts it only if `chronyd_t`, another `init_daemon_domain` daemon, has it too) | init |
| non-relay domains | write every `non_security_file_type` (chronyc_t, abrt_dump_oops_t, rpmdb_t, system_dbusd_t; ftpd/smbd/nmbd/winbind under booleans): the reason `relay_policy_t` is a **security** file type | chronyd, abrt, … |
| systemd_tmpfiles_t, rsync_t (`rsync_full_access`) | write every `non_auth_file_type`, which includes `relay_policy_t` | systemd, rsync |

relayd is a static Go binary (`CGO_ENABLED=0`): it maps no library, executes nothing,
resolves no names and writes no log file, so none of these grants is exercised. 8b checks
that no AVC names them.

Rules I expect 8b to adjust: the TPM device, the Tetragon socket, sd_notify, the journal
stream (all **likely** above), and the `tetragon_t` transition. Also confining relay-probe
(deviation 7), if the architect wants it.

## 13. External facts verified

| # | Fact | How verified | Result |
| --- | --- | --- | --- |
| F1 | The pinned tarball (`tetragon-v1.8.0-amd64.tar.gz`) has sha256 `e88691c5…5f59` | `shasum -a 256` locally and `sha256sum -c` in every job | matches |
| F2 | install.sh copies `usr/local/*` to `/usr/local`, copies **`/usr/local/lib/tetragon/systemd/tetragon.service` to `/usr/lib/systemd/system/tetragon.service`**, creates `/etc/tetragon/tetragon.conf.d` and `tetragon.tp.d`, copies its option files into `/etc/tetragon/tetragon.conf.d/` with `cp -n`, then enables and starts `tetragon` | read install.sh (tarball, locally); ran it on a real host (packaging/tetragon-host V2: `FragmentPath=/usr/lib/systemd/system/tetragon.service`) | unit named exactly `tetragon.service` at that path; the binary at `/usr/local/bin/tetragon`. The unit has `Restart=on-failure`, `RestartSec=5`, `User=root` and no socket handling |
| F3 | install.sh's option files include `server-address` (`unix:///var/run/tetragon/tetragon.sock`), `metrics-server` (empty), `gops-address` (empty), `export-filename`, `bpf-lib` | the tarball's `usr/local/lib/tetragon/tetragon.conf.d/` | so a relay file of the same name in `/etc/tetragon/tetragon.conf.d/` would collide (ADR 0044) |
| F4 | Tetragon reads one file per option (the name is the option), from `/usr/lib/tetragon/tetragon.conf.d/`, `/usr/local/lib/tetragon/tetragon.conf.d/`, `/etc/tetragon/tetragon.yaml`, `/etc/tetragon/tetragon.conf.d/`, then `--config-dir`, later winning; flags and `TETRAGON_*` win over files | v1.8.0 source: `cmd/tetragon/conf.go` `readConfigSettings`, `pkg/option/config.go` `ReadConfigDir`/`ReadDirConfig`; on the host: journal `Loaded config from directory … /usr/lib/tetragon-relay/tetragon.conf.d` with `TETRAGON_CONFIG_DIR` set (V3) | confirmed |
| F5 | `--keep-sensors-on-exit` exists ("Do not unload sensors on exit", default false) | `tetragon --help` on the real binary (V1); source `pkg/option/flags.go:653` | exists. Journal: `Not unloading sensors on exit` (V3) |
| F6 | `--release-pinned-bpf` defaults to true, and with keep-sensors-on-exit on, the previous instance's pins are removed early | `--help` (V1); source `cmd/tetragon/main.go:381-387, 459` | shipped as false |
| F7 | What keep-sensors-on-exit keeps | source: `pkg/sensors/manager.go:222` (`RemoveAllSensors` with `unpin: !KeepSensorsOnExit`), `pkg/sensors/program/loader_linux.go` (links pinned with `LinkPin`); measured on the host (V8.0, V8.1, V8.3) | **the canary is not killed after Tetragon stops, whether by SIGTERM or SIGKILL, even with the policy persisted in tp.d/relay**. On SIGTERM the journal shows `Unloading sensor generic_kprobe` / `Sensor unloaded` despite the flag. Section 9, Q4 |
| F8 | No socket-permission option in v1.8.0 | `tetragon --help` grep for socket owner/mode/group/perm options (V1); source `flags.go` | none: the 8.9 `ExecStartPost` is used |
| F9 | `--health-server-address` default `:6789` (all interfaces), `''` disables; an empty option file disables it | `--help` (V1); on the host `ss -ltnp` for Tetragon's pid prints nothing (V4) | no TCP listener at all |
| F10 | A SIGKILLed Tetragon leaves its socket file, and the new instance replaces it with a `root:root` socket after `ExecStartPost` has already run | host V8 (run 46221793157: `socket after restart: root root 660`) | fixed with `ExecStartPre=rm -f` (run 46222581750: re-applied after every restart) |
| F11 | `systemd` stops a `BindsTo=tetragon.service` unit when Tetragon is killed, and does not start it again when Tetragon's `Restart=on-failure` restarts it | host V9 (runs 46221036588, 46221793157, 46222581750), Ubuntu 24.04 systemd | the bound unit stays `inactive`. Section 9, Q1 |
| F12 | A policy file in `/etc/tetragon/tetragon.tp.d/relay/` is loaded at Tetragon's start, once | host V8.2: `tetra tracingpolicy list` shows it exactly once after a restart | confirmed |
| F13 | `resolve: "comm"` on a `task_struct` argument works with `type: string` in v1.8.0 | v1.8.0 `examples/tracingpolicy/lsm_track_grandparent.yml`; on the host V7: events from `security_task_kill` and `security_ptrace_access_check` with the target matched | confirmed (journal: `Added TracingPolicy with success` for the self-protection policy) |
| F14 | auditctl 3.1.2 shows a `-F exe!=…` rule as `exe=…`, and such a rule did not record another binary's `bpf()` | host V10 (run 46221793157) | rules rewritten as `never` (Tetragon) then `always` |
| F15 | RHEL 9's targeted policy grants some rules to every domain or daemon that 8.8's not-granted list forbids | link with `expand-check=1` in rockylinux:9, selinux-policy 38.1.86 (runs 46221393153, 46221793157); `sesearch` | listed in section 12; the neverallows exclude exactly those |
| F16 | RHEL's policy treats `/run` as `/var/run` for file contexts | `matchpathcon /run/tetragon-relay` gave `var_run_t` for a `/run/...` entry and the module's type for a `/var/run/...` entry (runs 46221793157, 46222185337) | fc written with `/var/run` |
| F17 | tcp/8443 is `http_port_t` in the base policy, so `semanage port -a` fails and `-m` is needed | rpm-install: the `%post` loop; `semanage port -l` shows `relay_ctrl_port_t tcp 8443` | confirmed |
| F18 | Rocky Linux 9.9 container: rpm-build 4.16.1.3, systemd-rpm-macros 252, selinux-policy-devel 38.1.86; `%{?systemd_requires}` needs `pkgconfig(systemd)` at build | build log | image `rockylinux@sha256:03303863…86e4` |
| F19 | go1.27.4 linux-amd64 tarball sha256 `7226736c…4840` | `https://go.dev/dl/?mode=json&include=all`, then `sha256sum -c` in the container | matches |
| F20 | `actions/download-artifact` v8.0.2 is commit `9000827c…8333` | `gh api repos/actions/download-artifact/git/ref/tags/v8.0.2` | pinned |

## Progress log

- 2026-11-28 `2616995`: closing review and 8a prompt committed; local `make ci` on
  darwin green except two darwin-only artifacts (golangci-lint `unused` on code used only
  by `_linux.go` files: `GOOS=linux golangci-lint run` reports 0 issues; internal/tetra
  coverage 87.0% because its `_linux.go` files don't compile on darwin). GitHub (Linux)
  run 46198360891 on `9ebb1d7` green.
