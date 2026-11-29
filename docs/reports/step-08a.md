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
  (v1.8.0 has no socket-permission option), after removing any stale socket a crashed
  Tetragon left behind (a race the host test found). Keep sensors on exit: the flag exists
  (verified) and is shipped on together with `release-pinned-bpf=false`. It is
  tested twice, in the host test (V8) and in e3 S14 (relayd reconciles after `kill -9`),
  and the test showed that it does **not** keep enforcement once Tetragon exits (Q4). A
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
- **Finding for the architect (section 9, Q4).** keep-sensors-on-exit exists and is on,
  but in v1.8.0 a Sigkill policy stops enforcing once Tetragon exits, even though after
  `kill -9` its programs stay attached. Measured three ways (F7). The prompt's step 1 of
  the keep-on-exit test therefore fails, and is reported here instead of passing.
- **Finding for the architect (section 9, Q5).** After a Tetragon restart, relayd's
  persisted policies are reloaded by Tetragon without relayd's domain marker, and
  relayd's reconcile re-adds them: one policy ends up loaded twice (e3 S14). The session
  stops here for Q1, Q4 and Q5.
- **Finding for the architect (section 9, Q1).** When Tetragon is killed and systemd
  restarts it, a unit with `BindsTo=tetragon.service` is stopped and is **not** started
  again (host test V9, measured). relayd's unit has `BindsTo=` (architecture 8.7). After
  a Tetragon crash, relayd stays down until someone starts it. Enforcement survives
  through keep-sensors-on-exit and the persisted policies, but there is no reconcile,
  heartbeat or telemetry. I have not changed the unit; that is a design change.

## 2. Files added or changed (since `9ebb1d7`; vendor/ and generated code excluded)

```
.github/workflows/packaging.yml        NEW  rpm, rpm-install, tetragon-host jobs
.github/workflows/e3.yml                    generator install; Tetragon unit: keep-sensors flags, Restart=, stale-socket rm
api/relay/control/v1/control.proto         Hello.build_flavor = 15 (control.pb.go regenerated)
cmd/relay-probe/tetragonunit.go(+_test) NEW  findTetragonUnit (C4)
cmd/relay-probe/collect_linux.go           tetragon_unit_present fact
cmd/relayd/flavor.go, flavor_testca.go NEW  build flavor (C6)
cmd/relayd/main.go, session.go, telemetry.go   build_flavor audit/Hello; enforcement needs tetragon.service; H6 note
cmd/tetragon-relay-generator/*         NEW  B2
docs/decisions/0043, 0044              NEW  IP-literal endpoints; Tetragon options directory and types
docs/install.md, docs/lab.md           NEW  E1, E2
docs/server-contract.md, telemetry-contract.md   build_flavor rejection; policy_epoch_regression
internal/agent/reverify.go, startup.go, telemetrypolicy.go (+tests)   H6
internal/apply/health.go, engine.go (+tests)                          H3
internal/config/validate.go, errors.go, load.go (+tests)              H2, B1, ParseBytes
internal/controlclient/hello.go (+test)                               build_flavor
internal/hostprobe/facts.go, capabilities.go (+test)                  tetragon_unit_present
internal/store/index.go, store.go, telemetrypolicy.go (+tests)        H6 root_version, retention
internal/telemetry/chainverify/chainverify.go (+test)                 H5
packaging/packaging_test.go            NEW  example config, options, drop-in, baseline policy
packaging/rpm/*                        NEW  spec, sysusers, tmpfiles, example relay.yaml
packaging/selinux/*                    NEW  tetragon_relay.te/.fc/.if
packaging/tetragon/*                   NEW  options, tetragon.service drop-in, socket script, self-protection policy
packaging/audit/tetragon-relay.rules   NEW  C5
packaging/systemd/tetragon-relay.service (+unit_test.go)   IPAddressAllow removed
scripts/build-rpm.sh, rpm-in-container.sh, rpm-install-test.sh, selinux-check.sh, tetragon-host-test.sh   NEW
scripts/e3-run.sh                           GEN and S14 scenarios; no hand-written allow line
77 files changed, 4039 insertions(+), 66 deletions(-) (vendor/ and control.pb.go excluded)
```

## 3. Command output

**Packaging workflow, run 46223326115 on `1972b23`** (rpm ✓, rpm-install ✓, tetragon-host ✗
only on the two audit-record checks, which the next commit turns into 8b items, F14b):

```
REPRO OK tetragon-relay-0.8.0-0.git1972b23284dc.el9.x86_64.rpm
REPRO OK tetragon-relay-selinux-0.8.0-0.git1972b23284dc.el9.noarch.rpm
SYMBOLS OK: no testca/testenroll/TestCA/NewTestEnroller symbol in the production RPM's relayd
	build	-tags=testca                    (lab relayd, go version -m)
f0b7d9474bc3c01ac5797979c6f5528f2e09bb469e9864d0c34c5e4914e1a19c  rpms/tetragon-relay-0.8.0-0.git1972b23284dc.el9.x86_64.rpm
e497d55451ae1e089cb00dd9ad6e378e643f46b0e4bef89acbc06cb8c944857e  rpms/tetragon-relay-selinux-0.8.0-0.git1972b23284dc.el9.noarch.rpm
b02a1c7bc1397c9868cbb19e0f4eb39ab00974bec6fe2f1a04971be5e9f5ee0e  rpms/tetragon-relay-lab-0.8.0-0.git1972b23284dc.el9.x86_64.rpm
ba5d5dae93f37a955391822faab48b42b7dcb5b5212a1492a046bdf7b2c0285f  rpms/tetragon-relay-0.8.0-0.git1972b23284dc.el9.src.rpm
```

rpm-install (fresh rockylinux:9, selinux-policy-targeted 38.1.86, `expand-check=1`):

```
PASS: the module links against the targeted policy with every neverallow checked
PASS: dnf install
PASS: C4: %post warns that tetragon.service is missing
PASS: rpm -V tetragon-relay clean
PASS: /etc/tetragon-relay/relay.yaml 640 root tetragon-relay        (and 9 more modes/owners)
PASS: generator wrote nothing for the unedited example
PASS: fcontext /usr/libexec/tetragon-relay/relayd relay_exec_t      (and 7 more)
PASS: port relay_ctrl_port_t tcp 8443                                (4317, 8081)
PASS: no execmem/execstack/execheap
PASS: no ptrace
PASS: no bpf
PASS: no sys_admin, sys_ptrace, sys_module, net_admin, dac_override, dac_read_search, setuid, setgid
PASS: no bpf/perfmon capability2
PASS: no execute_no_trans
PASS: execute only relay_exec_t
PASS: unix stream connectto only Tetragon, init and the journal
PASS: file writes only in relay_var_lib_t, relay_spool_t, relay_policy_t (and its own /proc)
PASS: name_connect only to the relay ports
PASS: neverallow rejected relay_t execmem: neverallow check failed at .../tetragon_relay/cil:336
PASS: lab conflicts with production
PASS: removed /etc/tetragon/tetragon.tp.d/relay                     (and 7 more paths)
PASS: module removed
PASS: port labels removed
PASS: lab installs on its own (with the SELinux package)
```

tetragon-host (Ubuntu 24.04 runner, Tetragon v1.8.0 by its own install.sh, the RPM's payload on top):

```
PASS: flag --keep-sensors-on-exit: --keep-sensors-on-exit   Do not unload sensors on exit
PASS: no socket permission option in --help (architecture 8.9: ExecStartPost)
PASS: unit tetragon.service at /usr/lib/systemd/system/tetragon.service
PASS: TETRAGON_CONFIG_DIR read
PASS: keep-sensors-on-exit in effect
PASS: release-pinned-bpf off
PASS: Tetragon has no TCP listener (gRPC on the unix socket, health and metrics off)
PASS: socket socket root tetragon-relay 660
PASS: MemoryHigh=2147483648
PASS: OOMScoreAdjust=-900, oom_score_adj=-900
PASS: loaded from /etc/tetragon/tetragon.tp.d                       (self-protection policy)
PASS: event from security_task_kill
PASS: event from security_ptrace_access_check
PASS: event from security_file_permission
PASS: canary killed while Tetragon runs (137)
FINDING: V8.1: canary rc=0 with Tetragon down after kill -9 (report F7/Q4)
PASS: Tetragon restarted by its unit (Restart=on-failure)
PASS: socket permissions re-applied after restart
PASS: loaded from tetragon.tp.d/relay/
PASS: loaded once
PASS: persisted policy enforces after restart
FINDING: V8.3: canary rc=0 with Tetragon down after kill -9 (report F7/Q4)
PASS: socket permissions re-applied after a kill -9 restart
INFO: V9: after Tetragon's automatic restart, the BindsTo= unit is 'inactive'
PASS: auditctl -R loads every rule
```

V8 diagnostics (run 46222958368): before and after `kill -9`,
`pins: 5 pinned links, 77 pinned objects` and `kernel: 15 kprobe links, 21 kprobe programs`.

**e3 GEN (ci run 46215934589 on `eaea435`, every job green):**

```
IPAddressAllow=127.0.0.1/32
IPAddressDeny=0.0.0.0/0 ::/0
invalid relay.yaml: IPAddressAllow=''
[   97.482803] tetragon-relay-generator: /etc/tetragon-relay/relay.yaml is missing or invalid; wrote no network allow-list, so tetragon-relay can reach no address: config: collector.endpoints entries must be IP:port, an IPv4 or bracketed IPv6 literal (no host names; ADR 0043): "collector.e3.invalid:18444"
E3 RESULT: GEN PASS  S1 PASS  S2 PASS  S3 PASS  S5 PASS  S6 PASS  S7 PASS  S8 PASS  S9 PASS  S10 PASS
S11 PASS  S12 PASS  T-S1..T-S5 PASS  P4-TUNING INFO  P4-RSS PASS  T-S6 INFO  P5-CONTROL-UNDER-LOAD PASS
T-S7 PASS  S13 PASS  S4 PASS  NO_SIGSYS PASS
```

The ci workflow on the final code commit (with S14) is in the progress log.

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
| C5 | `packaging/audit/tetragon-relay.rules` | host test V10: `auditctl -R` loads every rule (asserted); firing is 8b's (F14b) |
| C6 | `cmd/relayd/flavor*.go`, `Hello.build_flavor`, spec `--with lab` | `TestHelloFields_BuildFlavor`; packaging/rpm LAB; rpm-install lab conflict |
| D1–D3 | `packaging/selinux/*`, `scripts/selinux-check.sh` | rpm-install: link with expand-check=1, negative module, fcontexts, ports, sesearch |
| E1, E2 | docs/install.md, docs/lab.md | review |
| J1 | `packaging/tetragon/tetragon.service.d/55-tetragon-relay-upholds.conf`; spec; ADR 0045 | `TestTetragonServiceUpholdsDropIn`; host V9 (timings), V11; rpm-install `rpm -e`; e3 S14.2 |
| J2 | `internal/apply/adopt.go` `classify`, `adoptable`, `persistedFileIs`, `WaitSettled`; `engine.go` `managedCopy` removals; `digest.go`; `internal/agent/reconcile.go` settle, `foreignAlert` | `TestReconcile_AdoptsDirectoryLoadedCopy_ThenRemovable`, `TestReconcile_ContentMismatch_Foreign` (edited, missing, symlink), `TestReconcile_ForeignRelayNameNeverUnloaded`, `TestClassify_NotInLKGAndDuplicates`, `TestDigest_AdoptedCopySameDuplicateDiffers`, `TestWaitSettled` (3), `TestReconcile_SettlesFirstAndAfterRestart`, `TestReconcile_ForeignRelayNameAlertsEachCycle`; e3 S14 |
| J3 | ADR 0046; server contract 1.4 | (records the measurements of J1) |
| J4 | `cmd/relay-probe/tetragonexposed*.go`; `HostFacts.TetragonExposed`; `Alert_TETRAGON_EXPOSED`; `agent.ExposedConnected`; spec `%post selinux` | `TestEffectiveOption_Precedence`, `TestDecideExposure` (8), `TestParseProcNetTCP`, `TestExposedConnected`; host V4b; e3 S3; rpm-install "J4" |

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
- **T-14/T-15 (enforcement during agent or Tetragon failure):** *corrected in session 2.*
  Kept sensors do **not** keep a `matchBinaries` kill policy enforcing while Tetragon is
  down (F7). ADR 0046 accepts the gap and measures it; ADR 0045 bounds it.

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

- The audit rules load on a real kernel (`auditctl -R`), but the runner records no
  syscall events at all, so their firing is unverified until 8b (F14b).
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
4. **keep-sensors-on-exit does not keep enforcement (F7).** The flag exists and is in
   effect (journal: `Not unloading sensors on exit`), with `release-pinned-bpf=false`.
   A Sigkill policy (`security_bprm_check`, `matchBinaries`) kills the canary while
   Tetragon runs, and **does not kill it once Tetragon has exited**:
   - after SIGTERM, the journal shows `Unloading sensor generic_kprobe` anyway;
   - after SIGKILL, the programs stay loaded and the links attached (`bpftool`: 15 kprobe
     links and 21 kprobe programs before and after; 5 links and 77 objects still pinned);
   - the same holds with the policy persisted in `tetragon.tp.d/relay/`.

   So architecture 9.1's "enforcement survives daemon crash/restart until reload" does
   not hold for v1.8.0 on this kernel (Ubuntu 24.04 runner) for this kind of policy.
   **Hypothesis, not verified:** Tetragon's restart log lists `tg_mbset_map` and
   `tg_mbset_gen` among its pinned resources. Those are the `matchBinaries` set, which
   userspace appears to maintain per exec, so a `matchBinaries` selector can't match a new
   exec while the daemon is down. 8b tests this on RHEL with a policy that matches on
   arguments only (docs/lab.md). The flag stays shipped, as C3 asks for when it exists.
   What does survive a crash: the persisted policies are reloaded at Tetragon's start,
   exactly once (F12), and relayd re-asserts the LKG on reconnect (e3 S14.2). The gap is
   Tetragon's restart time, about 5 s with its unit's `RestartSec=5`. The host test and
   e3 S14 record this as a `FINDING` line, not a failure. Everything else in them is
   asserted. Decision needed: accept the restart gap (threat model T-14/T-15 rows), or
   pursue it upstream.

5. **Persisted policies come back as foreign after a Tetragon restart, then get
   duplicated (e3 S14, run 46223326267).** At its start Tetragon reloads relayd's persisted
   policies from `tetragon.tp.d/relay/` (F12), but without the `relay-managed` domain a
   gRPC add gives them. relayd's reconcile therefore sees no relay-managed policy, reports
   drift once, and re-adds the LKG over gRPC. Afterwards `e3-canary-v1-6ca3d5c1` is loaded
   **twice**: one copy relayd will never update or remove, one it manages. Enforcement holds
   (the canary is killed after the reconcile), and there is no drift loop (one
   `drift_detected`). But the prompt's "no duplicate policies" fails, and a later bundle
   that removes the policy would leave the foreign copy enforcing. Options:
   - (a) relayd adopts a loaded policy whose name matches its managed pattern and whose
     content matches the LKG, whatever its domain;
   - (b) persist outside Tetragon's policy directory and rely on relayd to re-add. A
     Tetragon restart without relayd then enforces nothing, which, given Q1, is every
     crash;
   - (c) relayd removes directory-loaded copies of its own names after re-adding. That
     needs a way to address one copy, and v1.8.0 deletes by name.

   I recommend (a), together with Q1 (b). This changes the reconcile design, so it is not
   implemented. S14 asserts it and fails until it's decided. It now runs just before S4,
   because when it ran right after S7 the leftover copy broke T-S1, T-S4 and T-S7.

### 9.1 Session 2: the architect's decisions (docs/reviews/step-08a-decisions.md), as implemented

- **Q1 → J1 (ADR 0045).** A second drop-in,
  `tetragon.service.d/55-tetragon-relay-upholds.conf`: `Upholds=tetragon-relay.service`,
  `RestartSec=1`. relayd keeps `BindsTo=`. Measured on the real tarball unit (host V9, run
  46257083891): BindsTo stops relayd 14 ms after `kill -9`; Tetragon and relayd are both
  active again at 2408 ms; a persisted kill policy enforces again at 3156 ms; GetHealth
  reports `running` at 4557 ms. e3 S14 times the real relayd (section 3). Two consequences
  the ADR and install.md document: a plain `systemctl stop tetragon-relay` is undone at
  once (V11.1; `mask --runtime` keeps it stopped, V11), and installing the package on a
  host with Tetragon running starts relayd at the package's daemon-reload (V9.0), against
  the unedited example config, which it refuses.
- **Q5 → J2.** What v1.8.0 allows (the decision asked; not guessed, source at tag v1.8.0):
  - `ListTracingPolicies` reports **neither content nor source path**. `TracingPolicyStatus`
    has id, name, namespace, info (never set), sensors, state, mode, stats, domain and
    hook statuses (`pkg/sensors/handler.go` `listPolicies`). So neither of the decision's
    two content methods is available as written.
  - A directory-loaded policy is in domain **`static`**: `loadTpFromDir` →
    `tracingpolicy.FromFile` → `GenericTracingPolicy.TpDomain()` returns
    `StaticDomain = "static"`. A gRPC add without a domain gets `grpc`. Only `sensors` is
    reserved, so a gRPC client *could* ask for `static` (root or the tetragon-relay group:
    the socket is 0660).
  - **Implemented, the strictest the API allows:** adopt only when (1) the name matches the
    pattern and is an LKG entry's loaded name; (2) the copy is in domain `static` (stands in
    for "source path inside tp.d/relay"), **and** `tp.d/relay/<name>.json` is a regular file,
    not a link, whose bytes equal exactly what relayd writes for that LKG entry
    (re-derived from the LKG content, not from a stored digest); (3) no other copy of that
    name is loaded in any domain. Anything else with a relay-pattern name is
    `foreign_policy_with_relay_name` (reason in the detail), never unloaded, and alerted
    on every cycle, rate-limited. A copy can't be told apart from one a socket client added
    with domain `static` and the same name: that client is root or relayd itself.
  - Removal is by the copy's own domain: v1.8.0 deletes by (name, namespace, domain), and
    `DeleteTracingPolicy` with domain `static` reaches a directory-loaded copy
    (`pkg/server/server.go:327`, `pkg/sensors/handler.go:172`). On the real binary: e3
    S14.3.
  - Startup settle: `WaitSettled`, GetHealth RUNNING then two equal reads 1 s apart,
    bounded at 15 s, before the first reconcile and the first after a restart. v1.8.0 serves
    gRPC while loading its directory and sets ready only afterwards (`cmd/tetragon/main.go`),
    and V9 shows enforcement back 1.4 s before GetHealth is.
  - The loaded digest now also covers relay-pattern names in domain `static` (the domain is
    not in the tuple). An adopted copy leaves it unchanged; a duplicate or foreign copy
    changes it.
- **Q4 → J3 (ADR 0046).** The gap is accepted and recorded, amending 9.1, T-14 and T-15.
  The flag stays shipped. The 8b argument-only test stays in docs/lab.md. The server
  contract says a heartbeat gap is possible enforcement loss.
- **Q2 → J4 (ADR 0044 Accepted).** relay-probe's `tetragon_exposed`,
  `tetragon_tcp_listeners`, `tetragon_exposed_detail` (host facts schema 3); Alert kind
  `TETRAGON_EXPOSED` = 13, once per connection; `%post selinux` fails loudly when the
  module is refused, proven in rpm-install with a stand-in module declaring `tetragon_t`.
- **Q3 → J5.** Deferred to 8b as decided (relay-probe stays `unconfined_service_t`).

### 9.2 New open questions (session 2)

1. **v1.8.0 has `--persist-grpc-policies`** (default false; `pkg/option/flags.go:654`,
   `cmd/tetragon/main.go` `openGRPCPolicyStore`/`restoreGRPCPolicies`). Tetragon then
   persists gRPC-added policies itself and restores them at start **with their domain**,
   so relayd's copies would come back as `relay-managed`, with no adoption and no
   directory. I found it while answering J2 and did not use it: J2 chose adoption, and
   moving persistence into Tetragon's store (`--persist-grpc-policies-dir`, its own
   integrity and file format) is a design change. Should 8b or later evaluate it in place
   of `tp.d/relay/`?
2. A static copy of an **older** LKG policy (Tetragon restarted in the middle of a
   `PersistDir` update, which leaves a superset, ADR 0019) is `not_in_lkg`: foreign,
   alerted every cycle, never unloaded. It goes away at the next Tetragon restart, because
   its file is gone by then. Is the operator action (delete it by hand, or restart
   Tetragon) acceptable, or should relayd remove a static copy whose name matches its
   pattern and whose file it has already deleted?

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
| `/usr/lib/systemd/system-generators/tetragon-relay-generator` | root:root | 0755 | | `init_exec_t`¹ | B2: `IPAddressAllow=` from relay.yaml |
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

¹ The base policy's type for that path, not set by this module. Every type in this table
is `matchpathcon` output after install (rpm-install job, run 46223326115, `CONTEXT` lines).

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
| F14 | auditctl 3.1.2 lists a `-F exe!=…` rule as `exe=…` | host V10 (run 46221793157) | rules rewritten as a `never` rule for Tetragon followed by an `always` rule, which reads back unambiguously |
| F14b | On the GitHub runner the kernel accepts the rules (`auditctl -R` succeeds; `CONFIG_CHANGE op=add_rule … res=1` for each key) but emits no syscall record at all, not even for a plain directory watch | host V10 (runs 46222958368, 46223326115: `ausearch` `<no matches>`) | the rules load; whether they fire is an 8b check (docs/lab.md), as C5 allows |
| F15 | RHEL 9's targeted policy grants some rules to every domain or daemon that 8.8's not-granted list forbids | link with `expand-check=1` in rockylinux:9, selinux-policy 38.1.86 (runs 46221393153, 46221793157); `sesearch` | listed in section 12; the neverallows exclude exactly those |
| F16 | RHEL's policy treats `/run` as `/var/run` for file contexts | `matchpathcon /run/tetragon-relay` gave `var_run_t` for a `/run/...` entry and the module's type for a `/var/run/...` entry (runs 46221793157, 46222185337) | fc written with `/var/run` |
| F17 | tcp/8443 is `http_port_t` in the base policy, so `semanage port -a` fails and `-m` is needed | rpm-install: the `%post` loop; `semanage port -l` shows `relay_ctrl_port_t tcp 8443` | confirmed |
| F18 | Rocky Linux 9.9 container: rpm-build 4.16.1.3, systemd-rpm-macros 252, selinux-policy-devel 38.1.86; `%{?systemd_requires}` needs `pkgconfig(systemd)` at build | build log | image `rockylinux@sha256:03303863…86e4` |
| F19 | go1.27.4 linux-amd64 tarball sha256 `7226736c…4840` | `https://go.dev/dl/?mode=json&include=all`, then `sha256sum -c` in the container | matches |
| F20 | `actions/download-artifact` v8.0.2 is commit `9000827c…8333` | `gh api repos/actions/download-artifact/git/ref/tags/v8.0.2` | pinned |
| F21 | `Upholds=` on tetragon.service starts a `BindsTo=` unit again after Tetragon's automatic restart; it also restarts it after a plain `systemctl stop`; `mask --runtime` keeps it stopped; a daemon-reload with Tetragon active starts it | host V9, V9.0, V11 (run 46257083891, Ubuntu 24.04 systemd) | confirmed (ADR 0045) |
| F22 | Timings after `kill -9` with `RestartSec=1`: Tetragon active 2408 ms, persisted policy enforcing 3156 ms, GetHealth running 4557 ms | host V9 (run 46257083891) | ADR 0046 |
| F23 | A directory-loaded policy's domain is `static`; gRPC without a domain is `grpc`; only `sensors` is reserved | v1.8.0 source (`a5a6678`): `pkg/tracingpolicy/tracingpolicy.go:10`, `generictracingpolicy.go:41`, `pkg/server/server.go` `GRPCTracingPolicy.TpDomain`, `pkg/sensors/collection.go` `newCollectionKey` | J2 adoption keys on it |
| F24 | `ListTracingPolicies` returns no policy content and no source path | v1.8.0 `api/v1/tetragon/sensors.proto` `TracingPolicyStatus`; `pkg/sensors/handler.go` `listPolicies` | J2 condition 2 uses the persisted file and the `static` domain |
| F25 | `DeleteTracingPolicy` deletes by (name, namespace, domain); domain `static` reaches a directory-loaded copy | v1.8.0 `pkg/server/server.go:327`, `pkg/sensors/handler.go:172`; e3 S14.3 on the real binary | see section 3 |
| F26 | GetHealth reports RUNNING only after the policy directory is loaded; gRPC is served earlier | v1.8.0 `cmd/tetragon/main.go` (`loadTpFromDir`, then `health.SetReady`); host V9: enforcing 1.4 s before `running` | the settle waits for both |
| F27 | v1.8.0 has `--persist-grpc-policies` (default false), restoring gRPC policies with their domain | `pkg/option/flags.go:654`, `cmd/tetragon/main.go` `restoreGRPCPolicies` | not used; section 9.2 Q1 |
| F29 | `semodule` refuses a module that re-declares a type the policy has (`Re-declaration of type tetragon_t`), and `dnf install` still exits 0 when `%post` exits 1 | rpm-install J4 (run 46258500124) | the error is in dnf's output and `semodule -l` lacks the module; install.md says what to do |
| F28 | v1.8.0 defaults: `server-address` `localhost:54321`, `health-server-address` `:6789`, `metrics-server` empty | `pkg/option/flags.go:562-565, 648` | relay-probe's exposure check (J4) |

## Progress log

- 2026-11-28 `2616995`: closing review and 8a prompt committed; local `make ci` on
  darwin green except two darwin-only artifacts (golangci-lint `unused` on code used only
  by `_linux.go` files: `GOOS=linux golangci-lint run` reports 0 issues; internal/tetra
  coverage 87.0% because its `_linux.go` files don't compile on darwin). GitHub (Linux)
  run 46198360891 on `9ebb1d7` green.
- 2026-11-29 `6041571`, `53bb961`, `d399ecd`, `f64074c` (Part A: H2, H3, H5, H6): run
  46215579568: **ci ✓, bench ✓, integration ✓, tetragon-memory ✓, e3 ✓.**
- 2026-11-29 `c2d9661`, `6246f6b`, `eaea435` (B1 IP-literal endpoints, ADR 0043; B2
  generator, unit without `10.20.0.0/24`, e3 GEN): run 46215934589: **ci ✓, bench ✓,
  integration ✓, tetragon-memory ✓, e3 ✓ (GEN PASS, every S/T/P scenario PASS).**
- 2026-11-29 `cca5669`, `f866152` (C6 build flavor; packaging, SELinux module,
  install.md, packaging workflow): packaging 46220921983: rpm ✗ (`pkgconfig(systemd)` is
  needed by the build).
- 2026-11-29 `5b1bf26` (BuildRequires): packaging 46221036588: rpm ✓ (REPRO OK, SYMBOLS
  OK, lab `-tags=testca`), rpm-install ✗ (the module failed to link with expand-check=1:
  a base-policy rule gives every daemon `systemd_notify_exec_t` execute), tetragon-host ✗
  (my test passed a relative RPM path after `cd /`, so nothing was unpacked; V1 flags all
  present; V9: the BindsTo= unit stays inactive).
- 2026-11-29 `7ceb09f`, `86e0323`, `199e5b5`, `da05973` (lab.md; `tetragon_unit_present`;
  ADR 0044; violation listing): packaging 46221393153: rpm-install ✗ with the full
  neverallow violation list (all base-policy attribute grants); lab installs with the
  SELinux package.
- 2026-11-29 `43f5d1b` (neverallow exclusions, security file type, `/var/run` fcontexts,
  no `auth_read_passwd`, unpack fix, canary fix, e3 S14): packaging 46221793157:
  rpm-install ✗ (more attribute grants; `systemd_socket_proxyd_t` connectto), fcontexts
  and ports ✓; tetragon-host: V3–V7 ✓, **V8 socket race found** (`socket after restart:
  root root 660`), V8.1 canary not killed after `kill -9`, V10 rules not yet loaded
  cleanly.
- 2026-11-29 `24902a1` (all attribute write grants excluded; connectto by sesearch):
  packaging 46222185337: **"the module links against the targeted policy with every
  neverallow checked"**; one relay_t-sourced connectto left.
- 2026-11-29 `a9c527d` (stale-socket `ExecStartPre`; audit never/always; V8.0/V8.3):
  packaging 46222581750: socket re-applied after every restart ✓; V8.0 (SIGTERM), V8.1,
  V8.3 canary not killed with Tetragon down (journal: `Unloading sensor generic_kprobe`
  on SIGTERM); audit rules load.
- 2026-11-29 `23b1fd2`, `7f48362` (proxyd check; pin diagnostics): packaging
  46222958368: **rpm ✓, rpm-install ✓**; tetragon-host: after `kill -9`, 15 kprobe links
  and 21 programs stay attached, yet the canary is not killed (F7); V10 no records on the
  runner.
- 2026-11-29 `1972b23` (keep-sensors as a recorded finding; matchpathcon listing; audit
  evidence): packaging 46223326115: **rpm ✓, rpm-install ✓**, tetragon-host ✗ only on the
  two audit-record checks (the kernel accepted every rule; the runner records no syscall
  event at all, F14b). Superseded ci runs 46220922076 … 46222958424 canceled (runner
  contention); ci on `1972b23`: run 46223326267 (result below).
- 2026-11-29 `1972b23`: ci run 46223326267: **ci ✓, bench ✓, integration ✓**,
  **tetragon-memory ✓**, **e3 ✗**: GEN, S1–S13, P4-RSS, P5, T-S2, T-S3, T-S5,
  NO_SIGSYS PASS. **S14 FAIL** (S14.1 finding: canary not killed with Tetragon down;
  BindsTo= left relayd inactive; **S14.2: `e3-canary-v1-6ca3d5c1` loaded twice after the
  restart, one `drift_detected`**, canary killed after the reconcile). T-S1, T-S4, T-S7
  FAIL as collateral: they run after S14 and passed in run 46215934589 without it.
- 2026-11-29 (this commit): S14 generic and moved before S4; the audit-record checks are
  8b items (F14b); report with Q1, Q4, Q5. **Session stops here for the architect's
  decisions on Q1 (BindsTo), Q4 (keep-sensors-on-exit) and Q5 (duplicate after a Tetragon
  restart).** Packaging run 46227831125 on `729dbc9`: **rpm ✓, rpm-install ✓,
  tetragon-host ✓** (RPMs, SBOM and SHA256SUMS as the artifact). The ci run on `729dbc9` is
  recorded at the start of the next session; e3 is expected red only on S14 (Q5).
- 2026-11-29 `729dbc9` (session 2 start): ci run 46227831149: **ci ✓, bench ✓,
  integration ✓, tetragon-memory ✓, e3 ✗**: S1–S13, S4, T-S1–T-S5, T-S7, P4-RSS, P5,
  NO_SIGSYS PASS (T-S1, T-S4, T-S7 back to PASS with S14 moved before S4). **S14 FAIL**
  (Q5, as expected). **GEN FAIL, new**: the runner's systemd printed `IPAddressDeny=any`
  as `::/0 0.0.0.0/0`, and GEN's check required `0.0.0.0/0` first. The allow-list, the
  fail-closed and the restore checks all passed. ci run 46228291702 on `74096af` gives the
  same result. Architect decisions committed as docs/reviews/step-08a-decisions.md
  (`0f968f5`). The GEN check now tests each prefix on its own.
- 2026-11-29 `0f968f5`, `29ca26a`: architect decisions committed; GEN's `IPAddressDeny`
  check takes the prefixes in either order.
- 2026-11-29 `48505f5` (J1: Upholds drop-in, RestartSec=1, ADR 0045, host V9 timings, V11):
  packaging 46257083891: **rpm ✓, rpm-install ✓, tetragon-host ✓**. V9: Tetragon and relayd
  active again 2408 ms after `kill -9`, the persisted policy enforcing at 3156 ms,
  GetHealth running at 4557 ms. V11: a plain stop is undone by Upholds; `mask --runtime`
  holds. V9.0: the package's daemon-reload starts relayd with Tetragon running.
- 2026-11-29 `b157533`, `8263773`, `4ce10df` (J2: adoption, settle, foreign alert; S14
  rewritten): packaging 46257980319 ✓; its ci run was cancelled in favour of the next one.
- 2026-11-29 `4ef5e3a`, `9cb16b3` (J4: exposure fact, `TETRAGON_EXPOSED`, `%post selinux`,
  ADR 0044 Accepted): packaging 46258500124: **rpm ✓, rpm-install ✓** (the stand-in module
  is refused with `Re-declaration of type tetragon_t` and `%post` reports it; dnf exits 0,
  F29), **tetragon-host ✓** (V4b: `no` as shipped, `yes ["[::]:6789"]` under a site
  `TETRAGON_HEALTH_SERVER_ADDRESS`; V9 2825/2771/3069 ms). ci 46258500158: **ci ✗** on the
  coverage gate (internal/hostprobe 88.2 %).
- 2026-11-29 `328182e`, `5237b2c`, `253553a` (ADR 0046; ADR 0043 Accepted; the
  hostprobe accessor test): ci 46259094705: **ci ✓, bench ✓, integration ✓,
  tetragon-memory ✓, e3 ✗ only on S14**. The enforce bundle was refused by G5 (no monitor
  history: the test's fault). The adoption itself worked on the real binary:
  `e3-admin-kill-v1-2404418c` came back in domain `static` and was adopted. But
  `policy_adopted` was audited every cycle, and S14's settle timing picked up a record
  from before the kill. GEN, S3 (J4 `tetragon_exposed=no`) and everything else PASS.
- 2026-11-29 `0ec5154`, `23b2a7a` (adoption audited once; S14 monitor → enforce → drop;
  report section 9 answered, F21–F29): ci 46264830685: **ci ✓, bench ✓, integration ✓,
  tetragon-memory ✓, e3 ✓: GEN, S1–S14, S4, T-S1–T-S5, T-S7, P4-RSS, P5, NO_SIGSYS
  PASS.** S14 after `kill -9`: Tetragon active at 2660 ms, canary killed again at 2848 ms,
  relayd started by Upholds at 4639 ms, settled at 5625 ms, `e3-s14-canary-v1-ee1f6ec6`
  adopted at 5626 ms. One copy (`static`), no drift, no foreign record. A later bundle
  unloaded it and removed its file (S14.3). S14.2 FINDING (recorded, ADR 0046): canary
  not killed while Tetragon was down. Packaging 46264830680: **rpm ✓, rpm-install ✓,
  tetragon-host ✓.**
- 2026-11-29 (this commit): ADR 0045 Accepted with the e3 timings; ADR 0046's table
  complete. **Definition of done for 8a met:** ci, bench, integration, e3 (S1–S14),
  tetragon-memory and packaging green on `23b2a7a`; ADRs 0043, 0044, 0045 (J1) and 0046
  (J3) Accepted. Next: 8b on the lab VM (docs/lab.md).

