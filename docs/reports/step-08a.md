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

(table filled at the end)

## 12. The SELinux rules

(filled at the end)

## 13. External facts verified

(filled at the end)

## Progress log

- 2026-11-28 `2616995`: closing review and 8a prompt committed; local `make ci` on
  darwin green except two darwin-only artifacts (golangci-lint `unused` on code used only
  by `_linux.go` files: `GOOS=linux golangci-lint run` reports 0 issues; internal/tetra
  coverage 87.0% because its `_linux.go` files don't compile on darwin). GitHub (Linux)
  run 46198360891 on `9ebb1d7` green.
