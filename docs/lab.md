# Lab VM checklist (step 8b)

Step 8b installs relayd on the lab VM and fixes what that finds. This is the list to
follow, in order. Record every result as pasted output in docs/reports/step-08b.md. A
check that fails is fixed and re-run, or reported, never skipped.

## 0. The VM

- RHEL 9.x (record `cat /etc/redhat-release`, `uname -r`), x86_64.
- Secure Boot on (`mokutil --sb-state`), lockdown `integrity`.
- SELinux **enforcing**, targeted (`getenforce`, `sestatus`).
- A vTPM at `/dev/tpmrm0` (`ls -lZ /dev/tpmrm0`, `tpm2_getcap properties-fixed` if
  tpm2-tools is installed).
- auditd running; journald persistent.
- Snapshot the VM here. Several checks below are destructive.

## 1. The integration suite on RHEL 9

```sh
TETRAGON_TARBALL_SHA256=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 scripts/e2e-rhel9.sh
```

It has never run on RHEL (step 3 report, section 13). Record the kernel, the outcome of
every test, and the host facts it prints.

## 2. Tetragon from the pinned tarball, then the lab RPM

1. Install Tetragon with the tarball's `install.sh` (docs/install.md section 1).
2. `dnf install tetragon-relay-lab-*.x86_64.rpm tetragon-relay-selinux-*.noarch.rpm`
   (the CI artifact of the packaging workflow; check `SHA256SUMS`).
3. `restorecon -Rv /usr/local/bin/tetragon /run/tetragon` (the binary predates the
   module), restart Tetragon, then check `ps -eZ | grep tetragon` shows `tetragon_t` and
   the socket is `tetragon_var_run_t`.
4. Configure (install.md section 4) with the lab controller's IP literals, enroll with
   the lab enrollment flow, `daemon-reload`, start.
5. The checks of install.md section 5, every one, with output.

## 3. The E3 scenarios against the real host

Run `scripts/e3-run.sh` against the installed package where it applies. It installs its
own copy of the unit in `/etc/systemd/system` and its own drop-ins, so on the lab VM run
it with the packaged unit left in place and note each difference. Scenarios:

| Scenario | On the VM | Notes |
| --- | --- | --- |
| GEN, S1–S6 | yes | The unit, the generator, start/stop, DEGRADED, watchdog. |
| S7–S13, P5 | yes | Bundles, rollback, trust update, tampered mode. P5's flood needs the lab controller. |
| T-S1–T-S7 | yes | Telemetry to the lab collector. |
| P4-RSS, P4-TUNING, T-S6 | yes, report only | Real numbers for ADR 0041 on RHEL. |
| S4 | last | Revocation is terminal for the store. |

## 4. SELinux under every scenario

Before section 3: `semodule -DB` (show dontaudit), `ausearch -m AVC,USER_AVC -ts boot`
empty or recorded. After every scenario: `ausearch -m AVC -ts recent` and
`audit2allow -a -M relay8b` as a **record**, not a fix. Each denial gets one of:

- a rule added to `packaging/selinux/tetragon_relay.te` with its reason (the report's
  section 12 lists the rules step 8a expects to move), or
- a code change so relayd doesn't need it, or
- a finding for the architect.

Never `permissive` the domain to make a scenario pass, and never widen a rule beyond
what one denial needs. Run once more with `semodule -B` (dontaudit back on) at the end.

## 5. Investigations

| Item | From | What to measure |
| --- | --- | --- |
| H3: missing parents | step-07b closing review | `missing_parent=` in every `health_window_stats` audit record over all scenarios and an idle hour. How often a `Post` event lacks its parent decides whether it should make the window unverifiable. |
| H4: sentinel lag | step-07b closing review | Sentinel `p50_ms`/`max_latency_ms` in `health_window_stats`, idle and under P5's flood. CI saw 0 ms in the memory job and 28–30 s in P5. Don't tune anything; record. |
| Metrics on a unix socket | F2 | Whether `--metrics-server unix:///...` works in v1.8.0. If it does, relayd could read Tetragon's drop counters without a TCP listener. |
| keep-sensors-on-exit, the mbset hypothesis | step 8a Q4 | On the CI kernel, a `matchBinaries` Sigkill policy stopped enforcing once Tetragon exited, though after `kill -9` its programs stayed attached. On RHEL: repeat the packaging workflow's V8.0/V8.1/V8.3, then the same with a Sigkill policy that matches only on an argument (e.g. `security_file_open` on a canary file path, no `matchBinaries`). If that one keeps killing, the `tg_mbset_map` hypothesis holds. |
| keep-sensors-on-exit | step 8a C3 | The packaging workflow's V8 on RHEL: `kill -9` Tetragon, the canary is killed while it is down, then relayd reconciles after the restart with no duplicate policy and no drift-alert loop. Also V9: what systemd does to relayd (`BindsTo=`) when Tetragon is killed and restarted. |
| Real-vTPM enrollment | step 5 | SRK and NV counter provisioning by relay-probe, store sealing, host signing key, on the VM's vTPM (not swtpm). Reboot, and check the store opens and the counter matches. |
| auditd rules | step 8a C5 | `augenrules --check`, `auditctl -l`, then trigger each rule (a `bpf()` call by another binary, a write under `/etc/tetragon-relay`, a drop-in in `/etc/systemd/system`) and `ausearch -k tetragon-relay-*`. |
| Self-protection policy | step 8a C3 | Its three hooks fire on RHEL's kernel (signal and ptrace targeting relayd and Tetragon, a write to their config); count the events per hour on an idle host. |
| Journal sealing | install.md section 6 | `journalctl --setup-keys`, then `journalctl --verify` with the key. |
| Confined admin | install.md section 7 | As `staff_u`/`sysadm_r` root, a write to `/etc/tetragon/tetragon.tp.d/relay/` is denied. |
| Uninstall | install.md section 8 | `dnf remove`; relay policies gone from Tetragon (`tetra tracingpolicy list`), no kept sensors in `/sys/fs/bpf`, module and port labels gone. |
| Downgrade | install.md section 9 | Install the previous build over a newer store: tampered mode, as documented. |
