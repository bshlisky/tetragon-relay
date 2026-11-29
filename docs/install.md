# Installing tetragon-relay on RHEL 9

For the operator who installs relayd on a RHEL 9 host. Step 8a; checked on the lab VM
in step 8b (docs/lab.md).

## 1. Prerequisites

| Requirement | Check |
| --- | --- |
| RHEL 9 (x86_64), Secure Boot on | `mokutil --sb-state` says `SecureBoot enabled`; kernel lockdown `integrity` (`cat /sys/kernel/security/lockdown`) |
| SELinux enforcing, targeted policy | `getenforce` says `Enforcing` |
| A TPM 2.0 or vTPM at `/dev/tpmrm0` | `ls -l /dev/tpmrm0` (group `tss`, mode 0660) |
| Tetragon **v1.8.0** from the pinned release tarball, sha256 `e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59` | `tetragon --version`; `systemctl cat tetragon.service` shows `/usr/lib/systemd/system/tetragon.service` |
| auditd running | `systemctl is-active auditd` |
| The host's UUID in inventory, its management IPs, the controller, collector and SPIRE addresses | from the platform team |

Install Tetragon first. Its own installer puts the unit at
`/usr/lib/systemd/system/tetragon.service` and the binary at `/usr/local/bin/tetragon`
(verified for v1.8.0 in step 8a, report section 13):

```sh
curl -fLO https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz
echo "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59  tetragon-v1.8.0-amd64.tar.gz" | sha256sum -c -
tar -xzf tetragon-v1.8.0-amd64.tar.gz
sudo ./tetragon-v1.8.0-amd64/install.sh
```

Do not edit Tetragon's files. The relay package configures Tetragon only through
drop-ins (section 3).

## 2. Install the package

Production:

```sh
sudo dnf install ./tetragon-relay-0.8.0-*.x86_64.rpm ./tetragon-relay-selinux-0.8.0-*.noarch.rpm
```

**Lab only:** `tetragon-relay-lab` instead of `tetragon-relay`. It conflicts with the
production package, its relayd is the test-enrollment build, it logs `build_flavor=lab`
at every start, and production controllers reject it. Never install it on a production
host.

The package warns if `tetragon.service` is missing. relayd's unit has
`BindsTo=tetragon.service` and can't start without it.

## 3. What the package puts on the host

Section 11 of docs/reports/step-08a.md has the full table (owner, mode, SELinux type,
reason). In short:

- relayd and relay-probe in `/usr/libexec/tetragon-relay/`; the unit
  `tetragon-relay.service`; the network allow-list generator in
  `/usr/lib/systemd/system-generators/`;
- the `tetragon-relay` user and group (sysusers.d), and the state, spool and
  persisted-policy directories (tmpfiles.d);
- `/etc/tetragon-relay/relay.yaml`, an example that **fails validation until you edit
  it**, and an empty `/etc/tetragon-relay/trust/`;
- the relay's Tetragon options in `/usr/lib/tetragon-relay/tetragon.conf.d/` (unix
  socket only, health and metrics servers off, keep sensors on exit, no environment
  collection), read through a `tetragon.service` drop-in
  (`/usr/lib/systemd/system/tetragon.service.d/50-tetragon-relay.conf`) that also sets
  `MemoryHigh=2G`, `OOMScoreAdjust=-900` and the socket's group and mode;
- a second `tetragon.service` drop-in,
  `/usr/lib/systemd/system/tetragon.service.d/55-tetragon-relay-upholds.conf`, with
  `Upholds=tetragon-relay.service` and `RestartSec=1` (ADR 0045). relayd is started
  whenever Tetragon is up, including after Tetragon crashes and restarts, and Tetragon
  restarts 1 s after a crash instead of 5 s. relayd's own unit keeps
  `BindsTo=tetragon.service`, so relayd never runs without Tetragon;
- a baseline self-protection TracingPolicy,
  `/etc/tetragon/tetragon.tp.d/tetragon-relay-self-protection.yaml` (observe only;
  not managed by relayd);
- auditd rules, `/etc/audit/rules.d/tetragon-relay.rules`.

**The relay's Tetragon options override yours.** The relay's option directory is read
after `/etc/tetragon/tetragon.conf.d/` and `/etc/tetragon/tetragon.yaml` (ADR 0044). An edit
there to `server-address`, `health-server-address`, `metrics-server`,
`keep-sensors-on-exit`, `release-pinned-bpf` or `enable-process-environment-variables`
has no effect. A flag or a `TETRAGON_*` variable in a site drop-in still wins over the
relay's files. relay-probe checks the effective result on the running Tetragon every
time relayd starts (`tetragon_exposed` in the host facts; step-08a-decisions.md J4):
Tetragon must have no TCP listener except a health or metrics server on loopback, and
its gRPC server must be the unix socket. Anything else raises the high-severity alert
`TETRAGON_EXPOSED` on every connection. relayd still enforces, because refusing would
lower protection, not raise it.

A site that needs a bigger Tetragon memory bound adds its own drop-in, for example
`/etc/systemd/system/tetragon.service.d/60-site.conf` with `[Service]` and
`MemoryHigh=4G`. Size it from the heartbeat's `tetragon_memory_current`.

## 4. Configure

1. Edit `/etc/tetragon-relay/relay.yaml`. Replace every `REPLACE` value. Endpoints are
   **IP literals only** (`10.20.0.10:8443`, `[fd00:20::10]:8443`), never host names
   (ADR 0043): relayd does no DNS lookups, and the network allow-list is derived from
   these addresses. Keep the file `root:tetragon-relay`, mode `0640`.
2. Install the trust root the platform team gives you as
   `/etc/tetragon-relay/trust/root.json` (`root:root`, `0644`), and the SPIRE trust bundle
   at the path `identity.trust_bundle` names.
3. **Run `sudo systemctl daemon-reload`.** This reruns the generator, which writes one
   `IPAddressAllow=` per endpoint into
   `/run/systemd/generator/tetragon-relay.service.d/50-network.conf`. Do this after
   **every** edit of relay.yaml. Without it relayd runs with the old allow-list, and
   connections to new addresses fail closed. If relay.yaml is invalid, the generator
   writes nothing and relayd can reach no address. The reason is in the kernel log:
   `journalctl -k | grep tetragon-relay-generator`.
4. Ports. The SELinux package labels tcp/8443, 4317 and 8081 for the relay. If your
   controller, collector or SPIRE server listens elsewhere:

   ```sh
   sudo semanage port -a -t relay_ctrl_port_t  -p tcp <controller-port>
   sudo semanage port -a -t relay_otlp_port_t  -p tcp <collector-port>
   sudo semanage port -a -t relay_spire_port_t -p tcp <spire-port>
   ```

   (`-m` instead of `-a` if the port already has a type.)
5. Restart Tetragon so it picks up the relay's drop-in and runs in `tetragon_t`, then
   start relayd. The SELinux package relabels the paths whose contexts it changes; check
   that `/usr/local/bin/tetragon` is `tetragon_exec_t` (`ls -Z`) and `restorecon -v` it
   if not (ADR 0044):

   ```sh
   sudo restorecon -v /usr/local/bin/tetragon
   sudo systemctl restart tetragon.service
   sudo systemctl reset-failed tetragon-relay.service
   sudo systemctl enable --now tetragon-relay.service
   ```

   If Tetragon was already running when you installed the package, systemd started
   relayd straight away (`Upholds=`, ADR 0045) with the unedited example relay.yaml.
   relayd refused it and exited, and after a few retries systemd left the unit
   `failed`. `reset-failed` clears that.

### Stopping relayd

While Tetragon runs, `systemctl stop tetragon-relay` doesn't keep relayd stopped:
Tetragon's unit upholds it and starts it again at once. To stop it for maintenance:

```sh
sudo systemctl mask --runtime tetragon-relay.service
sudo systemctl stop tetragon-relay.service
# ... later:
sudo systemctl unmask --runtime tetragon-relay.service
sudo systemctl start tetragon-relay.service
```

`--runtime` masks it only until the next boot. While relayd is stopped, Tetragon keeps
enforcing the persisted relay policies, and the controller sees the heartbeat stop
(SILENT, then LOST).

## 5. Check that it works

- `systemctl show tetragon-relay -p IPAddressAllow` lists exactly your endpoints.
- `stat -c '%U:%G %a %C' /var/run/tetragon/tetragon.sock` shows
  `root:tetragon-relay 660` and type `tetragon_var_run_t`.
- `ss -ltnp | grep tetragon` prints nothing: Tetragon has no TCP listener.
- The journal: `journalctl -u tetragon-relay -o cat`. Every line is one JSON audit
  record. Expect, in order: `build_flavor` (`build_flavor=production`), `trust_root`,
  `identity`, then `state_transition` lines up to `STEADY`. Any `host_facts` record
  means relay-probe's facts were missing or stale, and enforcement bundles will be
  refused.
- Host facts: `sudo cat /run/tetragon-relay/host-facts.json`. They include the
  kernel's enforcement capabilities, SELinux mode, Secure Boot and lockdown state, the
  Tetragon binary's sha256, `tetragon_env_collection` (must be `off`) and
  `tetragon_exposed` (must be `no`; `tetragon_tcp_listeners` and
  `tetragon_exposed_detail` say what was found).
  `sudo /usr/libexec/tetragon-relay/relay-probe --report` prints the same facts for a
  human.
- The controller's view: the heartbeat carries the scopes' epochs, the loaded-policy
  digest, Tetragon's health and memory, and the telemetry backlog.
- SELinux: `ps -eZ | grep -E 'relayd|tetragon'` shows `relay_t` and `tetragon_t`;
  `ausearch -m AVC -ts recent` should be empty.

### SELinux: Tetragon's types already defined

The `tetragon_relay` module declares `tetragon_t`, `tetragon_exec_t` and
`tetragon_var_run_t` (ADR 0044). If this host's policy already declares one of them, for
example from a Tetragon SELinux policy installed some other way, `semodule` refuses the
module with a re-declaration error. The `tetragon-relay-selinux` package then reports
`ERROR: the tetragon_relay SELinux module is NOT installed` and its scriptlet fails.
relayd's Tetragon checks (socket label `tetragon_var_run_t`, peer domain `tetragon_t`) would
then rest on types this package doesn't control, so don't run relayd that way:

1. Find which module declares the type: `sudo sesearch -T -s tetragon_t` and
   `sudo semodule -lfull | grep -i tetragon`.
2. If that module is a leftover, remove it (`sudo semodule -r <name>`), then reinstall
   the package: `sudo dnf reinstall tetragon-relay-selinux`.
3. If it is a Tetragon policy your site maintains, keep it and stop here. Tell the platform
   team: the relay module has to be rebuilt to require those types instead of
   declaring them. That is a change to this package.

## 6. journald Forward Secure Sealing

relayd's audit trail is the journal. Seal it so truncation or edits are detectable
(architecture 8.11):

```sh
sudo journalctl --setup-keys
```

This prints a **verification key** and a QR code. The sealing key stays on the host
(`/var/log/journal/<machine-id>/fss`). **Copy the verification key off the host** into the
platform team's secret store, with the host UUID. Never leave it on the host: whoever has
it can check the seal, but an attacker on the host must not be able to re-seal edited
logs. Verify later with
`journalctl --verify --verify-key=<key>`. `Storage=persistent` and `Seal=yes` in
`/etc/systemd/journald.conf` (both RHEL 9 defaults when `/var/log/journal` exists).

## 7. Confined administrators

The SELinux module's `neverallow` rules stop every confined domain from writing the
persisted relay policies, but root in `unconfined_t` can still do anything. Map
administrators to `staff_u` and give them `sysadm_r` through sudo, so interactive root is
not `unconfined_t`:

```sh
sudo semanage login -a -s staff_u <admin-user>
echo '<admin-user> ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r ALL' | sudo tee /etc/sudoers.d/<admin-user>
```

Test it in a second session before you log out.

## 8. Uninstall

```sh
sudo systemctl disable --now tetragon-relay.service
sudo dnf remove tetragon-relay tetragon-relay-selinux
```

Removing the package:

- stops relayd and removes every persisted relay-managed policy from
  `/etc/tetragon/tetragon.tp.d/relay/`;
- removes the relay's Tetragon drop-in and options, the self-protection policy and the
  audit rules;
- restarts Tetragon, so it runs with its own settings again and without relay policies.
  The restart also drops sensors kept by keep-sensors-on-exit: the new Tetragon starts
  with its default `release-pinned-bpf=true`, which removes the old instance's pins;
- removes the SELinux module and the relay port labels.

The state in `/var/lib/tetragon-relay` and the spool stay until you delete them. An edited
relay.yaml is kept as `relay.yaml.rpmsave`. The `tetragon-relay` user stays (sysusers.d
users are never removed).

## 9. Upgrade and downgrade

Upgrades keep relay.yaml (`%config(noreplace)`) and the state. **A downgrade means
re-enrollment**: an older relayd treats a store index written by a newer one as tampered
(step 7b deviation 5), refuses to use it and enters tampered mode. To go back a version,
uninstall, delete `/var/lib/tetragon-relay` and the spool, install the older package and
enroll the host again.
