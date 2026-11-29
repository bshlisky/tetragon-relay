# ADR 0045: Tetragon's unit upholds relayd, and restarts after 1 s

## Status

Accepted (docs/reviews/step-08a-decisions.md J1, option (b) approved; measured below in
packaging runs 46257083891 and 46258500124 and e3 S14 in ci run 46264830685). Amends
architecture 8.7.

## Context

relayd's unit has `BindsTo=tetragon.service` and `After=tetragon.service` (architecture
8.7), so relayd never runs without Tetragon. On a real systemd host, when Tetragon is
killed and its unit's `Restart=on-failure` brings it back, systemd stops the bound unit and
**does not start it again** (step 8a report F11; host test V9 in runs 46221036588,
46221793157 and 46222581750). After any Tetragon crash, relayd stayed down until someone
started it: no reconcile, no heartbeat, no telemetry.

The pinned tarball's `tetragon.service` restarts Tetragon with `RestartSec=5`. In v1.8.0,
enforcement by a `matchBinaries` selector stops when Tetragon exits and doesn't return
until Tetragon is ready again (ADR 0046). So the restart delay is part of the enforcement
gap.

## Decision

1. The relay package ships a second `tetragon.service` drop-in,
   `/usr/lib/systemd/system/tetragon.service.d/55-tetragon-relay-upholds.conf`:

   ```ini
   [Unit]
   Upholds=tetragon-relay.service
   [Service]
   RestartSec=1
   ```

   systemd.unit(5): "as long as this unit is up, all units listed in Upholds= are started
   whenever found to be inactive or failed, and no job is queued for them". `Upholds=`
   arrived in systemd 249; RHEL 9 ships 252.
2. relayd's unit keeps `BindsTo=tetragon.service` and `After=tetragon.service`. Together
   these give: relayd never runs without Tetragon (BindsTo stops it), and it runs whenever
   Tetragon is up (Upholds starts it again).
3. The drop-in is a file of its own, not part of `50-tetragon-relay.conf`, so e3 can
   install the shipped file verbatim on its own Tetragon unit for S14. e3 can't use the
   whole 50- drop-in, which points Tetragon at the package's option directory.
4. After a restart, relayd waits for Tetragon to report ready and for its loaded policy
   set to settle before the first reconcile (J2, `apply.WaitSettled`).

## Measurements

From the packaging workflow's host test V9 (real tarball unit, real drop-ins, relayd's
real `[Unit]` section with `ExecStart` replaced by `sleep infinity`), and e3 S14 (the real
relayd, with this drop-in on e3's Tetragon unit). Milliseconds after `kill -9` of
Tetragon:

| Step | Host V9, run 46257083891 | Host V9, run 46258500124 | e3 S14, run 46264830685 |
| --- | --- | --- | --- |
| Tetragon active again (systemd) | 2408 | 2825 | 2660 |
| new socket root:tetragon-relay 0660 | (measured the old socket) | 2825 | n/a |
| GetHealth `running` | 4557 | 3069 | n/a |
| relayd started again by `Upholds=` (e3: the real relayd, active after its ExecStartPre lines and READY=1) | 2408 | 2825 | 4639 |
| a persisted kill policy enforces again (canary killed) | 3156 | 2771 | 2848 |
| relayd settled (`tetragon_settled`) and adopted its copy (`policy_adopted`) | n/a | n/a | 5625, 5626 |

`BindsTo=` stopped relayd 14 ms and 69 ms after the kill. relayd never became active before
Tetragon did. The socket's permissions are in place by the time the unit is active
(`ExecStartPost` runs before that), so relayd's first dial finds a usable socket.

## Consequences

- **An operator can't stop relayd with `systemctl stop tetragon-relay` alone** while
  Tetragon runs: `Upholds=` starts it again (host test V11.1). To keep it stopped, use
  `systemctl mask --runtime tetragon-relay` and then `systemctl stop tetragon-relay`;
  `unmask --runtime` undoes it (V11). docs/install.md says so. `systemctl disable
  tetragon-relay` has no effect while the package is installed.
- **Installing the package on a host with Tetragon running starts relayd** once systemd
  reloads its units, before relay.yaml has been edited (V9.0 records what systemd does).
  The example relay.yaml fails validation, so relayd exits, its `Restart=always` retries
  it, and systemd's start rate limit eventually leaves it `failed`. Nothing is enforced
  or sent in that state. docs/install.md says to configure, then
  `systemctl reset-failed tetragon-relay` and start it.
- A relayd that keeps failing doesn't affect Tetragon: `Upholds=` is one-way, and
  nothing in Tetragon's unit depends on relayd.
- Uninstalling removes both drop-ins (`rpm -e` test), so Tetragon goes back to its own
  unit, with `RestartSec=5`.
