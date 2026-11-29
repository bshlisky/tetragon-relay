# tetragon-relay — new session: Step 8a (packaging: RPM, SELinux module, Tetragon and host configuration)

You are continuing an existing, security-critical project; the repository is the source of
truth. Repo: https://github.com/bshlisky/tetragon-relay (main).

## Binding context
- The working agreement in docs/prompts/step-04b.md (Part 0) applies: the session-size
  rule, "never widen production privileges to make a test pass", no guessing about
  external behavior (verify on the real binary or stop and ask), and the progress-log
  rule.
- Read these before you start:
  - docs/architecture.md sections 8.8, 8.9, 8.11, 8.12, 9 and 11.7
  - packaging/systemd/tetragon-relay.service and its unit test
  - docs/reports/step-06a.md section 9 (the drop-in table)
  - ADRs 0023–0042
  - the attached step-07b-closing-review.md
- State: step 7b is closed at 9ebb1d7. relayd's behavior is complete for the lab:
  control stream, apply with a fail-closed health window, trust updates, reconcile,
  alerts, and signed telemetry.

  Nothing is packaged yet. The only artifacts are the unit file and the CI harnesses.
- **The goal of 8a:** everything needed to install relayd on a RHEL 9 host, **built and
  checked in CI**. Step 8b (a later session) installs it on the lab VM with SELinux
  enforcing and a vTPM, and fixes what that finds. GitHub's runners have no SELinux and
  no RHEL, so 8a builds in a RHEL 9-compatible container (UBI 9 or Rocky 9). Whatever
  CI can't run must still be built and statically checked here.

## First actions
1. Commit the attached files verbatim, with the progress-log line for 9ebb1d7:
   - docs/reviews/step-07b-closing-review.md
   - docs/prompts/step-08a.md
2. Run `make ci` and confirm it is green.
3. Acknowledge with ≤ 12 bullets: your plan, and every external fact you'll need to
   verify:
   - how the pinned Tetragon v1.8.0 tarball installs its unit, and the unit's name and
     path;
   - the keep-sensors-on-exit flag;
   - the socket-permission options;
   - anything else.

   Say how you'll verify each one.

## Part A — Step 7b carry-overs (H2, H3, H5, H6 in the closing review)
A1. H2: config validation requires the four security event types.
A2. H3: in the health window, a kill action with a missing parent counts as an admin-path
    hit. A `Post` event with a missing parent is counted and reported but doesn't make the
    window unverifiable. Add unit tests for both.
A3. H5: `policy_epoch_regression` in chainverify and the contract.
A4. H6: re-verify the persisted telemetry policy's signature at startup.

## Part B — Configuration as one source of truth
B1. **Endpoints must be IP literals.** Config validation rejects host names in
    `controller.endpoints`, `collector.endpoints` and the identity server address.
    IPv4 and IPv6 are both accepted. Record this in an ADR: no DNS dependency, and the
    network allow-list can be derived from the config exactly.
B2. **A systemd generator for the network allow-list** (architecture note from the 6a
    review):
    - `/usr/lib/systemd/system-generators/tetragon-relay-generator` is a small Go
      binary that reuses `internal/config`'s parser and validation.
    - It reads `/etc/tetragon-relay/relay.yaml` and writes
      `<normal-dir>/tetragon-relay.service.d/50-network.conf`, holding one
      `IPAddressAllow=` per endpoint (/32 or /128).
    - Remove the hard-coded `IPAddressAllow=10.20.0.0/24` from the unit;
      `IPAddressDeny=any` stays.
    - **Fail closed:** if the config is missing or invalid, write nothing. relayd then
      can't reach anything, and the generator logs why to `/dev/kmsg`, because
      generators have no journal.
    - Follow the generator rules: no network, fast, writes only to the directory
      systemd passes, never fails the boot.
    - Unit-test it, and add it to E3: install it in the e3 job and drive the network
      allow-list through it instead of the hand-written drop-in.
    - Document `systemctl daemon-reload` after editing relay.yaml.

## Part C — The RPM
C1. A spec file, `packaging/rpm/tetragon-relay.spec`, built in CI in a `rockylinux:9` or
    UBI 9 container with `rpmbuild`. Build the binaries reproducibly: the pinned
    toolchain, `-trimpath`, and the existing reproducible-build check, applied to the
    RPM payload.
C2. Contents:

    | Path | What |
    | --- | --- |
    | `/usr/libexec/tetragon-relay/relayd` and `relay-probe` | production build: no test tags; assert this with the C4 symbol check |
    | `/usr/lib/systemd/system/tetragon-relay.service` | the unit |
    | the generator (B2) | |
    | `/usr/lib/sysusers.d/tetragon-relay.conf` | the user and group |
    | `/usr/lib/tmpfiles.d/tetragon-relay.conf` | `/var/lib/tetragon-relay`, `/var/spool/tetragon-relay` and `tp.d/relay`, with owners, modes and SELinux contexts |
    | `/etc/tetragon-relay/relay.yaml` | `%config(noreplace)`, an example with placeholders that **fails validation until edited**, so an unconfigured install never connects anywhere |
    | `/etc/tetragon-relay/trust/` | empty; the trust root is installed by the operator |
    | `/usr/share/doc/tetragon-relay/` | install.md and the contracts |

C3. **The Tetragon configuration we own** (architecture 9.1) ships in the same package,
    as drop-ins only. Never edit Tetragon's own files.
    - **`/etc/tetragon/tetragon.conf.d/` entries:**
      - the unix socket address;
      - the health server on `127.0.0.1` or disabled;
      - the metrics server disabled;
      - **no** `enable-process-environment-variables`.
    - **Keep sensors on exit:** first verify that the flag exists in v1.8.0
      (`--help`). If it exists, enable it: enforcement then survives a Tetragon crash or
      OOM, and reconcile re-asserts after a restart. Add an integration test:
      1. `kill -9` Tetragon; the canary is still killed while Tetragon is down;
      2. restart Tetragon; relayd reconciles with no duplicate policies and no drift
         alert loop.

      If the flag doesn't exist, stop and report.
    - **A `tetragon.service` drop-in** with `MemoryHigh=2G`, `OOMScoreAdjust=-900`, and
      socket group and mode. Use Tetragon's own option if it exists, otherwise the 8.9
      `ExecStartPost`.
    - **A baseline self-protection TracingPolicy** (8.11), in
      `/etc/tetragon/tetragon.tp.d/` but **not** under `relay/`, so it isn't
      relay-managed and isn't part of LKG. It observes, with `Post` only:
      - `ptrace` and signals targeting `relayd` and `tetragon`;
      - writes to their configs and state directories.

      Its events must count as security events, so add a test.
    - Uninstalling must remove our drop-ins and **unload relay-managed policies**,
      including pinned sensors if keep-on-exit is on. Document the uninstall procedure,
      and test `rpm -e` in the container where that is possible.
C4. **The Tetragon dependency.** The v1.8.0 tarball isn't an RPM, so there is no
    `Requires:`.
    - In `%pre` / `%post`, check that a unit named exactly `tetragon.service` exists
      (`BindsTo=` depends on it), and warn clearly if it doesn't.
    - relay-probe also checks it at every start and reports a missing unit as a host
      fact, which refuses enforce.
    - Verify how the pinned tarball's `install.sh` installs its unit (name and path)
      instead of guessing. CI currently writes its own `tetragon.service`; switch the
      e3 job to the tarball's real unit if that's possible.
C5. **The auditd rules** (9.2), in `/etc/audit/rules.d/tetragon-relay.rules`:
    - `bpf()` by anything other than the Tetragon binary;
    - writes under `/etc/tetragon*` and `/etc/tetragon-relay`;
    - changes to the relay unit and drop-ins.

    Check them with `auditctl -R` in the container if possible; otherwise flag them for
    8b.
C6. **A lab build**, `tetragon-relay-lab`, built from the same spec with the `testca` tag:
    - `Conflicts: tetragon-relay`;
    - its binary audits `build_flavor=lab` at startup, and `Hello` reports it;
    - the server contract says production controllers must reject the lab flavor
      (`agent_build_digest` allow-list).

    It exists only because the customer hasn't chosen SPIRE or IdM yet, so production
    relayd can't enroll. It must be impossible to mistake for the production package.

## Part D — The SELinux module (architecture 8.8)
D1. `packaging/selinux/tetragon_relay.{te,fc,if}`, built in CI with
    `selinux-policy-devel` (in the container), and shipped as an RPM subpackage,
    `tetragon-relay-selinux`, with `%post semodule -i` and the port labels:
    - the relay controller port (8443), the relay OTLP port (4317) and the relay SPIRE
      port (8081);
    - document `semanage port` for sites that use other ports.
D2. **Derive the rules from what relayd actually does,** and list each rule's reason in
    the `.te` comments:
    - the Tetragon socket;
    - the TPM device;
    - its state, spool, policy and sentinel paths;
    - reading Tetragon's cgroup `memory.current` (G2);
    - `/proc` and `/sys` reads (the D3 list in report 6a);
    - the journal;
    - sd_notify.

    The 8.8 **not-granted** list holds: execmem, exec of any binary, ptrace, bpf,
    sys_admin, other unix sockets. Ship the `neverallow` assertions so that a build
    which violates them fails.
D3. **Static checks in CI:** build the module, then use `sesearch` (setools) on the
    compiled policy to assert the not-granted list and the neverallows. Runtime denials
    are tested in 8b on the lab VM. List in the report every rule you expect 8b to have
    to adjust.

## Part E — Documentation for the lab and the operators
E1. `docs/install.md`, written for an operator installing on RHEL 9:
    - prerequisites: Secure Boot, SELinux enforcing, a vTPM or TPM, and Tetragon v1.8.0
      from the pinned tarball, with its sha256;
    - installing the RPM (or the lab RPM), editing relay.yaml, installing the trust
      root, `daemon-reload`, and starting the service;
    - how to check that it's working: journal lines, `relay-probe` facts, and the state
      in the heartbeat;
    - journald Forward Secure Sealing (`journalctl --setup-keys`; where the
      verification key goes);
    - confined admins (`staff_u`/`sysadm_r`), uninstalling, and that downgrade means
      re-enrollment.
E2. `docs/lab.md`, the lab-VM checklist that 8b will follow:
    - the `e2e-rhel9.sh` run;
    - lab RPM install;
    - running the E3 scenarios against the real host where they can be;
    - plus the investigations: H3's missing-parent frequency, H4's sentinel lag, whether
      the metrics server can listen on a unix socket, SELinux denials under every
      scenario, and real-vTPM enrollment.

## Priority if the session runs short
A, B1–B2, C1–C2, D1–D3, C3, C4, C5–C6, E. Stop only at a green boundary with the report
updated.

## Definition of done
- ci, bench, integration, e3 (with the generator) and tetragon-memory all green.
- The RPMs (production, lab and SELinux) are built as CI artifacts, with checksums and
  an SBOM, and the C4 symbol check passes on the production RPM's payload.
- The keep-on-exit integration test passes, or the flag is reported missing and the
  session stopped.

## Report: docs/reports/step-08a.md (also paste it in your final message)
Sections 1–10 as in previous steps, plus:
11. The RPM contents table: every file, owner, mode, SELinux context and why.
12. The SELinux rule list, with each rule's reason and the rules expected to need
    adjustment in 8b.
13. Every external fact verified, and how.
Progress log at the end.
