# Architect decisions: step 8a, after session 1 (origin/main @ 74096af)

Reviewer: architect · Date: 2026-11-29

**Session 1 is accepted.** It delivered the packaging, the generator and the SELinux module
with its neverallow checks. The real-Tetragon tests then found four things the
architecture assumed wrongly. All of them would have surfaced on the customer's host
instead:

- relayd isn't restarted after a Tetragon crash (`BindsTo`);
- keep-sensors-on-exit doesn't keep enforcement;
- policies are duplicated after a Tetragon restart;
- a stale socket ends up with the wrong permissions after a crash. This one is already
  fixed.

## J1 (Q1) relayd after a Tetragon crash: option (b), `Upholds=`, approved

- Add `Upholds=tetragon-relay.service` to the relay's `tetragon.service` drop-in, and
  keep `BindsTo=` in relayd's unit. relayd then never runs without Tetragon, and it is
  started again whenever Tetragon is up. Write an ADR amending architecture 8.7.
- **Shorten the gap:** set `RestartSec=1` for `tetragon.service` in the same drop-in.
  Measure Tetragon's restart-to-ready time, and report the total enforcement gap
  (J3).
- **Test:** `kill -9` Tetragon; Tetragon restarts, relayd is started again by
  `Upholds`, relayd reconciles, and the canary is killed again. Measure each step's
  time.

## J2 (Q5) Duplicate after a Tetragon restart: option (a), adopt, under strict conditions

relayd adopts a policy loaded from the directory only if **all** of these hold:

1. its name matches relayd's managed pattern (`<name>-v<version>-<hash8>`) **and**
   names an entry in the current LKG;
2. the loaded policy's content digest equals the LKG entry's digest. Compute it from
   what Tetragon reports, or by reading the persisted file and checking that it matches
   what relayd wrote (the store records that digest).

   If Tetragon's list API doesn't expose enough to compare content, compare the
   persisted file, and require the loaded policy's source path to be inside
   `tetragon.tp.d/relay/`. Report which method v1.8.0 allows; **don't guess**;
3. it is the only loaded copy of that name.

An adopted policy is relay-managed from then on, and it must be removable: test that a
later bundle that drops it **really unloads it**, and that `delete` by name works on a
directory-loaded copy in v1.8.0. If it doesn't, stop and report.

**Not adopted:** a policy with a relay-pattern name whose content doesn't match the
LKG. relayd never unloads it (the existing rule: never unload what isn't relay-managed).
It raises `Alert{DRIFT}` with the detail `foreign_policy_with_relay_name`, every cycle,
rate-limited. Someone put it there, and the controller should know.

**Startup race:** reconcile must not run against a half-loaded Tetragon. After Tetragon
reports ready (`GetHealth`), wait until the loaded set is stable for two consecutive
reads, 1 s apart and bounded at 15 s, before the first reconcile.

**S14 must pass:** one copy, adopted, enforcing, and removable by a later bundle.

## J3 (Q4) keep-sensors-on-exit: accept the restart gap, record it, and test the cause in 8b

- The flag stays shipped: it does no harm, and it may preserve some kinds of
  enforcement.
- Write an ADR that **amends architecture 9.1 and threat model rows T-14 and T-15**:
  with Tetragon v1.8.0, enforcement by a `matchBinaries` selector is **absent from
  Tetragon's exit until it is ready again**. Bound that gap with J1
  (`RestartSec=1`, `Upholds`) and report the measured total.

  Also record what *does* hold: the persisted policies reload at Tetragon's start, and
  relayd re-asserts on reconnect.
- **8b test (already in docs/lab.md), keep it:** on RHEL, a policy that matches on
  arguments only, with no `matchBinaries`, under `kill -9`. Report whether it keeps
  killing. The result decides whether a future guardrail should prefer argument-based
  selectors for critical kill policies.
- Raising this upstream with Tetragon is worth doing, but not in this project's
  sessions. The 8b report will give me the evidence to write it.
- The controller treats any relayd heartbeat gap as possible enforcement loss, which it
  already does (SILENT → LOST). Add one sentence to the server contract saying so.

## J4 ADR 0044 (options directory, Tetragon's SELinux domain): approved, with two conditions

- **The options directory read last via `TETRAGON_CONFIG_DIR` is approved.** Not
  colliding with install.sh's files, and surviving an uninstall, are both right.
  Condition: our values silently override any admin edit in
  `/etc/tetragon/tetragon.conf.d`, so **relay-probe checks the effective result**:
  - Tetragon has no TCP listener (from `/proc/net/tcp*`, matched to Tetragon's PID or
    socket inode);
  - Tetragon isn't collecting environment variables (already reported);
  - the health and metrics servers are bound only to loopback or disabled.

  A TCP gRPC listener is reported as a host fact, plus a new alert kind,
  `TETRAGON_EXPOSED`, high severity, once per connection. Enforce isn't refused, because
  refusing would lower protection, not raise it. Document the override in install.md.
- **The module defining `tetragon_t` and the socket type is approved.** Condition: if
  the system policy already defines either type, installing the module must fail
  loudly. `semodule` will refuse a duplicate declaration; confirm it does, and make
  `%post` report it clearly. install.md must describe what to do in that case.

## J5 (Q3) relay-probe confinement: in 8b, from real AVCs

For now `unconfined_service_t` is acceptable for the root `ExecStartPre`. In 8b, define
`relay_probe_t` as a **permissive** domain, collect its AVCs across every lab scenario,
write the rules, then make it enforcing. That is the evidence-driven version of what
D2 did for relayd.

## Next session (8a, session 2) scope and order

1. The progress line for 729dbc9.
2. J1 (`Upholds`, `RestartSec`, the crash test with timings) and its ADR.
3. J2 (adoption, the startup settle, the foreign-name alert), with S14 green.
4. J4 (relay-probe's effective-config checks, `TETRAGON_EXPOSED`, the `%post`
   duplicate-type handling); ADR 0044 Accepted.
5. J3 ADR (amending 9.1, T-14 and T-15), and the server-contract sentence.
6. The report: section 9 answered, the progress log.

**Definition of done for 8a:** ci, bench, integration, e3 (S1–S14), tetragon-memory and
packaging all green; ADRs 0043, 0044 and the J1 and J3 ADRs Accepted.

After that, **8b runs on the lab VM** (docs/lab.md).
