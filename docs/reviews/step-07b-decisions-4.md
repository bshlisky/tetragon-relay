# Architect decisions: step 7b, after session 4 (origin/main @ b3efd3a; green on 06249f9, run 46163015520)

Reviewer: architect · Date: 2026-11-28

**Session 4 is accepted. F0 is fixed and proven.** Under the same flood that produced
`APPLIED` three runs out of three in session 3, both bundles now end
`ROLLED_BACK_UNVERIFIABLE` in four runs out of four. On a healthy host the sentinel costs
nothing measurable (0.4–0.7 ms), and S12's real rollback is unchanged.

Three of the session's own findings deserve credit:

- the shutdown test found undeclared event loss;
- the real-Tetragon test overturned a wrong guess about the drop estimator's false
  positives;
- the F0.2 data showed the 30 s lag is Tetragon's own, so no shedding was needed.

Doing items 6–8 before Part S, rather than leaving Part S half-built, is accepted.

## G1 (Q1) An unattributable event from a policy being checked makes the window unverifiable: yes

The admin-path check asks "did this policy hit an admin process?". An event from one of
the window's policies that has no process or binary attribution can't be answered either
way, so it must not be read as "no".

- **During a health window:** an event from one of the window's policies whose
  `process` is missing, or whose `process.binary` is empty, makes the window
  unverifiable, exactly as a late sentinel does. The window extends; if
  unattributable events keep arriving until the maximum, the result is
  `ROLLED_BACK_UNVERIFIABLE`. The alert detail counts the unattributable events, kept
  separate from the sentinel latencies.
- **An enforce action makes it worse.** If the unattributable event carries a kill
  action (`Sigkill`, or `Override` on an exec hook), treat it as an admin-path hit:
  `ROLLED_BACK`, not merely unverifiable. If we can't prove the process killed wasn't
  admin tooling, we assume it was.
- **Prove the inference on real Tetragon:**
  - Read Tetragon's event-cache flags from `--help` and cite them.
  - Run P5 once with the cache retry count set lower, in a report-only job, and
    observe whether both the lag and the unattributed events change with it.
  - Record the result in ADR 0042. Don't ship a tuned value; this is only to confirm
    the cause.
- **Tests:** a unit test where the stream delivers one attribution-less `Sigkill` event
  from the window's policy (the result must be `ROLLED_BACK`), and one where it delivers
  an attribution-less `Post` event (the window must be unverifiable).

**ADR 0042 is Accepted once G1 is in and amended into it.**

## G2 (Q2) Tetragon's memory: `MemoryHigh=2G`, no `MemoryMax`, and protect it from the OOM killer

The data:

- with production settings (no environment collection), Tetragon plateaus at 1.1–1.5 GB;
- none of the size flags bound memory;
- with environment collection on, it reached 5 GB and was still growing (F4 keeps that
  off).

These are the step 8 values. Record them now in ADR 0041, and verify them in the
`tetragon-memory` job (report only):

- **`MemoryHigh=2G`** on `tetragon.service`. That's the plateau plus about 35 %.
  Crossing it throttles Tetragon and reclaims memory; it doesn't kill.
- **No `MemoryMax`.** A cgroup OOM kill would remove enforcement, and that is the
  outcome we're trying to prevent.
- **`OOMScoreAdjust=-900`.** If the host runs out of memory, the kernel should kill
  almost anything before the enforcement daemon.
- **Visibility:**
  - Tetragon's RSS goes into the heartbeat's Tetragon health section; relay-probe
    and relayd can read it from Tetragon's cgroup `memory.current`, if that's
    readable without new privilege, so check it.
  - Add an `Alert{TETRAGON_MEMORY}` when it exceeds `MemoryHigh` for more than 60 s.
- **The job verifies, under the flood with `MemoryHigh=2G`:** the canary kill still
  works, the RSS behavior, and the sentinel lag (`MemoryHigh` may lengthen it). Report
  the numbers.

"Keep sensors on exit" (architecture 9.1) is decided in step 8, not now.

## G3 (Q3) P5 runtime: the enforce case on every push, the monitor case nightly

The enforce case is the one that protects admin access, so it runs on every push. The
monitor case moves to the nightly workflow, and its result shows in the nightly
summary. If the nightly fails, the next session's first action is to fix it.

## G4 The metrics socket question stays parked

The exit/exec estimator is the loss signal for now. Whether Tetragon's metrics server can
listen on a unix socket is tested in step 8 on the lab VM. The unit doesn't change in
step 7b.

## Session 5 scope and order

1. The progress line for b3efd3a.
2. **G1** (unattributable events), with its tests and the real-Tetragon confirmation
   run. Then ADR 0042 Accepted.
3. **G3** (split P5).
4. **Part S:** the signed telemetry policy, per D3 without `keep_env`, plus E1.4's
   `deny_list` guardrails, then T-S7. ADR 0039 Accepted.
5. **G2** (the memory verification run, the heartbeat field and the alert). ADR 0041
   Accepted.

Part S must not be left half-built: stop either before it or after it, at a green
boundary.

**Definition of done for step 7b:** ci, integration, bench, e3 and tetragon-memory green;
the nightly green with P5's monitor case; S1–S13, T-S1 to T-S7, P4-RSS and P5 (enforce,
never `APPLIED`) passing; ADRs 0039, 0041 and 0042 Accepted.
