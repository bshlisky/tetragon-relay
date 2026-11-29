# Architect review: step 7b closed (origin/main @ 9ebb1d7; all jobs green on 6231cea, run 46192523266)

Reviewer: architect · Date: 2026-11-28 · Verdict: **Step 7b accepted and closed.**
ADRs 0039, 0041 and 0042 are Accepted.

## What step 7b delivered (five sessions)

- **Telemetry cost.** The pipeline went from 55 µs to about 9.5 µs per event, with
  wire-level redaction checked by differential fuzzing. It is compressed, with
  regression gates on the bench and in E3.
- **The control plane is isolated from telemetry load (D0).** The flood test found and
  fixed a real starvation path: the heartbeat was waiting on the spool lock.
- **The health window fails closed (F0, G1).** Two mechanisms close the fail-open bug,
  in which a policy that killed an admin-path process was committed as `APPLIED` under
  load:
  - a freshness sentinel;
  - treating unattributed events as unverifiable, and unattributed kills as
    admin-path hits.

  On the push run, P5's enforce case now rolls back in 64 s.
- **Facts established on the real Tetragon v1.8.0, by measurement:**
  - it drops events silently for a slow client;
  - its event-cache retries (15 × 2 s) cause a 30 s lag with empty binaries under a
    flood;
  - none of its size flags bound its memory;
  - collecting environment variables pushes memory past 5 GB;
  - aggregation doesn't merge exec or exit events.
- **The signed telemetry policy (Part S):** guardrails protect the security event
  types, and keep_env was removed.
- **Tetragon's memory:** `MemoryHigh=2G`, `OOMScoreAdjust=-900`, memory in the
  heartbeat, and `Alert{TETRAGON_MEMORY}`.

## The deviations in S5.6

All ten are accepted. The broader G1 kill set (deviation 1) is better than what I
specified. Deviation 4 is the one exception, below.

## Answers to S5.9, and the small items carried into step 8 Part A

- **H1 (Q1) Keep `MemoryHigh=2G` as the shipped default**, settable by a drop-in.
  Throttling under a flood is the intended behavior, and enforcement and the sentinel
  were unaffected. Size it per site from lab and fleet measurement (the heartbeat
  carries the number now).
- **H2 (Q2) Yes.** Config validation rejects a `collector.event_types` list that
  leaves out any of the four security types, and relayd fails to start with a clear
  error. A local file must not be able to do what the signed policy can't.
- **H3 (Q3) A missing parent or ancestry is treated by action:**
  - **kill actions:** an event with an enforcement action (Sigkill, Signal or
    Override) whose `parent` is missing is treated like a missing binary: admin-path
    hit, `ROLLED_BACK`. The admin-path rule walks the tree, so a missing link can't
    be cleared.
  - **`Post` events:** a missing parent is counted and reported in the window's
    result detail, but does not make the window unverifiable yet. Processes that
    started before Tetragon can legitimately lack parents. The lab measures how
    often this happens before we tighten it.
- **H4 (Q4) The sentinel lag difference** (0 ms in the memory job against 28–30 s in
  P5): investigate on the lab VM in step 8b, not before. Don't tune anything.
- **H5 (Q5) Yes.** A decrease of `telemetry_policy_epoch` within one chain is a
  `chainverify` finding (`policy_epoch_regression`). Add it to the contract.
- **H6 (deviation 4) At startup, re-verify the persisted telemetry policy's
  signature** with the provenance verifier, ignoring expiry, the same way the LKG
  envelope is re-verified. The HMAC covers integrity, but every signed artifact should
  be handled the same way, and if the two paths differ, one of them will eventually go
  wrong.
- **Downgrade (deviation 5):** an older relayd treats a newer index as tampered. Record
  in the packaging docs that downgrade means re-enrollment.
