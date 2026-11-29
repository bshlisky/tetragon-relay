# ADR 0046: Enforcement stops across a Tetragon restart; the gap is accepted, bounded and measured

## Status

Accepted (docs/reviews/step-08a-decisions.md J3). **Amends architecture 9.1** (the "Keep
sensors on exit" row) **and threat model rows T-14 and T-15**. The architecture text
stays as it is, and this ADR is the amendment (working agreement: the architecture is
never edited directly).

## Context

Architecture 9.1 says of keep-sensors-on-exit: "Enforcement survives daemon
crash/restart until reload". Step 8a measured it on Tetragon v1.8.0 (report F7, Q4): the
flag exists and is in effect (journal: `Not unloading sensors on exit`; shipped together
with `release-pinned-bpf=false`, ADR 0044). Even so, a `Sigkill` policy on
`security_bprm_check` with a `matchBinaries` selector **stops killing once Tetragon has
exited**:

- after SIGTERM, Tetragon unloads its sensors anyway (`Unloading sensor generic_kprobe`);
- after SIGKILL, the programs stay loaded and the links stay attached (`bpftool`: 15
  kprobe links and 21 kprobe programs before and after), yet the canary is not killed;
- the same holds with the policy loaded from `tetragon.tp.d/relay/`.

Measured in the packaging host test (V8.0, V8.1, V8.3) and in e3 S14, on the GitHub runner
kernel (Ubuntu 24.04). Not yet on RHEL 9.

**Hypothesis, not verified:** `matchBinaries` is evaluated against `tg_mbset_map`, which
userspace updates per exec. While the daemon is down nothing updates it, so a new exec
can't match. A selector on arguments alone may keep working. 8b tests that.

## Decision

1. **Accept the restart gap.** With Tetragon v1.8.0, enforcement by a `matchBinaries`
   selector is **absent from Tetragon's exit until it is ready again**. 9.1's "survives
   daemon crash/restart" does not hold for such policies.
2. **Keep shipping keep-sensors-on-exit** (`true`, with `release-pinned-bpf=false`). It
   does no harm and may preserve some kinds of enforcement (8b tests which).
3. **Bound the gap** with ADR 0045: Tetragon restarts after `RestartSec=1` instead of the
   tarball's 5 s, and `Upholds=` starts relayd again as soon as Tetragon is active, so
   relayd reconciles without an operator.
4. **What does hold across a restart:**
   - the persisted policies in `/etc/tetragon/tetragon.tp.d/relay/` are reloaded by
     Tetragon at its start, exactly once (F12). This, not relayd, ends the gap;
   - relayd waits for Tetragon to be ready and stable, adopts those directory-loaded copies
     (J2: domain `static`, name in LKG, persisted file byte-equal to what relayd wrote,
     one copy), and re-adds anything missing. No duplicate, and a later bundle can
     remove them;
   - the controller treats any heartbeat gap as possible enforcement loss (SILENT, then
     LOST; server contract section 1.4).
5. **Threat model.** T-14 (exploit completes before `Sigkill` lands) and T-15 (TOCTOU in
   selectors) are about the window between a hook firing and its effect. They now also
   cover the window in which **no** hook enforces: every Tetragon exit, measured below.
   An attacker who can make Tetragon exit (root, or a crash bug in Tetragon) gets that
   window. A rooted host was already out of the agent's reach (T-02 to T-04). What is new
   is a Tetragon crash or OOM kill: its window is bounded and measured, and the
   controller sees it as a heartbeat gap. T-14 stays Medium; this ADR adds the restart
   window to its residual.
6. **8b, on RHEL** (docs/lab.md, kept): a policy that matches on arguments only, with
   no `matchBinaries`, under `kill -9`. If it keeps killing while Tetragon is down, a
   future guardrail may prefer argument-based selectors for critical kill policies.
   Raising this upstream with Tetragon is worth doing, but not in this project's sessions;
   the 8b report will give the architect the evidence.

## The measured gap

Milliseconds after `kill -9` of Tetragon v1.8.0, with `RestartSec=1` and `Upholds=`
(ADR 0045):

| Step | Host V9, run 46257083891 | Host V9, run 46258500124 | e3 S14, run 46264830685 |
| --- | --- | --- | --- |
| Tetragon active again (systemd; its `ExecStartPost` has set the socket's permissions) | 2408 | 2825 | 2660 |
| a persisted kill policy enforces again (canary killed) | **3156** | **2771** | **2848** |
| Tetragon's GetHealth `running` | 4557 | 3069 | n/a |
| relayd started again by `Upholds=` | 2408 | 2825 | 4639 |
| relayd settled (ready, loaded set stable) and adopted its copy | n/a | n/a | 5625, 5626 |

So enforcement is absent for about 3 s (2.8 to 3.2 s over three measurements) after a crash on this runner, ended by Tetragon's
own reload of the persisted directory, before Tetragon reports ready and before relayd
has reconciled. With the tarball's `RestartSec=5` the gap would have been about 4 s
longer.

## Consequences

- A host where Tetragon crash-loops enforces nothing for most of the time.
  systemd's start rate limit eventually stops restarting it, and relayd then stays down
  too (BindsTo=). The controller sees LOST.
- `tetragon_memory` (G2) and `MemoryHigh=2G`/`OOMScoreAdjust=-900` (H1) matter more: an
  OOM kill of Tetragon is now a known enforcement gap, not a survivable event.
- The report for 8b must give the argument-only result on RHEL's kernel. Until then, read
  every "enforcement survives" claim in the architecture as not applying to
  `matchBinaries` policies.
