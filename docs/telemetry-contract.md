# tetragon-relay agent — collector contract (telemetry)

Audience: the backend team implementing the collector. Design:
`docs/decisions/0039-telemetry-wire-format-and-chain.md` (amends architecture 8.10 and
10.1). Proto: `api/relay/telemetry/v1/telemetry.proto`. Reference verifier:
`internal/telemetry/chainverify` (a pure Go function with table tests; call it or port
it). Test collector: `cmd/e3collector` (build tag `e3`).

The collector is an **untrusted peer** of the agent (architecture 10): it can read and
drop telemetry, and it can acknowledge batches. It can do nothing else.

## 1. Transport

- gRPC service `relay.telemetry.v1.Collector`, one RPC: `Export(stream Batch) returns
  (stream Ack)`.
- mTLS on port 4317, TLS profile as for the controller (server-contract section 2): TLS
  1.3 only, AES-GCM suites, no resumption, no 0-RTT, ALPN `h2`.
- Your server certificate carries URI SAN `spiffe://<td>/mgmt/collector` and no DNS/IP
  SANs. The agent pins exactly that SPIFFE ID; verify the agent's client certificate
  (`spiffe://<td>/host/<uuid>`) the same way the gateway does (server-contract section
  3).
- **`header.host_uuid` must match the client certificate's host UUID.** Reject (close
  the stream) otherwise.
- Maximum message size: 2 MiB. A batch payload is at most 1 MiB as sent (compressed or not); decoded, at most 8 MiB (section 2.3).

## 2. The batch

`Batch{bytes header; bytes payload}`. **Never re-encode either field.** Store and forward
the exact bytes.

### 2.1 Header

Canonical JSON with exactly these keys in exactly this order, no whitespace.
Version 2 (agents from step 7b on, ADR 0040):

```json
{"v":2,"host_uuid":"…","boot_id":"…","chain_id":"<32 hex>","seq":1,"prev_hash":"<64 hex>","kind":"events","class":"security","count":3,"first_ts":1795694400000000000,"last_ts":1795694401000000000,"agent_version":"…","epochs":{"prod-db":5},"telemetry_policy_epoch":0,"enc":"zstd","payload_sha256":"<64 hex>"}
```

Version 1 (step 7a agents) is the same without `telemetry_policy_epoch` and
`enc`, and its payload is never compressed. **Accept both.** A 7a agent's
spooled batches are sent unchanged after an upgrade, so one chain can hold v1
batches followed by v2 batches.

| Key | Rules |
| --- | --- |
| `v` | 1 or 2. Any other value: reject the batch (`bad_header`). A v1 header that has `telemetry_policy_epoch` or `enc`, or a v2 header that lacks either, is `bad_header`. |
| `host_uuid` | Must equal the client certificate's host UUID. |
| `boot_id` | The host's boot ID, or `""` when the agent had none it could trust. |
| `chain_id` | 32 lower-case hex characters (128 bits). |
| `seq` | ≥ 1. |
| `prev_hash` | 64 lower-case hex; 64 zeros when `seq` is 1. |
| `kind` | `events`, `dropped` or `chain_reset`. |
| `class` | `security` or `non_security` for `events`; `control` for the other kinds. |
| `count` | Number of events in the payload for `events` (≥ 1); 0 otherwise. |
| `first_ts`, `last_ts` | Unix nanoseconds; `first_ts ≤ last_ts`. |
| `agent_version` | Printable ASCII. |
| `epochs` | Scope → epoch, keys sorted. `{}` means the agent has no trustworthy epochs (tampered mode, server-contract 10.6). |
| `telemetry_policy_epoch` | v2 only. The epoch of the signed telemetry policy the batch was built under (server contract 10.7); 0 is the agent's built-in default, and always 0 in tampered mode. Every batch is built under exactly one policy: the agent spools what it built under the old policy before it handles an event under a new one, so the value never decreases along a chain except across a chain reset; a decrease is the `policy_epoch_regression` finding (section 4). The policy decides which event types the agent asks for (`event_types`, `deny_list`) and adds redaction; events of a type the policy no longer allows that were already queued are dropped (non-security only; a security event Tetragon delivered is never dropped by policy). The reference verifier reports, per chain, how many batches each epoch built. |
| `enc` | v2 only. `none` or `zstd`. Only `events` batches may be `zstd`: a `dropped` or `chain_reset` batch with `zstd` is `bad_header`. |
| `payload_sha256` | SHA-256 of `payload` **as sent** (the compressed bytes when `enc` is `zstd`), lower-case hex. |

**Parse strictly, then re-serialize and compare.** Reject unknown keys, duplicate keys,
other key orders, whitespace, upper-case hex, floats, and anything that does not
re-serialize to the identical bytes. Those are `bad_header`.

Security events are Tetragon `process_kprobe`, `process_lsm`, `process_tracepoint`
and `process_uprobe`. Non-security events are `process_exec` and `process_exit`.

### 2.2 Hash

```
hash = SHA-256( uint32_be(len(header)) || header || payload )
```

over the bytes as received: for `enc: zstd`, the compressed bytes. If
`SHA-256(payload) != payload_sha256`, the batch is `hash_mismatch` and is not
part of the chain. **Check both hashes before you decompress anything.**

### 2.3 Payload

- **Decoding.** With `enc: zstd` the payload is one or more zstd frames. **The
  decoded payload is at most 8 MiB** (`limits.MaxTelemetryDecodedPayloadBytes`).
  - Enforce the limit in the decoder itself, so it stops producing output at
    8 MiB, rather than checking the size after decoding. With
    `github.com/klauspost/compress/zstd`, use `WithDecoderMaxMemory(8<<20)`,
    `WithDecoderMaxWindow(8<<20)`, and `WithDecodeAllCapLimit(true)` with a
    destination buffer of capacity 8 MiB, as `batch.PayloadDecoder` does.
  - A payload that would decode past the limit, or that isn't valid zstd, is
    `bad_payload`. Its hash still chains, so it keeps its place in the chain.
  - Agents compress at most 1 MiB per batch today, so anything larger is not
    from a correct agent.
  - `enc: none`, or a v1 header: the payload is the records themselves.
- `events`: the decoded payload is `count` records, each `uint32_be(len) || bytes`, where the bytes are one
  `tetragon.GetEventsResponse` (Tetragon v1.8.0 API), already redacted on the host:
  - no `environment_variables`;
  - `arguments` tokens matching the host's patterns replaced with `[REDACTED]`;
  - paths under `/home/*/.ssh/` replaced with `sha256:<hex of the path>`.
- `dropped`: canonical JSON
  `{"class":"non_security","count":2,"batches":[{"chain_id":"…","seq":7,"hash":"…"},{"chain_id":"…","seq":9,"hash":"…"}]}`.
  The spool overflowed, so the agent deleted these batches unsent (or sent but not yet
  acked). `count` equals the number of entries. The hashes let you verify the
  `prev_hash` links across the hole.
- `dropped` with `reason` (admission control, step 7b D0): canonical JSON
  `{"class":"non_security","reason":"rate_limited","events":1234}`.
  - The agent dropped `events` non_security events (exec, exit) that arrived over its
    configured budget (`collector.max_event_rate`, default 2000/s, at most 5000/s), before
    decoding them. They never formed batches, so no seq is missing.
  - The header's `first_ts` and `last_ts` bound when they were dropped.
  - Its class is always `non_security`: security events (kprobe, LSM, tracepoint,
    uprobe) are never rate-limited. Any other combination is `bad_payload`.
  - A dropped record without `reason` is the spool-overflow form above.
- `dropped` with `reason` `tetragon_unsignalled` (an estimate,
  step-07b-decisions-3.md F2): canonical JSON
  `{"class":"non_security","reason":"tetragon_unsignalled","estimated":true,"events":17}`.
  - **`events` is a lower bound, not a count.** Tetragon v1.8.0 drops events for a
    slow client with no signal on its stream (T-S6); it reports the loss only in its
    own metrics. The agent estimates it from the one discontinuity the stream has:
    every exit carries the `exec_id` of the exec that started its process.
  - An exit whose exec the agent never received on the current stream counts as one
    dropped exec, for processes that started after the stream began (plus a 2 s
    grace).
  - An unpaired exit counts only when its binary and its parent's are both known and
    differ. On Tetragon v1.8.0, a child that forks and never execs exits with its own
    `exec_id`, for which no exec is ever sent, carrying its parent's binary
    (measured, `TestIntegration_ForkOnlyChildExits`).
  - Exits that never arrive are not counted, since long-lived processes make them
    unknowable. Processes older than the stream aren't counted either, and nor are
    execs the agent's own rate limit dropped: those are declared as `rate_limited`.
  - Declared at most once a minute, when non-zero. The header's `first_ts` and
    `last_ts` bound the interval.
  - `estimated` is `true` exactly for this reason. Any other combination is
    `bad_payload`.
  - When an interval's estimate exceeds 1 % of the exec and exit events received in
    it, the agent also raises `Alert{TELEMETRY_LOSS}` on the control stream
    (rate-limited).
- `chain_reset`: canonical JSON `{"reason":"boot_changed","prev":{"chain_id":"…","seq":41,"hash":"…"}}`
  or `{"reason":"head_missing","prev":null}`. Reasons: `boot_changed`, `head_missing`,
  `head_corrupt`, `tampered_mode`, `boot_id_unknown`.

## 3. Chain rules

A chain is `(host_uuid, boot_id, chain_id)`.

1. Seq 1 of every chain is `kind: chain_reset` with `prev_hash` of 64 zeros, and
   `chain_reset` appears at no other seq.
2. Every later batch has `seq = previous + 1` and `prev_hash = hash(previous)`.
3. A relayd restart within one boot continues the chain: same `chain_id`, the next seq,
   matching `prev_hash`.
4. A new chain starts when the boot changes or the agent's persisted head cannot be
   trusted. The old chain may still be draining: the agent sends every chain's
   remaining batches oldest-chain-first, on the same stream.
5. Batches the agent dropped are listed in a later `dropped` batch (in the current
   chain, possibly naming batches of an older chain).

## 4. What the collector must flag

Keep, per chain, the highest contiguous seq and its hash, plus any batches received
ahead of a gap. Flag:

| Signal | When | Severity (architecture 10.4) |
| --- | --- | --- |
| `chain_gap` | A seq is missing and no `dropped` record explains it, after the chain has moved on (the reference verifier reports it at the end of a run; a live collector should allow a grace period; see section 4.1 for the proposed default). | High; quarantine if combined with any other signal. |
| `chain_fork` | Two different batches claim the same `(chain_id, seq)` with different hashes, or a batch's `prev_hash` is not the hash of the batch before it (received, or listed in a `dropped` record). | High; quarantine if combined with any other signal. |
| `chain_reset` | Every seq-1 batch. Expected after a reboot (`boot_changed`); anything else (`head_missing`, `head_corrupt`, `tampered_mode`, `boot_id_unknown`) is a security event. | `boot_changed`: check it against the maintenance window; others: alert. |
| `duplicate_mismatch` | The same `(chain_id, seq)` arrives twice with different hashes (also a `chain_fork`). | High. |
| `bad_header`, `hash_mismatch` | Section 2. | Alert; the batch is not part of the chain. |
| `policy_epoch_regression` | A batch's `telemetry_policy_epoch` is lower than that of a batch before it (by `seq`) in the same chain (step-07b closing review H5). The agent never builds under an older telemetry policy within a chain; only a chain reset may lower the value. | High: a replayed or downgraded telemetry policy, or a forged batch. Quarantine if combined with any other signal. |
| `dropped` | Every `dropped` record: loss is declared, with class and count. | Informational; `security` class drops are an alert. A sustained `rate_limited` stream means the host generates more non_security events than its budget: tune the budget or the workload. A `tetragon_unsignalled` record means Tetragon itself lost events before the agent saw them (its own queue overflowed): the true loss is at least that number; Tetragon's `tetragon_notify_overflowed_events_total` metric on the host is authoritative. |

An identical duplicate (same seq, same hash) is expected after a reconnect and is not a
signal.

### 4.1 Proposed defaults (backend to confirm; step-07a-review.md R7A-6)

These numbers are the backend team's to choose. Proposed:

- **Gap grace period: 35 s.** That is 2 × `batch_max_age` (2 × 2 s) plus the agent's
  maximum reconnect backoff (30 s). A missing seq that is still neither received nor
  declared after that is a `chain_gap`.
- **Pruning chain state: 24 h** after a chain's last batch, or as soon as a newer
  `boot_id` has been seen for that host and the old chain has drained.

### 4.2 Hosts that send no telemetry (step-07a-review.md R7A-2)

An agent sends no telemetry before it is enrolled: it has no identity to bind a chain
to, and no collector it may talk to. **Treat a host that is enrolled but sends no
telemetry as a signal**, the same way the controller treats silence on the control
stream.

## 5. Ack rules

- Send `Ack{chain_id: <16 raw bytes>, seq: N}` once batches up to `N` of that chain are
  **durably** stored. Acks are cumulative per chain. The agent deletes its spool files
  for that chain up to `N` when it receives the ack.
- **Ack only seqs you have received on the current stream.** After a reconnect the agent
  resends everything it holds unacked, so you will see duplicates; ack them again.
- Never ack a chain not sent on this stream, a seq above the highest the agent sent in
  that chain on this stream, or a seq lower than your previous ack for that chain on
  this stream. The agent treats any of these as a protocol error: it audits it, closes
  the stream, reconnects with backoff and deletes nothing.

## 6. Heartbeat cross-check (controller)

The control stream's `Heartbeat` carries:

- `telemetry_last_seq`: the highest seq the agent has spooled in its **current** chain;
- `telemetry_backlog`: the number of batches spooled and not yet acked, across chains;
- `telemetry_events_per_s`: events spooled per second, averaged over the last minute
  (step-07b-decisions.md D2). Rate-limited events are not spooled and not counted.

The controller compares `telemetry_last_seq` with the highest seq the collector has
received for that host's current chain. If the agent reports a seq the collector never
receives within a reasonable window (backlog draining aside), or the collector receives
seqs the agent never reports, something between them is dropping or injecting data
(architecture 10.3). A steadily growing `telemetry_backlog` with a reachable collector
means the collector is not acking.

### 6.1 Sizing the spool (step-07b-decisions.md D2, ADR 0041 section 6)

Size `collector.spool_max_bytes` per site from the rate the host reports:

```
hours of outage the spool holds = spool_max_bytes / (bytes_per_event × telemetry_events_per_s × 3600)
```

`bytes_per_event` is measured, not fixed: 23 B for E3's repetitive load (21.5× zstd) to
243 B for a varied corpus (4.5×). Use 243 B unless the site's own batches show better.
The default 2 GiB at 1,000 events/s therefore holds 2.5–25 h, and at 5,000 events/s
0.5–5 h. With the default admission budget, the sustained non_security rate is at most
2,000 events/s, which gives about 1.2–13 h per 2 GiB. On overflow the agent drops
non_security batches first, so security events survive the longest outage. The per-host
disk budget is the customer's.

## 7. What the agent never does

- It never sends anything but `Batch` on this stream, and acts on nothing but `Ack`.
- It never sends a batch that failed its own integrity check on read (it deletes and
  audits it), and never a batch with a seq above its persisted head.
- It never re-encodes a spooled batch: a resend is byte-identical.
