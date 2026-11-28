// Package telemetry is the agent's telemetry pipeline (architecture doc
// 8.10 and 10; ADR 0039): ingest from Tetragon's GetEvents, redact,
// enrich, batch, chain, spool, export to the collector.
//
// It is separated from the control path (architecture 10.2): it imports
// nothing from internal/apply, verify, guard, trust, controlclient, agent
// or tetra (enforced by depguard), and it gets everything it needs through
// the narrow interfaces below, connected by cmd/relayd.
package telemetry

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/bshlisky/tetragon-relay/internal/limits"
	"github.com/bshlisky/tetragon-relay/internal/telemetry/batch"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

// EventSource is Tetragon's GetEvents with an allow-list and a deny-list
// (cmd/relayd adapts tetra.Client.StreamEventsFiltered to it). Each
// response is delivered as its undecoded wire bytes, which the pipeline
// then owns. deliver may block. excludeFields are field paths Tetragon is
// asked not to send (GetEventsRequest.field_filters, EXCLUDE): a saving,
// not a redaction. deny is the telemetry policy's deny_list (E1.4).
type EventSource interface {
	StreamEvents(ctx context.Context, eventTypes []tetragonpb.EventType, deny []DenyRule, excludeFields []string, deliver func(raw []byte) bool) error
}

// ExcludedFields are the fields telemetry asks Tetragon not to send (step
// 7b D1): the environment, which redaction removes anyway. Redaction still
// removes it, as defense in depth. Paths are relative to the event message
// (verified on the real v1.8.0 binary: TestIntegration_FieldFilters).
var ExcludedFields = []string{
	"process.environment_variables",
	"parent.environment_variables",
	"ancestors.environment_variables",
}

// Liveness is the agent's liveness registry (agent.LivenessRegistry).
type Liveness interface {
	Register(name string, maxInterval time.Duration)
	Touch(name string)
}

// Liveness component names and bounds. Each proves its own loop runs;
// none depends on the collector being reachable.
const (
	LivenessIngest   = "telemetry_ingest"
	LivenessBuilder  = "telemetry_builder"
	LivenessExporter = "telemetry_exporter"
	livenessMax      = 60 * time.Second
	touchEvery       = 5 * time.Second
)

// rateLimitAuditEvery bounds how often admission drops are audited (each
// is declared in the chain regardless).
const rateLimitAuditEvery = time.Minute

// eventQueueDepth bounds the ingest -> builder queue (handoff.go). When it
// is full, ingest blocks inside GetEvents' deliver, so Tetragon is read no faster
// than the pipeline spools.
const eventQueueDepth = 1024

// EventTypeNames maps collector.event_types names to Tetragon's types.
var EventTypeNames = map[string]tetragonpb.EventType{
	"process_exec":       tetragonpb.EventType_PROCESS_EXEC,
	"process_exit":       tetragonpb.EventType_PROCESS_EXIT,
	"process_kprobe":     tetragonpb.EventType_PROCESS_KPROBE,
	"process_tracepoint": tetragonpb.EventType_PROCESS_TRACEPOINT,
	"process_uprobe":     tetragonpb.EventType_PROCESS_UPROBE,
	"process_lsm":        tetragonpb.EventType_PROCESS_LSM,
}

// ClassOf is an event's class (ADR 0039): kprobe, LSM, tracepoint and
// uprobe are security; exec and exit are non_security. Any other event
// is not spooled (ok false).
func ClassOf(ev *tetragonpb.GetEventsResponse) (class string, ok bool) {
	switch ev.GetEvent().(type) {
	case *tetragonpb.GetEventsResponse_ProcessKprobe, *tetragonpb.GetEventsResponse_ProcessLsm,
		*tetragonpb.GetEventsResponse_ProcessTracepoint, *tetragonpb.GetEventsResponse_ProcessUprobe:
		return batch.ClassSecurity, true
	case *tetragonpb.GetEventsResponse_ProcessExec, *tetragonpb.GetEventsResponse_ProcessExit:
		return batch.ClassNonSecurity, true
	}
	return "", false
}

// classOfField is ClassOf for the event field the rewriter saw.
func classOfField(n protowire.Number) (class string, ok bool) {
	switch n { //nolint:exhaustive // a set of field numbers, not an enum
	case fieldProcessKprobe, fieldProcessLsm, fieldProcessTracepoint, fieldProcessUprobe:
		return batch.ClassSecurity, true
	case fieldProcessExec, fieldProcessExit:
		return batch.ClassNonSecurity, true
	}
	return "", false
}

// Config is New's input. Every field is required.
type Config struct {
	Source         EventSource
	EventTypes     []tetragonpb.EventType
	Redactor       *Redactor
	Spool          *Spool
	Dialer         Dialer
	BatchMaxEvents int
	BatchMaxAge    time.Duration
	// MaxEventRate is collector.max_event_rate: the admission budget for
	// non_security events, per second (step 7b D0), in
	// 1..limits.MaxCollectorEventRate.
	MaxEventRate int
	Clock        func() time.Time
	Auditor      Auditor
	Liveness     Liveness
	// Backoff bounds the exporter's and ingest's reconnect backoff.
	// Zero values mean 1 s and 30 s.
	BackoffMin, BackoffMax time.Duration
	// SendTimeout and DialTimeout bound one Send and one Dial on the
	// collector stream. Zero values mean 20 s and 10 s; both must stay
	// well under the 60 s liveness bound.
	SendTimeout, DialTimeout time.Duration
	// HandoffChunk is how many admitted events ingest hands the builder
	// per wake-up at most (handoff.go). Zero means defaultHandoffChunk;
	// 1 is one wake-up per event (the E3 A/B baseline).
	HandoffChunk int
	// OnLoss, if set, is called by the builder when an interval's
	// estimated Tetragon loss (exits with no exec, F2) exceeds 1 % of the
	// exec and exit events received in it. relayd raises
	// Alert{TELEMETRY_LOSS} (rate-limited) from it.
	OnLoss func(missing, received uint64)
	// LossInterval is how often the estimate is declared. Zero means
	// limits.TelemetryLossInterval (60 s).
	LossInterval time.Duration
}

// Pipeline runs the telemetry goroutines.
type Pipeline struct {
	cfg   Config
	h     *handoff
	drops rateDrops
	pair  *execPairing
	rate  rateMeter
	// admitRate is cfg.MaxEventRate; the benchmark sets it to +Inf.
	admitRate float64
	// pol is the telemetry policy in force (SetPolicy). Ingest opens
	// each stream with it; the builder switches to a new one between
	// batches.
	pol atomic.Pointer[Policy]
	// streamMu orders SetPolicy against ingest opening a stream, so a new
	// policy always either is seen by the stream being opened or cancels
	// it.
	streamMu      sync.Mutex
	streamCancel  context.CancelFunc
	policyRestart atomic.Bool
	// counters
	rateLimited     atomic.Uint64
	malformed       atomic.Uint64
	tetragonDropped atomic.Uint64
	oversized       atomic.Uint64
	unclassified    atomic.Uint64
	unknownFields   atomic.Uint64
	lostOnWrite     atomic.Uint64
	unsignalled     atomic.Uint64
	spooledEvents   atomic.Uint64 // events added to batches (D2's rate)
	protocolErrors  atomic.Uint64
	policyFiltered  atomic.Uint64
}

// New validates cfg and returns a Pipeline.
func New(cfg Config) (*Pipeline, error) {
	switch {
	case cfg.Source == nil || cfg.Redactor == nil || cfg.Spool == nil || cfg.Dialer == nil:
		return nil, fmt.Errorf("telemetry: Source, Redactor, Spool and Dialer are required")
	case len(cfg.EventTypes) == 0:
		return nil, fmt.Errorf("telemetry: EventTypes is required")
	case cfg.BatchMaxEvents <= 0 || cfg.BatchMaxAge <= 0:
		return nil, fmt.Errorf("telemetry: BatchMaxEvents and BatchMaxAge must be positive")
	case cfg.MaxEventRate <= 0 || cfg.MaxEventRate > limits.MaxCollectorEventRate:
		return nil, fmt.Errorf("telemetry: MaxEventRate %d outside 1..%d", cfg.MaxEventRate, limits.MaxCollectorEventRate)
	case cfg.Clock == nil || cfg.Auditor == nil || cfg.Liveness == nil:
		return nil, fmt.Errorf("telemetry: Clock, Auditor and Liveness are required")
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = time.Second
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = 30 * time.Second
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = defaultSendTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	names := make([]string, 0, len(cfg.EventTypes))
	for _, t := range cfg.EventTypes {
		n, ok := eventTypeName(t)
		if !ok {
			return nil, fmt.Errorf("telemetry: unsupported event type %v", t)
		}
		names = append(names, n)
	}
	pol, err := newPolicy(PolicySpec{EventTypes: names}, cfg.Redactor)
	if err != nil {
		return nil, err
	}
	if cfg.HandoffChunk <= 0 {
		cfg.HandoffChunk = defaultHandoffChunk
	}
	h := newHandoff(min(cfg.HandoffChunk, eventQueueDepth), eventQueueDepth, handoffDrainDelay)
	if cfg.LossInterval <= 0 {
		cfg.LossInterval = limits.TelemetryLossInterval
	}
	p := &Pipeline{cfg: cfg, h: h, admitRate: float64(cfg.MaxEventRate), pair: newExecPairing()}
	p.pol.Store(pol)
	return p, nil
}

func eventTypeName(t tetragonpb.EventType) (string, bool) {
	for n, v := range EventTypeNames {
		if v == t {
			return n, true
		}
	}
	return "", false
}

// SetPolicy puts pol in force (ADR 0039 section 11). Ingest reopens its
// GetEvents stream with pol's allow- and deny-lists, and the builder
// flushes the batches it is building under the old policy before it
// handles any event under pol: every batch is built under exactly one
// policy, and its header carries that policy's epoch. Events the old
// stream had already queued are handled under pol (its allow-list and
// redaction apply to them).
func (p *Pipeline) SetPolicy(pol *Policy) error {
	if pol == nil {
		return fmt.Errorf("telemetry: SetPolicy(nil)")
	}
	if p.cfg.Spool.Tampered() && pol.epoch != 0 {
		return fmt.Errorf("telemetry: tampered mode runs the built-in default only")
	}
	p.streamMu.Lock()
	defer p.streamMu.Unlock()
	p.pol.Store(pol)
	if p.streamCancel != nil {
		p.policyRestart.Store(true)
		p.streamCancel()
	}
	return nil
}

// PolicyEpoch is the epoch of the policy in force.
func (p *Pipeline) PolicyEpoch() uint64 { return p.pol.Load().epoch }

// HeartbeatStats is the heartbeat's view (Heartbeat.telemetry_last_seq and
// telemetry_backlog).
//
// It takes no lock the telemetry goroutines hold (step 7b D0): the
// control loop calls it on every heartbeat, and a spool write in progress
// (compression, fsyncs) must not delay one.
func (p *Pipeline) HeartbeatStats() (lastSeq uint64, backlog uint32) {
	seq, b := p.cfg.Spool.HeartbeatView()
	b = max(0, min(b, int64(^uint32(0))))
	return seq, uint32(b) //nolint:gosec // G115: clamped above
}

// Counters returns the pipeline's own loss and error counters.
func (p *Pipeline) Counters() map[string]uint64 {
	return map[string]uint64{
		// Non-security events dropped over collector.max_event_rate,
		// before decode (declared in rate_limited dropped records).
		"rate_limited_events": p.rateLimited.Load(),
		// Responses admission let through that did not decode.
		"malformed_events":      p.malformed.Load(),
		"tetragon_rate_limited": p.tetragonDropped.Load(),
		"oversized_events":      p.oversized.Load(),
		"unclassified_events":   p.unclassified.Load(),
		// Events in which the redactor removed fields the vendored API
		// does not know (a newer Tetragon): they cannot be redacted.
		"events_with_unknown_fields": p.unknownFields.Load(),
		"events_lost_on_write":       p.lostOnWrite.Load(),
		"protocol_errors":            p.protocolErrors.Load(),
		// A lower bound on exec events Tetragon dropped without a signal
		// (F2), declared in tetragon_unsignalled dropped records.
		"tetragon_unsignalled_at_least": p.unsignalled.Load(),
		// Events of a type the policy in force does not allow, queued by
		// the stream of an older policy (SetPolicy).
		"policy_filtered_events": p.policyFiltered.Load(),
	}
}

// Run starts ingest, the builder and the exporter and returns when ctx is
// done and all three have stopped.
func (p *Pipeline) Run(ctx context.Context) {
	for _, n := range []string{LivenessIngest, LivenessBuilder, LivenessExporter} {
		p.cfg.Liveness.Register(n, livenessMax)
	}
	done := make(chan struct{}, 3)
	go func() { p.ingest(ctx); done <- struct{}{} }()
	go func() { p.build(ctx); done <- struct{}{} }()
	go func() { newExporter(p).run(ctx); done <- struct{}{} }()
	for i := 0; i < 3; i++ {
		<-done
	}
}

// sleep waits d (or until ctx is done), touching name meanwhile.
func (p *Pipeline) sleep(ctx context.Context, d time.Duration, name string) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	tick := time.NewTicker(touchEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-tick.C:
			p.cfg.Liveness.Touch(name)
		}
	}
}

// ingest keeps one GetEvents stream open, reconnecting with backoff. Its
// loop touches liveness whether or not Tetragon has anything to send.
func (p *Pipeline) ingest(ctx context.Context) {
	backoff := p.cfg.BackoffMin
	bucket := newTokenBucket(p.admitRate, p.cfg.Clock())
	for ctx.Err() == nil {
		p.cfg.Liveness.Touch(LivenessIngest)
		started := p.cfg.Clock()
		// F2: a new stream pairs only what it sees itself.
		p.pair.reset(started.UnixNano())
		streamCtx, cancel := context.WithCancel(ctx)
		p.streamMu.Lock()
		pol := p.pol.Load()
		p.streamCancel = cancel
		p.streamMu.Unlock()
		res := make(chan error, 1)
		go func() {
			res <- p.cfg.Source.StreamEvents(streamCtx, pol.types, pol.deny, ExcludedFields, func(raw []byte) bool {
				if peekAdmit(raw) == admitOther {
					// Before admission: an exec relayd rate-limits is
					// still seen, never counted as Tetragon's loss.
					if pol.pairing {
						p.pair.observe(raw)
					}
					if now := p.cfg.Clock(); !bucket.allow(now) {
						p.rateLimited.Add(1)
						p.drops.add(now.UnixNano())
						return true
					}
				}
				return p.h.put(ctx, raw)
			})
		}()
		tick := time.NewTicker(touchEvery)
		var err error
	wait:
		for {
			select {
			case err = <-res:
				break wait
			case <-tick.C:
				p.cfg.Liveness.Touch(LivenessIngest)
			}
		}
		tick.Stop()
		p.streamMu.Lock()
		p.streamCancel = nil
		p.streamMu.Unlock()
		cancel()
		if ctx.Err() != nil {
			return
		}
		if p.policyRestart.Swap(false) {
			// SetPolicy ended the stream: reopen at once with the new
			// allow- and deny-lists, no backoff.
			p.cfg.Auditor.Record("telemetry_policy_stream_reopened", fmt.Sprintf("GetEvents reopened for telemetry policy epoch %d: event types %v, %d deny rule(s)", p.pol.Load().epoch, p.pol.Load().names, len(p.pol.Load().deny)), nil)
			backoff = p.cfg.BackoffMin
			continue
		}
		p.cfg.Auditor.Record("telemetry_ingest_stream_ended", "Tetragon GetEvents stream ended; reconnecting", err)
		if p.cfg.Clock().Sub(started) > p.cfg.BackoffMax {
			backoff = p.cfg.BackoffMin
		}
		if !p.sleep(ctx, backoff, LivenessIngest) {
			return
		}
		backoff = min(2*backoff, p.cfg.BackoffMax)
	}
}

// pending is one class's batch being built. Its payload buffer is reused
// for every batch of that class (the spool does not keep it), so the
// builder allocates nothing per event once the buffers have grown.
type pending struct {
	class       string
	payload     []byte
	count       uint64
	first, last int64
	started     time.Time
}

// build redacts, marshals and batches events per class, and spools a
// batch at BatchMaxEvents, at limits.MaxTelemetryPayloadBytes, or after
// BatchMaxAge.
func (p *Pipeline) build(ctx context.Context) {
	cur := [2]pending{{class: batch.ClassSecurity}, {class: batch.ClassNonSecurity}}
	flush := func(b *pending) {
		if b.count == 0 {
			return
		}
		if _, err := p.cfg.Spool.AppendEventsPayload(b.class, b.payload, b.count, b.first, b.last); err != nil {
			p.lostOnWrite.Add(b.count)
			p.cfg.Auditor.Record("telemetry_spool_write_failed", fmt.Sprintf("%d %s events not spooled", b.count, b.class), err)
		}
		b.payload, b.count = b.payload[:0], 0
	}
	tick := time.NewTicker(min(p.cfg.BatchMaxAge/4+time.Millisecond, touchEvery))
	defer tick.Stop()
	var scratch []byte
	var lastDecl, lastAudit time.Time
	pol := p.pol.Load()
	p.cfg.Spool.SetTelemetryPolicyEpoch(pol.epoch)
	lastLoss := p.cfg.Clock()
	declareLoss := func(now time.Time) {
		missing, received := p.pair.take()
		if missing == 0 {
			return
		}
		if _, err := p.cfg.Spool.AppendUnsignalled(missing, lastLoss.UnixNano(), now.UnixNano()); err != nil {
			p.pair.putBack(missing)
			p.cfg.Auditor.Record("telemetry_spool_write_failed", fmt.Sprintf("tetragon_unsignalled record for >= %d events not spooled; retried", missing), err)
			return
		}
		p.unsignalled.Add(missing)
		p.cfg.Auditor.Record("telemetry_tetragon_unsignalled", fmt.Sprintf("at least %d exec events dropped by Tetragon without a signal (exits with no exec) of %d exec and exit events received in %s; declared in the chain as an estimate", missing, received, now.Sub(lastLoss).Round(time.Second)), nil)
		if p.cfg.OnLoss != nil && missing*100 > received {
			p.cfg.OnLoss(missing, received)
		}
	}
	declare := func(now time.Time) {
		n, first, last := p.drops.take()
		if n == 0 {
			return
		}
		if _, err := p.cfg.Spool.AppendRateLimited(n, first, last); err != nil {
			p.drops.putBack(n, first, last)
			p.cfg.Auditor.Record("telemetry_spool_write_failed", fmt.Sprintf("rate_limited record for %d events not spooled; retried", n), err)
			return
		}
		lastDecl = now
		if now.Sub(lastAudit) >= rateLimitAuditEvery {
			lastAudit = now
			p.cfg.Auditor.Record("telemetry_rate_limited", fmt.Sprintf("%d non_security events over collector.max_event_rate (%d/s) dropped before decode; declared in the chain", n, p.cfg.MaxEventRate), nil)
		}
	}
	handle := func(raw []byte) {
		// One pass over Tetragon's bytes: validated, redacted and
		// re-encoded (step 7b D1, wire.go).
		var meta wireMeta
		var err error
		scratch, meta, err = pol.rw.rewrite(scratch[:0], raw)
		if err != nil {
			p.malformed.Add(1)
			return
		}
		if meta.event == fieldRateLimitInfo {
			var rl tetragonpb.RateLimitInfo
			if proto.Unmarshal(meta.rateLimitRaw, &rl) == nil {
				p.tetragonDropped.Add(rl.GetNumberOfDroppedProcessEvents())
				p.cfg.Auditor.Record("telemetry_tetragon_rate_limited", fmt.Sprintf("Tetragon reports %d process events dropped by its rate limit", rl.GetNumberOfDroppedProcessEvents()), nil)
			}
			return
		}
		class, ok := classOfField(meta.event)
		if !ok {
			p.unclassified.Add(1)
			return
		}
		// A non_security event of a type the policy in force no longer
		// allows was queued by an older policy's stream. A security event
		// Tetragon delivered is never dropped here.
		if class == batch.ClassNonSecurity && !pol.allowed[meta.event] {
			p.policyFiltered.Add(1)
			return
		}
		if meta.unknown > 0 {
			p.unknownFields.Add(1)
		}
		if len(scratch) == 0 || len(scratch) > limits.MaxTelemetryEventBytes {
			p.oversized.Add(1)
			return
		}
		ts := p.cfg.Clock().UnixNano()
		if meta.hasTime {
			ts = time.Unix(meta.timeSec, int64(meta.timeNanos)).UnixNano()
		}
		b := &cur[1]
		if class == batch.ClassSecurity {
			b = &cur[0]
		}
		if b.count > 0 && len(b.payload)+len(scratch)+batch.RecordOverhead > limits.MaxTelemetryPayloadBytes {
			flush(b)
		}
		if b.count == 0 {
			b.first, b.last, b.started = ts, ts, p.cfg.Clock()
		}
		b.first, b.last = min(b.first, ts), max(b.last, ts)
		b.payload = batch.AppendRecord(b.payload, scratch)
		b.count++
		p.spooledEvents.Add(1)
		if b.count >= uint64(p.cfg.BatchMaxEvents) {
			flush(b)
		}
	}
	// switchPolicy applies a policy SetPolicy stored, between batches:
	// everything built under the old one is spooled first, with the old
	// epoch.
	switchPolicy := func() {
		np := p.pol.Load()
		if np == pol {
			return
		}
		now := p.cfg.Clock()
		flush(&cur[0])
		flush(&cur[1])
		declare(now)
		if pol.pairing {
			declareLoss(now)
			lastLoss = now
		}
		p.cfg.Spool.SetTelemetryPolicyEpoch(np.epoch)
		p.cfg.Auditor.Record("telemetry_policy_applied", fmt.Sprintf("telemetry policy epoch %d in force from the next batch (was %d): event types %v, %d deny rule(s), loss estimate %t", np.epoch, pol.epoch, np.names, len(np.deny), np.pairing), nil)
		pol = np
	}
	var spare [][]byte
	for {
		switchPolicy()
		select {
		case <-ctx.Done():
			// step-07b-decisions-3.md F3: drain what ingest already
			// queued before the final flush, so admitted events are
			// spooled rather than lost at shutdown (take does not wait out
			// its delay once ctx is done).
			switchPolicy()
			evs := p.h.take(ctx, spare)
			for _, raw := range evs {
				handle(raw)
			}
			clear(evs)
			flush(&cur[0])
			flush(&cur[1])
			declare(p.cfg.Clock())
			if pol.pairing {
				declareLoss(p.cfg.Clock())
			}
			return
		case <-p.h.ready():
			// Checked again here: a policy stored while select waited
			// must apply to these events (the new stream's events can
			// only follow its Store).
			switchPolicy()
			evs := p.h.take(ctx, spare)
			for _, raw := range evs {
				handle(raw)
			}
			clear(evs) // the builder does not keep Tetragon's bytes
			spare = evs
		case <-tick.C:
			p.cfg.Liveness.Touch(LivenessBuilder)
			now := p.cfg.Clock()
			p.rate.sample(now, p.spooledEvents.Load())
			if now.Sub(lastDecl) >= p.cfg.BatchMaxAge {
				declare(now)
			}
			if now.Sub(lastLoss) >= p.cfg.LossInterval {
				if pol.pairing {
					declareLoss(now)
				}
				lastLoss = now
			}
			for i := range cur {
				if cur[i].count > 0 && now.Sub(cur[i].started) >= p.cfg.BatchMaxAge {
					flush(&cur[i])
				}
			}
		}
	}
}
