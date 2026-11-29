package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/agent"
	"github.com/bshlisky/tetragon-relay/internal/config"
	"github.com/bshlisky/tetragon-relay/internal/controlclient"
	"github.com/bshlisky/tetragon-relay/internal/spiffetls"
	"github.com/bshlisky/tetragon-relay/internal/store"
	"github.com/bshlisky/tetragon-relay/internal/telemetry"
	"github.com/bshlisky/tetragon-relay/internal/tetra"
	"github.com/bshlisky/tetragon-relay/internal/verify"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

// spoolDir is architecture doc 8.5's spool (already in the unit's
// ReadWritePaths).
const spoolDir = "/var/spool/tetragon-relay"

// telemetryDeps is what startTelemetry needs from run()/runTampered().
type telemetryDeps struct {
	cfg         *config.Config
	auditor     agent.Auditor
	sealer      store.KeySealer
	tetraClient *tetra.Client
	liveness    *agent.LivenessRegistry
	bootID      string
	tampered    bool
	// epochs returns the epochs for each batch header ({} in tampered
	// mode).
	epochs     func() map[string]uint64
	clientCert func() tls.Certificate
	caBundle   []*x509.Certificate
	// e3 are the testca build's measurement settings (e3Tuning); zero in
	// production.
	e3 e3Knobs
	// onLoss raises Alert{TELEMETRY_LOSS} (F2); nil in tampered mode.
	onLoss func(missing, received uint64)
	// policy is the signed telemetry policy restored from the store, nil
	// for the built-in default (always nil in tampered mode).
	policy *verify.TelemetryPolicy
}

// telemetryAuditor adapts agent.Auditor to telemetry.Auditor.
type telemetryAuditor struct{ a agent.Auditor }

func (t telemetryAuditor) Record(step, detail string, err error) {
	t.a.Record(agent.AuditEvent{Step: step, Detail: detail, Err: err})
}

// tetraEventSource narrows *tetra.Client to telemetry.EventSource:
// telemetry never holds a handle that can change policies (ADR 0039
// section 8).
type tetraEventSource struct{ c *tetra.Client }

func (s tetraEventSource) StreamEvents(ctx context.Context, types []tetragonpb.EventType, deny []telemetry.DenyRule, exclude []string, deliver func([]byte) bool) error {
	rules := make([]tetra.DenyRule, 0, len(deny))
	for _, d := range deny {
		rules = append(rules, tetra.DenyRule{EventTypes: d.EventTypes, BinaryRegex: d.BinaryRegex})
	}
	return s.c.StreamEventsFiltered(ctx, types, rules, exclude, deliver)
}

// startTelemetry builds the pipeline and runs it until ctx ends. A failure
// here is audited and leaves telemetry off; it never stops enforcement or
// the control session (the heartbeat then reports zero).
func startTelemetry(ctx context.Context, d telemetryDeps) (*telemetry.Pipeline, error) {
	storeKey, err := d.sealer.Unseal()
	if err != nil {
		return nil, fmt.Errorf("unseal store key: %w", err)
	}
	key, err := telemetry.DeriveSpoolKey(storeKey)
	clear(storeKey)
	if err != nil {
		return nil, err
	}
	types := make([]tetragonpb.EventType, 0, len(d.cfg.EventTypes))
	for _, n := range d.cfg.EventTypes {
		t, ok := telemetry.EventTypeNames[n]
		if !ok {
			return nil, fmt.Errorf("unknown event type %q", n)
		}
		types = append(types, t)
	}
	redactor, err := telemetry.NewRedactor(d.cfg.ArgvPatterns)
	if err != nil {
		return nil, err
	}
	aud := telemetryAuditor{d.auditor}
	spool, err := telemetry.OpenSpool(telemetry.SpoolConfig{
		Dir: spoolDir, FS: telemetry.OSFS{}, Key: key, MaxBytes: d.cfg.SpoolMaxBytes,
		HostUUID: d.cfg.HostUUID, BootID: d.bootID, AgentVersion: version, Tampered: d.tampered,
		Epochs: d.epochs, Clock: time.Now, Rand: rand.Reader, Auditor: aud,
	})
	if err != nil {
		return nil, fmt.Errorf("open spool: %w", err)
	}
	dialer := &telemetry.GRPCDialer{
		Endpoints: d.cfg.CollectorEndpoints,
		TLS: func() (*tls.Config, error) {
			return spiffetls.ClientTLSConfig(spiffetls.ClientConfig{
				ServerSPIFFEID: d.cfg.CollectorSPIFFEID, ServerCABundle: d.caBundle,
				ClientCertificate: d.clientCert(), Groups: controlclient.DefaultGroups, Clock: time.Now,
			})
		},
	}
	p, err := telemetry.New(telemetry.Config{
		Source: e3Source(tetraEventSource{d.tetraClient}, d.e3), EventTypes: types, Redactor: redactor, Spool: spool,
		Dialer: dialer, BatchMaxEvents: d.cfg.BatchMaxEvents, BatchMaxAge: d.cfg.BatchMaxAge,
		MaxEventRate: d.cfg.MaxEventRate, Clock: time.Now, Auditor: aud, Liveness: d.liveness,
		HandoffChunk: d.e3.handoffChunk, OnLoss: d.onLoss,
	})
	if err != nil {
		return nil, err
	}
	if d.policy != nil {
		// Before Run: the first batch is already built under it.
		pol, err := telemetry.NewPolicy(policySpec(d.policy, d.cfg.ArgvPatterns))
		if err != nil {
			return nil, fmt.Errorf("persisted telemetry policy epoch %d: %w", d.policy.Epoch, err)
		}
		if err := p.SetPolicy(pol); err != nil {
			return nil, err
		}
	}
	go p.Run(ctx)
	d.auditor.Record(agent.AuditEvent{Step: "telemetry_started", Detail: fmt.Sprintf("event types %v, %d collector endpoint(s), spool cap %d bytes, non_security budget %d events/s, GOMAXPROCS %d", d.cfg.EventTypes, len(d.cfg.CollectorEndpoints), d.cfg.SpoolMaxBytes, d.cfg.MaxEventRate, runtime.GOMAXPROCS(0))})
	return p, nil
}

// policySpec is the one place an accepted signed telemetry policy becomes
// the pipeline's value (ADR 0039 section 11): its allow-list and deny-list,
// and its argv patterns after relay.yaml's local ones (both only ever add
// to the built-ins).
func policySpec(p *verify.TelemetryPolicy, local []string) telemetry.PolicySpec {
	spec := telemetry.PolicySpec{
		Epoch:        p.Epoch,
		EventTypes:   append([]string(nil), p.EventTypes...),
		ArgvPatterns: append(append([]string(nil), local...), p.ArgvPatterns...),
	}
	for _, d := range p.DenyList {
		spec.DenyList = append(spec.DenyList, telemetry.DenySpec{EventTypes: append([]string(nil), d.EventTypes...), BinaryRegex: append([]string(nil), d.BinaryRegex...)})
	}
	return spec
}

// telemetrySink is the apply worker's agent.TelemetryPolicySink. The
// pipeline is bound once it has started; until then (or if it never
// starts) every policy is APPLY_FAILED and nothing is persisted.
type telemetrySink struct {
	pipeline atomic.Pointer[telemetry.Pipeline]
	local    []string
}

func (s *telemetrySink) Prepare(p *verify.TelemetryPolicy) (func() error, error) {
	pl := s.pipeline.Load()
	if pl == nil {
		return nil, fmt.Errorf("the telemetry pipeline is not running")
	}
	pol, err := telemetry.NewPolicy(policySpec(p, s.local))
	if err != nil {
		return nil, err
	}
	return func() error { return pl.SetPolicy(pol) }, nil
}

// restoreTelemetryPolicy rebuilds the persisted signed telemetry policy, whose
// signature internal/agent re-verified at startup (H6)
// (nil, nil if none was ever applied). The store's HMAC covers the bytes;
// the re-parse re-runs the schema and the guardrails, and the epoch must
// match the store's. An error keeps telemetry off: falling back to the
// built-in default would drop the policy's added redaction.
func restoreTelemetryPolicy(st *store.Store) (*verify.TelemetryPolicy, error) {
	raw, epoch, _, ok, err := st.TelemetryPolicy()
	if err != nil || !ok {
		return nil, err
	}
	p, err := verify.ParseTelemetryPolicyUnverified(raw)
	if err != nil {
		return nil, err
	}
	if p.Epoch != epoch {
		return nil, fmt.Errorf("persisted telemetry policy has epoch %d, the store says %d", p.Epoch, epoch)
	}
	return p, nil
}

// storeEpochs returns the per-scope epochs for telemetry headers from the
// store (the same values the heartbeat reports). A scope whose epoch
// cannot be read is left out rather than reported as 0.
func storeEpochs(st *store.Store, scopes []string) func() map[string]uint64 {
	return func() map[string]uint64 {
		out := make(map[string]uint64, len(scopes))
		for _, s := range scopes {
			if e, err := st.Current(s); err == nil {
				out[s] = e
			}
		}
		return out
	}
}
