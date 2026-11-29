package agent_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/bshlisky/tetragon-relay/api/relay/control/v1"
	"github.com/bshlisky/tetragon-relay/internal/agent"
	"github.com/bshlisky/tetragon-relay/internal/apply"
	"github.com/bshlisky/tetragon-relay/internal/verify"
)

// fakeTPSink records what the worker hands the telemetry pipeline.
type fakeTPSink struct {
	mu         sync.Mutex
	prepareErr error
	commitErr  error
	committed  []uint64
}

func (f *fakeTPSink) Prepare(p *verify.TelemetryPolicy) (func() error, error) {
	if f.prepareErr != nil {
		return nil, f.prepareErr
	}
	return func() error {
		if f.commitErr != nil {
			return f.commitErr
		}
		f.mu.Lock()
		f.committed = append(f.committed, p.Epoch)
		f.mu.Unlock()
		return nil
	}, nil
}

func (f *fakeTPSink) epochs() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.committed...)
}

// telemetryPolicy signs a telemetry policy with the pipeline's targets key.
func (p *pipeline) telemetryPolicy(epoch uint64, mutate func(map[string]any)) []byte {
	m := map[string]any{
		"schema": verify.TelemetryPolicySchema, "policy_id": "tp-1", "epoch": epoch, "scope": "telemetry",
		"targets":    map[string]any{"host_uuids": []string{testHostUUID}, "selector_digest": ""},
		"not_before": p.now.Add(-time.Hour), "expires": p.now.Add(24 * time.Hour),
		"event_types":   []string{"process_exit", "process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm"},
		"argv_patterns": []string{`(--tsseven=)\\S+`}, "deny_list": []any{},
		"provenance": map[string]any{"author": "a", "approvers": []string{"b"}, "change_ref": "c", "controller_build": ""},
	}
	if mutate != nil {
		mutate(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		p.t.Fatal(err)
	}
	return signEnvelope(verify.TelemetryPolicyPayloadType, b, p.targets)
}

func (p *pipeline) nextTPResult() *controlv1.TelemetryPolicyResult {
	p.t.Helper()
	for {
		if r := p.next().GetTelemetryPolicyResult(); r != nil {
			return r
		}
	}
}

// T-S7's agent half: APPLIED, persisted with its epoch, committed to the
// pipeline; the replay is REJECTED_EPOCH; dropping process_kprobe is
// REJECTED_GUARDRAIL with a GUARDRAIL_REJECT alert.
func TestTelemetryPolicy_AppliedReplayAndGuardrail(t *testing.T) {
	sink := &fakeTPSink{}
	p := newPipeline(t, pipelineOpts{tpSink: sink})
	env := p.telemetryPolicy(2, nil)
	p.worker.SubmitTelemetryPolicy(env)
	r := p.nextTPResult()
	if r.GetStatus() != controlv1.ApplyResult_APPLIED || r.GetEpoch() != 2 || len(r.GetPolicyDigest()) != 32 {
		t.Fatalf("result = %v", r)
	}
	if raw, e, rv, ok, err := p.st.TelemetryPolicy(); err != nil || !ok || e != 2 || rv != 1 || string(raw) != string(env) {
		t.Fatalf("persisted: e=%d ok=%t err=%v", e, ok, err)
	}
	if got := sink.epochs(); len(got) != 1 || got[0] != 2 {
		t.Fatalf("pipeline got %v", got)
	}
	p.worker.SubmitTelemetryPolicy(env)
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_REJECTED_EPOCH {
		t.Fatalf("replay = %v", r)
	}
	p.worker.SubmitTelemetryPolicy(p.telemetryPolicy(3, func(m map[string]any) {
		m["event_types"] = []string{"process_exec", "process_exit", "process_tracepoint", "process_uprobe", "process_lsm"}
	}))
	r = p.nextTPResult()
	if r.GetStatus() != controlv1.ApplyResult_REJECTED_GUARDRAIL || !strings.Contains(r.GetDetail(), "process_kprobe") {
		t.Fatalf("guardrail = %v", r)
	}
	if e, _ := p.st.Current("telemetry"); e != 2 {
		t.Fatalf("telemetry epoch moved to %d on a rejection", e)
	}
	if !p.auditor.hasDetail("telemetry_policy_result", "REJECTED_GUARDRAIL") {
		t.Fatal("no audit record of the rejection")
	}
}

func TestTelemetryPolicy_PrepareCommitOrder(t *testing.T) {
	// The pipeline can't build it: nothing persisted.
	sink := &fakeTPSink{prepareErr: errors.New("bad pattern")}
	p := newPipeline(t, pipelineOpts{tpSink: sink})
	p.worker.SubmitTelemetryPolicy(p.telemetryPolicy(1, nil))
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_APPLY_FAILED || !strings.Contains(r.GetDetail(), "nothing changed") {
		t.Fatalf("prepare failure = %v", r)
	}
	if _, _, _, ok, _ := p.st.TelemetryPolicy(); ok {
		t.Fatal("persisted a policy the pipeline refused to build")
	}
	// Persisted, but the swap failed: APPLY_FAILED, applied at next start.
	sink2 := &fakeTPSink{commitErr: errors.New("tampered spool")}
	p2 := newPipeline(t, pipelineOpts{tpSink: sink2})
	p2.worker.SubmitTelemetryPolicy(p2.telemetryPolicy(1, nil))
	if r := p2.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_APPLY_FAILED || !strings.Contains(r.GetDetail(), "next start") {
		t.Fatalf("commit failure = %v", r)
	}
	// Without telemetry support: APPLY_FAILED.
	p3 := newPipeline(t, pipelineOpts{})
	p3.worker.SubmitTelemetryPolicy(p3.telemetryPolicy(1, nil))
	if r := p3.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_APPLY_FAILED {
		t.Fatalf("no support = %v", r)
	}
}

func TestTelemetryPolicy_SignatureAndSchemaRejections(t *testing.T) {
	p := newPipeline(t, pipelineOpts{tpSink: &fakeTPSink{}})
	// A bundle sent as a telemetry policy.
	p.worker.SubmitTelemetryPolicy(p.bundle("monitor", 1, "watch-exec"))
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_REJECTED_SCHEMA {
		t.Fatalf("bundle as telemetry policy = %v", r)
	}
	p.worker.SubmitTelemetryPolicy(p.telemetryPolicy(1, func(m map[string]any) {
		m["expires"] = p.now.Add(-time.Hour)
		m["not_before"] = p.now.Add(-2 * time.Hour)
	}))
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_REJECTED_EXPIRED {
		t.Fatalf("expired = %v", r)
	}
}

// A pending telemetry policy replaced before it ran is SUPERSEDED.
func TestTelemetryPolicy_Superseded(t *testing.T) {
	p := newPipeline(t, pipelineOpts{tpSink: &fakeTPSink{}, block: true, enforceAllowed: true, status: apply.StatusApplied})
	p.worker.SubmitBundle(p.bundle("monitor", 1, "watch-exec"))
	<-p.engine.started // the worker is busy with the bundle
	p.worker.SubmitTelemetryPolicy(p.telemetryPolicy(1, nil))
	p.worker.SubmitTelemetryPolicy(p.telemetryPolicy(2, nil))
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_SUPERSEDED {
		t.Fatalf("first = %v", r)
	}
	close(p.engine.block)
	if r := p.nextTPResult(); r.GetStatus() != controlv1.ApplyResult_APPLIED || r.GetEpoch() != 2 {
		t.Fatalf("second = %v", r)
	}
}

// Tampered mode answers REJECTED_TAMPERED and never parses the envelope.
func TestTamperedJobs_TelemetryPolicy(t *testing.T) {
	outbox, _ := agent.NewOutbox(&agent.FakeAuditor{})
	alerter, _ := agent.NewAlerter(outbox, &agent.FakeAuditor{}, time.Now)
	j, err := agent.NewTamperedJobs(outbox, alerter, &agent.FakeAuditor{})
	if err != nil {
		t.Fatal(err)
	}
	j.SubmitTelemetryPolicy([]byte("not even json"))
	m := outbox.Peek()
	if r := m.GetTelemetryPolicyResult(); r == nil || r.GetStatus() != controlv1.ApplyResult_REJECTED_TAMPERED || len(r.GetPolicyDigest()) != 32 {
		t.Fatalf("message = %v", m)
	}
}
