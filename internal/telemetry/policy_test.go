package telemetry

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bshlisky/tetragon-relay/internal/limits"
	"github.com/bshlisky/tetragon-relay/internal/telemetry/batch"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

var protected = []string{"process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm"}

func TestNewPolicy_Validation(t *testing.T) {
	cases := map[string]PolicySpec{
		"no types":                 {Epoch: 1},
		"unknown type":             {EventTypes: []string{"process_bogus"}},
		"duplicate type":           {EventTypes: []string{"process_exec", "process_exec"}},
		"signed drops kprobe":      {Epoch: 2, EventTypes: []string{"process_exec", "process_lsm", "process_tracepoint", "process_uprobe"}},
		"deny without types":       {EventTypes: protected, DenyList: []DenySpec{{BinaryRegex: []string{"x"}}}},
		"deny names lsm":           {EventTypes: protected, DenyList: []DenySpec{{EventTypes: []string{"process_lsm"}}}},
		"deny unknown type":        {EventTypes: protected, DenyList: []DenySpec{{EventTypes: []string{"nope"}}}},
		"pattern does not compile": {EventTypes: protected, ArgvPatterns: []string{"("}},
	}
	for name, spec := range cases {
		if _, err := NewPolicy(spec); err == nil {
			t.Errorf("%s: NewPolicy accepted", name)
		}
	}
	// The built-in default (epoch 0) may be any relay.yaml allow-list.
	pol, err := NewPolicy(PolicySpec{EventTypes: []string{"process_exec", "process_exit"}})
	if err != nil || pol.Epoch() != 0 || !pol.pairing || len(pol.EventTypes()) != 2 {
		t.Fatalf("default policy: %+v %v", pol, err)
	}
	// The loss estimate needs both exec and exit, undenied.
	for name, spec := range map[string]PolicySpec{
		"no exec":     {Epoch: 1, EventTypes: append([]string{"process_exit"}, protected...)},
		"exec denied": {Epoch: 1, EventTypes: append([]string{"process_exec", "process_exit"}, protected...), DenyList: []DenySpec{{EventTypes: []string{"process_exec"}, BinaryRegex: []string{"^/x$"}}}},
	} {
		pol, err := NewPolicy(spec)
		if err != nil || pol.pairing {
			t.Errorf("%s: pairing=%t err=%v, want pairing off", name, pol != nil && pol.pairing, err)
		}
	}
}

func execArgs(args string) *tetragonpb.GetEventsResponse {
	ev := exec("/usr/bin/env", args)
	return ev
}

func kprobeArgs(args string) *tetragonpb.GetEventsResponse {
	return &tetragonpb.GetEventsResponse{Event: &tetragonpb.GetEventsResponse_ProcessKprobe{ProcessKprobe: &tetragonpb.ProcessKprobe{
		Process: &tetragonpb.Process{Binary: "/usr/bin/cat", Arguments: args},
	}}}
}

// T-S7 at unit level: a signed policy drops process_exec, adds a pattern
// and a deny rule. The stream reopens with the new lists, every batch
// carries exactly one policy epoch, exec events queued afterwards are
// filtered, and the new pattern is redacted.
func TestPipeline_SetPolicy_BetweenBatches(t *testing.T) {
	cfg := spoolCfg(t, t.TempDir(), OSFS{}, "boot-a")
	s := mustOpen(t, cfg)
	red, _ := NewRedactor(nil)
	src := &chanSource{ch: make(chan *tetragonpb.GetEventsResponse, 64)}
	col := &memCollector{}
	p, err := New(Config{
		Source: src, EventTypes: []tetragonpb.EventType{tetragonpb.EventType_PROCESS_EXEC, tetragonpb.EventType_PROCESS_KPROBE}, Redactor: red, Spool: s,
		Dialer: col, BatchMaxEvents: 100, BatchMaxAge: 100 * time.Millisecond, MaxEventRate: limits.MaxCollectorEventRate, Clock: time.Now, Auditor: cfg.Auditor,
		Liveness: &fakeLiveness{}, BackoffMin: time.Hour, BackoffMax: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	src.ch <- execArgs("--tsseven=before")
	src.ch <- kprobeArgs("--tsseven=before")
	waitFor(t, "first stream", func() bool { src.mu.Lock(); defer src.mu.Unlock(); return src.calls == 1 })
	time.Sleep(50 * time.Millisecond) // both handled into pending batches

	pol, err := NewPolicy(PolicySpec{
		Epoch: 3, EventTypes: append([]string{"process_exit"}, protected...),
		ArgvPatterns: []string{`(--tsseven=)\S+`},
		DenyList:     []DenySpec{{EventTypes: []string{"process_exit"}, BinaryRegex: []string{"^/usr/bin/chatty$"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetPolicy(pol); err != nil {
		t.Fatal(err)
	}
	// Reopened at once (BackoffMin is an hour: no backoff was taken).
	waitFor(t, "stream reopened", func() bool { src.mu.Lock(); defer src.mu.Unlock(); return src.calls == 2 })
	src.mu.Lock()
	types, deny := src.types, src.deny
	src.mu.Unlock()
	if len(types) != 5 || types[0] != tetragonpb.EventType_PROCESS_EXIT || len(deny) != 1 || deny[0].EventTypes[0] != tetragonpb.EventType_PROCESS_EXIT {
		t.Fatalf("reopened with types=%v deny=%v", types, deny)
	}
	src.ch <- execArgs("--tsseven=after") // a fake source does not filter: the builder must
	src.ch <- kprobeArgs("--tsseven=after")
	waitFor(t, "exec filtered", func() bool { return p.Counters()["policy_filtered_events"] == 1 })
	if p.PolicyEpoch() != 3 {
		t.Fatalf("PolicyEpoch = %d", p.PolicyEpoch())
	}
	// Read every batch the collector received.
	byEpoch := map[uint64]string{}
	collect := func() {
		byEpoch = map[uint64]string{}
		for _, in := range col.snapshot() {
			b, err := batch.Parse(in.Header, in.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if b.Header.Kind != batch.KindEvents {
				continue
			}
			dec, _ := batch.NewPayloadDecoder()
			raw, err := dec.Decode(&b.Header, b.Payload)
			if err != nil {
				t.Fatal(err)
			}
			recs, _ := batch.SplitRecords(raw, b.Header.Count)
			for _, r := range recs {
				var ev tetragonpb.GetEventsResponse
				if err := proto.Unmarshal(r, &ev); err != nil {
					t.Fatal(err)
				}
				byEpoch[b.Header.TelemetryPolicyEpoch] += ev.String() + "\n"
			}
		}
	}
	waitFor(t, "batches of both epochs at the collector", func() bool {
		collect()
		return strings.Count(byEpoch[0], "\n") == 2 && strings.Count(byEpoch[3], "\n") == 1
	})
	before, after := byEpoch[0], byEpoch[3]
	if !strings.Contains(before, "--tsseven=before") || strings.Count(before, "\n") != 2 {
		t.Fatalf("epoch 0 batches: %q", before)
	}
	if strings.Contains(after, "--tsseven=after") || !strings.Contains(after, Redacted) {
		t.Fatalf("epoch 3 batches not redacted by the new pattern: %q", after)
	}
	if strings.Contains(after, "process_exec") || strings.Count(after, "\n") != 1 {
		t.Fatalf("epoch 3 batches carry an exec event or the wrong count: %q", after)
	}
	if len(byEpoch) != 2 {
		t.Fatalf("epochs seen: %v", byEpoch)
	}
}

func TestPipeline_SetPolicy_Refusals(t *testing.T) {
	cfg := spoolCfg(t, t.TempDir(), OSFS{}, "boot-a")
	cfg.Tampered = true
	s := mustOpen(t, cfg)
	red, _ := NewRedactor(nil)
	p, err := New(Config{
		Source: &chanSource{ch: make(chan *tetragonpb.GetEventsResponse)}, EventTypes: []tetragonpb.EventType{tetragonpb.EventType_PROCESS_KPROBE}, Redactor: red, Spool: s,
		Dialer: &memCollector{}, BatchMaxEvents: 1, BatchMaxAge: time.Second, MaxEventRate: 1, Clock: time.Now, Auditor: cfg.Auditor, Liveness: &fakeLiveness{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetPolicy(nil); err == nil {
		t.Fatal("SetPolicy(nil)")
	}
	pol, _ := NewPolicy(PolicySpec{Epoch: 2, EventTypes: protected})
	if err := p.SetPolicy(pol); err == nil {
		t.Fatal("tampered mode took a signed policy")
	}
	s.SetTelemetryPolicyEpoch(9)
	if s.tpEpoch.Load() != 0 {
		t.Fatal("tampered spool took a nonzero epoch")
	}
}
