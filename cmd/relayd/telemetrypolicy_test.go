package main

import (
	"os"
	"strings"
	"testing"

	"github.com/bshlisky/tetragon-relay/internal/store"
	"github.com/bshlisky/tetragon-relay/internal/verify"
)

func TestPolicySpec_LocalPatternsFirstThenSigned(t *testing.T) {
	p := &verify.TelemetryPolicy{
		Epoch: 4, EventTypes: []string{"process_kprobe", "process_lsm", "process_tracepoint", "process_uprobe"},
		ArgvPatterns: []string{"signed"},
		DenyList:     []verify.TelemetryDenyRule{{EventTypes: []string{"process_exec"}, BinaryRegex: []string{"^/x$"}}},
	}
	spec := policySpec(p, []string{"local"})
	if spec.Epoch != 4 || strings.Join(spec.ArgvPatterns, ",") != "local,signed" || len(spec.EventTypes) != 4 || spec.DenyList[0].BinaryRegex[0] != "^/x$" {
		t.Fatalf("spec = %+v", spec)
	}
	// The spec owns its slices.
	p.ArgvPatterns[0], p.DenyList[0].BinaryRegex[0] = "changed", "changed"
	if spec.ArgvPatterns[1] != "signed" || spec.DenyList[0].BinaryRegex[0] != "^/x$" {
		t.Fatal("spec aliases the verified policy")
	}
}

func TestTelemetrySink_NotRunning(t *testing.T) {
	s := &telemetrySink{}
	if _, err := s.Prepare(&verify.TelemetryPolicy{Epoch: 1}); err == nil {
		t.Fatal("Prepare without a pipeline")
	}
}

func TestRestoreTelemetryPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, &store.FakeKeySealer{Key: []byte("test-hmac-key-0123456789abcdef")}, store.NewFakeMonotonicCounter())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if p, err := restoreTelemetryPolicy(st); p != nil || err != nil {
		t.Fatalf("empty store: %v %v", p, err)
	}
	// Persisted bytes that no longer rebuild (here: not even an envelope)
	// are an error, so telemetry stays off.
	if err := st.CommitTelemetryPolicy([]byte(`{"payloadType":"x"}`), 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreTelemetryPolicy(st); err == nil {
		t.Fatal("a policy that does not rebuild was restored")
	}
}
