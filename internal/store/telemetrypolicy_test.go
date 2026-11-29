package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bshlisky/tetragon-relay/internal/apply"
	"github.com/bshlisky/tetragon-relay/internal/store"
)

func TestTelemetryPolicy_CommitPersistsAndReopens(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sealer := &store.FakeKeySealer{Key: []byte("test-hmac-key-0123456789abcdef")}
	counter := store.NewFakeMonotonicCounter()
	s, err := store.Open(dir, sealer, counter)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok, err := s.TelemetryPolicy(); ok || err != nil {
		t.Fatalf("fresh store has a telemetry policy: ok=%t err=%v", ok, err)
	}
	if e, _ := s.Current("telemetry"); e != 0 {
		t.Fatalf("fresh telemetry epoch %d", e)
	}
	if err := s.CommitTelemetryPolicy([]byte(`{"v":1}`), 3, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitTelemetryPolicy([]byte(`{"v":2}`), 3, 1); err == nil {
		t.Fatal("equal epoch accepted")
	}
	if err := s.CommitTelemetryPolicy([]byte(`{"v":2}`), 5, 1); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	s2, err := store.Open(dir, sealer, counter)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	raw, epoch, rv, ok, err := s2.TelemetryPolicy()
	if err != nil || !ok || epoch != 5 || rv != 1 || !bytes.Equal(raw, []byte(`{"v":2}`)) {
		t.Fatalf("reopen: raw=%q epoch=%d root=%d ok=%t err=%v", raw, epoch, rv, ok, err)
	}
	if e, _ := s2.Current("telemetry"); e != 5 {
		t.Fatalf("telemetry epoch %d, want 5", e)
	}
	// The superseded blob was garbage-collected: only the live one and
	// nothing else telemetry-related remains.
	entries, _ := os.ReadDir(filepath.Join(dir, "blobs"))
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, "blobs", e.Name()))
		if bytes.Equal(b, []byte(`{"v":1}`)) {
			t.Fatal("superseded telemetry policy blob was kept")
		}
	}
}

// The telemetry scope's epoch moves only with its policy.
func TestTelemetryPolicy_ScopeReservedForOtherWrites(t *testing.T) {
	s, _, _ := newTestStore(t)
	if err := s.RecordEpoch("telemetry", 9); err == nil {
		t.Fatal("RecordEpoch moved the telemetry epoch")
	}
	err := s.CommitApplied(store.AppliedCommit{Domain: apply.RelayDomain, Scope: "telemetry", Epoch: 1, Set: apply.LKGSet{Mode: "enforce"}})
	if err == nil {
		t.Fatal("CommitApplied used the telemetry scope")
	}
	for _, c := range []struct {
		raw   []byte
		epoch uint64
	}{{nil, 1}, {[]byte("x"), 0}, {make([]byte, 1<<20+1), 1}} {
		if err := s.CommitTelemetryPolicy(c.raw, c.epoch, 1); err == nil {
			t.Fatalf("CommitTelemetryPolicy(%d bytes, %d) accepted", len(c.raw), c.epoch)
		}
	}
}

// A flipped byte in the policy blob is tamper at the next open.
func TestTelemetryPolicy_BlobTamper(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sealer := &store.FakeKeySealer{Key: []byte("test-hmac-key-0123456789abcdef")}
	counter := store.NewFakeMonotonicCounter()
	s, err := store.Open(dir, sealer, counter)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"telemetry":"policy"}`)
	if err := s.CommitTelemetryPolicy(payload, 1, 1); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	entries, _ := os.ReadDir(filepath.Join(dir, "blobs"))
	for _, e := range entries {
		p := filepath.Join(dir, "blobs", e.Name())
		b, _ := os.ReadFile(p)
		if bytes.Equal(b, payload) {
			b[0] ^= 0xff
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := store.Open(dir, sealer, counter); !errors.Is(err, store.ErrTampered) {
		t.Fatalf("Open = %v, want ErrTampered", err)
	}
}

func TestTelemetryPolicy_ClosedStore(t *testing.T) {
	s, _, _ := newTestStore(t)
	_ = s.Close()
	if err := s.CommitTelemetryPolicy([]byte("x"), 1, 1); err == nil {
		t.Fatal("commit on a closed store")
	}
	if _, _, _, _, err := s.TelemetryPolicy(); err == nil {
		t.Fatal("read on a closed store")
	}
}

// H6: a telemetry policy needs the root version that verified it.
func TestTelemetryPolicy_RootVersionRequired(t *testing.T) {
	s, _, _ := newTestStore(t)
	if err := s.CommitTelemetryPolicy([]byte("x"), 1, 0); err == nil {
		t.Fatal("a telemetry policy with no root version was committed")
	}
}
