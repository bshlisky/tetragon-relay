package agent_test

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/agent"
	"github.com/bshlisky/tetragon-relay/internal/store"
	"github.com/bshlisky/tetragon-relay/internal/trust"
	"github.com/bshlisky/tetragon-relay/internal/verify"
)

// Step-07b closing review H6: the persisted signed telemetry policy is
// re-verified at startup under the root version that verified it, the
// way an LKG is (ADR 0025).

const reverifyTPHost = "11111111-1111-4111-8111-111111111111"

func reverifyTPEnvelope(t *testing.T, signer *genKey, epoch uint64, now time.Time) []byte {
	t.Helper()
	m := map[string]any{
		"schema": verify.TelemetryPolicySchema, "policy_id": "tp-1", "epoch": epoch, "scope": "telemetry",
		"targets":    map[string]any{"host_uuids": []string{reverifyTPHost}, "selector_digest": ""},
		"not_before": now.Add(-time.Hour), "expires": now.Add(24 * time.Hour),
		"event_types":   []string{"process_exit", "process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm"},
		"argv_patterns": []string{}, "deny_list": []any{},
		"provenance": map[string]any{"author": "a", "approvers": []string{"b"}, "change_ref": "c", "controller_build": ""},
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelope(verify.TelemetryPolicyPayloadType, b, signer)
}

// reverifyTPStore persists a root and commits env as the telemetry policy
// at epoch, recorded under rootVersion, then closes the store.
func reverifyTPStore(t *testing.T, now time.Time, commit func(st *store.Store, targets *genKey, root *trust.Root)) agent.Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sealer := &store.FakeKeySealer{Key: []byte("agent-reverify-test-key-0123456")}
	counter := store.NewFakeMonotonicCounter()
	st, err := store.Open(dir, sealer, counter)
	if err != nil {
		t.Fatal(err)
	}
	rootEnv, _, targets := standardRootWithTargetsKey(t, 1, now.Add(365*24*time.Hour))
	root, err := trust.LoadInitialRoot(rootEnv)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PersistTrustRoot(rootEnv, root.Version); err != nil {
		t.Fatal(err)
	}
	commit(st, targets, root)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return agent.Config{StoreDir: dir, Sealer: sealer, Counter: counter, Auditor: &agent.FakeAuditor{}}
}

func TestStartup_ReverifyTelemetryPolicy_HappyPath(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := reverifyTPStore(t, now, func(st *store.Store, targets *genKey, root *trust.Root) {
		if err := st.CommitTelemetryPolicy(reverifyTPEnvelope(t, targets, 3, now), 3, root.Version); err != nil {
			t.Fatal(err)
		}
	})
	// Two days later the policy itself has expired: re-verification
	// ignores expiry, as for the LKG.
	res, err := agent.Startup(cfg, now.Add(48*time.Hour))
	if err != nil {
		t.Fatalf("Startup: %v", err)
	}
	_ = res.Store.Close()
}

// A compromised HMAC key lets a forged policy into the store; the
// signature check at the next start catches it.
func TestStartup_ReverifyTelemetryPolicy_ForgedSignatureIsTampered(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := reverifyTPStore(t, now, func(st *store.Store, _ *genKey, root *trust.Root) {
		_, _, other := standardRootWithTargetsKey(t, 1, now.Add(365*24*time.Hour))
		if err := st.CommitTelemetryPolicy(reverifyTPEnvelope(t, other, 3, now), 3, root.Version); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := agent.Startup(cfg, now.Add(time.Hour)); !errors.Is(err, store.ErrTampered) {
		t.Fatalf("err = %v, want store.ErrTampered", err)
	}
}

func TestStartup_ReverifyTelemetryPolicy_FailureCases(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]func(st *store.Store, targets *genKey, root *trust.Root){
		"epoch differs from the store": func(st *store.Store, targets *genKey, root *trust.Root) {
			if err := st.CommitTelemetryPolicy(reverifyTPEnvelope(t, targets, 3, now), 4, root.Version); err != nil {
				t.Fatal(err)
			}
		},
		"root version not retained": func(st *store.Store, targets *genKey, root *trust.Root) {
			if err := st.CommitTelemetryPolicy(reverifyTPEnvelope(t, targets, 3, now), 3, root.Version+5); err != nil {
				t.Fatal(err)
			}
		},
		"not an envelope": func(st *store.Store, _ *genKey, root *trust.Root) {
			if err := st.CommitTelemetryPolicy([]byte(`{"x":1}`), 3, root.Version); err != nil {
				t.Fatal(err)
			}
		},
		"bundle payload type": func(st *store.Store, targets *genKey, root *trust.Root) {
			if err := st.CommitTelemetryPolicy(signEnvelope("application/vnd.relay.bundle+json", []byte(`{}`), targets), 3, root.Version); err != nil {
				t.Fatal(err)
			}
		},
		"signed but does not re-parse": func(st *store.Store, targets *genKey, root *trust.Root) {
			if err := st.CommitTelemetryPolicy(signEnvelope(verify.TelemetryPolicyPayloadType, []byte(`{"schema":"x"}`), targets), 3, root.Version); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, commit := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := reverifyTPStore(t, now, commit)
			if _, err := agent.Startup(cfg, now.Add(time.Hour)); !errors.Is(err, store.ErrTampered) {
				t.Fatalf("err = %v, want store.ErrTampered", err)
			}
		})
	}
}
