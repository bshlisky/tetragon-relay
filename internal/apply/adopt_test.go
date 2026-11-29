package apply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/tetra"
	"github.com/bshlisky/tetragon-relay/internal/verify"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

// applyP1 applies a one-policy enforce bundle and returns p1's loaded name.
func applyP1(t *testing.T, e *Engine, f *fakeServer) string {
	t.Helper()
	if _, err := e.Apply(context.Background(), acceptedBundle("enforce", verify.Policy{Name: "p1", Version: 1, YAML: "unused"})); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for name := range f.domain {
		if strings.HasPrefix(name, "p1-v1-") {
			return name
		}
	}
	t.Fatal("p1 not loaded")
	return ""
}

// restartTetragon simulates v1.8.0 after a restart: the persisted copy is
// loaded from the directory, in the static domain, and the gRPC copy is
// gone (step 8a report Q5, F12).
func restartTetragon(f *fakeServer, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domain[name] = TetragonStaticDomain
	f.snapshotLocked()
}

func newAdoptEngine(t *testing.T) (*Engine, *fakeServer, *FakeAuditor) {
	t.Helper()
	f := newFakeServer()
	parser := newFakePolicyParser()
	parser.docs["p1"] = fakeDoc{name: "p1", json: policyJSON("p1", "Sigkill")}
	parser.docs["p2"] = fakeDoc{name: "p2", json: policyJSON("p2", "Sigkill")}
	e, auditor, _ := newTestEngine(t, f, parser)
	return e, f, auditor
}

// J2: the directory-loaded copy is adopted, not duplicated; and a later
// bundle that drops it really unloads it (in the static domain) and
// removes its persisted file.
func TestReconcile_AdoptsDirectoryLoadedCopy_ThenRemovable(t *testing.T) {
	e, f, auditor := newAdoptEngine(t)
	name := applyP1(t, e, f)
	restartTetragon(f, name)
	f.mu.Lock()
	adds := f.addCount
	f.mu.Unlock()

	report, err := e.Reconcile(context.Background(), true)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !report.InSync || report.Reasserted || len(report.Foreign) != 0 {
		t.Fatalf("report = %+v, want in sync, nothing re-asserted, nothing foreign", report)
	}
	if len(report.Adopted) != 1 || report.Adopted[0] != name {
		t.Fatalf("Adopted = %v, want [%s]", report.Adopted, name)
	}
	f.mu.Lock()
	if f.addCount != adds || len(f.domain) != 1 || f.domain[name] != TetragonStaticDomain {
		t.Fatalf("after reconcile: adds %d -> %d, loaded %v: want one static copy and no add", adds, f.addCount, f.domain)
	}
	f.mu.Unlock()
	adoptedAudit := false
	for _, ev := range auditor.Events {
		if ev.Step == "policy_adopted" && ev.Policy == name {
			adoptedAudit = true
		}
	}
	if !adoptedAudit {
		t.Fatal("no policy_adopted audit record")
	}
	// Audited once, not every cycle (e3 run 46259094705 showed one per cycle).
	if _, err := e.Reconcile(context.Background(), true); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	n := 0
	for _, ev := range auditor.Events {
		if ev.Step == "policy_adopted" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("policy_adopted audited %d times over two cycles, want 1", n)
	}

	// A later bundle without p1.
	if _, err := e.Apply(context.Background(), acceptedBundle("enforce", verify.Policy{Name: "p2", Version: 1, YAML: "unused"})); err != nil {
		t.Fatalf("Apply p2: %v", err)
	}
	f.mu.Lock()
	_, still := f.domain[name]
	f.mu.Unlock()
	if still {
		t.Fatalf("adopted %s still loaded after a bundle that drops it", name)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.persistDir(), name+".json")); !os.IsNotExist(err) {
		t.Fatalf("persisted file of the dropped policy: %v, want removed", err)
	}
}

// J2 condition 2: the persisted file must hold exactly what relayd writes
// for the LKG entry. Otherwise the copy is foreign: reported, never
// unloaded, and the LKG policy is re-added in the relay domain.
func TestReconcile_ContentMismatch_Foreign(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, path string)
	}{
		{"edited", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"other":"content"}`), 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink", func(t *testing.T, path string) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "same-bytes.json")
			if err := os.WriteFile(target, b, 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, f, _ := newAdoptEngine(t)
			name := applyP1(t, e, f)
			restartTetragon(f, name)
			tc.tamper(t, filepath.Join(e.cfg.persistDir(), name+".json"))
			report, err := e.Reconcile(context.Background(), false)
			if err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			want := name + "@static(" + notAdoptedContent + ")"
			if len(report.Foreign) != 1 || report.Foreign[0] != want {
				t.Fatalf("Foreign = %v, want [%s]", report.Foreign, want)
			}
			if report.InSync || len(report.Missing) != 1 || len(report.Adopted) != 0 {
				t.Fatalf("report = %+v, want drift (missing %s), nothing adopted", report, name)
			}
		})
	}
}

// J2: never unload what isn't relay-managed, including a foreign copy with
// a relay name; the re-assert adds the relay copy beside it.
func TestReconcile_ForeignRelayNameNeverUnloaded(t *testing.T) {
	e, f, _ := newAdoptEngine(t)
	name := applyP1(t, e, f)
	f.mu.Lock()
	f.domain[name] = "grpc" // added over gRPC without a domain: not directory-loaded
	f.mu.Unlock()
	report, err := e.Reconcile(context.Background(), true)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(report.Foreign) != 1 || !strings.HasSuffix(report.Foreign[0], "@grpc("+notAdoptedDomain+")") {
		t.Fatalf("Foreign = %v, want the grpc copy, not_directory_loaded", report.Foreign)
	}
	if !report.Reasserted {
		t.Fatalf("report = %+v, want the relay copy re-asserted", report)
	}
	// The fake keys by name, so the re-add replaced its entry; what matters
	// is that relayd never deleted the grpc copy.
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, st := range f.timeline {
		if !st.loaded[name] {
			t.Fatalf("%s was unloaded at some point: %v", name, f.timeline)
		}
	}
}

// J2 conditions 1 and 3, on classify directly: a name not in the LKG, and
// two copies of a name, are foreign.
func TestClassify_NotInLKGAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	e := &Engine{cfg: Config{PersistDir: dir}}
	p := LKGPolicy{Name: "p1", Version: 1, CanonicalJSON: policyJSON("p1", "Sigkill")}
	name, err := LoadedName(p.Name, p.Version, p.CanonicalJSON)
	if err != nil {
		t.Fatal(err)
	}
	final, err := setMetadataName(p.CanonicalJSON, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), final, 0o640); err != nil {
		t.Fatal(err)
	}
	lkg := LKGSet{Policies: []LKGPolicy{p}}

	c, err := e.classify([]tetra.TracingPolicyStatus{{Name: name, Domain: TetragonStaticDomain}}, lkg)
	if err != nil || len(c.adopted) != 1 || len(c.foreign) != 0 {
		t.Fatalf("one static copy matching: %+v, %v; want adopted", c, err)
	}
	c, _ = e.classify([]tetra.TracingPolicyStatus{{Name: name, Domain: TetragonStaticDomain}, {Name: name, Domain: RelayDomain}}, lkg)
	if len(c.adopted) != 0 || len(c.foreign) != 1 || !strings.HasSuffix(c.foreign[0], "("+notAdoptedDuplicate+")") || c.managed["p1"].domain != RelayDomain {
		t.Fatalf("static + relay copies: %+v; want the relay copy managed, the static one foreign (duplicate)", c)
	}
	c, _ = e.classify([]tetra.TracingPolicyStatus{{Name: "p9-v1-0123abcd", Domain: TetragonStaticDomain}}, lkg)
	if len(c.foreign) != 1 || !strings.HasSuffix(c.foreign[0], "("+notAdoptedNotInLKG+")") {
		t.Fatalf("relay-named, not in LKG: %+v; want foreign not_in_lkg", c)
	}
	c, _ = e.classify([]tetra.TracingPolicyStatus{{Name: name, Domain: TetragonStaticDomain}}, LKGSet{})
	if len(c.foreign) != 1 || len(c.adopted) != 0 {
		t.Fatalf("empty LKG: %+v; want foreign", c)
	}
	c, _ = e.classify([]tetra.TracingPolicyStatus{{Name: "e3-baseline", Domain: TetragonStaticDomain}}, lkg)
	if len(c.foreign) != 0 || len(c.managed) != 0 {
		t.Fatalf("non-relay name: %+v; want ignored", c)
	}
}

// The loaded digest doesn't change when relayd's copy becomes the adopted
// directory copy; a second copy does change it.
func TestDigest_AdoptedCopySameDuplicateDiffers(t *testing.T) {
	relay := []tetra.TracingPolicyStatus{{Name: "p1-v1-0123abcd", Domain: RelayDomain, State: tetragonpb.TracingPolicyState_TP_STATE_ENABLED, Enabled: true}}
	static := []tetra.TracingPolicyStatus{{Name: "p1-v1-0123abcd", Domain: TetragonStaticDomain, State: tetragonpb.TracingPolicyState_TP_STATE_ENABLED, Enabled: true}}
	if Digest(relay) != Digest(static) {
		t.Fatal("adopted static copy changed the digest")
	}
	if Digest(append(relay, static...)) == Digest(relay) {
		t.Fatal("a duplicate copy did not change the digest")
	}
	grpc := []tetra.TracingPolicyStatus{{Name: "p1-v1-0123abcd", Domain: "grpc", State: tetragonpb.TracingPolicyState_TP_STATE_ENABLED, Enabled: true}}
	if Digest(grpc) != Digest(nil) {
		t.Fatal("a grpc-domain copy entered the digest")
	}
}

func TestWaitSettled(t *testing.T) {
	ctx := context.Background()
	t.Run("stable", func(t *testing.T) {
		f := newFakeServer()
		e, auditor, _ := newTestEngine(t, f, newFakePolicyParser())
		e.cfg.SettleInterval, e.cfg.SettleMax = 5*time.Millisecond, 100*time.Millisecond
		if err := e.WaitSettled(ctx); err != nil {
			t.Fatalf("WaitSettled: %v", err)
		}
		if auditor.Events[len(auditor.Events)-1].Step != "tetragon_settled" {
			t.Fatalf("last audit %+v, want tetragon_settled", auditor.Events[len(auditor.Events)-1])
		}
	})
	t.Run("not ready", func(t *testing.T) {
		f := newFakeServer()
		f.healthRunning = false
		e, _, _ := newTestEngine(t, f, newFakePolicyParser())
		e.cfg.SettleInterval, e.cfg.SettleMax = 5*time.Millisecond, 50*time.Millisecond
		if err := e.WaitSettled(ctx); !errors.Is(err, ErrNotSettled) {
			t.Fatalf("WaitSettled = %v, want ErrNotSettled", err)
		}
	})
	t.Run("still loading", func(t *testing.T) {
		f := newFakeServer()
		e, _, _ := newTestEngine(t, f, newFakePolicyParser())
		e.cfg.SettleInterval, e.cfg.SettleMax = 20*time.Millisecond, 200*time.Millisecond
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() { // a new policy every 5 ms: never two equal reads 20 ms apart
			defer close(done)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
				f.mu.Lock()
				f.domain["loading-"+strings.Repeat("x", i%50+1)] = TetragonStaticDomain
				f.mu.Unlock()
			}
		}()
		err := e.WaitSettled(ctx)
		close(stop)
		<-done
		if !errors.Is(err, ErrNotSettled) {
			t.Fatalf("WaitSettled = %v, want ErrNotSettled while the set keeps changing", err)
		}
	})
}
