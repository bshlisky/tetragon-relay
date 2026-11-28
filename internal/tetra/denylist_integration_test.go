//go:build integration

// Step 7b E1.4 (ADR 0039 section 11): GetEventsRequest.deny_list on the
// real Tetragon v1.8.0, verified rather than assumed. One stream allows
// PROCESS_EXEC and PROCESS_EXIT and denies {event_set: [PROCESS_EXEC],
// binary_regex: [<denied marker>]}. Two private copies of /usr/bin/true run
// 10 times each. Expected, if a Filter's fields must all match:
//   - no exec event for the denied marker;
//   - its exit events still arrive (the rule names only PROCESS_EXEC);
//   - exec and exit events for the other marker arrive.
package tetra

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

func TestIntegration_DenyList(t *testing.T) {
	c := dialIntegration(t)
	dir := t.TempDir()
	raw, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	denied, kept := filepath.Join(dir, "deny-marker-true"), filepath.Join(dir, "keep-marker-true")
	for _, p := range []string{denied, kept} {
		if err := os.WriteFile(p, raw, 0o755); err != nil { //nolint:gosec // G306: an executable test copy
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	counts := map[string]int{}
	types := []tetragonpb.EventType{tetragonpb.EventType_PROCESS_EXEC, tetragonpb.EventType_PROCESS_EXIT}
	deny := []DenyRule{{EventTypes: []tetragonpb.EventType{tetragonpb.EventType_PROCESS_EXEC}, BinaryRegex: []string{"^" + regexp.QuoteMeta(denied) + "$"}}}
	errc := make(chan error, 1)
	go func() {
		errc <- c.StreamEventsFiltered(ctx, types, deny, nil, func(b []byte) bool {
			var ev tetragonpb.GetEventsResponse
			if proto.Unmarshal(b, &ev) != nil {
				return true
			}
			mu.Lock()
			defer mu.Unlock()
			if e := ev.GetProcessExec(); e != nil {
				counts["exec "+e.GetProcess().GetBinary()]++
			}
			if e := ev.GetProcessExit(); e != nil {
				counts["exit "+e.GetProcess().GetBinary()]++
			}
			return true
		})
	}()
	time.Sleep(2 * time.Second)
	for i := 0; i < 10; i++ {
		for _, p := range []string{denied, kept} {
			if err := exec.Command(p).Run(); err != nil {
				t.Fatal(err)
			}
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := counts["exec "+kept] >= 10 && counts["exit "+kept] >= 10 && counts["exit "+denied] >= 10
		mu.Unlock()
		if done {
			break
		}
		select {
		case err := <-errc:
			t.Fatalf("stream ended: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	time.Sleep(time.Second) // late execs of the denied marker would show here
	cancel()
	mu.Lock()
	defer mu.Unlock()
	t.Logf("DENYLIST counts: exec denied=%d exit denied=%d exec kept=%d exit kept=%d",
		counts["exec "+denied], counts["exit "+denied], counts["exec "+kept], counts["exit "+kept])
	if counts["exec "+denied] != 0 {
		t.Errorf("deny_list let %d exec events of the denied binary through", counts["exec "+denied])
	}
	if counts["exit "+denied] < 10 {
		t.Errorf("the deny rule names only PROCESS_EXEC, yet only %d of 10 exits of the denied binary arrived", counts["exit "+denied])
	}
	if counts["exec "+kept] < 10 || counts["exit "+kept] < 10 {
		t.Errorf("events of the other binary were lost: exec=%d exit=%d", counts["exec "+kept], counts["exit "+kept])
	}
}
