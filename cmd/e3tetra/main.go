//go:build e3

// Command e3tetra is a small CLI wrapper around internal/tetra, used by
// the E3 CI job's shell steps to set up and check the "pre-applied LKG"
// baseline S1/S2/S4/S5 all assert stays unchanged, without needing a Go
// test binary for it. Like cmd/e3controller, it shares no build tag with
// relayd itself (C4) and is never part of production.
//
// It deliberately talks to Tetragon directly (internal/tetra.Client),
// bypassing relay's own apply/store pipeline entirely: the scenarios
// this tool supports only need something loaded in Tetragon before
// relayd starts and need to prove relayd never touches it, regardless
// of how it got there -- they are not testing internal/apply/store
// themselves (those have their own, separate integration coverage,
// internal/apply/integration_test.go).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/bshlisky/tetragon-relay/internal/tetra"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "e3tetra: FAIL: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("e3tetra", flag.ContinueOnError)
	socket := fs.String("socket", "/var/run/tetragon/tetragon.sock", "Tetragon gRPC unix socket")
	tetragonBinary := fs.String("tetragon-binary", "", "path to the Tetragon daemon binary (for internal/tetra's own socket-peer verification)")
	relayGroup := fs.String("relay-group", "tetragon-relay", "POSIX group the socket must be owned by")
	mode := fs.String("mode", "", "preload | list | list-domains | check | delete | env-probe | add | drain | sentinel-lag")
	domain := fs.String("domain", "", "delete mode: the policy's domain (relayd loads its policies in domain \"relay-managed\")")
	policyName := fs.String("policy-name", "e3-baseline", "preload mode: the TracingPolicy's metadata.name")
	expectNames := fs.String("expect-names", "", "check mode: comma-separated list of policy names that must be exactly what is loaded (order-independent)")
	probeBinary := fs.String("binary", "", "env-probe mode: the exec'd binary whose events to inspect")
	probeEnv := fs.String("env-name", "", "env-probe mode: the environment variable name to look for (its value is never printed)")
	probeFor := fs.Duration("duration", 20*time.Second, "env-probe and drain modes: how long to watch")
	policyFile := fs.String("file", "", "add mode: a TracingPolicy YAML file to load (no domain)")
	drainRate := fs.Int("rate", 0, "drain mode: read at most this many messages per second (0: as fast as possible)")
	sentinelDir := fs.String("sentinel-dir", "/tmp/e3-sentinel", "sentinel-lag mode: the directory sentinels are opened in")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tetragonBinary == "" {
		return fmt.Errorf("--tetragon-binary is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := tetra.Dial(ctx, tetra.Config{
		SocketPath: *socket, TetragonBinaryPath: *tetragonBinary, RelayGroupName: *relayGroup,
		// GitHub-hosted runners have SELinux disabled, same as
		// internal/apply/integration_test.go's own dialIntegration.
		AllowSELinuxDisabled: true,
	})
	if err != nil {
		return fmt.Errorf("dial Tetragon: %w", err)
	}
	defer func() { _ = client.Close() }()

	switch *mode {
	case "preload":
		return preload(ctx, client, *policyName)
	case "list-domains":
		// J2 (S14): every loaded policy as "name domain", sorted.
		statuses, err := client.ListTracingPolicies(ctx, "")
		if err != nil {
			return fmt.Errorf("ListTracingPolicies: %w", err)
		}
		lines := make([]string, 0, len(statuses))
		for _, st := range statuses {
			lines = append(lines, st.Name+" "+st.Domain)
		}
		sort.Strings(lines)
		for _, l := range lines {
			fmt.Println(l)
		}
		return nil
	case "list":
		return list(ctx, client)
	case "check":
		return check(ctx, client, *expectNames)
	case "delete":
		// Step 6b S11: an out-of-band delete through Tetragon's own
		// socket, the same DeleteTracingPolicy RPC `tetra tracingpolicy
		// delete` issues, of a policy relayd manages.
		if err := client.DeleteTracingPolicy(ctx, *policyName, *domain); err != nil {
			return fmt.Errorf("DeleteTracingPolicy(%q, domain %q): %w", *policyName, *domain, err)
		}
		fmt.Printf("e3tetra: deleted policy %q (domain %q) out of band\n", *policyName, *domain)
		return nil
	case "env-probe":
		return envProbe(client, *probeBinary, *probeEnv, *probeFor)
	case "add":
		// step-07b-decisions-3.md F1: the canary kill policy for the
		// Tetragon memory rounds.
		doc, err := os.ReadFile(*policyFile) //nolint:gosec // G304: a test harness path
		if err != nil {
			return err
		}
		if err := client.AddTracingPolicy(ctx, string(doc), ""); err != nil {
			return fmt.Errorf("AddTracingPolicy(%s): %w", *policyFile, err)
		}
		fmt.Printf("e3tetra: loaded %s\n", *policyFile)
		return nil
	case "drain":
		return drain(client, *probeFor, *drainRate)
	case "sentinel-lag":
		return sentinelLag(client, *sentinelDir, *probeFor)
	default:
		return fmt.Errorf("--mode must be preload, list, list-domains, check, delete, env-probe, add, drain or sentinel-lag, got %q", *mode)
	}
}

func preload(ctx context.Context, client *tetra.Client, name string) error {
	if err := client.AddTracingPolicy(ctx, canaryPolicyYAML(name), ""); err != nil {
		return fmt.Errorf("AddTracingPolicy: %w", err)
	}
	fmt.Printf("e3tetra: loaded baseline policy %q\n", name)
	return nil
}

func list(ctx context.Context, client *tetra.Client) error {
	statuses, err := client.ListTracingPolicies(ctx, "")
	if err != nil {
		return fmt.Errorf("ListTracingPolicies: %w", err)
	}
	names := policyNames(statuses)
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}

func check(ctx context.Context, client *tetra.Client, expect string) error {
	if expect == "" {
		return fmt.Errorf("--expect-names is required for check mode")
	}
	statuses, err := client.ListTracingPolicies(ctx, "")
	if err != nil {
		return fmt.Errorf("ListTracingPolicies: %w", err)
	}
	// ADR 0042: relayd's freshness sentinel (relay-sentinel-*) is a
	// deliberate, relay-managed policy outside LKG; it is reported, not
	// compared.
	var got, sentinels []string
	for _, n := range policyNames(statuses) {
		if strings.HasPrefix(n, "relay-sentinel-") {
			sentinels = append(sentinels, n)
			continue
		}
		got = append(got, n)
	}
	if len(sentinels) > 0 {
		fmt.Printf("e3tetra: freshness sentinel loaded (not compared): %v\n", sentinels)
	}
	want := strings.Split(expect, ",")
	sort.Strings(want)
	if !equalStrings(got, want) {
		return fmt.Errorf("loaded policies = %v, want exactly %v (relayd must never change what Tetragon has loaded in this step)", got, want)
	}
	fmt.Printf("e3tetra: loaded policies unchanged: %v\n", got)
	return nil
}

func policyNames(statuses []tetra.TracingPolicyStatus) []string {
	names := make([]string, 0, len(statuses))
	for _, s := range statuses {
		names = append(names, s.Name)
	}
	sort.Strings(names)
	return names
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// canaryPolicyYAML is deliberately inert (it only ever matches a binary
// path, "/tmp/e3-baseline-placeholder", that is never exec'd during this
// job): S1/S2/S4/S5 only need something loaded, never actually
// triggered, to prove relayd leaves Tetragon's loaded set alone.
func canaryPolicyYAML(name string) string {
	return fmt.Sprintf(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: %q
spec:
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    selectors:
      - matchBinaries:
        - operator: "In"
          values:
          - "/tmp/e3-baseline-placeholder"
        matchActions:
        - action: "Post"
`, name)
}

// envProbe (step 7b V2) is the positive control for T-S1's secret-token
// proof: it opens its own GetEvents stream for PROCESS_EXEC with no field
// filter, the way any client would, and reports whether Tetragon sends
// the environment of binary's exec events and whether it includes
// envName. It prints variable names only, never values. It exits non-zero
// if no exec event of binary was seen.
func envProbe(client *tetra.Client, binary, envName string, d time.Duration) error {
	if binary == "" || envName == "" {
		return fmt.Errorf("env-probe needs --binary and --env-name")
	}
	// A cancel after d, not a deadline: a deadline can reach the stream
	// as DeadlineExceeded before ctx.Err() is set, which StreamEvents
	// reports as ErrTimeout (run 46126491257). A cancel is its clean stop.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := time.AfterFunc(d, cancel)
	defer stop.Stop()
	var execs, withEnv, withName int
	names := map[string]bool{}
	err := client.StreamEvents(ctx, []tetragonpb.EventType{tetragonpb.EventType_PROCESS_EXEC}, nil, func(raw []byte) bool {
		var ev tetragonpb.GetEventsResponse
		if proto.Unmarshal(raw, &ev) != nil {
			return true
		}
		p := ev.GetProcessExec().GetProcess()
		if p.GetBinary() != binary {
			return true
		}
		execs++
		if env := p.GetEnvironmentVariables(); len(env) > 0 {
			withEnv++
			for _, kv := range env {
				names[kv.GetKey()] = true
				if kv.GetKey() == envName {
					withName++
				}
			}
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("GetEvents: %w", err)
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Printf("e3tetra: ENVPROBE binary=%s exec_events=%d with_env=%d with_%s=%d env_names=%v\n", binary, execs, withEnv, envName, withName, keys)
	if execs == 0 {
		return fmt.Errorf("no exec event of %s in %s", binary, d)
	}
	return nil
}

// drain is a GetEvents client for every event type, reading at most rate
// messages per second (0: unpaced) for d, then printing what it received
// (step-07b-decisions-3.md F1: Tetragon's memory under a flood with a
// client shaped like relayd at its quota, or like T-S6's slow one).
func drain(client *tetra.Client, d time.Duration, rate int) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := time.AfterFunc(d, cancel)
	defer stop.Stop()
	var every time.Duration
	if rate > 0 {
		every = time.Second / time.Duration(rate)
	}
	next := time.Now()
	var n, execs, exits, kprobes int
	types := []tetragonpb.EventType{tetragonpb.EventType_PROCESS_EXEC, tetragonpb.EventType_PROCESS_EXIT, tetragonpb.EventType_PROCESS_KPROBE}
	err := client.StreamEvents(ctx, types, nil, func(raw []byte) bool {
		n++
		var ev tetragonpb.GetEventsResponse
		if proto.Unmarshal(raw, &ev) == nil {
			switch {
			case ev.GetProcessExec() != nil:
				execs++
			case ev.GetProcessExit() != nil:
				exits++
			case ev.GetProcessKprobe() != nil:
				kprobes++
			}
		}
		if every > 0 {
			next = next.Add(every)
			if w := time.Until(next); w > 0 {
				select {
				case <-time.After(w):
				case <-ctx.Done():
					return false
				}
			} else if w < -time.Second {
				next = time.Now()
			}
		}
		return ctx.Err() == nil
	})
	fmt.Printf("DRAIN received=%d exec=%d exit=%d kprobe=%d rate_limit=%d/s secs=%.0f\n", n, execs, exits, kprobes, rate, d.Seconds())
	if err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
