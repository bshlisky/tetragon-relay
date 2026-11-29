package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/tetra"
)

// TetragonStaticDomain is the domain Tetragon v1.8.0 gives every policy it
// loads from a file: its policy directory at start (cmd/tetragon/main.go
// loadTpFromDir -> tracingpolicy.FromFile) and --tracing-policy. The
// policy is a GenericTracingPolicy, whose TpDomain() returns
// tracingpolicy.StaticDomain = "static" (pkg/tracingpolicy/
// tracingpolicy.go:10, generictracingpolicy.go:41). A gRPC add without a
// domain gets "grpc" instead (pkg/server/server.go GrpcDomain). A gRPC
// client may still ask for "static" explicitly: only "sensors" is reserved
// (pkg/sensors/collection.go newCollectionKey).
//
// So this is what relayd's own persisted copies look like after a Tetragon
// restart (step 8a report Q5): name and content relayd's, domain "static".
const TetragonStaticDomain = "static"

// Detail and audit steps for adoption (step-08a-decisions.md J2).
const (
	// ForeignPolicyDetail is Alert{DRIFT}'s detail prefix for a loaded
	// policy that has a relay-pattern name but isn't relay-managed and
	// can't be adopted.
	ForeignPolicyDetail = "foreign_policy_with_relay_name"
)

// managedCopy is one loaded policy this engine manages: a policy it added
// in its own domain, or a directory-loaded copy it adopted. Removals go to
// the copy's own domain (v1.8.0 deletes by name, namespace and domain:
// pkg/sensors/manager.go DeleteTracingPolicy).
type managedCopy struct {
	loadedName string
	domain     string
}

// classification is classify's result.
type classification struct {
	// managed maps a base (bundle) policy name to its managed copy.
	managed map[string]managedCopy
	// adopted lists the loaded names adopted by this call.
	adopted []string
	// foreign lists every loaded policy that has a relay-pattern name but
	// is neither relay-managed nor adoptable, as "name@domain(reason)".
	foreign []string
}

// Why a relay-pattern policy outside the relay domain wasn't adopted.
const (
	notAdoptedDomain    = "not_directory_loaded"
	notAdoptedNotInLKG  = "not_in_lkg"
	notAdoptedDuplicate = "more_than_one_copy"
	notAdoptedContent   = "persisted_file_mismatch"
)

// classify implements J2's adoption rule. Every loaded policy whose name
// matches loadedNamePattern is one of:
//
//   - relay-managed: in this engine's domain (Part D1);
//   - adopted: all of
//     1. its name is the loaded name of a policy in the current LKG set;
//     2. its domain is TetragonStaticDomain, and the persisted file
//     <persistDir>/<name>.json is a regular file whose bytes are exactly
//     what relayd writes for that LKG entry (PersistDir). v1.8.0's
//     ListTracingPolicies reports neither a policy's content nor its source
//     path (sensors.proto TracingPolicyStatus; pkg/sensors/handler.go
//     listPolicies), so this pair is the strictest check the API allows:
//     the copy was loaded from a file (or added over gRPC with "static" by
//     a client that can reach the socket: root or this service's group),
//     and the file relayd owns holds exactly the LKG content;
//     3. no other copy of that name is loaded, in any domain;
//   - foreign: anything else. Never unloaded (Part D1), reported.
//
// Policies whose names don't match the pattern are ignored, as before.
func (e *Engine) classify(statuses []tetra.TracingPolicyStatus, lkgSet LKGSet) (classification, error) {
	expected := make(map[string][]byte, len(lkgSet.Policies))
	for _, p := range lkgSet.Policies {
		loadedName, err := LoadedName(p.Name, p.Version, p.CanonicalJSON)
		if err != nil {
			return classification{}, err
		}
		named, err := setMetadataName(p.CanonicalJSON, loadedName)
		if err != nil {
			return classification{}, err
		}
		expected[loadedName] = named
	}
	copies := make(map[string]int)
	for _, s := range statuses {
		if _, _, _, ok := parseLoadedName(s.Name); ok {
			copies[s.Name]++
		}
	}
	out := classification{managed: make(map[string]managedCopy)}
	for _, s := range statuses {
		baseName, _, _, ok := parseLoadedName(s.Name)
		if !ok {
			continue
		}
		if s.Domain == e.cfg.domain() {
			out.managed[baseName] = managedCopy{loadedName: s.Name, domain: s.Domain}
			continue
		}
		reason := e.adoptable(s, copies[s.Name], expected)
		if reason != "" {
			out.foreign = append(out.foreign, fmt.Sprintf("%s@%s(%s)", s.Name, s.Domain, reason))
			continue
		}
		out.managed[baseName] = managedCopy{loadedName: s.Name, domain: s.Domain}
		out.adopted = append(out.adopted, s.Name)
	}
	sort.Strings(out.adopted)
	sort.Strings(out.foreign)
	return out, nil
}

// adoptable returns "" if s may be adopted, else why not.
func (e *Engine) adoptable(s tetra.TracingPolicyStatus, copies int, expected map[string][]byte) string {
	if s.Domain != TetragonStaticDomain {
		return notAdoptedDomain
	}
	want, inLKG := expected[s.Name]
	if !inLKG {
		return notAdoptedNotInLKG
	}
	if copies != 1 {
		return notAdoptedDuplicate
	}
	if !persistedFileIs(filepath.Join(e.cfg.persistDir(), s.Name+".json"), want) {
		return notAdoptedContent
	}
	return ""
}

// persistedFileIs reports whether path is a regular file (not a link)
// whose content is exactly want. It reads at most len(want)+1 bytes.
func persistedFileIs(path string, want []byte) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(want)) {
		return false
	}
	f, err := os.Open(path) //nolint:gosec // path is persistDir (operator-configured) + a name loadedNamePattern accepted
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil {
		return false
	}
	return bytes.Equal(got, want)
}

// listAll lists every loaded policy, in every domain: adoption and the
// foreign check need the copies outside this engine's domain.
func (e *Engine) listAll(ctx context.Context) ([]tetra.TracingPolicyStatus, error) {
	statuses, err := e.client.ListTracingPolicies(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("apply: list tracing policies: %w", err)
	}
	return statuses, nil
}

// classifyNow lists Tetragon and classifies against the current LKG set,
// auditing each adoption once (callers hold e.mu).
func (e *Engine) classifyNow(ctx context.Context) (classification, error) {
	statuses, err := e.listAll(ctx)
	if err != nil {
		return classification{}, err
	}
	lkgSet, _ := e.lkg.Get(e.cfg.domain())
	c, err := e.classify(statuses, lkgSet)
	if err != nil {
		return classification{}, err
	}
	now := make(map[string]bool, len(c.adopted))
	for _, name := range c.adopted {
		now[name] = true
		if !e.adopted[name] {
			e.audit("policy_adopted", "directory-loaded copy (domain "+TetragonStaticDomain+") matches LKG and its persisted file; relay-managed from now on", nil, name)
		}
	}
	e.adopted = now
	return c, nil
}

// Settle defaults (step-08a-decisions.md J2).
const (
	defaultSettleInterval = time.Second
	defaultSettleMax      = 15 * time.Second
)

// ErrNotSettled is WaitSettled's error when Tetragon was not ready, or its
// loaded set kept changing, for the whole bound.
var ErrNotSettled = errors.New("apply: Tetragon not ready and stable within the settle bound")

// WaitSettled implements J2's startup settle: reconcile must not run
// against a half-loaded Tetragon (v1.8.0 serves gRPC while it is still
// loading its policy directory, and reports GetHealth RUNNING only after:
// cmd/tetragon/main.go, health.SetReady after loadTpFromDir). It waits
// for GetHealth to report every component RUNNING, then for two
// consecutive ListTracingPolicies reads SettleInterval apart (1 s) to
// return the same set, bounded at SettleMax (15 s) in all. On the bound it
// returns ErrNotSettled; the caller reconciles anyway (audited), since a
// late reconcile is better than none.
func (e *Engine) WaitSettled(ctx context.Context) error {
	interval := orDefault(e.cfg.SettleInterval, defaultSettleInterval)
	maxWait := orDefault(e.cfg.SettleMax, defaultSettleMax)
	attempts := int(maxWait / interval)
	if attempts < 2 {
		attempts = 2
	}
	var prev string
	havePrev := false
	for i := 0; i < attempts; i++ {
		if i > 0 {
			t := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		if _, ok := checkHealthServing(ctx, e.client); !ok {
			havePrev = false
			continue
		}
		statuses, err := e.client.ListTracingPolicies(ctx, "")
		if err != nil {
			havePrev = false
			continue
		}
		cur := loadedSetKey(statuses)
		if havePrev && cur == prev {
			e.audit("tetragon_settled", fmt.Sprintf("ready and loaded set stable after %d read(s)", i+1), nil, "")
			return nil
		}
		prev, havePrev = cur, true
	}
	e.audit("tetragon_settle_timeout", fmt.Sprintf("not ready and stable within %s", maxWait), ErrNotSettled, "")
	return ErrNotSettled
}

// loadedSetKey is a comparable form of the loaded set: every policy's
// name, domain and state.
func loadedSetKey(statuses []tetra.TracingPolicyStatus) string {
	lines := make([]string, 0, len(statuses))
	for _, s := range statuses {
		lines = append(lines, fmt.Sprintf("%s|%s|%s", s.Name, s.Domain, s.State.String()))
	}
	sort.Strings(lines)
	return fmt.Sprint(lines)
}
