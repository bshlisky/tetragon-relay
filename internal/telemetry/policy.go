package telemetry

import (
	"fmt"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/bshlisky/tetragon-relay/internal/limits"
	tetragonpb "github.com/bshlisky/tetragon-relay/third_party/tetragon/v1.8.0/api/v1/tetragon"
)

// DenyRule is one GetEventsRequest.deny_list filter (step-07b-decisions-2.md
// E1.4): events of EventTypes whose process.binary matches one of
// BinaryRegex (any binary if empty).
type DenyRule struct {
	EventTypes  []tetragonpb.EventType
	BinaryRegex []string
}

// PolicySpec is what a telemetry policy sets (ADR 0039 section 11). The
// agent's adapter fills it from an already-verified signed policy (Epoch >
// 0) or from relay.yaml (the built-in default, Epoch 0). telemetry imports
// nothing from verify or the agent: it only ever sees this value.
type PolicySpec struct {
	Epoch uint64
	// EventTypes is the GetEvents allow-list (limits.TelemetryEventTypes
	// names).
	EventTypes []string
	// ArgvPatterns are added to DefaultArgvPatterns: relay.yaml's local
	// patterns plus the signed policy's. Nothing can remove a built-in.
	ArgvPatterns []string
	DenyList     []DenySpec
}

// DenySpec is a DenyRule by event-type name.
type DenySpec struct {
	EventTypes  []string
	BinaryRegex []string
}

// Policy is a built PolicySpec: compiled redaction, the Tetragon request's
// allow- and deny-lists, and the event fields the builder spools. It is
// immutable; Pipeline.SetPolicy swaps a whole Policy between batches.
type Policy struct {
	epoch   uint64
	names   []string
	types   []tetragonpb.EventType
	allowed map[protowire.Number]bool
	deny    []DenyRule
	rw      *wireRewriter
	// pairing is F2's exec/exit loss estimate: meaningful only when both
	// exec and exit are delivered and no deny rule removes either.
	pairing bool
}

// eventField maps an event type to its GetEventsResponse oneof field.
var eventField = map[tetragonpb.EventType]protowire.Number{
	tetragonpb.EventType_PROCESS_EXEC:       fieldProcessExec,
	tetragonpb.EventType_PROCESS_EXIT:       fieldProcessExit,
	tetragonpb.EventType_PROCESS_KPROBE:     fieldProcessKprobe,
	tetragonpb.EventType_PROCESS_TRACEPOINT: fieldProcessTracepoint,
	tetragonpb.EventType_PROCESS_UPROBE:     fieldProcessUprobe,
	tetragonpb.EventType_PROCESS_LSM:        fieldProcessLsm,
}

// NewPolicy builds spec. For a signed policy (Epoch > 0) it re-checks, as
// defense in depth, what the signed policy's guardrails already did: every
// protected type is allowed, and no deny rule is empty or names a
// protected type.
func NewPolicy(spec PolicySpec) (*Policy, error) {
	r, err := NewRedactor(spec.ArgvPatterns)
	if err != nil {
		return nil, err
	}
	return newPolicy(spec, r)
}

func newPolicy(spec PolicySpec, r *Redactor) (*Policy, error) {
	if len(spec.EventTypes) == 0 {
		return nil, fmt.Errorf("telemetry: policy has no event types")
	}
	types, err := typesOf(spec.EventTypes)
	if err != nil {
		return nil, err
	}
	if spec.Epoch > 0 {
		for _, t := range limits.TelemetryProtectedEventTypes {
			if !slices.Contains(spec.EventTypes, t) {
				return nil, fmt.Errorf("telemetry: signed policy epoch %d drops %s", spec.Epoch, t)
			}
		}
	}
	pol := &Policy{epoch: spec.Epoch, names: slices.Clone(spec.EventTypes), types: types, allowed: map[protowire.Number]bool{}}
	for _, t := range types {
		pol.allowed[eventField[t]] = true
	}
	execOrExitDenied := false
	for i, d := range spec.DenyList {
		if len(d.EventTypes) == 0 {
			return nil, fmt.Errorf("telemetry: deny rule %d has no event types", i)
		}
		for _, n := range d.EventTypes {
			if slices.Contains(limits.TelemetryProtectedEventTypes, n) {
				return nil, fmt.Errorf("telemetry: deny rule %d names protected type %s", i, n)
			}
			execOrExitDenied = execOrExitDenied || n == "process_exec" || n == "process_exit"
		}
		dt, err := typesOf(d.EventTypes)
		if err != nil {
			return nil, err
		}
		pol.deny = append(pol.deny, DenyRule{EventTypes: dt, BinaryRegex: slices.Clone(d.BinaryRegex)})
	}
	pol.pairing = pol.allowed[fieldProcessExec] && pol.allowed[fieldProcessExit] && !execOrExitDenied
	pol.rw, err = newWireRewriter(r)
	if err != nil {
		return nil, err
	}
	return pol, nil
}

func typesOf(names []string) ([]tetragonpb.EventType, error) {
	out := make([]tetragonpb.EventType, 0, len(names))
	for _, n := range names {
		t, ok := EventTypeNames[n]
		if !ok {
			return nil, fmt.Errorf("telemetry: unknown event type %q", n)
		}
		if slices.Contains(out, t) {
			return nil, fmt.Errorf("telemetry: duplicate event type %q", n)
		}
		out = append(out, t)
	}
	return out, nil
}

// Epoch is the policy's telemetry_policy_epoch (0: the built-in default).
func (p *Policy) Epoch() uint64 { return p.epoch }

// EventTypes returns the allow-list names, for audit lines.
func (p *Policy) EventTypes() []string { return slices.Clone(p.names) }
