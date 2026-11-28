package verify

import (
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/dsse"
	"github.com/bshlisky/tetragon-relay/internal/limits"
	"github.com/bshlisky/tetragon-relay/internal/strictjson"
	"github.com/bshlisky/tetragon-relay/internal/trust"
)

// TelemetryPolicyPayloadType is the DSSE payloadType of a signed telemetry
// policy (ADR 0039 section 11). DSSE's PAE covers it, so a bundle
// signature can never verify as a telemetry policy, or the reverse.
const TelemetryPolicyPayloadType = "application/vnd.relay.telemetrypolicy.v1+json"

// TelemetryPolicySchema is the required value of the payload's schema.
const TelemetryPolicySchema = "relay.telemetrypolicy.v1"

// TelemetryPolicy is an accepted telemetry policy. It is never mutated
// after VerifyTelemetryPolicy returns it.
type TelemetryPolicy struct {
	PolicyID  string
	Epoch     uint64
	HostUUIDs []string
	NotBefore time.Time
	Expires   time.Time
	// EventTypes is the GetEvents allow-list; it always contains every
	// limits.TelemetryProtectedEventTypes entry.
	EventTypes []string
	// ArgvPatterns are added to the built-in redaction patterns; nothing
	// can remove a built-in one.
	ArgvPatterns []string
	// DenyList becomes GetEventsRequest.deny_list (E1.4): non-security
	// noise only.
	DenyList   []TelemetryDenyRule
	Provenance Provenance
}

// TelemetryDenyRule is one deny_list filter: an event of one of
// EventTypes whose process.binary matches one of BinaryRegex (any binary
// if BinaryRegex is empty).
type TelemetryDenyRule struct {
	EventTypes  []string
	BinaryRegex []string
}

// TelemetryResult is VerifyTelemetryPolicy's outcome. Policy and
// RawEnvelope are set only on CodeAccept.
type TelemetryResult struct {
	Code        Code
	Reason      string
	Policy      *TelemetryPolicy
	RawEnvelope []byte
}

// TelemetryInput is what VerifyTelemetryPolicy needs: Input's fields
// without the policy parser, guardrails, allowed scopes or Tetragon
// version, which a telemetry policy does not use.
type TelemetryInput struct {
	Envelope []byte
	Now      time.Time
	HostUUID string
	// Trust is the targets-role Verifier, as in Input.
	Trust  trust.Verifier
	Epochs EpochSource
}

type telemetryPolicyPayload struct {
	Schema       string            `json:"schema"`
	PolicyID     string            `json:"policy_id"`
	Epoch        uint64            `json:"epoch"`
	Scope        string            `json:"scope"`
	Targets      targetsPayload    `json:"targets"`
	NotBefore    time.Time         `json:"not_before"`
	Expires      time.Time         `json:"expires"`
	EventTypes   []string          `json:"event_types"`
	ArgvPatterns []string          `json:"argv_patterns"`
	DenyList     []denyRulePayload `json:"deny_list"`
	Provenance   provenancePayload `json:"provenance"`
}

type denyRulePayload struct {
	EventTypes  []string `json:"event_types"`
	BinaryRegex []string `json:"binary_regex"`
}

func treject(code Code, reason string) TelemetryResult {
	return TelemetryResult{Code: code, Reason: boundReason(reason)}
}

// VerifyTelemetryPolicy implements ADR 0039 section 11: architecture 7.4's
// steps 1–9 and 12, in that order, for a telemetry policy. Step 10 (the
// Tetragon version) does not apply. Step 11 is replaced by the strict
// schema: the payload has no field that can carry YAML policy content, and
// an unknown field (such as "policies") is REJECTED_SCHEMA. Step 12 is the
// telemetry guardrail set (CheckTelemetryGuardrails). It never panics and
// performs no I/O.
func VerifyTelemetryPolicy(in TelemetryInput) TelemetryResult {
	// Step 1.
	if len(in.Envelope) > limits.MaxEnvelopeBytes {
		return treject(CodeRejectedSchema, "envelope exceeds maximum size")
	}
	// Step 2.
	env, err := dsse.ParseEnvelope(in.Envelope, limits.MaxEnvelopeBytes, limits.MaxJSONDepth)
	if err != nil {
		return treject(CodeRejectedSchema, "malformed envelope")
	}
	if env.PayloadType != TelemetryPolicyPayloadType {
		return treject(CodeRejectedSchema, "unexpected payload type")
	}
	// Step 3.
	if in.Trust == nil {
		return treject(CodeRejectedSignature, "no trust verifier configured")
	}
	if err := in.Trust.Verify(env); err != nil {
		return treject(CodeRejectedSignature, "signature verification failed")
	}
	// Step 4.
	if in.Trust.RequireLogProof() {
		return treject(CodeRejectedSignature, "log inclusion proof required but not supported")
	}
	// Step 5 (and step 11's replacement).
	tp, scope, res, ok := decodeTelemetryPayload(env.Payload)
	if !ok {
		return res
	}
	// Step 6.
	if !validUUID(in.HostUUID) {
		return treject(CodeRejectedSchema, "local host UUID is malformed")
	}
	if !slices.Contains(tp.HostUUIDs, in.HostUUID) {
		return treject(CodeRejectedTarget, "host not in telemetry policy targets")
	}
	// Step 7: the scope is the reserved telemetry scope, never a policy
	// scope.
	if scope != limits.TelemetryScope {
		return treject(CodeRejectedTarget, "telemetry policy scope is not \"telemetry\"")
	}
	// Step 8.
	if in.Epochs == nil {
		return treject(CodeRejectedEpoch, "no epoch source configured")
	}
	cur, err := in.Epochs.Current(limits.TelemetryScope)
	if err != nil {
		return treject(CodeRejectedEpoch, "epoch source error")
	}
	if tp.Epoch <= cur {
		return treject(CodeRejectedEpoch, "epoch not greater than current")
	}
	if tp.Epoch-cur > limits.MaxEpochJump {
		return treject(CodeRejectedEpoch, "epoch jump exceeds maximum")
	}
	// Step 9.
	if in.Now.Before(tp.NotBefore.Add(-limits.ClockSkew)) {
		return treject(CodeRejectedExpired, "telemetry policy not yet valid")
	}
	if !in.Now.Before(tp.Expires.Add(limits.ClockSkew)) {
		return treject(CodeRejectedExpired, "telemetry policy expired")
	}
	// Step 12.
	if err := CheckTelemetryGuardrails(tp); err != nil {
		return treject(CodeRejectedGuardrail, "guardrail rejection: "+err.Error())
	}
	return TelemetryResult{Code: CodeAccept, Policy: tp, RawEnvelope: in.Envelope}
}

// decodeTelemetryPayload is step 5: the strict decode and every
// structural check that does not depend on host state (including the
// validity window's shape, as for bundles).
func decodeTelemetryPayload(payload []byte) (*TelemetryPolicy, string, TelemetryResult, bool) {
	var p telemetryPolicyPayload
	if err := strictjson.DecodeStrict(payload, limits.MaxJSONDepth, &p); err != nil {
		return nil, "", treject(CodeRejectedSchema, "malformed telemetry policy payload"), false
	}
	switch {
	case p.Schema != TelemetryPolicySchema:
		return nil, "", treject(CodeRejectedSchema, "unexpected telemetry policy schema"), false
	case p.PolicyID == "" || len(p.PolicyID) > limits.MaxBundleIDBytes || !limits.BundleIDPattern.MatchString(p.PolicyID):
		return nil, "", treject(CodeRejectedSchema, "invalid policy_id"), false
	case p.Scope == "":
		return nil, "", treject(CodeRejectedSchema, "missing scope"), false
	case p.NotBefore.IsZero() || p.Expires.IsZero():
		return nil, "", treject(CodeRejectedSchema, "missing not_before or expires"), false
	case !p.Expires.After(p.NotBefore):
		return nil, "", treject(CodeRejectedSchema, "expires must be after not_before"), false
	case p.Expires.Sub(p.NotBefore) > limits.MaxBundleValidity:
		return nil, "", treject(CodeRejectedSchema, "validity window exceeds maximum"), false
	case len(p.EventTypes) == 0:
		return nil, "", treject(CodeRejectedSchema, "missing event_types"), false
	}
	for _, u := range p.Targets.HostUUIDs {
		if !validUUID(u) {
			return nil, "", treject(CodeRejectedSchema, "malformed target host UUID"), false
		}
	}
	if err := knownTypes(p.EventTypes); err != nil {
		return nil, "", treject(CodeRejectedSchema, "event_types: "+err.Error()), false
	}
	deny := make([]TelemetryDenyRule, 0, len(p.DenyList))
	for _, d := range p.DenyList {
		if err := knownTypes(d.EventTypes); err != nil {
			return nil, "", treject(CodeRejectedSchema, "deny_list event_types: "+err.Error()), false
		}
		deny = append(deny, TelemetryDenyRule{EventTypes: slices.Clone(d.EventTypes), BinaryRegex: slices.Clone(d.BinaryRegex)})
	}
	return &TelemetryPolicy{
		PolicyID: p.PolicyID, Epoch: p.Epoch, HostUUIDs: slices.Clone(p.Targets.HostUUIDs),
		NotBefore: p.NotBefore, Expires: p.Expires,
		EventTypes: slices.Clone(p.EventTypes), ArgvPatterns: slices.Clone(p.ArgvPatterns), DenyList: deny,
		Provenance: Provenance{
			Author: p.Provenance.Author, Approvers: slices.Clone(p.Provenance.Approvers),
			ChangeRef: p.Provenance.ChangeRef, ControllerBuild: p.Provenance.ControllerBuild,
		},
	}, p.Scope, TelemetryResult{}, true
}

// knownTypes requires every name to be in the vocabulary, once.
func knownTypes(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if !slices.Contains(limits.TelemetryEventTypes, n) {
			return fmt.Errorf("unknown event type %q", n)
		}
		if seen[n] {
			return fmt.Errorf("duplicate event type %q", n)
		}
		seen[n] = true
	}
	return nil
}

// CheckTelemetryGuardrails is the telemetry guardrail set (step 7b S2,
// D3, E1.4). Built-in redaction can't be removed because the schema has no
// field that names one: patterns are additions only. It is exported so the
// agent can re-check a persisted policy at startup.
func CheckTelemetryGuardrails(p *TelemetryPolicy) error {
	for _, t := range limits.TelemetryProtectedEventTypes {
		if !slices.Contains(p.EventTypes, t) {
			return fmt.Errorf("event_types must keep %s", t)
		}
	}
	if len(p.ArgvPatterns) > limits.MaxTelemetryArgvPatterns {
		return fmt.Errorf("%d argv_patterns, max %d", len(p.ArgvPatterns), limits.MaxTelemetryArgvPatterns)
	}
	total := 0
	for _, re := range p.ArgvPatterns {
		if err := checkPattern(re, &total); err != nil {
			return fmt.Errorf("argv_patterns: %w", err)
		}
	}
	if len(p.DenyList) > limits.MaxTelemetryDenyRules {
		return fmt.Errorf("%d deny_list rules, max %d", len(p.DenyList), limits.MaxTelemetryDenyRules)
	}
	for i, d := range p.DenyList {
		// An empty event set would match every type, security included.
		if len(d.EventTypes) == 0 {
			return fmt.Errorf("deny_list[%d] has no event_types", i)
		}
		for _, t := range d.EventTypes {
			if slices.Contains(limits.TelemetryProtectedEventTypes, t) {
				return fmt.Errorf("deny_list[%d] names protected type %s", i, t)
			}
		}
		if len(d.BinaryRegex) > limits.MaxTelemetryDenyRegexes {
			return fmt.Errorf("deny_list[%d] has %d binary_regex, max %d", i, len(d.BinaryRegex), limits.MaxTelemetryDenyRegexes)
		}
		for _, re := range d.BinaryRegex {
			if err := checkPattern(re, &total); err != nil {
				return fmt.Errorf("deny_list[%d] binary_regex: %w", i, err)
			}
		}
	}
	return nil
}

// checkPattern requires a non-empty RE2 pattern within the size limits.
// Go's regexp is RE2 (linear time); Tetragon compiles binary_regex with
// the same package.
func checkPattern(re string, total *int) error {
	if re == "" {
		return fmt.Errorf("empty pattern")
	}
	if len(re) > limits.MaxTelemetryPatternBytes {
		return fmt.Errorf("pattern of %d bytes, max %d", len(re), limits.MaxTelemetryPatternBytes)
	}
	*total += len(re)
	if *total > limits.MaxTelemetryPatternTotalBytes {
		return fmt.Errorf("patterns total over %d bytes", limits.MaxTelemetryPatternTotalBytes)
	}
	if _, err := regexp.Compile(re); err != nil {
		return fmt.Errorf("pattern does not compile as RE2")
	}
	return nil
}

// ParseTelemetryPolicyUnverified re-decodes a persisted, previously
// accepted envelope (steps 1, 2 and 5 only; no signature, epoch, target or
// expiry check) and re-runs the guardrails. The agent uses it at startup to
// rebuild the policy from the store, whose HMAC already covers the bytes
// (ADR 0039 section 11). It is never an acceptance decision.
func ParseTelemetryPolicyUnverified(envelope []byte) (*TelemetryPolicy, error) {
	if len(envelope) > limits.MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: envelope exceeds maximum size", ErrUnverifiedParseFailed)
	}
	env, err := dsse.ParseEnvelope(envelope, limits.MaxEnvelopeBytes, limits.MaxJSONDepth)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed envelope: %w", ErrUnverifiedParseFailed, err)
	}
	if env.PayloadType != TelemetryPolicyPayloadType {
		return nil, fmt.Errorf("%w: unexpected payload type %q", ErrUnverifiedParseFailed, env.PayloadType)
	}
	tp, _, res, ok := decodeTelemetryPayload(env.Payload)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnverifiedParseFailed, res.Reason)
	}
	if err := CheckTelemetryGuardrails(tp); err != nil {
		return nil, fmt.Errorf("%w: guardrails: %w", ErrUnverifiedParseFailed, err)
	}
	return tp, nil
}
