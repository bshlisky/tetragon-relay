package verify_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/limits"
	"github.com/bshlisky/tetragon-relay/internal/verify"
)

var tpNow = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// tpPayload is a valid telemetry policy payload as a map, for tests to
// change one field at a time.
func tpPayload() map[string]any {
	return map[string]any{
		"schema":        verify.TelemetryPolicySchema,
		"policy_id":     "tp-0001",
		"epoch":         1,
		"scope":         "telemetry",
		"targets":       map[string]any{"host_uuids": []string{edgeHost}, "selector_digest": ""},
		"not_before":    "2026-11-22T11:00:00Z",
		"expires":       "2026-12-22T11:00:00Z",
		"event_types":   []string{"process_exit", "process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm"},
		"argv_patterns": []string{`(?i)(--e3-tsseven=)\S+`},
		"deny_list":     []any{map[string]any{"event_types": []string{"process_exit"}, "binary_regex": []string{`^/usr/bin/chatty$`}}},
		"provenance":    map[string]any{"author": "a", "approvers": []string{"b"}, "change_ref": "CHG-1", "controller_build": ""},
	}
}

func tpInput(t *testing.T, payload map[string]any, payloadType string, current uint64) verify.TelemetryInput {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	rootEnv, tk := edgeRoot(t, false, tpNow.Add(365*24*time.Hour))
	return verify.TelemetryInput{
		Envelope: edgeSignEnvelope(payloadType, b, tk),
		Now:      tpNow,
		HostUUID: edgeHost,
		Trust:    edgeTargetsVerifier(t, rootEnv, tpNow),
		Epochs:   fakeEpochSource{current: current},
	}
}

func TestAcceptTelemetryPolicy_Accept(t *testing.T) {
	in := tpInput(t, tpPayload(), verify.TelemetryPolicyPayloadType, 0)
	res := verify.AcceptTelemetryPolicy(in)
	if res.Code != verify.CodeAccept {
		t.Fatalf("Code = %s (%s)", res.Code, res.Reason)
	}
	p := res.Policy
	if p.Epoch != 1 || p.PolicyID != "tp-0001" || len(p.EventTypes) != 5 || len(p.ArgvPatterns) != 1 || len(p.DenyList) != 1 || string(res.RawEnvelope) != string(in.Envelope) {
		t.Fatalf("policy = %+v", p)
	}
	// The persisted bytes re-parse to the same policy.
	again, err := verify.ParseTelemetryPolicyUnverified(res.RawEnvelope)
	if err != nil || again.Epoch != 1 || again.DenyList[0].BinaryRegex[0] != `^/usr/bin/chatty$` {
		t.Fatalf("reparse: %+v %v", again, err)
	}
}

func TestAcceptTelemetryPolicy_Rejections(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(m map[string]any)
		ptype   string
		current uint64
		want    verify.Code
	}{
		{"bundle payload type", nil, verify.BundlePayloadType, 0, verify.CodeRejectedSchema},
		{"yaml policy content (step 11's replacement)", func(m map[string]any) { m["policies"] = []any{} }, "", 0, verify.CodeRejectedSchema},
		{"unknown field", func(m map[string]any) { m["keep_env"] = []string{"HOME"} }, "", 0, verify.CodeRejectedSchema},
		{"bad schema", func(m map[string]any) { m["schema"] = "relay.policybundle.v1" }, "", 0, verify.CodeRejectedSchema},
		{"bad policy_id", func(m map[string]any) { m["policy_id"] = "a b" }, "", 0, verify.CodeRejectedSchema},
		{"missing scope", func(m map[string]any) { delete(m, "scope") }, "", 0, verify.CodeRejectedSchema},
		{"other scope", func(m map[string]any) { m["scope"] = "prod-db" }, "", 0, verify.CodeRejectedTarget},
		{"not targeted", func(m map[string]any) {
			m["targets"] = map[string]any{"host_uuids": []string{"44444444-4444-4444-8444-444444444444"}, "selector_digest": ""}
		}, "", 0, verify.CodeRejectedTarget},
		{"malformed target", func(m map[string]any) {
			m["targets"] = map[string]any{"host_uuids": []string{"x"}, "selector_digest": ""}
		}, "", 0, verify.CodeRejectedSchema},
		{"replay (epoch equal)", nil, "", 1, verify.CodeRejectedEpoch},
		{"epoch jump", func(m map[string]any) { m["epoch"] = limits.MaxEpochJump + 1 }, "", 0, verify.CodeRejectedEpoch},
		{"expired", func(m map[string]any) {
			m["not_before"], m["expires"] = "2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z"
		}, "", 0, verify.CodeRejectedExpired},
		{"not yet valid", func(m map[string]any) {
			m["not_before"], m["expires"] = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
		}, "", 0, verify.CodeRejectedExpired},
		{"validity over 90 days", func(m map[string]any) { m["expires"] = "2027-03-01T00:00:00Z" }, "", 0, verify.CodeRejectedSchema},
		{"missing expires", func(m map[string]any) { delete(m, "expires") }, "", 0, verify.CodeRejectedSchema},
		{"no event types", func(m map[string]any) { m["event_types"] = []string{} }, "", 0, verify.CodeRejectedSchema},
		{"unknown event type", func(m map[string]any) {
			m["event_types"] = append(m["event_types"].([]string), "process_bogus")
		}, "", 0, verify.CodeRejectedSchema},
		{"duplicate event type", func(m map[string]any) {
			m["event_types"] = append(m["event_types"].([]string), "process_lsm")
		}, "", 0, verify.CodeRejectedSchema},
		{"drops process_kprobe", func(m map[string]any) {
			m["event_types"] = []string{"process_exec", "process_exit", "process_tracepoint", "process_uprobe", "process_lsm"}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"drops process_lsm", func(m map[string]any) {
			m["event_types"] = []string{"process_exec", "process_kprobe", "process_tracepoint", "process_uprobe"}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"pattern does not compile", func(m map[string]any) { m["argv_patterns"] = []string{`(?<=x)`} }, "", 0, verify.CodeRejectedGuardrail},
		{"empty pattern", func(m map[string]any) { m["argv_patterns"] = []string{""} }, "", 0, verify.CodeRejectedGuardrail},
		{"pattern too long", func(m map[string]any) {
			m["argv_patterns"] = []string{strings.Repeat("a", limits.MaxTelemetryPatternBytes+1)}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"too many patterns", func(m map[string]any) {
			ps := make([]string, limits.MaxTelemetryArgvPatterns+1)
			for i := range ps {
				ps[i] = fmt.Sprintf("p%d", i)
			}
			m["argv_patterns"] = ps
		}, "", 0, verify.CodeRejectedGuardrail},
		{"patterns over the total", func(m map[string]any) {
			ps := make([]string, limits.MaxTelemetryArgvPatterns)
			for i := range ps {
				ps[i] = strings.Repeat("b", limits.MaxTelemetryPatternBytes)
			}
			m["argv_patterns"] = ps
		}, "", 0, verify.CodeRejectedGuardrail},
		{"deny names process_kprobe", func(m map[string]any) {
			m["deny_list"] = []any{map[string]any{"event_types": []string{"process_exec", "process_kprobe"}, "binary_regex": []string{"x"}}}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"deny with no event types", func(m map[string]any) {
			m["deny_list"] = []any{map[string]any{"event_types": []string{}, "binary_regex": []string{"x"}}}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"deny regex does not compile", func(m map[string]any) {
			m["deny_list"] = []any{map[string]any{"event_types": []string{"process_exec"}, "binary_regex": []string{"("}}}
		}, "", 0, verify.CodeRejectedGuardrail},
		{"deny unknown type", func(m map[string]any) {
			m["deny_list"] = []any{map[string]any{"event_types": []string{"nope"}}}
		}, "", 0, verify.CodeRejectedSchema},
		{"too many deny rules", func(m map[string]any) {
			rules := make([]any, limits.MaxTelemetryDenyRules+1)
			for i := range rules {
				rules[i] = map[string]any{"event_types": []string{"process_exec"}}
			}
			m["deny_list"] = rules
		}, "", 0, verify.CodeRejectedGuardrail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tpPayload()
			if tc.mutate != nil {
				tc.mutate(m)
			}
			pt := tc.ptype
			if pt == "" {
				pt = verify.TelemetryPolicyPayloadType
			}
			res := verify.AcceptTelemetryPolicy(tpInput(t, m, pt, tc.current))
			if res.Code != tc.want || res.Policy != nil {
				t.Fatalf("Code = %s (%s), want %s", res.Code, res.Reason, tc.want)
			}
		})
	}
}

func TestAcceptTelemetryPolicy_SignatureAndConfig(t *testing.T) {
	in := tpInput(t, tpPayload(), verify.TelemetryPolicyPayloadType, 0)
	// A key outside the targets role.
	b, _ := json.Marshal(tpPayload())
	other := newEdgeKey(t)
	bad := in
	bad.Envelope = edgeSignEnvelope(verify.TelemetryPolicyPayloadType, b, other)
	if res := verify.AcceptTelemetryPolicy(bad); res.Code != verify.CodeRejectedSignature {
		t.Fatalf("foreign key: %s", res.Code)
	}
	noTrust := in
	noTrust.Trust = nil
	if res := verify.AcceptTelemetryPolicy(noTrust); res.Code != verify.CodeRejectedSignature {
		t.Fatalf("nil trust: %s", res.Code)
	}
	noEpochs := in
	noEpochs.Epochs = nil
	if res := verify.AcceptTelemetryPolicy(noEpochs); res.Code != verify.CodeRejectedEpoch {
		t.Fatalf("nil epochs: %s", res.Code)
	}
	epochErr := in
	epochErr.Epochs = fakeEpochSource{err: errors.New("store")}
	if res := verify.AcceptTelemetryPolicy(epochErr); res.Code != verify.CodeRejectedEpoch {
		t.Fatalf("epoch error: %s", res.Code)
	}
	badHost := in
	badHost.HostUUID = "nope"
	if res := verify.AcceptTelemetryPolicy(badHost); res.Code != verify.CodeRejectedSchema {
		t.Fatalf("bad host uuid: %s", res.Code)
	}
	big := in
	big.Envelope = make([]byte, limits.MaxEnvelopeBytes+1)
	if res := verify.AcceptTelemetryPolicy(big); res.Code != verify.CodeRejectedSchema {
		t.Fatalf("oversized: %s", res.Code)
	}
	garbage := in
	garbage.Envelope = []byte("{")
	if res := verify.AcceptTelemetryPolicy(garbage); res.Code != verify.CodeRejectedSchema {
		t.Fatalf("garbage: %s", res.Code)
	}
	logProof := in
	rootEnv, tk := edgeRoot(t, true, tpNow.Add(time.Hour))
	logProof.Envelope = edgeSignEnvelope(verify.TelemetryPolicyPayloadType, b, tk)
	logProof.Trust = edgeTargetsVerifier(t, rootEnv, tpNow)
	if res := verify.AcceptTelemetryPolicy(logProof); res.Code != verify.CodeRejectedSignature {
		t.Fatalf("log proof: %s", res.Code)
	}
}

// A bundle signed for the reserved telemetry scope is REJECTED_TARGET even
// when the host lists that scope (D3).
func TestVerify_TelemetryScopeReserved(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	payload := strings.Replace(validBundleJSON(""), fmt.Sprintf("%q", edgeScope), `"telemetry"`, 1)
	in, _ := buildEdgeInput(t, payload, now)
	in.AllowedScopes = []string{"telemetry", edgeScope}
	if res := verify.Verify(in); res.Code != verify.CodeRejectedTarget {
		t.Fatalf("Code = %s (%s), want REJECTED_TARGET", res.Code, res.Reason)
	}
}

func TestParseTelemetryPolicyUnverified_Rejects(t *testing.T) {
	in := tpInput(t, tpPayload(), verify.BundlePayloadType, 0)
	for name, env := range map[string][]byte{
		"bundle type": in.Envelope,
		"garbage":     []byte("x"),
		"oversized":   make([]byte, limits.MaxEnvelopeBytes+1),
	} {
		if _, err := verify.ParseTelemetryPolicyUnverified(env); !errors.Is(err, verify.ErrUnverifiedParseFailed) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	m := tpPayload()
	m["event_types"] = []string{"process_exec"}
	if _, err := verify.ParseTelemetryPolicyUnverified(tpInput(t, m, verify.TelemetryPolicyPayloadType, 0).Envelope); err == nil {
		t.Error("a persisted policy that fails the guardrails re-parsed")
	}
	m = tpPayload()
	m["schema"] = "x"
	if _, err := verify.ParseTelemetryPolicyUnverified(tpInput(t, m, verify.TelemetryPolicyPayloadType, 0).Envelope); err == nil {
		t.Error("bad schema re-parsed")
	}
}

// FuzzTelemetryPolicy fuzzes the telemetry policy parser behind a valid
// signature: every mutation of the payload is signed by the targets key, so
// the fuzzer exercises decode and the guardrails, not just step 3. An
// accepted policy must always keep the protected types and re-parse.
func FuzzTelemetryPolicy(f *testing.F) {
	seed, _ := json.Marshal(tpPayload())
	f.Add(seed)
	m := tpPayload()
	m["deny_list"] = []any{map[string]any{"event_types": []string{"process_exec"}}}
	m["argv_patterns"] = []string{}
	b, _ := json.Marshal(m)
	f.Add(b)
	f.Add([]byte(`{"schema":"relay.telemetrypolicy.v1"}`))
	rootEnv, tk := edgeRootForFuzz(tpNow.Add(365 * 24 * time.Hour))
	f.Fuzz(func(t *testing.T, payload []byte) {
		env := edgeSignEnvelope(verify.TelemetryPolicyPayloadType, payload, tk)
		res := verify.AcceptTelemetryPolicy(verify.TelemetryInput{
			Envelope: env, Now: tpNow, HostUUID: edgeHost,
			Trust: edgeTargetsVerifier(t, rootEnv, tpNow), Epochs: fakeEpochSource{},
		})
		if res.Code != verify.CodeAccept {
			return
		}
		for _, p := range limits.TelemetryProtectedEventTypes {
			found := false
			for _, e := range res.Policy.EventTypes {
				found = found || e == p
			}
			if !found {
				t.Fatalf("accepted a policy without %s", p)
			}
		}
		for _, d := range res.Policy.DenyList {
			if len(d.EventTypes) == 0 {
				t.Fatal("accepted a deny rule with no event types")
			}
		}
		if _, err := verify.ParseTelemetryPolicyUnverified(env); err != nil {
			t.Fatalf("accepted policy does not re-parse: %v", err)
		}
	})
}
