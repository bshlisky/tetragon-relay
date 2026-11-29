package agent

import (
	"errors"
	"fmt"
	"time"

	controlv1 "github.com/bshlisky/tetragon-relay/api/relay/control/v1"
	"github.com/bshlisky/tetragon-relay/internal/store"
	"github.com/bshlisky/tetragon-relay/internal/verify"
)

// TelemetryPolicySink hands an accepted signed telemetry policy to the
// telemetry pipeline (ADR 0039 section 11). cmd/relayd adapts
// *telemetry.Pipeline to it: the control path never imports telemetry,
// and telemetry never sees verify's types, only the value the adapter
// builds from the already-verified policy.
type TelemetryPolicySink interface {
	// Prepare builds the pipeline's policy from p without applying it.
	// commit puts it in force between batches. An error from Prepare
	// means nothing was persisted or changed.
	Prepare(p *verify.TelemetryPolicy) (commit func() error, err error)
}

// TelemetryPolicyStore persists an accepted telemetry policy with its
// epoch and the trust root version that verified it (*store.Store).
type TelemetryPolicyStore interface {
	CommitTelemetryPolicy(raw []byte, epoch, rootVersion uint64) error
}

var _ TelemetryPolicyStore = (*store.Store)(nil)

// TelemetryPolicyConfig is the apply worker's telemetry policy support.
type TelemetryPolicyConfig struct {
	Store TelemetryPolicyStore
	Sink  TelemetryPolicySink
	// Current is the policy restored from the store at startup, nil for
	// the built-in default. Its expiry drives TELEMETRY_POLICY_EXPIRED.
	Current *verify.TelemetryPolicy
}

// telemetryPolicyMessage is the only place a TelemetryPolicyResult is
// wrapped for sending; like applyResultMessage it never lets an unset
// status leave the agent.
func telemetryPolicyMessage(r *controlv1.TelemetryPolicyResult) *controlv1.AgentMessage {
	if _, known := controlv1.ApplyResult_Status_name[int32(r.Status)]; !known || r.Status == controlv1.ApplyResult_STATUS_UNSPECIFIED {
		r.Detail = fmt.Sprintf("internal error: status %d was not set; not applied: %s", int32(r.Status), r.Detail)
		r.Status = controlv1.ApplyResult_APPLY_FAILED
	}
	r.Detail = boundDetail(r.Detail)
	return &controlv1.AgentMessage{Body: &controlv1.AgentMessage_TelemetryPolicyResult{TelemetryPolicyResult: r}}
}

// SubmitTelemetryPolicy places envelope in the telemetry policy slot and
// returns at once. A policy still waiting there is answered SUPERSEDED.
// It runs after the pending bundle (ADR 0036 ordering).
func (w *ApplyWorker) SubmitTelemetryPolicy(envelope []byte) {
	raw := append([]byte(nil), envelope...)
	w.mu.Lock()
	superseded, had := w.pendingTP, w.hasTP
	w.pendingTP, w.hasTP = raw, true
	w.mu.Unlock()
	if had {
		w.cfg.Auditor.Record(AuditEvent{Step: "telemetry_policy_superseded", Detail: fmt.Sprintf("pending telemetry policy %x replaced by a newer one", bundleDigest(superseded))})
		w.cfg.Outbox.Push(telemetryPolicyMessage(&controlv1.TelemetryPolicyResult{
			PolicyDigest: bundleDigest(superseded), Status: controlv1.ApplyResult_SUPERSEDED, Detail: supersededDetail,
		}))
	}
	w.signal()
}

func (w *ApplyWorker) takeTelemetryPolicy() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.hasTP {
		return nil, false
	}
	env := w.pendingTP
	w.pendingTP, w.hasTP = nil, false
	return env, true
}

// processTelemetryPolicy verifies, persists and applies one telemetry
// policy, and sends exactly one TelemetryPolicyResult. The order is
// prepare, persist, commit: a policy the pipeline can't build is never
// persisted, and the epoch moves (blocking a replay) in the same store
// generation as the policy that is then put in force.
func (w *ApplyWorker) processTelemetryPolicy(envelope []byte) {
	d := w.cfg.Deps
	res := &controlv1.TelemetryPolicyResult{PolicyDigest: bundleDigest(envelope)}
	defer func() {
		w.cfg.Auditor.Record(AuditEvent{Step: "telemetry_policy_result", Detail: fmt.Sprintf("status=%s epoch=%d detail=%s", res.Status, res.Epoch, res.Detail)})
		w.cfg.Outbox.Push(telemetryPolicyMessage(res))
	}()
	if terr := d.Store.Tampered(); terr != nil {
		res.Status = controlv1.ApplyResult_REJECTED_TAMPERED
		res.Detail = tamperedTelemetryDetail
		w.tamperAlert(terr)
		return
	}
	now := w.cfg.Clock()
	root := d.Trust.Current()
	verifier, why := verifierFor(root, d.Crypto, now)
	var vr verify.TelemetryResult
	if verifier == nil {
		vr = verify.TelemetryResult{Code: verify.CodeRejectedSignature, Reason: why}
	} else {
		vr = verify.AcceptTelemetryPolicy(verify.TelemetryInput{Envelope: envelope, Now: now, HostUUID: d.HostUUID, Trust: verifier, Epochs: d.Store})
	}
	if vr.Code != verify.CodeAccept {
		res.Status = verifyCodeToStatus(vr.Code)
		res.Detail = vr.Code.String() + ": " + vr.Reason
		if vr.Code == verify.CodeRejectedGuardrail {
			w.cfg.Alerter.Raise(controlv1.Alert_GUARDRAIL_REJECT, fmt.Sprintf("telemetry policy %x: %s", res.PolicyDigest, vr.Reason))
		}
		return
	}
	p := vr.Policy
	res.Epoch = p.Epoch
	tc := w.cfg.Telemetry
	if tc == nil || tc.Store == nil || tc.Sink == nil {
		res.Status = controlv1.ApplyResult_APPLY_FAILED
		res.Detail = "telemetry policies are not supported by this relayd configuration"
		return
	}
	commit, err := tc.Sink.Prepare(p)
	if err != nil {
		res.Status = controlv1.ApplyResult_APPLY_FAILED
		res.Detail = "telemetry pipeline cannot take the policy; nothing changed: " + errDetail(err)
		return
	}
	if err := tc.Store.CommitTelemetryPolicy(vr.RawEnvelope, p.Epoch, root.Version); err != nil && !errors.Is(err, store.ErrCommittedCounterLag) {
		res.Status = controlv1.ApplyResult_APPLY_FAILED
		res.Detail = "store commit failed; the telemetry policy and epoch are unchanged: " + errDetail(err)
		return
	}
	if err := commit(); err != nil {
		// Persisted but not in force: it is what the next start applies.
		res.Status = controlv1.ApplyResult_APPLY_FAILED
		res.Detail = fmt.Sprintf("persisted at epoch %d but the pipeline refused it; it applies at the next start: %s", p.Epoch, errDetail(err))
		return
	}
	w.tpExpires = p.Expires
	res.Status = controlv1.ApplyResult_APPLIED
	res.Detail = fmt.Sprintf("telemetry policy %s epoch %d in force from the next batch: event types %v, %d added pattern(s), %d deny rule(s)", p.PolicyID, p.Epoch, p.EventTypes, len(p.ArgvPatterns), len(p.DenyList))
}

// checkTelemetryPolicyExpiry raises TELEMETRY_POLICY_EXPIRED while the
// policy in force is past its expires (D3): it keeps applying, since it
// can only add to the built-ins. The Alerter rate-limits it.
func (w *ApplyWorker) checkTelemetryPolicyExpiry(now time.Time) {
	if w.tpExpires.IsZero() || now.Before(w.tpExpires) {
		return
	}
	w.cfg.Alerter.Raise(controlv1.Alert_TELEMETRY_POLICY_EXPIRED, fmt.Sprintf("the telemetry policy in force expired at %s; it keeps applying until a newer one arrives", w.tpExpires.UTC().Format(time.RFC3339)))
}
