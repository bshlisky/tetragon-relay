package store

import (
	"fmt"

	"github.com/bshlisky/tetragon-relay/internal/limits"
)

// CommitTelemetryPolicy persists an accepted signed telemetry policy's raw
// DSSE envelope (never re-encoded) and moves the telemetry scope's epoch
// to epoch, in ONE generation (ADR 0039 section 11): a crash leaves either
// the old policy and epoch or the new ones, so a replay is never admitted
// while the old policy is still the one applied. epoch must be strictly
// greater than the persisted telemetry epoch (internal/verify checks it at
// accept time; this is defense in depth).
func (s *Store) CommitTelemetryPolicy(raw []byte, epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.preflightLocked(); err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > limits.MaxEnvelopeBytes {
		return fmt.Errorf("store: telemetry policy envelope of %d bytes", len(raw))
	}
	if cur, ok := s.committed.Epochs[limits.TelemetryScope]; (ok && epoch <= cur) || epoch == 0 {
		return fmt.Errorf("store: telemetry epoch %d is not greater than persisted %d", epoch, cur)
	}
	digest, err := s.writeBlobIfMissing(raw)
	if err != nil {
		return err
	}
	next := s.cloneCommitted()
	next.Epochs[limits.TelemetryScope] = epoch
	next.TelemetryPolicy = &telemetryPolicyEntry{BlobDigest: digest, Epoch: epoch}
	return s.commitLocked(next)
}

// TelemetryPolicy returns the persisted telemetry policy's raw envelope and
// epoch, or ok=false if none was ever applied (the built-in default,
// epoch 0). A blob that fails its content hash puts the store in TAMPERED.
func (s *Store) TelemetryPolicy() (raw []byte, epoch uint64, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.preflightLocked(); err != nil {
		return nil, 0, false, err
	}
	tp := s.committed.TelemetryPolicy
	if tp == nil {
		return nil, 0, false, nil
	}
	raw, rerr := s.readBlob(tp.BlobDigest)
	if rerr != nil {
		s.markTamperedLocked(rerr)
		return nil, 0, false, s.tamperErr
	}
	return raw, tp.Epoch, true, nil
}
