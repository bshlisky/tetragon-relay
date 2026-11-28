package agent

import (
	"fmt"
	"time"

	controlv1 "github.com/bshlisky/tetragon-relay/api/relay/control/v1"
	"github.com/bshlisky/tetragon-relay/internal/limits"
)

// TetragonMemoryReader returns Tetragon's cgroup memory.current and
// memory.high in bytes (high 0: "max", unset). cmd/relayd reads them
// read-only from tetragon.service's cgroup (step-07b-decisions-4.md G2).
type TetragonMemoryReader func() (current, high uint64, err error)

// TetragonMemoryWatch raises Alert{TETRAGON_MEMORY} when Tetragon's
// memory.current stays above its MemoryHigh (limits.TetragonMemoryHigh if
// memory.high is unset) for more than limits.TetragonMemoryAlertAfter. Above
// MemoryHigh the kernel throttles and reclaims Tetragon rather than killing
// it (there is no MemoryMax), so the alert is the visible signal. The
// ReconcileScheduler calls Check on every tick; the Alerter rate-limits.
type TetragonMemoryWatch struct {
	Read    TetragonMemoryReader
	Alerter *Alerter
	Auditor Auditor

	above        time.Time // when the current excursion began; zero if below
	readFailSeen bool
}

// Check samples once at now.
func (m *TetragonMemoryWatch) Check(now time.Time) {
	cur, high, err := m.Read()
	if err != nil {
		if !m.readFailSeen {
			m.readFailSeen = true
			m.Auditor.Record(AuditEvent{Step: "tetragon_memory_unreadable", Detail: "Tetragon's cgroup memory.current is unreadable; TETRAGON_MEMORY cannot fire", Err: err})
		}
		m.above = time.Time{}
		return
	}
	limit := high
	if limit == 0 {
		limit = limits.TetragonMemoryHigh
	}
	if cur <= limit {
		m.above = time.Time{}
		return
	}
	if m.above.IsZero() {
		m.above = now
		return
	}
	if d := now.Sub(m.above); d > limits.TetragonMemoryAlertAfter {
		m.Alerter.Raise(controlv1.Alert_TETRAGON_MEMORY, fmt.Sprintf("Tetragon's memory.current %d bytes has been above its MemoryHigh %d bytes for %s; the kernel is throttling and reclaiming it", cur, limit, d.Round(time.Second)))
	}
}
