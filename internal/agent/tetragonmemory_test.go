package agent

import (
	"errors"
	"testing"
	"time"

	controlv1 "github.com/bshlisky/tetragon-relay/api/relay/control/v1"
	"github.com/bshlisky/tetragon-relay/internal/limits"
)

func TestTetragonMemoryWatch(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	outbox, _ := NewOutbox(&FakeAuditor{})
	alerter, _ := NewAlerter(outbox, &FakeAuditor{}, func() time.Time { return t0 })
	aud := &FakeAuditor{}
	var cur, high uint64
	var rerr error
	m := &TetragonMemoryWatch{Read: func() (uint64, uint64, error) { return cur, high, rerr }, Alerter: alerter, Auditor: aud}
	alerted := func() bool {
		a := outbox.Peek().GetAlert()
		return a != nil && a.GetKind() == controlv1.Alert_TETRAGON_MEMORY
	}

	// Below the 2 GiB default (memory.high "max"): nothing.
	cur = limits.TetragonMemoryHigh
	m.Check(t0)
	m.Check(t0.Add(2 * time.Minute))
	if alerted() {
		t.Fatal("alert at the limit")
	}
	// Above it, but for only 60 s: nothing yet.
	cur = limits.TetragonMemoryHigh + 1
	m.Check(t0)
	m.Check(t0.Add(limits.TetragonMemoryAlertAfter))
	if alerted() {
		t.Fatal("alert after exactly 60 s")
	}
	// A dip below restarts the excursion.
	cur = 1
	m.Check(t0.Add(61 * time.Second))
	cur = limits.TetragonMemoryHigh + 1
	m.Check(t0.Add(62 * time.Second))
	m.Check(t0.Add(100 * time.Second))
	if alerted() {
		t.Fatal("the dip did not restart the excursion")
	}
	m.Check(t0.Add(123 * time.Second))
	if !alerted() {
		t.Fatal("no alert after more than 60 s above")
	}

	// A set memory.high is the limit.
	outbox2, _ := NewOutbox(&FakeAuditor{})
	alerter2, _ := NewAlerter(outbox2, &FakeAuditor{}, func() time.Time { return t0 })
	m2 := &TetragonMemoryWatch{Read: func() (uint64, uint64, error) { return 600, 500, nil }, Alerter: alerter2, Auditor: aud}
	m2.Check(t0)
	m2.Check(t0.Add(61 * time.Second))
	if a := outbox2.Peek().GetAlert(); a == nil || a.GetKind() != controlv1.Alert_TETRAGON_MEMORY {
		t.Fatalf("memory.high 500 not used: %v", outbox2.Peek())
	}

	// Unreadable: audited once, never alerts.
	rerr = errors.New("EACCES")
	m.Check(t0)
	m.Check(t0.Add(time.Hour))
	n := 0
	for _, e := range aud.Events {
		if e.Step == "tetragon_memory_unreadable" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("unreadable audited %d times", n)
	}
}
