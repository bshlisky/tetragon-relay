//go:build e3

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"github.com/bshlisky/tetragon-relay/internal/apply"
	"github.com/bshlisky/tetragon-relay/internal/tetra"
)

// sentinelLag (step-07b-decisions-4.md G2) measures what relayd's health
// window measures, without relayd: it loads relayd's own sentinel policy
// for this binary, fires a sentinel every 2 s for d, and records each one's
// latency on a GetEvents stream for that policy. Report only.
func sentinelLag(client *tetra.Client, dir string, d time.Duration) error {
	s, err := apply.NewSelfSentinel(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), d+60*time.Second)
	defer cancel()
	if err := client.AddTracingPolicy(ctx, string(s.PolicyJSON()), ""); err != nil {
		return fmt.Errorf("load sentinel policy: %w", err)
	}
	defer func() { _ = client.DeleteTracingPolicy(context.Background(), s.PolicyName(), "") }()
	events, errc := client.GetEvents(ctx, []string{s.PolicyName()})
	fired := map[string]time.Time{}
	var lat []time.Duration
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	stop := time.After(d)
	drainUntil := time.Time{}
	fire := func() {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return
		}
		n := hex.EncodeToString(b[:])
		fired[n] = time.Now()
		if err := s.Fire(n); err != nil {
			delete(fired, n)
		}
	}
	fire()
loop:
	for {
		var late <-chan time.Time
		if !drainUntil.IsZero() {
			late = time.After(time.Until(drainUntil))
		}
		select {
		case <-tick.C:
			if drainUntil.IsZero() {
				fire()
			}
		case <-stop:
			// Wait up to 45 s more for late sentinels (the default event
			// cache gives up after about 30 s).
			drainUntil = time.Now().Add(45 * time.Second)
			stop = nil
		case <-late:
			break loop
		case err := <-errc:
			if err != nil {
				return fmt.Errorf("GetEvents: %w", err)
			}
		case ev, ok := <-events:
			if !ok {
				break loop
			}
			if n, ok := s.Nonce(ev); ok {
				if t, known := fired[n]; known {
					lat = append(lat, time.Since(t))
					delete(fired, n)
				}
			}
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) int64 {
		if len(lat) == 0 {
			return -1
		}
		return lat[int(q*float64(len(lat)-1))].Milliseconds()
	}
	fmt.Printf("e3tetra: SENTINEL fired=%d arrived=%d missing=%d p50_ms=%d p90_ms=%d max_ms=%d\n", len(lat)+len(fired), len(lat), len(fired), p(0.5), p(0.9), p(1))
	return nil
}
