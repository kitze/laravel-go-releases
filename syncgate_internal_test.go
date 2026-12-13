package releases

import (
	"fmt"
	"testing"
	"time"
)

func TestSyncGateReclaimsExpiredKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	g := NewSyncGate(5*time.Minute, 10*time.Minute, 10*time.Minute)
	g.SetClock(func() time.Time { return now })

	// Create 100 completed keys (half succeeded, half failed with cooldown) + 1 active lease.
	for i := 0; i < 100; i++ {
		key := fmt.Sprintf("app-%d", i)
		ok, tok, _, _ := g.TryStart(key)
		if !ok {
			t.Fatalf("TryStart(%s) failed", key)
		}
		g.Finish(key, tok, i%2 == 0)
	}

	// Advance past minInterval and failureCooldown, then start an active key.
	now = now.Add(15 * time.Minute)
	ok, activeTok, _, _ := g.TryStart("active-app")
	if !ok {
		t.Fatal("TryStart(active-app) failed")
	}

	g.mu.Lock()
	inFlightLen := len(g.inFlight)
	lastStartedLen := len(g.lastStarted)
	blockedUntilLen := len(g.blockedUntil)
	g.mu.Unlock()

	if inFlightLen != 1 || lastStartedLen != 1 || blockedUntilLen != 0 {
		t.Fatalf("obsolete keys were not pruned: inFlight=%d lastStarted=%d blockedUntil=%d", inFlightLen, lastStartedLen, blockedUntilLen)
	}

	// Active lease must still be intact and finishable.
	if ok2, _, reason, _ := g.TryStart("active-app"); ok2 || reason != RefusalInFlight {
		t.Fatalf("active lease was disrupted: ok=%v reason=%v", ok2, reason)
	}
	if !g.Finish("active-app", activeTok, true) {
		t.Fatal("active lease could not be finished after pruning")
	}

	// Advance past minInterval and verify Prune() reclaims the final completed key too.
	now = now.Add(6 * time.Minute)
	if reclaimed := g.Prune(); reclaimed == 0 {
		t.Fatal("expected Prune() to reclaim active-app throttle entry")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.inFlight) != 0 || len(g.lastStarted) != 0 || len(g.blockedUntil) != 0 {
		t.Fatalf("expected all maps empty after Prune, got inFlight=%d lastStarted=%d blockedUntil=%d", len(g.inFlight), len(g.lastStarted), len(g.blockedUntil))
	}
}
