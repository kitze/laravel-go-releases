package releases

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSyncMinInterval is the default minimum interval between sync starts for the same key.
	DefaultSyncMinInterval = 5 * time.Minute
	// DefaultSyncFailureCooldown is the default backoff after a failed sync attempt.
	DefaultSyncFailureCooldown = 10 * time.Minute
	// DefaultSyncMaxRun is the maximum lease duration before a stuck in-flight sync expires.
	DefaultSyncMaxRun = 10 * time.Minute
	// DefaultSyncStaleThreshold is the default age after which cached releases are considered stale.
	DefaultSyncStaleThreshold = time.Hour
)

// SyncGateRefusal explains why SyncGate.TryStart refused to start a sync.
type SyncGateRefusal string

const (
	RefusalInFlight    SyncGateRefusal = "in_flight"
	RefusalMinInterval SyncGateRefusal = "min_interval"
	RefusalCooldown    SyncGateRefusal = "cooldown"
)

type syncRun struct {
	since time.Time
	token int64
}

// SyncGate coordinates per-key release synchronization with three protections:
// an in-flight lease (preventing concurrent sync storms), a failure cooldown
// (backing off on upstream GitHub errors), and a minimum interval throttle.
type SyncGate struct {
	mu              sync.Mutex
	minInterval     time.Duration
	failureCooldown time.Duration
	maxRun          time.Duration
	nowFunc         func() time.Time
	nextToken       int64
	lastPrune       time.Time
	inFlight        map[string]syncRun
	lastStarted     map[string]time.Time
	blockedUntil    map[string]time.Time
}

// NewSyncGate constructs a SyncGate with the given durations (zero/negative values use defaults).
func NewSyncGate(minInterval, failureCooldown, maxRun time.Duration) *SyncGate {
	if minInterval <= 0 {
		minInterval = DefaultSyncMinInterval
	}
	if failureCooldown <= 0 {
		failureCooldown = DefaultSyncFailureCooldown
	}
	if maxRun <= 0 {
		maxRun = DefaultSyncMaxRun
	}
	return &SyncGate{
		minInterval:     minInterval,
		failureCooldown: failureCooldown,
		maxRun:          maxRun,
		nowFunc:         time.Now,
		nextToken:       1,
		inFlight:        make(map[string]syncRun),
		lastStarted:     make(map[string]time.Time),
		blockedUntil:    make(map[string]time.Time),
	}
}

// SetClock overrides the clock used by SyncGate (primarily for deterministic tests).
func (g *SyncGate) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	g.mu.Lock()
	g.nowFunc = fn
	g.mu.Unlock()
}

func (g *SyncGate) pruneInterval() time.Duration {
	d := g.minInterval
	if g.failureCooldown < d {
		d = g.failureCooldown
	}
	if g.maxRun < d {
		d = g.maxRun
	}
	return d
}

func (g *SyncGate) pruneLocked(now time.Time) int {
	pruned := 0
	for k, run := range g.inFlight {
		if now.Sub(run.since) >= g.maxRun {
			delete(g.inFlight, k)
			pruned++
		}
	}
	for k, until := range g.blockedUntil {
		if !now.Before(until) {
			delete(g.blockedUntil, k)
			pruned++
		}
	}
	for k, last := range g.lastStarted {
		if now.Sub(last) >= g.minInterval {
			if _, active := g.inFlight[k]; !active {
				delete(g.lastStarted, k)
				pruned++
			}
		}
	}
	g.lastPrune = now
	return pruned
}

func (g *SyncGate) maybePruneLocked(now time.Time) {
	if len(g.inFlight) == 0 && len(g.lastStarted) == 0 && len(g.blockedUntil) == 0 {
		g.lastPrune = now
		return
	}
	if g.lastPrune.IsZero() || now.Sub(g.lastPrune) >= g.pruneInterval() {
		g.pruneLocked(now)
	}
}

// Prune removes expired in-flight leases, cooldowns, and throttle records,
// returning the number of reclaimed map entries.
func (g *SyncGate) Prune() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pruneLocked(g.nowFunc())
}

// TryStart attempts to acquire a sync lease for key.
// If allowed, callers MUST invoke Finish(key, token, ok) when the sync completes.
func (g *SyncGate) TryStart(key string) (ok bool, token int64, reason SyncGateRefusal, retryAfter time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFunc()
	g.maybePruneLocked(now)
	if run, exists := g.inFlight[key]; exists && now.Sub(run.since) < g.maxRun {
		return false, 0, RefusalInFlight, g.maxRun - now.Sub(run.since)
	}
	if until, exists := g.blockedUntil[key]; exists && now.Before(until) {
		return false, 0, RefusalCooldown, until.Sub(now)
	}
	if last, exists := g.lastStarted[key]; exists && now.Sub(last) < g.minInterval {
		return false, 0, RefusalMinInterval, g.minInterval - now.Sub(last)
	}
	tok := g.nextToken
	g.nextToken++
	delete(g.blockedUntil, key)
	g.inFlight[key] = syncRun{since: now, token: tok}
	g.lastStarted[key] = now
	return true, tok, "", 0
}

// Finish releases the sync lease identified by (key, token).
// When ok is false, a failure cooldown is applied to key.
// Returns false if the lease token is stale or already released.
func (g *SyncGate) Finish(key string, token int64, ok bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFunc()
	run, exists := g.inFlight[key]
	if !exists || run.token != token {
		return false
	}
	delete(g.inFlight, key)
	if ok {
		delete(g.blockedUntil, key)
	} else {
		g.blockedUntil[key] = now.Add(g.failureCooldown)
	}
	g.maybePruneLocked(now)
	return true
}

// Reset clears in-flight, cooldown, and throttle state for key (e.g. on manual webhook sync).
func (g *SyncGate) Reset(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.inFlight, key)
	delete(g.lastStarted, key)
	delete(g.blockedUntil, key)
}

// IsStale reports whether lastSyncedAt is nil or older than threshold
// (defaults to DefaultSyncStaleThreshold when threshold <= 0).
func IsStale(lastSyncedAt *time.Time, threshold time.Duration, now time.Time) bool {
	if lastSyncedAt == nil {
		return true
	}
	if threshold <= 0 {
		threshold = DefaultSyncStaleThreshold
	}
	if now.IsZero() {
		now = time.Now()
	}
	return now.Sub(*lastSyncedAt) > threshold
}

var githubWebhookSigRe = regexp.MustCompile(`(?i)^sha256=[0-9a-f]{64}$`)

// IsWellFormedGitHubWebhookSig reports whether header has the exact `sha256=<64-hex>` shape.
func IsWellFormedGitHubWebhookSig(header string) bool {
	return githubWebhookSigRe.MatchString(strings.TrimSpace(header))
}

// VerifyGitHubWebhookSignature verifies a GitHub `X-Hub-Signature-256` HMAC-SHA256 signature
// in constant time.
func VerifyGitHubWebhookSignature(body []byte, sigHeader, secret string) bool {
	sigHeader = strings.TrimSpace(sigHeader)
	if secret == "" || !IsWellFormedGitHubWebhookSig(sigHeader) {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(expected)), []byte(strings.ToLower(sigHeader))) == 1
}
