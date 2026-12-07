package releases

import (
	"context"
	"time"

	laravel "go.laravel.com"
)

// Config configures the Laravel releases package.
type Config struct {
	SyncMinInterval     time.Duration
	SyncFailureCooldown time.Duration
	SyncMaxRun          time.Duration
	SyncGate            *SyncGate
}

// Package integrates release distribution services (such as SyncGate) into
// a Laravel for Go application.
type Package struct {
	configure []func(*Config)
	cfg       Config
	gate      *SyncGate
}

// New constructs a new releases Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register reads optional sync configuration from app.Env() and registers
// *Package and *SyncGate into the Laravel service container.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		SyncMinInterval:     time.Duration(env.Int("RELEASES_SYNC_MIN_INTERVAL_SECONDS", int(DefaultSyncMinInterval/time.Second))) * time.Second,
		SyncFailureCooldown: time.Duration(env.Int("RELEASES_SYNC_FAILURE_COOLDOWN_SECONDS", int(DefaultSyncFailureCooldown/time.Second))) * time.Second,
		SyncMaxRun:          time.Duration(env.Int("RELEASES_SYNC_MAX_RUN_SECONDS", int(DefaultSyncMaxRun/time.Second))) * time.Second,
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	gate := cfg.SyncGate
	if gate == nil {
		gate = NewSyncGate(cfg.SyncMinInterval, cfg.SyncFailureCooldown, cfg.SyncMaxRun)
	}
	p.cfg = cfg
	p.gate = gate

	app.Services(p)
	app.Services(p.gate)
	return nil
}

// SyncGate returns the configured *SyncGate.
func (p *Package) SyncGate() *SyncGate { return p.gate }

// Config returns the active package configuration.
func (p *Package) Config() Config { return p.cfg }

// From retrieves the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// SyncGateFrom retrieves the registered *SyncGate from ctx.
func SyncGateFrom(ctx context.Context) *SyncGate {
	return laravel.ServicesOf[*SyncGate](ctx)
}
