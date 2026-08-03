// Package scheduler re-enqueues due retries, reclaims expired worker leases and
// dead-letters deliveries that have outlived their retry window.
package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/observability"
)

// Options configures a Scheduler.
type Options struct {
	Topic           string
	BatchSize       int
	PollInterval    time.Duration
	ReclaimInterval time.Duration
}

// Scheduler polls durable retry times and reclaims expired leases.
type Scheduler struct {
	db      *database.DB
	log     *slog.Logger
	metrics *observability.Metrics
	opts    Options
}

// New builds a Scheduler.
func New(db *database.DB, log *slog.Logger, m *observability.Metrics, opts Options) *Scheduler {
	if opts.BatchSize < 1 {
		opts.BatchSize = 100
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 500 * time.Millisecond
	}
	if opts.ReclaimInterval <= 0 {
		opts.ReclaimInterval = 10 * time.Second
	}
	return &Scheduler{db: db, log: log, metrics: m, opts: opts}
}

// Run drives all three loops until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) error {
	s.log.Info("retry scheduler starting",
		slog.Duration("poll_interval", s.opts.PollInterval),
		slog.Duration("reclaim_interval", s.opts.ReclaimInterval))

	retryTimer := time.NewTimer(0)
	defer retryTimer.Stop()
	reclaimTicker := time.NewTicker(s.opts.ReclaimInterval)
	defer reclaimTicker.Stop()
	gaugeTicker := time.NewTicker(5 * time.Second)
	defer gaugeTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.log.Info("retry scheduler stopped")
			return nil

		case <-retryTimer.C:
			n, err := s.EnqueueDue(ctx)
			switch {
			case err != nil:
				s.log.Warn("enqueue due retries failed", slog.Any("error", err))
				retryTimer.Reset(min(s.opts.PollInterval*4, 5*time.Second))
			case n == s.opts.BatchSize:
				retryTimer.Reset(0)
			default:
				retryTimer.Reset(s.opts.PollInterval)
			}

		case <-reclaimTicker.C:
			s.reclaimAndExpire(ctx)

		case <-gaugeTicker.C:
			if n, err := s.db.RetryBacklog(ctx); err != nil {
				if !errors.Is(err, context.Canceled) {
					s.log.Warn("retry backlog query failed", slog.Any("error", err))
				}
			} else {
				s.metrics.RetryBacklog.Set(float64(n))
			}
		}
	}
}

// EnqueueDue moves due retries to queued and writes their outbox rows atomically.
func (s *Scheduler) EnqueueDue(ctx context.Context) (int, error) {
	n, err := s.db.EnqueueDueRetries(ctx, s.opts.Topic, s.opts.BatchSize)
	if err != nil {
		return 0, err
	}
	if n > 0 {
		s.log.Debug("re-enqueued due retries", slog.Int("count", n))
	}
	return n, nil
}

// reclaimAndExpire runs the two janitorial sweeps.
func (s *Scheduler) reclaimAndExpire(ctx context.Context) {
	if n, err := s.db.ReclaimExpiredLeases(ctx, s.opts.BatchSize); err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.Warn("reclaim expired leases failed", slog.Any("error", err))
		}
	} else if n > 0 {
		s.metrics.LeasesReclaimed.Add(float64(n))
		s.log.Info("reclaimed expired delivery leases", slog.Int64("count", n))
	}

	if n, err := s.db.ExpireOverdueDeliveries(ctx, s.opts.BatchSize); err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.Warn("expire overdue deliveries failed", slog.Any("error", err))
		}
	} else if n > 0 {
		s.metrics.DeadLetters.WithLabelValues("max_age_exceeded").Add(float64(n))
		s.log.Info("dead-lettered overdue deliveries", slog.Int64("count", n))
	}
}

// ReclaimOnce runs a single reclaim sweep. Exported for fault tests.
func (s *Scheduler) ReclaimOnce(ctx context.Context) (int64, error) {
	return s.db.ReclaimExpiredLeases(ctx, s.opts.BatchSize)
}
