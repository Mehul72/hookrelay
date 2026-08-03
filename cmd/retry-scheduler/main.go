// Command retry-scheduler re-enqueues due retries through the outbox, reclaims
// expired worker leases and dead-letters deliveries past their max age.
package main

import (
	"log/slog"
	"os"
	"sync"

	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/scheduler"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}
	log := observability.NewLogger("retry-scheduler", cfg.LogLevel)
	ctx, cancel := config.SignalContext()
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimout)
	if err != nil {
		log.Error("database connect failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	metrics := observability.NewMetrics()
	// Note: no Kafka client here. The scheduler writes retry rows to the outbox and
	// the publisher is the only component that produces to Kafka.
	s := scheduler.New(db, log, metrics, scheduler.Options{
		Topic:           cfg.KafkaTopic,
		BatchSize:       cfg.SchedulerBatchSize,
		PollInterval:    cfg.SchedulerPollInterval,
		ReclaimInterval: cfg.ReclaimInterval,
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = metrics.ServeMetrics(ctx, cfg.MetricsAddr) }()
	go func() {
		defer wg.Done()
		if err := s.Run(ctx); err != nil {
			log.Error("scheduler error", slog.Any("error", err))
		}
	}()
	wg.Wait()
	log.Info("retry scheduler stopped cleanly")
}
