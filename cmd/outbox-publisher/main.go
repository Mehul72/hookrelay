// Command outbox-publisher drains the transactional outbox into Kafka. Several
// instances may run concurrently; FOR UPDATE SKIP LOCKED keeps them off each
// other's rows.
package main

import (
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/outbox"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}
	log := observability.NewLogger("outbox-publisher", cfg.LogLevel)
	ctx, cancel := config.SignalContext()
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimout)
	if err != nil {
		log.Error("database connect failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	producer, err := kafka.NewProducer(cfg.KafkaBrokers, cfg.KafkaTopic, cfg.KafkaProduceAcks)
	if err != nil {
		log.Error("kafka producer init failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer producer.Close()

	metrics := observability.NewMetrics()
	pub := outbox.New(db, producer, log, metrics, outbox.Options{
		BatchSize:    cfg.OutboxBatchSize,
		PollInterval: cfg.OutboxPollInterval,
	})

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = metrics.ServeMetrics(ctx, cfg.MetricsAddr) }()
	go func() { defer wg.Done(); pub.RunBacklogGauge(ctx, 5*time.Second) }()
	go func() {
		defer wg.Done()
		if err := pub.Run(ctx); err != nil {
			log.Error("publisher error", slog.Any("error", err))
		}
	}()
	wg.Wait()
	log.Info("outbox publisher stopped cleanly")
}
