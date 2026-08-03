// Command delivery-worker consumes delivery messages and performs signed HTTP
// deliveries under an exclusive lease.
package main

import (
	"log/slog"
	"os"
	"sync"

	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
	"github.com/Mehul72/hookrelay/internal/worker"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}
	log := observability.NewLogger("delivery-worker", cfg.LogLevel)
	ctx, cancel := config.SignalContext()
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimout)
	if err != nil {
		log.Error("database connect failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	consumer, err := kafka.NewConsumer(cfg.KafkaBrokers, cfg.KafkaTopic, cfg.KafkaConsumerGrp, cfg.KafkaSessionTimeo)
	if err != nil {
		log.Error("kafka consumer init failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer consumer.Close()

	cipher, err := security.NewCipher(cfg.MasterKey)
	if err != nil {
		log.Error("cipher init failed", slog.Any("error", err))
		os.Exit(1)
	}

	rdb := ratelimit.NewClient(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB, cfg.RedisTimeout)
	defer func() { _ = rdb.Close() }()

	policy := security.Policy{
		AllowPrivateNetworks: cfg.AllowPrivateNetworks,
		AllowInsecureHTTP:    cfg.AllowInsecureHTTP,
		MaxRedirects:         cfg.MaxRedirects,
		ConnectTimeout:       cfg.ConnectTimeout,
		RequestTimeout:       cfg.RequestTimeout,
		ResponseBodyLimit:    cfg.ResponseBodyLimit,
	}

	metrics := observability.NewMetrics()
	w := worker.New(
		db, consumer,
		delivery.NewSender(policy, "HookRelay/1.0"),
		ratelimit.New(rdb, cfg.RedisTimeout),
		cipher, log, metrics,
		worker.Options{
			Concurrency:   cfg.WorkerConcurrency,
			LeaseDuration: cfg.LeaseDuration,
			Backoff:       delivery.NewBackoff(cfg.BackoffBase, cfg.BackoffMax),
			Topic:         cfg.KafkaTopic,
			WorkerID:      os.Getenv("HOOKRELAY_WORKER_ID"),
		})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = metrics.ServeMetrics(ctx, cfg.MetricsAddr) }()
	var runErr error
	go func() {
		defer wg.Done()
		if runErr = w.Run(ctx); runErr != nil {
			log.Error("worker error; stopping for Kafka redelivery", slog.Any("error", runErr))
			cancel()
		}
	}()
	wg.Wait()
	if runErr != nil {
		os.Exit(1)
	}
	log.Info("delivery worker stopped cleanly")
}
