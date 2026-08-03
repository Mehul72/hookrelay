// Command api serves event ingestion, endpoint management and the operations API.
package main

import (
	"log/slog"
	"os"

	"github.com/Mehul72/hookrelay/internal/api"
	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}
	log := observability.NewLogger("api", cfg.LogLevel)
	ctx, cancel := config.SignalContext()
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimout)
	if err != nil {
		log.Error("database connect failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	// The API owns migrations so a fresh environment converges from one command.
	// Migrations are idempotent, so several API replicas starting at once is safe:
	// each file runs in its own transaction and the loser of the race sees it applied.
	if err := database.Migrate(ctx, db.Pool); err != nil {
		log.Error("migrations failed", slog.Any("error", err))
		os.Exit(1)
	}
	log.Info("migrations applied")

	if err := kafka.EnsureTopic(ctx, cfg.KafkaBrokers, cfg.KafkaTopic, cfg.KafkaPartitions, cfg.KafkaReplication); err != nil {
		log.Warn("could not ensure kafka topic; continuing", slog.Any("error", err))
	}

	cipher, err := security.NewCipher(cfg.MasterKey)
	if err != nil {
		log.Error("cipher init failed", slog.Any("error", err))
		os.Exit(1)
	}

	producer, err := kafka.NewProducer(cfg.KafkaBrokers, cfg.KafkaTopic, cfg.KafkaProduceAcks)
	if err != nil {
		log.Error("kafka producer init failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer producer.Close()

	rdb := ratelimit.NewClient(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB, cfg.RedisTimeout)
	defer func() { _ = rdb.Close() }()
	limiter := ratelimit.New(rdb, cfg.RedisTimeout)

	policy := security.Policy{
		AllowPrivateNetworks: cfg.AllowPrivateNetworks,
		AllowInsecureHTTP:    cfg.AllowInsecureHTTP,
		MaxRedirects:         cfg.MaxRedirects,
		ConnectTimeout:       cfg.ConnectTimeout,
		RequestTimeout:       cfg.RequestTimeout,
		ResponseBodyLimit:    cfg.ResponseBodyLimit,
	}

	srv := api.New(cfg, db, cipher, policy, log, observability.NewMetrics(),
		producer, api.NewLimiterReadiness(limiter))

	if err := srv.Serve(ctx); err != nil {
		log.Error("api server error", slog.Any("error", err))
		os.Exit(1)
	}
	log.Info("api stopped cleanly")
}
