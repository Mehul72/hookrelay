// Command seed creates a tenant and prints its API key exactly once.
//
// The plaintext key is never stored and cannot be recovered: only its SHA-256 goes
// into the database. Losing the printed value means creating a new tenant.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/observability"
)

func main() {
	var (
		name      = flag.String("name", "dev-tenant", "tenant name")
		rateLimit = flag.Int("rate-limit", 0, "tenant rate limit in requests per second (0 = config default)")
		burst     = flag.Int("burst", 0, "tenant burst capacity (0 = config default)")
		quiet     = flag.Bool("quiet", false, "print only the API key, for scripting")
	)
	flag.Parse()

	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration error", slog.Any("error", err))
		os.Exit(1)
	}
	log := observability.NewLogger("seed", cfg.LogLevel)

	ctx, cancel := config.SignalContext()
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL, 4, 1, cfg.DBConnectTimout)
	if err != nil {
		log.Error("database connect failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer db.Close()

	// Seeding may run before the API has started, so make sure the schema exists.
	if err := database.Migrate(ctx, db.Pool); err != nil {
		log.Error("migrations failed", slog.Any("error", err))
		os.Exit(1)
	}

	if *rateLimit == 0 {
		*rateLimit = cfg.DefaultRateLimit
	}
	if *burst == 0 {
		*burst = cfg.DefaultRateBurst
	}
	if *burst < *rateLimit {
		*burst = *rateLimit
	}

	key, err := auth.GenerateAPIKey()
	if err != nil {
		log.Error("key generation failed", slog.Any("error", err))
		os.Exit(1)
	}
	tenant, err := db.CreateTenant(ctx, *name, key.Hash, key.Prefix, *rateLimit, *burst)
	if err != nil {
		log.Error("create tenant failed", slog.Any("error", err))
		os.Exit(1)
	}

	if *quiet {
		fmt.Println(key.Plaintext)
		return
	}
	fmt.Printf(`
Tenant created.

  id          %s
  name        %s
  rate limit  %d req/s (burst %d)

  API key     %s

This key is shown ONCE and is not recoverable. Store it now.
`, tenant.ID, tenant.Name, tenant.RateLimitPerSec, tenant.RateLimitBurst, key.Plaintext)
}
