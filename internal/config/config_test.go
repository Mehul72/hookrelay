package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Mehul72/hookrelay/internal/config"
)

// valid returns a Config that passes every rule, so each test can break exactly one
// thing and attribute the failure to it.
func valid() *config.Config {
	return &config.Config{
		Env:                "development",
		DatabaseURL:        "postgres://u:p@localhost:5432/db?sslmode=disable",
		DBMaxConns:         20,
		DBMinConns:         2,
		KafkaBrokers:       []string{"localhost:9092"},
		KafkaTopic:         "hookrelay.deliveries",
		KafkaPartitions:    12,
		KafkaProduceAcks:   "all",
		MaxRequestBytes:    256 * 1024,
		DefaultRateLimit:   100,
		DefaultRateBurst:   200,
		WorkerConcurrency:  32,
		LeaseDuration:      60 * time.Second,
		ConnectTimeout:     3 * time.Second,
		RequestTimeout:     10 * time.Second,
		ResponseBodyLimit:  8192,
		MaxRedirects:       3,
		DefaultMaxAttempts: 8,
		DefaultMaxAge:      24 * time.Hour,
		BackoffBase:        time.Second,
		BackoffMax:         time.Hour,
		MasterKey:          make([]byte, 32),
	}
}

func TestValidBaselineHasNoErrors(t *testing.T) {
	if errs := valid().Validate(); len(errs) != 0 {
		t.Fatalf("baseline config should validate, got %v", errs)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*config.Config)
		wantSubstr string
	}{
		{
			name:       "database url must be postgres",
			mutate:     func(c *config.Config) { c.DatabaseURL = "mysql://localhost/db" },
			wantSubstr: "scheme must be postgres",
		},
		{
			name:       "at least one kafka broker",
			mutate:     func(c *config.Config) { c.KafkaBrokers = nil },
			wantSubstr: "at least one broker",
		},
		{
			name:       "kafka topic required",
			mutate:     func(c *config.Config) { c.KafkaTopic = "" },
			wantSubstr: "must not be empty",
		},
		{
			name:       "partitions must be positive",
			mutate:     func(c *config.Config) { c.KafkaPartitions = 0 },
			wantSubstr: "PARTITIONS",
		},
		{
			name:       "acks must be all or leader",
			mutate:     func(c *config.Config) { c.KafkaProduceAcks = "none" },
			wantSubstr: "must be all or leader",
		},
		{
			name:       "min conns cannot exceed max conns",
			mutate:     func(c *config.Config) { c.DBMinConns = 50; c.DBMaxConns = 10 },
			wantSubstr: "must not exceed",
		},
		{
			name:       "burst must be at least the rate",
			mutate:     func(c *config.Config) { c.DefaultRateBurst = 1 },
			wantSubstr: "RATE_BURST",
		},
		{
			name:       "backoff max must be at least base",
			mutate:     func(c *config.Config) { c.BackoffMax = time.Millisecond },
			wantSubstr: "BACKOFF_MAX",
		},
		{
			name:       "connect timeout cannot exceed request timeout",
			mutate:     func(c *config.Config) { c.ConnectTimeout = 30 * time.Second },
			wantSubstr: "CONNECT_TIMEOUT",
		},
		{
			// This one is a genuine correctness rule, not hygiene: a lease shorter
			// than the request timeout means a perfectly healthy worker gets
			// reclaimed mid-flight and duplicates every slow delivery.
			name:       "lease must outlive the request timeout",
			mutate:     func(c *config.Config) { c.LeaseDuration = 5 * time.Second },
			wantSubstr: "LEASE_DURATION",
		},
		{
			name:       "master key must be 32 bytes",
			mutate:     func(c *config.Config) { c.MasterKey = make([]byte, 16) },
			wantSubstr: "32 bytes",
		},
		{
			name: "production forbids private networks",
			mutate: func(c *config.Config) {
				c.Env = "production"
				c.AllowPrivateNetworks = true
			},
			wantSubstr: "ALLOW_PRIVATE_NETWORKS must be false in production",
		},
		{
			name: "production forbids plain http",
			mutate: func(c *config.Config) {
				c.Env = "production"
				c.AllowInsecureHTTP = true
			},
			wantSubstr: "ALLOW_INSECURE_HTTP must be false in production",
		},
		{
			name:       "worker concurrency must be positive",
			mutate:     func(c *config.Config) { c.WorkerConcurrency = 0 },
			wantSubstr: "WORKER_CONCURRENCY",
		},
		{
			name:       "response body limit must be positive",
			mutate:     func(c *config.Config) { c.ResponseBodyLimit = 0 },
			wantSubstr: "RESPONSE_BODY_LIMIT",
		},
		{
			name:       "max attempts must be positive",
			mutate:     func(c *config.Config) { c.DefaultMaxAttempts = 0 },
			wantSubstr: "MAX_ATTEMPTS",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)
			errs := c.Validate()
			if len(errs) == 0 {
				t.Fatal("expected a validation error, got none")
			}
			var joined []string
			for _, e := range errs {
				joined = append(joined, e.Error())
			}
			all := strings.Join(joined, "\n")
			if !strings.Contains(all, tc.wantSubstr) {
				t.Fatalf("expected an error containing %q, got:\n%s", tc.wantSubstr, all)
			}
		})
	}
}

func TestIsProduction(t *testing.T) {
	c := valid()
	if c.IsProduction() {
		t.Error("development config reported as production")
	}
	c.Env = "production"
	if !c.IsProduction() {
		t.Error("production config not reported as production")
	}
}

func TestLoadRequiresMasterKeyAndDatabaseURL(t *testing.T) {
	t.Setenv("HOOKRELAY_MASTER_KEY", "")
	t.Setenv("HOOKRELAY_DATABASE_URL", "")

	if _, err := config.Load(); err == nil {
		t.Fatal("Load must fail without a master key and database url")
	} else if !strings.Contains(err.Error(), "HOOKRELAY_MASTER_KEY") {
		t.Fatalf("error should name the missing variable, got %v", err)
	}
}

func TestLoadRejectsBadMasterKeyEncoding(t *testing.T) {
	t.Setenv("HOOKRELAY_DATABASE_URL", "postgres://localhost:5432/db")
	t.Setenv("HOOKRELAY_MASTER_KEY", "not-hex-at-all")

	if _, err := config.Load(); err == nil {
		t.Fatal("Load must reject a non-hex master key")
	} else if !strings.Contains(err.Error(), "hex") {
		t.Fatalf("error should mention hex, got %v", err)
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	t.Setenv("HOOKRELAY_DATABASE_URL", "postgres://localhost:5432/db")
	t.Setenv("HOOKRELAY_MASTER_KEY", strings.Repeat("ab", 32))

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.KafkaTopic != "hookrelay.deliveries" {
		t.Errorf("default topic = %q", cfg.KafkaTopic)
	}
	if cfg.LeaseDuration != 60*time.Second {
		t.Errorf("default lease = %s", cfg.LeaseDuration)
	}
	if len(cfg.MasterKey) != 32 {
		t.Errorf("master key decoded to %d bytes", len(cfg.MasterKey))
	}
}

func TestLoadRejectsMalformedDuration(t *testing.T) {
	t.Setenv("HOOKRELAY_DATABASE_URL", "postgres://localhost:5432/db")
	t.Setenv("HOOKRELAY_MASTER_KEY", strings.Repeat("ab", 32))
	t.Setenv("HOOKRELAY_LEASE_DURATION", "sixty seconds")

	if _, err := config.Load(); err == nil {
		t.Fatal("Load must reject a malformed duration")
	}
}
