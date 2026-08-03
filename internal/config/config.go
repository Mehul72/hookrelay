// Package config loads and validates HookRelay configuration from the environment.
//
// Every binary shares one Config struct so that a misconfiguration fails fast at
// start-up rather than at the first request. Load never returns a partially valid
// Config: either all fields validate or an aggregated error is returned.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the complete validated configuration for every HookRelay service.
type Config struct {
	Env      string // "development" or "production"
	LogLevel string

	// Postgres
	DatabaseURL     string
	DBMaxConns      int32
	DBMinConns      int32
	DBConnectTimout time.Duration

	// Kafka
	KafkaBrokers      []string
	KafkaTopic        string
	KafkaConsumerGrp  string
	KafkaPartitions   int32
	KafkaReplication  int16
	KafkaProduceAcks  string // "all" or "leader"
	KafkaSessionTimeo time.Duration

	// Redis
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	RedisTimeout  time.Duration

	// API
	APIAddr          string
	MaxRequestBytes  int64
	DefaultRateLimit int
	DefaultRateBurst int

	// Delivery
	WorkerConcurrency  int
	LeaseDuration      time.Duration
	ConnectTimeout     time.Duration
	RequestTimeout     time.Duration
	ResponseBodyLimit  int64
	MaxRedirects       int
	DefaultMaxAttempts int
	DefaultMaxAge      time.Duration
	BackoffBase        time.Duration
	BackoffMax         time.Duration

	// Outbox publisher
	OutboxBatchSize    int
	OutboxPollInterval time.Duration

	// Retry scheduler
	SchedulerBatchSize    int
	SchedulerPollInterval time.Duration
	ReclaimInterval       time.Duration

	// Security
	MasterKey            []byte // 32 bytes, AES-256-GCM
	AllowPrivateNetworks bool   // development only
	AllowInsecureHTTP    bool   // development only

	// Observability
	MetricsAddr string
}

// ErrMissing indicates a required environment variable was absent.
var ErrMissing = errors.New("missing required environment variable")

type loader struct {
	errs []error
}

func (l *loader) fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf(format, args...))
}

func (l *loader) str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func (l *loader) required(key string) string {
	v := os.Getenv(key)
	if v == "" {
		l.fail("%w: %s", ErrMissing, key)
	}
	return v
}

func (l *loader) intVal(key string, def int) int {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		l.fail("%s: not an integer: %q", key, raw)
		return def
	}
	return n
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		l.fail("%s: not a duration: %q", key, raw)
		return def
	}
	return d
}

func (l *loader) boolVal(key string, def bool) bool {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		l.fail("%s: not a boolean: %q", key, raw)
		return def
	}
	return b
}

// Load reads configuration from the process environment and validates it.
func Load() (*Config, error) {
	l := &loader{}

	env := l.str("HOOKRELAY_ENV", "development")
	if env != "development" && env != "production" {
		l.fail("HOOKRELAY_ENV must be development or production, got %q", env)
	}

	masterKeyHex := l.required("HOOKRELAY_MASTER_KEY")
	var masterKey []byte
	if masterKeyHex != "" {
		k, err := hex.DecodeString(masterKeyHex)
		switch {
		case err != nil:
			l.fail("HOOKRELAY_MASTER_KEY: not valid hex: %v", err)
		case len(k) != 32:
			l.fail("HOOKRELAY_MASTER_KEY: must decode to 32 bytes, got %d", len(k))
		default:
			masterKey = k
		}
	}

	cfg := &Config{
		Env:      env,
		LogLevel: l.str("HOOKRELAY_LOG_LEVEL", "info"),

		DatabaseURL:     l.required("HOOKRELAY_DATABASE_URL"),
		DBMaxConns:      int32(l.intVal("HOOKRELAY_DB_MAX_CONNS", 20)),
		DBMinConns:      int32(l.intVal("HOOKRELAY_DB_MIN_CONNS", 2)),
		DBConnectTimout: l.dur("HOOKRELAY_DB_CONNECT_TIMEOUT", 10*time.Second),

		KafkaBrokers:      splitList(l.str("HOOKRELAY_KAFKA_BROKERS", "localhost:9092")),
		KafkaTopic:        l.str("HOOKRELAY_KAFKA_TOPIC", "hookrelay.deliveries"),
		KafkaConsumerGrp:  l.str("HOOKRELAY_KAFKA_GROUP", "hookrelay-delivery-workers"),
		KafkaPartitions:   int32(l.intVal("HOOKRELAY_KAFKA_PARTITIONS", 12)),
		KafkaReplication:  int16(l.intVal("HOOKRELAY_KAFKA_REPLICATION", 1)),
		KafkaProduceAcks:  l.str("HOOKRELAY_KAFKA_ACKS", "all"),
		KafkaSessionTimeo: l.dur("HOOKRELAY_KAFKA_SESSION_TIMEOUT", 45*time.Second),

		RedisAddr:     l.str("HOOKRELAY_REDIS_ADDR", "localhost:6379"),
		RedisPassword: l.str("HOOKRELAY_REDIS_PASSWORD", ""),
		RedisDB:       l.intVal("HOOKRELAY_REDIS_DB", 0),
		RedisTimeout:  l.dur("HOOKRELAY_REDIS_TIMEOUT", 250*time.Millisecond),

		APIAddr:          l.str("HOOKRELAY_API_ADDR", ":8080"),
		MaxRequestBytes:  int64(l.intVal("HOOKRELAY_MAX_REQUEST_BYTES", 256*1024)),
		DefaultRateLimit: l.intVal("HOOKRELAY_DEFAULT_RATE_LIMIT", 100),
		DefaultRateBurst: l.intVal("HOOKRELAY_DEFAULT_RATE_BURST", 200),

		WorkerConcurrency:  l.intVal("HOOKRELAY_WORKER_CONCURRENCY", 32),
		LeaseDuration:      l.dur("HOOKRELAY_LEASE_DURATION", 60*time.Second),
		ConnectTimeout:     l.dur("HOOKRELAY_CONNECT_TIMEOUT", 3*time.Second),
		RequestTimeout:     l.dur("HOOKRELAY_REQUEST_TIMEOUT", 10*time.Second),
		ResponseBodyLimit:  int64(l.intVal("HOOKRELAY_RESPONSE_BODY_LIMIT", 8*1024)),
		MaxRedirects:       l.intVal("HOOKRELAY_MAX_REDIRECTS", 3),
		DefaultMaxAttempts: l.intVal("HOOKRELAY_DEFAULT_MAX_ATTEMPTS", 8),
		DefaultMaxAge:      l.dur("HOOKRELAY_DEFAULT_MAX_AGE", 24*time.Hour),
		BackoffBase:        l.dur("HOOKRELAY_BACKOFF_BASE", 1*time.Second),
		BackoffMax:         l.dur("HOOKRELAY_BACKOFF_MAX", 1*time.Hour),

		OutboxBatchSize:    l.intVal("HOOKRELAY_OUTBOX_BATCH_SIZE", 200),
		OutboxPollInterval: l.dur("HOOKRELAY_OUTBOX_POLL_INTERVAL", 100*time.Millisecond),

		SchedulerBatchSize:    l.intVal("HOOKRELAY_SCHEDULER_BATCH_SIZE", 200),
		SchedulerPollInterval: l.dur("HOOKRELAY_SCHEDULER_POLL_INTERVAL", 500*time.Millisecond),
		ReclaimInterval:       l.dur("HOOKRELAY_RECLAIM_INTERVAL", 10*time.Second),

		MasterKey:            masterKey,
		AllowPrivateNetworks: l.boolVal("HOOKRELAY_ALLOW_PRIVATE_NETWORKS", false),
		AllowInsecureHTTP:    l.boolVal("HOOKRELAY_ALLOW_INSECURE_HTTP", false),

		MetricsAddr: l.str("HOOKRELAY_METRICS_ADDR", ":9090"),
	}

	l.errs = append(l.errs, cfg.Validate()...)
	if len(l.errs) > 0 {
		return nil, fmt.Errorf("invalid configuration: %w", errors.Join(l.errs...))
	}
	return cfg, nil
}

// Validate returns every semantic problem with the configuration. It is exported so
// tests can construct a Config directly and assert on the rules.
func (c *Config) Validate() []error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if c.DatabaseURL != "" {
		if u, err := url.Parse(c.DatabaseURL); err != nil {
			add("HOOKRELAY_DATABASE_URL: %v", err)
		} else if u.Scheme != "postgres" && u.Scheme != "postgresql" {
			add("HOOKRELAY_DATABASE_URL: scheme must be postgres, got %q", u.Scheme)
		}
	}
	if len(c.KafkaBrokers) == 0 {
		add("HOOKRELAY_KAFKA_BROKERS: at least one broker required")
	}
	if c.KafkaTopic == "" {
		add("HOOKRELAY_KAFKA_TOPIC: must not be empty")
	}
	if c.KafkaPartitions < 1 {
		add("HOOKRELAY_KAFKA_PARTITIONS: must be >= 1, got %d", c.KafkaPartitions)
	}
	if c.KafkaProduceAcks != "all" && c.KafkaProduceAcks != "leader" {
		add("HOOKRELAY_KAFKA_ACKS: must be all or leader, got %q", c.KafkaProduceAcks)
	}
	if c.DBMaxConns < 1 {
		add("HOOKRELAY_DB_MAX_CONNS: must be >= 1")
	}
	if c.DBMinConns > c.DBMaxConns {
		add("HOOKRELAY_DB_MIN_CONNS (%d) must not exceed HOOKRELAY_DB_MAX_CONNS (%d)", c.DBMinConns, c.DBMaxConns)
	}
	if c.WorkerConcurrency < 1 {
		add("HOOKRELAY_WORKER_CONCURRENCY: must be >= 1")
	}
	if c.MaxRequestBytes < 1 {
		add("HOOKRELAY_MAX_REQUEST_BYTES: must be >= 1")
	}
	if c.ResponseBodyLimit < 1 {
		add("HOOKRELAY_RESPONSE_BODY_LIMIT: must be >= 1")
	}
	if c.MaxRedirects < 0 {
		add("HOOKRELAY_MAX_REDIRECTS: must be >= 0")
	}
	if c.DefaultMaxAttempts < 1 {
		add("HOOKRELAY_DEFAULT_MAX_ATTEMPTS: must be >= 1")
	}
	if c.DefaultRateLimit < 1 {
		add("HOOKRELAY_DEFAULT_RATE_LIMIT: must be >= 1")
	}
	if c.DefaultRateBurst < c.DefaultRateLimit {
		add("HOOKRELAY_DEFAULT_RATE_BURST (%d) must be >= HOOKRELAY_DEFAULT_RATE_LIMIT (%d)", c.DefaultRateBurst, c.DefaultRateLimit)
	}
	if c.BackoffBase <= 0 {
		add("HOOKRELAY_BACKOFF_BASE: must be > 0")
	}
	if c.BackoffMax < c.BackoffBase {
		add("HOOKRELAY_BACKOFF_MAX must be >= HOOKRELAY_BACKOFF_BASE")
	}
	if c.RequestTimeout <= 0 {
		add("HOOKRELAY_REQUEST_TIMEOUT: must be > 0")
	}
	if c.ConnectTimeout <= 0 || c.ConnectTimeout > c.RequestTimeout {
		add("HOOKRELAY_CONNECT_TIMEOUT must be > 0 and <= HOOKRELAY_REQUEST_TIMEOUT")
	}
	// The lease must outlive the worst-case single request or a healthy worker's lease
	// expires mid-flight and the reclaimer manufactures duplicates for no reason.
	if c.LeaseDuration <= c.RequestTimeout {
		add("HOOKRELAY_LEASE_DURATION (%s) must exceed HOOKRELAY_REQUEST_TIMEOUT (%s)", c.LeaseDuration, c.RequestTimeout)
	}
	if len(c.MasterKey) != 0 && len(c.MasterKey) != 32 {
		add("HOOKRELAY_MASTER_KEY: must be 32 bytes")
	}
	if c.Env == "production" {
		if c.AllowPrivateNetworks {
			add("HOOKRELAY_ALLOW_PRIVATE_NETWORKS must be false in production")
		}
		if c.AllowInsecureHTTP {
			add("HOOKRELAY_ALLOW_INSECURE_HTTP must be false in production")
		}
	}
	return errs
}

// IsProduction reports whether the service is running with production safety rules.
func (c *Config) IsProduction() bool { return c.Env == "production" }

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
