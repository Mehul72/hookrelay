// Package ratelimit implements an atomic Redis token bucket.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// tokenBucketScript refills lazily and consumes one token.
//
// Buckets refill lazily using the caller's Unix millisecond timestamp.
//
// KEYS[1] hash key
// ARGV[1] refill rate, tokens per second
// ARGV[2] burst, maximum tokens
// ARGV[3] now, unix milliseconds
// ARGV[4] cost, tokens to consume
//
// Returns {allowed (0|1), retry_after_ms, tokens_remaining_scaled_by_1000}
const tokenBucketScript = `
local key    = KEYS[1]
local rate   = tonumber(ARGV[1])
local burst  = tonumber(ARGV[2])
local now    = tonumber(ARGV[3])
local cost   = tonumber(ARGV[4])

local state  = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(state[1])
local ts     = tonumber(state[2])

if tokens == nil or ts == nil then
  tokens = burst
  ts     = now
end

-- Lazy refill. Clamp elapsed at 0 so a clock that moves backwards cannot mint tokens.
local elapsed = now - ts
if elapsed < 0 then elapsed = 0 end
tokens = math.min(burst, tokens + (elapsed / 1000.0) * rate)

local allowed = 0
local retry_after = 0
if tokens >= cost then
  tokens  = tokens - cost
  allowed = 1
else
  -- Time until the bucket holds enough tokens for this request.
  retry_after = math.ceil(((cost - tokens) / rate) * 1000)
end

redis.call('HSET', key, 'tokens', tokens, 'ts', now)
-- TTL covers a full refill from empty plus slack, so idle buckets are reclaimed
-- automatically and a restarted bucket starts full rather than stale-empty.
redis.call('PEXPIRE', key, math.ceil((burst / rate) * 1000) + 10000)

return {allowed, retry_after, math.floor(tokens * 1000)}
`

// Decision is the outcome of one limiter consultation.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
	Remaining  float64
	// Scope names which bucket rejected the request: "tenant" or "endpoint".
	Scope string
}

// ErrUnavailable means Redis could not be consulted. Delivery callers fail closed.
var ErrUnavailable = errors.New("rate limiter unavailable")

// Limiter consults per-tenant and per-endpoint token buckets.
type Limiter struct {
	rdb    *redis.Client
	script *redis.Script
	// timeout bounds each Redis round trip so a hung Redis cannot pin a worker.
	timeout time.Duration
}

// New builds a Limiter over an existing Redis client.
func New(rdb *redis.Client, timeout time.Duration) *Limiter {
	return &Limiter{rdb: rdb, script: redis.NewScript(tokenBucketScript), timeout: timeout}
}

// NewClient builds the Redis client HookRelay uses.
func NewClient(addr, password string, db int, timeout time.Duration) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     password,
		DB:           db,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
		PoolSize:     64,
		MinIdleConns: 4,
	})
}

// Ping reports Redis reachability, for /health/ready.
func (l *Limiter) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	return l.rdb.Ping(ctx).Err()
}

// TenantKey and EndpointKey namespace the two bucket families.
func TenantKey(id string) string   { return "hookrelay:rl:tenant:" + id }
func EndpointKey(id string) string { return "hookrelay:rl:endpoint:" + id }

// Allow consumes one token from a single bucket.
func (l *Limiter) Allow(ctx context.Context, key string, ratePerSec, burst int) (Decision, error) {
	return l.AllowN(ctx, key, ratePerSec, burst, 1)
}

// AllowN consumes cost tokens from a single bucket.
func (l *Limiter) AllowN(ctx context.Context, key string, ratePerSec, burst, cost int) (Decision, error) {
	if ratePerSec <= 0 || burst <= 0 {
		return Decision{}, fmt.Errorf("invalid bucket parameters rate=%d burst=%d", ratePerSec, burst)
	}
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()

	now := time.Now().UnixMilli()
	res, err := l.script.Run(ctx, l.rdb, []string{key},
		ratePerSec, burst, now, cost).Slice()
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if len(res) != 3 {
		return Decision{}, fmt.Errorf("%w: unexpected script result %v", ErrUnavailable, res)
	}
	allowed, _ := res[0].(int64)
	retryMS, _ := res[1].(int64)
	remaining, _ := res[2].(int64)
	return Decision{
		Allowed:    allowed == 1,
		RetryAfter: time.Duration(retryMS) * time.Millisecond,
		Remaining:  float64(remaining) / 1000.0,
	}, nil
}

// Quota describes one side of the two-level check.
type Quota struct {
	ID    string
	Rate  int
	Burst int
}

// AllowDelivery applies the tenant limit then the endpoint limit.
//
// Order matters: the tenant bucket is checked first because it is the coarser,
// fairness-preserving limit — one endpoint should not be able to consume a tenant's
// whole budget before the tenant limit is even consulted. If the endpoint bucket
// then rejects, the tenant token already spent is not refunded. That slight
// over-accounting is deliberate: a compensating refund would need a second round
// trip and would itself be non-atomic with respect to concurrent workers.
func (l *Limiter) AllowDelivery(ctx context.Context, tenant, endpoint Quota) (Decision, error) {
	d, err := l.Allow(ctx, TenantKey(tenant.ID), tenant.Rate, tenant.Burst)
	if err != nil {
		return Decision{}, err
	}
	if !d.Allowed {
		d.Scope = "tenant"
		return d, nil
	}
	d, err = l.Allow(ctx, EndpointKey(endpoint.ID), endpoint.Rate, endpoint.Burst)
	if err != nil {
		return Decision{}, err
	}
	if !d.Allowed {
		d.Scope = "endpoint"
	}
	return d, nil
}
