package delivery

import (
	"math"
	"math/rand"
	"time"
)

// Backoff computes the delay before the next attempt.
//
// The policy is exponential backoff with FULL jitter:
//
//	cap   = min(base * 2^(attempt-1), max)
//	delay = uniform_random(0, cap)
//
// Plain exponential backoff synchronises retries: every delivery that failed during
// the same outage waits the same interval and then hits the recovering destination
// simultaneously, which knocks it over again. Equal jitter (cap/2 + rand(cap/2))
// halves the spike but still leaves a floor. Full jitter spreads attempts uniformly
// across the whole window, which minimises the expected peak concurrent load on the
// destination — at the cost of some retries firing sooner than a strict schedule
// would allow. For webhook delivery, protecting the destination is worth more than
// a tidy retry curve.
type Backoff struct {
	Base time.Duration
	Max  time.Duration
	// rand is injectable so tests can assert bounds deterministically. A nil value
	// uses the global source.
	rand *rand.Rand
}

// NewBackoff builds a Backoff with the given bounds.
func NewBackoff(base, max time.Duration) Backoff {
	return Backoff{Base: base, Max: max}
}

// WithRand returns a copy that draws jitter from r. Test-only in practice.
func (b Backoff) WithRand(r *rand.Rand) Backoff {
	b.rand = r
	return b
}

// Cap returns the exponential ceiling for the given 1-based attempt number, before
// jitter is applied. Exported so tests can assert the bound that Delay must respect.
func (b Backoff) Cap(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	base := b.Base
	if base <= 0 {
		base = time.Second
	}
	max := b.Max
	if max < base {
		max = base
	}
	// Shifting past 62 overflows int64; the result is clamped to max anyway, so
	// short-circuit rather than relying on wraparound.
	if attempt > 62 {
		return max
	}
	scaled := float64(base) * math.Pow(2, float64(attempt-1))
	if scaled >= float64(max) || scaled > math.MaxInt64 {
		return max
	}
	return time.Duration(scaled)
}

// Delay returns the jittered delay for a 1-based attempt number. The result is
// always in [0, Cap(attempt)].
func (b Backoff) Delay(attempt int) time.Duration {
	c := b.Cap(attempt)
	if c <= 0 {
		return 0
	}
	if b.rand != nil {
		return time.Duration(b.rand.Int63n(int64(c) + 1))
	}
	return time.Duration(rand.Int63n(int64(c) + 1))
}

// NextAttemptAt applies the delay to a base time, honouring a destination-supplied
// Retry-After hint.
//
// A Retry-After longer than our own backoff is respected in full: the destination is
// telling us it is overloaded and ignoring it is how a retry storm starts. A
// Retry-After shorter than our backoff is ignored in favour of our own jittered
// delay, so a misbehaving destination cannot ask to be hammered.
func (b Backoff) NextAttemptAt(now time.Time, attempt int, retryAfter time.Duration) time.Time {
	d := b.Delay(attempt)
	if retryAfter > d {
		d = retryAfter
	}
	if d > b.Max {
		d = b.Max
	}
	return now.Add(d)
}
