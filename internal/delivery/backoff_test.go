package delivery_test

import (
	"math/rand"
	"testing"
	"time"

	"github.com/Mehul72/hookrelay/internal/delivery"
)

func TestBackoffCapIsExponentialAndClamped(t *testing.T) {
	b := delivery.NewBackoff(time.Second, time.Hour)

	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 0, want: 1 * time.Second}, // clamped up to attempt 1
		{attempt: 1, want: 1 * time.Second},
		{attempt: 2, want: 2 * time.Second},
		{attempt: 3, want: 4 * time.Second},
		{attempt: 4, want: 8 * time.Second},
		{attempt: 8, want: 128 * time.Second},
		{attempt: 12, want: 2048 * time.Second},
		{attempt: 13, want: time.Hour}, // 4096s > 3600s, clamped to Max
		{attempt: 40, want: time.Hour},
		{attempt: 1000, want: time.Hour}, // must not overflow
	}
	for _, tc := range tests {
		if got := b.Cap(tc.attempt); got != tc.want {
			t.Errorf("Cap(%d) = %s, want %s", tc.attempt, got, tc.want)
		}
	}
}

// TestFullJitterStaysWithinBounds is the property that matters: full jitter must
// draw uniformly from [0, cap], never above it and never with a floor.
func TestFullJitterStaysWithinBounds(t *testing.T) {
	b := delivery.NewBackoff(time.Second, time.Hour).
		WithRand(rand.New(rand.NewSource(1)))

	for attempt := 1; attempt <= 15; attempt++ {
		cap := b.Cap(attempt)
		for i := 0; i < 500; i++ {
			d := b.Delay(attempt)
			if d < 0 {
				t.Fatalf("attempt %d: negative delay %s", attempt, d)
			}
			if d > cap {
				t.Fatalf("attempt %d: delay %s exceeds cap %s", attempt, d, cap)
			}
		}
	}
}

// TestFullJitterActuallySpreads distinguishes full jitter from a fixed delay: over
// many draws the values must populate both halves of the window. A plain
// exponential policy would fail this, which is the point of the test.
func TestFullJitterActuallySpreads(t *testing.T) {
	b := delivery.NewBackoff(time.Second, time.Hour).
		WithRand(rand.New(rand.NewSource(42)))

	const attempt = 6 // cap = 32s
	cap := b.Cap(attempt)
	var lower, upper int
	for i := 0; i < 2000; i++ {
		if b.Delay(attempt) < cap/2 {
			lower++
		} else {
			upper++
		}
	}
	// With a uniform draw each half gets ~1000. Anything below 300 means the
	// distribution collapsed towards one end.
	if lower < 300 || upper < 300 {
		t.Fatalf("jitter is not spread across the window: lower=%d upper=%d", lower, upper)
	}
}

func TestNextAttemptAtHonoursRetryAfter(t *testing.T) {
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)
	// A zero-width window isolates the Retry-After logic from the jitter draw.
	b := delivery.NewBackoff(time.Nanosecond, time.Hour).
		WithRand(rand.New(rand.NewSource(7)))

	tests := []struct {
		name        string
		attempt     int
		retryAfter  time.Duration
		wantAtLeast time.Duration
	}{
		{"no hint uses our own jittered delay", 1, 0, 0},
		{"longer hint is respected in full", 1, 90 * time.Second, 90 * time.Second},
		{"hint beyond max is clamped to max", 1, 10 * time.Hour, time.Hour},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := b.NextAttemptAt(now, tc.attempt, tc.retryAfter)
			delta := got.Sub(now)
			if delta < tc.wantAtLeast {
				t.Fatalf("delay %s is shorter than the required %s", delta, tc.wantAtLeast)
			}
			if delta > time.Hour {
				t.Fatalf("delay %s exceeds the configured max", delta)
			}
		})
	}
}

func TestShorterRetryAfterDoesNotShortenOurBackoff(t *testing.T) {
	now := time.Now()
	const seed = 99

	// Two identically seeded backoffs draw the same jitter, so any difference
	// between them is attributable solely to the Retry-After hint.
	plain := delivery.NewBackoff(time.Second, time.Hour).WithRand(rand.New(rand.NewSource(seed)))
	hinted := delivery.NewBackoff(time.Second, time.Hour).WithRand(rand.New(rand.NewSource(seed)))

	for attempt := 1; attempt <= 10; attempt++ {
		want := plain.Delay(attempt)
		got := hinted.NextAttemptAt(now, attempt, time.Nanosecond).Sub(now)
		if want >= time.Nanosecond && got != want {
			t.Fatalf("attempt %d: a 1ns Retry-After changed our delay from %s to %s", attempt, want, got)
		}
	}
}
