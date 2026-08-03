package events_test

import (
	"errors"
	"testing"

	"github.com/Mehul72/hookrelay/internal/events"
)

func TestStateValidity(t *testing.T) {
	for _, s := range events.AllStates() {
		if !s.Valid() {
			t.Errorf("%s should be valid", s)
		}
	}
	for _, s := range []events.DeliveryState{"", "pending", "QUEUED", "done"} {
		if s.Valid() {
			t.Errorf("%q should not be valid", s)
		}
	}
}

func TestTerminalStates(t *testing.T) {
	terminal := map[events.DeliveryState]bool{
		events.StateQueued:         false,
		events.StateDelivering:     false,
		events.StateRetryScheduled: false,
		events.StateSucceeded:      true,
		events.StateDeadLetter:     true,
		events.StateCancelled:      true,
	}
	for s, want := range terminal {
		if got := s.Terminal(); got != want {
			t.Errorf("%s.Terminal() = %v, want %v", s, got, want)
		}
	}
}

func TestCanTransition(t *testing.T) {
	tests := []struct {
		name    string
		from    events.DeliveryState
		to      events.DeliveryState
		wantErr bool
	}{
		// The happy path.
		{"queued to delivering", events.StateQueued, events.StateDelivering, false},
		{"delivering to succeeded", events.StateDelivering, events.StateSucceeded, false},
		{"delivering to retry", events.StateDelivering, events.StateRetryScheduled, false},
		{"delivering to dead letter", events.StateDelivering, events.StateDeadLetter, false},
		{"retry back to queued", events.StateRetryScheduled, events.StateQueued, false},
		{"retry straight to delivering", events.StateRetryScheduled, events.StateDelivering, false},
		{"retry expired to dead letter", events.StateRetryScheduled, events.StateDeadLetter, false},

		// Cancellation is available from every non-terminal state.
		{"cancel from queued", events.StateQueued, events.StateCancelled, false},
		{"cancel from delivering", events.StateDelivering, events.StateCancelled, false},
		{"cancel from retry", events.StateRetryScheduled, events.StateCancelled, false},

		// Terminal states are terminal. Replay creates a NEW delivery instead of
		// resurrecting this one, which is what preserves attempt history.
		{"succeeded is terminal", events.StateSucceeded, events.StateQueued, true},
		{"dead letter is not revived in place", events.StateDeadLetter, events.StateQueued, true},
		{"dead letter cannot succeed", events.StateDeadLetter, events.StateSucceeded, true},
		{"cancelled is terminal", events.StateCancelled, events.StateDelivering, true},

		// A delivery must be claimed before it can succeed; skipping 'delivering'
		// would mean recording a success with no attempt row behind it.
		{"queued cannot succeed directly", events.StateQueued, events.StateSucceeded, true},
		{"queued cannot dead letter directly", events.StateQueued, events.StateDeadLetter, true},
		{"queued cannot go straight to retry", events.StateQueued, events.StateRetryScheduled, true},

		// Self-transitions are not permitted; every state change must be real.
		{"delivering to delivering", events.StateDelivering, events.StateDelivering, true},
		{"queued to queued", events.StateQueued, events.StateQueued, true},

		{"unknown source", "nonsense", events.StateQueued, true},
		{"unknown target", events.StateQueued, "nonsense", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := events.CanTransition(tc.from, tc.to)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s -> %s should be rejected", tc.from, tc.to)
				}
				if !errors.Is(err, events.ErrInvalidTransition) {
					t.Fatalf("error should wrap ErrInvalidTransition, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s -> %s should be allowed, got %v", tc.from, tc.to, err)
			}
		})
	}
}

// TestNoTransitionOutOfTerminalStates asserts the invariant across the whole state
// space rather than only the cases listed above.
func TestNoTransitionOutOfTerminalStates(t *testing.T) {
	for _, from := range events.AllStates() {
		if !from.Terminal() {
			continue
		}
		for _, to := range events.AllStates() {
			if err := events.CanTransition(from, to); err == nil {
				t.Errorf("terminal state %s must not transition to %s", from, to)
			}
		}
	}
}
