// Package events holds the core domain types shared by every HookRelay service:
// tenants, endpoints, events, deliveries and the delivery state machine.
package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// DeliveryState is the lifecycle state of a single delivery attempt chain.
type DeliveryState string

const (
	// StateQueued means the delivery is published (or about to be published) to Kafka
	// and is waiting for a worker to claim it.
	StateQueued DeliveryState = "queued"
	// StateDelivering means a worker holds a valid lease and is sending the request.
	StateDelivering DeliveryState = "delivering"
	// StateRetryScheduled means the attempt failed retryably and next_attempt_at is set.
	StateRetryScheduled DeliveryState = "retry_scheduled"
	// StateSucceeded is terminal: the destination returned a 2xx.
	StateSucceeded DeliveryState = "succeeded"
	// StateDeadLetter is terminal: attempts or max age exhausted, or a permanent error.
	StateDeadLetter DeliveryState = "dead_letter"
	// StateCancelled is terminal: an operator stopped the delivery.
	StateCancelled DeliveryState = "cancelled"
)

// AllStates lists every valid delivery state.
func AllStates() []DeliveryState {
	return []DeliveryState{
		StateQueued, StateDelivering, StateRetryScheduled,
		StateSucceeded, StateDeadLetter, StateCancelled,
	}
}

// Valid reports whether s is a known delivery state.
func (s DeliveryState) Valid() bool {
	for _, x := range AllStates() {
		if x == s {
			return true
		}
	}
	return false
}

// Terminal reports whether no further transition out of s is possible.
func (s DeliveryState) Terminal() bool {
	switch s {
	case StateSucceeded, StateDeadLetter, StateCancelled:
		return true
	}
	return false
}

// transitions is the authoritative delivery state machine. Anything not listed is
// rejected; this is asserted by table-driven unit tests and mirrored by the SQL
// guards in internal/database (each state-changing UPDATE names its legal sources).
var transitions = map[DeliveryState][]DeliveryState{
	StateQueued:         {StateDelivering, StateCancelled},
	StateDelivering:     {StateSucceeded, StateRetryScheduled, StateDeadLetter, StateCancelled},
	StateRetryScheduled: {StateQueued, StateDelivering, StateDeadLetter, StateCancelled},
	StateSucceeded:      {},
	StateDeadLetter:     {}, // replay creates a NEW delivery; it never mutates this one
	StateCancelled:      {},
}

// ErrInvalidTransition is returned by CanTransition for an illegal state change.
var ErrInvalidTransition = errors.New("invalid delivery state transition")

// CanTransition validates a state change against the delivery state machine.
func CanTransition(from, to DeliveryState) error {
	if !from.Valid() {
		return fmt.Errorf("%w: unknown source state %q", ErrInvalidTransition, from)
	}
	if !to.Valid() {
		return fmt.Errorf("%w: unknown target state %q", ErrInvalidTransition, to)
	}
	for _, allowed := range transitions[from] {
		if allowed == to {
			return nil
		}
	}
	return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
}

// Tenant is an isolated customer of the platform.
type Tenant struct {
	ID              uuid.UUID `json:"id"`
	Name            string    `json:"name"`
	RateLimitPerSec int       `json:"rate_limit_per_sec"`
	RateLimitBurst  int       `json:"rate_limit_burst"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Endpoint is a destination URL owned by a tenant. The signing secret is never
// included in JSON output: the plaintext exists only inside the worker process.
type Endpoint struct {
	ID              uuid.UUID `json:"id"`
	TenantID        uuid.UUID `json:"tenant_id"`
	URL             string    `json:"url"`
	Description     string    `json:"description,omitempty"`
	Active          bool      `json:"active"`
	RateLimitPerSec int       `json:"rate_limit_per_sec"`
	RateLimitBurst  int       `json:"rate_limit_burst"`
	MaxAttempts     int       `json:"max_attempts"`
	MaxRetrySeconds int       `json:"max_retry_seconds"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Event is an accepted, durably stored webhook event.
type Event struct {
	ID             uuid.UUID       `json:"id"`
	TenantID       uuid.UUID       `json:"tenant_id"`
	EndpointID     uuid.UUID       `json:"endpoint_id"`
	EventType      string          `json:"event_type"`
	Payload        json.RawMessage `json:"payload"`
	IdempotencyKey *string         `json:"idempotency_key,omitempty"`
	CorrelationID  string          `json:"correlation_id"`
	CreatedAt      time.Time       `json:"created_at"`
}

// Delivery tracks one endpoint's attempt chain for one event.
type Delivery struct {
	ID             uuid.UUID     `json:"id"`
	EventID        uuid.UUID     `json:"event_id"`
	TenantID       uuid.UUID     `json:"tenant_id"`
	EndpointID     uuid.UUID     `json:"endpoint_id"`
	State          DeliveryState `json:"state"`
	Attempt        int           `json:"attempt"`
	MaxAttempts    int           `json:"max_attempts"`
	NextAttemptAt  *time.Time    `json:"next_attempt_at,omitempty"`
	ExpiresAt      time.Time     `json:"expires_at"`
	LeaseOwner     *string       `json:"lease_owner,omitempty"`
	LeaseExpiresAt *time.Time    `json:"lease_expires_at,omitempty"`
	LastStatusCode *int          `json:"last_status_code,omitempty"`
	LastError      *string       `json:"last_error,omitempty"`
	ReplayedFrom   *uuid.UUID    `json:"replayed_from,omitempty"`
	CorrelationID  string        `json:"correlation_id"`
	CreatedAt      time.Time     `json:"created_at"`
	UpdatedAt      time.Time     `json:"updated_at"`
	CompletedAt    *time.Time    `json:"completed_at,omitempty"`
}

// Attempt is one recorded HTTP request to a destination.
type Attempt struct {
	ID            uuid.UUID `json:"id"`
	DeliveryID    uuid.UUID `json:"delivery_id"`
	AttemptNumber int       `json:"attempt_number"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	DurationMS    int       `json:"duration_ms"`
	StatusCode    *int      `json:"status_code,omitempty"`
	ResponseBody  string    `json:"response_body"`
	Error         *string   `json:"error,omitempty"`
	WorkerID      string    `json:"worker_id"`
}

// ReplayAudit records who asked for a dead letter to be retried and what it produced.
type ReplayAudit struct {
	ID                 uuid.UUID `json:"id"`
	OriginalDeliveryID uuid.UUID `json:"original_delivery_id"`
	NewDeliveryID      uuid.UUID `json:"new_delivery_id"`
	TenantID           uuid.UUID `json:"tenant_id"`
	TriggeredBy        string    `json:"triggered_by"`
	Reason             string    `json:"reason,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
}

// KafkaMessage is the JSON value published to the delivery topic. It carries only
// identifiers: the worker re-reads authoritative state from PostgreSQL, so a stale
// or duplicated Kafka message can never cause a stale payload to be delivered.
type KafkaMessage struct {
	DeliveryID    uuid.UUID `json:"delivery_id"`
	EventID       uuid.UUID `json:"event_id"`
	EndpointID    uuid.UUID `json:"endpoint_id"`
	TenantID      uuid.UUID `json:"tenant_id"`
	CorrelationID string    `json:"correlation_id"`
	// Reason is "event" for the first delivery and "retry" for scheduler-produced
	// messages. It exists for observability only; workers treat both identically.
	Reason string `json:"reason"`
}
