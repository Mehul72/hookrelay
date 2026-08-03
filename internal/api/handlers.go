package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/events"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/security"
)

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

type createEndpointRequest struct {
	URL             string  `json:"url"`
	Description     string  `json:"description"`
	Active          *bool   `json:"active"`
	RateLimitPerSec *int    `json:"rate_limit_per_sec"`
	RateLimitBurst  *int    `json:"rate_limit_burst"`
	MaxAttempts     *int    `json:"max_attempts"`
	MaxRetrySeconds *int    `json:"max_retry_seconds"`
	SigningSecret   *string `json:"signing_secret"`
}

// endpointResponse never contains the signing secret except in the one response
// that creates or rotates it.
type endpointResponse struct {
	*events.Endpoint
	// SigningSecret is populated only on creation or explicit rotation, and is the
	// only time the plaintext leaves the system.
	SigningSecret string `json:"signing_secret,omitempty"`
}

func (s *Server) handleCreateEndpoint(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	var req createEndpointRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}

	if _, err := s.policy.ValidateURL(req.URL); err != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"destination url rejected", map[string]string{"url": err.Error()})
		return
	}

	secret := ""
	if req.SigningSecret != nil && *req.SigningSecret != "" {
		if len(*req.SigningSecret) < 16 {
			s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"signing_secret must be at least 16 characters", nil)
			return
		}
		secret = *req.SigningSecret
	} else {
		generated, err := security.GenerateSigningSecret()
		if err != nil {
			s.handleStoreError(w, r, err, "")
			return
		}
		secret = generated
	}
	ciphertext, err := s.cipher.Encrypt([]byte(secret))
	if err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}

	e := &events.Endpoint{
		TenantID:        tenant.ID,
		URL:             req.URL,
		Description:     req.Description,
		Active:          valueOr(req.Active, true),
		RateLimitPerSec: valueOr(req.RateLimitPerSec, s.cfg.DefaultRateLimit),
		RateLimitBurst:  valueOr(req.RateLimitBurst, s.cfg.DefaultRateBurst),
		MaxAttempts:     valueOr(req.MaxAttempts, s.cfg.DefaultMaxAttempts),
		MaxRetrySeconds: valueOr(req.MaxRetrySeconds, int(s.cfg.DefaultMaxAge.Seconds())),
	}
	if details := validateEndpointLimits(e); details != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest, "invalid endpoint settings", details)
		return
	}
	if err := s.db.CreateEndpoint(r.Context(), e, ciphertext); err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}
	writeJSON(w, http.StatusCreated, endpointResponse{Endpoint: e, SigningSecret: secret})
}

func validateEndpointLimits(e *events.Endpoint) map[string]string {
	d := map[string]string{}
	if e.RateLimitPerSec < 1 {
		d["rate_limit_per_sec"] = "must be >= 1"
	}
	if e.RateLimitBurst < e.RateLimitPerSec {
		d["rate_limit_burst"] = "must be >= rate_limit_per_sec"
	}
	if e.MaxAttempts < 1 || e.MaxAttempts > 50 {
		d["max_attempts"] = "must be between 1 and 50"
	}
	if e.MaxRetrySeconds < 1 || e.MaxRetrySeconds > 7*24*3600 {
		d["max_retry_seconds"] = "must be between 1 and 604800"
	}
	if len(d) == 0 {
		return nil
	}
	return d
}

func (s *Server) handleListEndpoints(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	p := parsePage(r)
	list, err := s.db.ListEndpoints(r.Context(), tenant.ID, p.Limit+1, p.Offset)
	if err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}
	items, more := hasMore(list, p.Limit)
	if items == nil {
		items = []*events.Endpoint{}
	}
	writeJSON(w, http.StatusOK, listEnvelope[*events.Endpoint]{
		Data: items, Limit: p.Limit, Offset: p.Offset, HasMore: more})
}

func (s *Server) handleGetEndpoint(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "id")
	if !ok {
		return
	}
	e, err := s.db.EndpointByID(r.Context(), tenant.ID, id)
	if err != nil {
		s.handleStoreError(w, r, err, "endpoint not found")
		return
	}
	writeJSON(w, http.StatusOK, endpointResponse{Endpoint: e})
}

type patchEndpointRequest struct {
	URL             *string `json:"url"`
	Description     *string `json:"description"`
	Active          *bool   `json:"active"`
	RateLimitPerSec *int    `json:"rate_limit_per_sec"`
	RateLimitBurst  *int    `json:"rate_limit_burst"`
	MaxAttempts     *int    `json:"max_attempts"`
	MaxRetrySeconds *int    `json:"max_retry_seconds"`
	// RotateSecret requests a brand-new signing secret, returned once.
	RotateSecret bool `json:"rotate_secret"`
}

func (s *Server) handlePatchEndpoint(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "id")
	if !ok {
		return
	}
	var req patchEndpointRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	current, err := s.db.EndpointByID(r.Context(), tenant.ID, id)
	if err != nil {
		s.handleStoreError(w, r, err, "endpoint not found")
		return
	}
	candidate := *current
	if req.URL != nil {
		candidate.URL = *req.URL
	}
	if req.Description != nil {
		candidate.Description = *req.Description
	}
	if req.Active != nil {
		candidate.Active = *req.Active
	}
	if req.RateLimitPerSec != nil {
		candidate.RateLimitPerSec = *req.RateLimitPerSec
	}
	if req.RateLimitBurst != nil {
		candidate.RateLimitBurst = *req.RateLimitBurst
	}
	if req.MaxAttempts != nil {
		candidate.MaxAttempts = *req.MaxAttempts
	}
	if req.MaxRetrySeconds != nil {
		candidate.MaxRetrySeconds = *req.MaxRetrySeconds
	}
	if details := validateEndpointLimits(&candidate); details != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest, "invalid endpoint settings", details)
		return
	}

	patch := database.EndpointPatch{
		URL: req.URL, Description: req.Description, Active: req.Active,
		RateLimitPerSec: req.RateLimitPerSec, RateLimitBurst: req.RateLimitBurst,
		MaxAttempts: req.MaxAttempts, MaxRetrySeconds: req.MaxRetrySeconds,
	}
	if req.URL != nil {
		if _, err := s.policy.ValidateURL(*req.URL); err != nil {
			s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"destination url rejected", map[string]string{"url": err.Error()})
			return
		}
	}
	newSecret := ""
	if req.RotateSecret {
		generated, err := security.GenerateSigningSecret()
		if err != nil {
			s.handleStoreError(w, r, err, "")
			return
		}
		ciphertext, err := s.cipher.Encrypt([]byte(generated))
		if err != nil {
			s.handleStoreError(w, r, err, "")
			return
		}
		patch.SecretCipher = ciphertext
		newSecret = generated
	}

	e, err := s.db.UpdateEndpoint(r.Context(), tenant.ID, id, patch)
	if err != nil {
		s.handleStoreError(w, r, err, "endpoint not found")
		return
	}
	writeJSON(w, http.StatusOK, endpointResponse{Endpoint: e, SigningSecret: newSecret})
}

// ---------------------------------------------------------------------------
// Event ingestion
// ---------------------------------------------------------------------------

type createEventRequest struct {
	EndpointID     string          `json:"endpoint_id"`
	EventType      string          `json:"event_type"`
	Payload        json.RawMessage `json:"payload"`
	IdempotencyKey string          `json:"idempotency_key"`
}

type createEventResponse struct {
	*events.Event
	DeliveryID uuid.UUID `json:"delivery_id"`
	// Idempotent is true when this response replays a previously accepted event.
	Idempotent bool `json:"idempotent"`
}

func (s *Server) handleCreateEvent(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	tenant := tenantFrom(r.Context())

	var req createEventRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}

	endpointID, err := uuid.Parse(req.EndpointID)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"endpoint_id must be a UUID", nil)
		return
	}
	if req.EventType == "" || len(req.EventType) > 200 {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"event_type is required and must be at most 200 characters", nil)
		return
	}
	if len(req.Payload) == 0 || !json.Valid(req.Payload) {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidJSON,
			"payload must be valid JSON", nil)
		return
	}

	// The header wins over the body field; the header is the documented interface and
	// proxies/SDKs set it automatically.
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" {
		idemKey = strings.TrimSpace(req.IdempotencyKey)
	}
	if len(idemKey) > 255 {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"idempotency key must be at most 255 characters", nil)
		return
	}
	var keyPtr *string
	if idemKey != "" {
		keyPtr = &idemKey
	}

	endpoint, err := s.db.EndpointByID(r.Context(), tenant.ID, endpointID)
	if err != nil {
		s.handleStoreError(w, r, err, "endpoint not found")
		return
	}
	if !endpoint.Active {
		s.writeError(w, r, http.StatusUnprocessableEntity, CodeEndpointInactive,
			"endpoint is not active", nil)
		return
	}

	result, err := s.db.IngestEvent(r.Context(), database.IngestParams{
		TenantID:       tenant.ID,
		Endpoint:       endpoint,
		EventType:      req.EventType,
		Payload:        req.Payload,
		IdempotencyKey: keyPtr,
		RequestHash:    requestHash(endpointID, req.EventType, req.Payload),
		CorrelationID:  observability.CorrelationID(r.Context()),
		MaxAge:         s.cfg.DefaultMaxAge,
		Topic:          s.cfg.KafkaTopic,
	})
	if err != nil {
		var conflict *database.ErrIdempotencyConflict
		if errors.As(err, &conflict) {
			// The key was reused with different content. Returning the unrelated
			// original event would be worse than an error: the caller would believe
			// its new event was accepted when it never existed.
			s.writeError(w, r, http.StatusConflict, CodeIdempotencyConflict,
				"idempotency key was already used with different request content",
				map[string]string{"existing_event_id": conflict.ExistingEventID.String()})
			return
		}
		s.handleStoreError(w, r, err, "")
		return
	}

	s.metrics.IngestLatency.Observe(time.Since(start).Seconds())
	status := http.StatusAccepted
	if result.Replayed {
		s.metrics.EventsIngested.WithLabelValues("idempotent_replay").Inc()
		status = http.StatusOK
	} else {
		s.metrics.EventsIngested.WithLabelValues("created").Inc()
	}
	writeJSON(w, status, createEventResponse{
		Event: result.Event, DeliveryID: result.DeliveryID, Idempotent: result.Replayed,
	})
}

// requestHash builds the deterministic fingerprint stored beside the idempotency
// key.
//
// It covers endpoint, event type and payload — every input that changes what will be
// delivered. Length prefixes prevent a field-boundary collision (endpoint "ab" +
// type "c" must not hash the same as "a" + "bc"). The payload is hashed as the raw
// bytes the client sent, so semantically identical JSON with different key ordering
// is treated as different content; that is the conservative direction, since it
// produces a visible 409 rather than a silently wrong replay.
func requestHash(endpointID uuid.UUID, eventType string, payload []byte) []byte {
	h := sha256.New()
	var lenBuf [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		h.Write(lenBuf[:])
		h.Write(b)
	}
	idBytes := endpointID
	write(idBytes[:])
	write([]byte(eventType))
	write(payload)
	return h.Sum(nil)
}

// ---------------------------------------------------------------------------
// Operations API
// ---------------------------------------------------------------------------

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	p := parsePage(r)
	var endpointID *uuid.UUID
	if v := r.URL.Query().Get("endpoint_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"endpoint_id must be a UUID", nil)
			return
		}
		endpointID = &id
	}
	list, err := s.db.ListEvents(r.Context(), tenant.ID, endpointID,
		database.Page{Limit: p.Limit + 1, Offset: p.Offset})
	if err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}
	items, more := hasMore(list, p.Limit)
	writeJSON(w, http.StatusOK, listEnvelope[*events.Event]{
		Data: items, Limit: p.Limit, Offset: p.Offset, HasMore: more})
}

func (s *Server) handleGetEvent(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "id")
	if !ok {
		return
	}
	e, err := s.db.EventByID(r.Context(), tenant.ID, id)
	if err != nil {
		s.handleStoreError(w, r, err, "event not found")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	p := parsePage(r)

	var statePtr *string
	if v := r.URL.Query().Get("state"); v != "" {
		if !events.DeliveryState(v).Valid() {
			s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"unknown delivery state", map[string]string{"state": v})
			return
		}
		statePtr = &v
	}
	var eventID *uuid.UUID
	if v := r.URL.Query().Get("event_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"event_id must be a UUID", nil)
			return
		}
		eventID = &id
	}

	list, err := s.db.ListDeliveries(r.Context(), tenant.ID, statePtr, eventID,
		database.Page{Limit: p.Limit + 1, Offset: p.Offset})
	if err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}
	items, more := hasMore(list, p.Limit)
	writeJSON(w, http.StatusOK, listEnvelope[*events.Delivery]{
		Data: redactDeliveries(items), Limit: p.Limit, Offset: p.Offset, HasMore: more})
}

func (s *Server) handleGetDelivery(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "id")
	if !ok {
		return
	}
	d, err := s.db.DeliveryByID(r.Context(), tenant.ID, id)
	if err != nil {
		s.handleStoreError(w, r, err, "delivery not found")
		return
	}
	writeJSON(w, http.StatusOK, redactDelivery(d))
}

// redactDelivery strips internal lease bookkeeping from tenant-facing responses.
// lease_owner is an internal hostname; exposing it leaks infrastructure topology and
// tells a tenant nothing actionable.
func redactDelivery(d *events.Delivery) *events.Delivery {
	if d == nil {
		return nil
	}
	c := *d
	c.LeaseOwner = nil
	c.LeaseExpiresAt = nil
	return &c
}

func redactDeliveries(list []*events.Delivery) []*events.Delivery {
	out := make([]*events.Delivery, 0, len(list))
	for _, d := range list {
		out = append(out, redactDelivery(d))
	}
	return out
}

func (s *Server) handleListAttempts(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "id")
	if !ok {
		return
	}
	// Confirm ownership first so a valid key cannot probe another tenant's IDs by
	// observing an empty list versus a 404.
	if _, err := s.db.DeliveryByID(r.Context(), tenant.ID, id); err != nil {
		s.handleStoreError(w, r, err, "delivery not found")
		return
	}
	attempts, err := s.db.ListAttempts(r.Context(), tenant.ID, id)
	if err != nil {
		s.handleStoreError(w, r, err, "delivery not found")
		return
	}
	writeJSON(w, http.StatusOK, listEnvelope[*events.Attempt]{
		Data: attempts, Limit: len(attempts), Offset: 0, HasMore: false})
}

func (s *Server) handleListDeadLetters(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	p := parsePage(r)
	list, err := s.db.ListDeadLetters(r.Context(), tenant.ID,
		database.Page{Limit: p.Limit + 1, Offset: p.Offset})
	if err != nil {
		s.handleStoreError(w, r, err, "")
		return
	}
	items, more := hasMore(list, p.Limit)
	writeJSON(w, http.StatusOK, listEnvelope[*events.Delivery]{
		Data: redactDeliveries(items), Limit: p.Limit, Offset: p.Offset, HasMore: more})
}

type replayRequest struct {
	Reason string `json:"reason"`
}

type replayResponse struct {
	OriginalDeliveryID uuid.UUID        `json:"original_delivery_id"`
	Delivery           *events.Delivery `json:"delivery"`
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	tenant := tenantFrom(r.Context())
	id, ok := s.idParam(w, r, "deliveryID")
	if !ok {
		return
	}
	var req replayRequest
	// A replay may legitimately be sent with no body at all.
	if r.ContentLength > 0 && !s.decodeJSON(w, r, &req) {
		return
	}
	if len(req.Reason) > 500 {
		req.Reason = req.Reason[:500]
	}

	// triggered_by records the acting tenant. There is no user model in scope, so
	// the tenant is the finest attribution available and the audit row says so.
	triggeredBy := "tenant:" + tenant.ID.String()
	newDelivery, err := s.db.ReplayDeadLetter(r.Context(), tenant.ID, id,
		triggeredBy, req.Reason, s.cfg.KafkaTopic, s.cfg.DefaultMaxAge)
	if err != nil {
		if errors.Is(err, database.ErrNotDeadLetter) {
			s.writeError(w, r, http.StatusConflict, CodeConflict,
				"only deliveries in dead_letter state can be replayed", nil)
			return
		}
		s.handleStoreError(w, r, err, "delivery not found")
		return
	}
	writeJSON(w, http.StatusAccepted, replayResponse{
		OriginalDeliveryID: id, Delivery: redactDelivery(newDelivery)})
}

// ---------------------------------------------------------------------------
// Shared request decoding
// ---------------------------------------------------------------------------

// decodeJSON reads a bounded, strictly-typed JSON body.
//
// MaxBytesReader caps the body at the transport layer, so an oversized request is
// rejected without buffering it. DisallowUnknownFields turns a client typo into a
// visible 400 rather than a silently ignored field — which for something like
// `max_attempts` would otherwise mean a tenant's retry policy quietly never applied.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.writeError(w, r, http.StatusRequestEntityTooLarge, CodePayloadTooLarge,
				fmt.Sprintf("request body exceeds %d bytes", s.cfg.MaxRequestBytes), nil)
			return false
		}
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest, "could not read request body", nil)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidJSON,
			"request body is not valid JSON for this endpoint",
			map[string]string{"detail": err.Error()})
		return false
	}
	return true
}

func valueOr[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
}
