package api

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/Mehul72/hookrelay/internal/observability"
)

// ErrorCode is a stable machine-readable error identifier. Clients branch on these,
// so they are part of the API contract and must not change with wording.
type ErrorCode string

const (
	CodeInvalidRequest      ErrorCode = "invalid_request"
	CodeInvalidJSON         ErrorCode = "invalid_json"
	CodePayloadTooLarge     ErrorCode = "payload_too_large"
	CodeUnauthorized        ErrorCode = "unauthorized"
	CodeNotFound            ErrorCode = "not_found"
	CodeEndpointInactive    ErrorCode = "endpoint_inactive"
	CodeIdempotencyConflict ErrorCode = "idempotency_conflict"
	CodeConflict            ErrorCode = "conflict"
	CodeRateLimited         ErrorCode = "rate_limited"
	CodeInternal            ErrorCode = "internal_error"
	CodeUnavailable         ErrorCode = "service_unavailable"
)

// errorEnvelope is the single error shape every endpoint returns.
type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	// Details carries field-level validation problems. Never populated with anything
	// derived from a secret.
	Details map[string]string `json:"details,omitempty"`
	// CorrelationID lets a user quote one value in a support request.
	CorrelationID string `json:"correlation_id,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code ErrorCode, msg string, details map[string]string) {
	corr := observability.CorrelationID(r.Context())
	if status >= 500 {
		observability.LoggerWith(r.Context(), s.log).Error("request failed",
			slog.Int("status", status), slog.String("code", string(code)),
			slog.String("path", r.URL.Path))
	}
	writeJSON(w, status, errorEnvelope{Error: errorBody{
		Code: code, Message: msg, Details: details, CorrelationID: corr,
	}})
}

// listEnvelope wraps every collection response so pagination metadata has a home
// and adding fields later does not break clients parsing a bare array.
type listEnvelope[T any] struct {
	Data    []T  `json:"data"`
	Limit   int  `json:"limit"`
	Offset  int  `json:"offset"`
	HasMore bool `json:"has_more"`
}
