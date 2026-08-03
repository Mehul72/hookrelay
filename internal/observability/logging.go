// Package observability provides structured JSON logging with correlation-ID
// propagation and the Prometheus metric set used across HookRelay services.
package observability

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"github.com/google/uuid"
)

type ctxKey int

const correlationKey ctxKey = iota

// CorrelationHeader is the HTTP header clients may set to supply their own ID. The
// same value is forwarded as a Kafka header so a single ID spans API -> outbox ->
// Kafka -> worker -> destination request.
const CorrelationHeader = "X-Correlation-ID"

// NewLogger builds a JSON slog.Logger at the given level, tagged with the service name.
func NewLogger(service, level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	h := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	return slog.New(h).With(slog.String("service", service))
}

// WithCorrelationID returns a context carrying id. An empty id generates a new one.
func WithCorrelationID(ctx context.Context, id string) context.Context {
	if id == "" {
		id = uuid.NewString()
	}
	return context.WithValue(ctx, correlationKey, id)
}

// CorrelationID returns the correlation ID in ctx, or "" if none is set.
func CorrelationID(ctx context.Context) string {
	v, _ := ctx.Value(correlationKey).(string)
	return v
}

// LoggerWith returns a logger annotated with the context's correlation ID.
func LoggerWith(ctx context.Context, base *slog.Logger) *slog.Logger {
	if id := CorrelationID(ctx); id != "" {
		return base.With(slog.String("correlation_id", id))
	}
	return base
}
