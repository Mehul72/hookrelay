package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/events"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
)

// Readiness dependencies checked by /health/ready.
type Readiness interface {
	Ping(ctx context.Context) error
}

// Server hosts the management, ingestion and operations API.
type Server struct {
	cfg     *config.Config
	db      *database.DB
	authn   *auth.Authenticator
	cipher  *security.Cipher
	policy  security.Policy
	log     *slog.Logger
	metrics *observability.Metrics

	kafkaReady Readiness
	redisReady Readiness
}

// New builds the API server.
func New(
	cfg *config.Config,
	db *database.DB,
	cipher *security.Cipher,
	policy security.Policy,
	log *slog.Logger,
	m *observability.Metrics,
	kafkaReady, redisReady Readiness,
) *Server {
	return &Server{
		cfg: cfg, db: db, authn: auth.NewAuthenticator(db), cipher: cipher,
		policy: policy, log: log, metrics: m,
		kafkaReady: kafkaReady, redisReady: redisReady,
	}
}

type ctxKey int

const tenantKey ctxKey = iota

func tenantFrom(ctx context.Context) *events.Tenant {
	t, _ := ctx.Value(tenantKey).(*events.Tenant)
	return t
}

// Routes builds the HTTP router.
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.correlation)
	r.Use(s.accessLog)
	r.Use(middleware.Timeout(30 * time.Second))

	// Unauthenticated operational surface. Health checks must work when the database
	// is down (that is what they are for) and metrics must not need a tenant key.
	r.Get("/health/live", s.handleLive)
	r.Get("/health/ready", s.handleReady)
	r.Handle("/metrics", s.metrics.Handler())

	r.Route("/v1", func(r chi.Router) {
		r.Use(s.authenticate)

		r.Post("/endpoints", s.handleCreateEndpoint)
		r.Get("/endpoints", s.handleListEndpoints)
		r.Get("/endpoints/{id}", s.handleGetEndpoint)
		r.Patch("/endpoints/{id}", s.handlePatchEndpoint)

		r.Post("/events", s.handleCreateEvent)
		r.Get("/events", s.handleListEvents)
		r.Get("/events/{id}", s.handleGetEvent)

		r.Get("/deliveries", s.handleListDeliveries)
		r.Get("/deliveries/{id}", s.handleGetDelivery)
		r.Get("/deliveries/{id}/attempts", s.handleListAttempts)

		r.Get("/dead-letters", s.handleListDeadLetters)
		r.Post("/dead-letters/{deliveryID}/replay", s.handleReplay)
	})
	return r
}

// correlation assigns or adopts a correlation ID for every request and echoes it
// back, so a client can correlate its own logs with ours without a tracing backend.
func (s *Server) correlation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(observability.CorrelationHeader)
		if id == "" {
			id = uuid.NewString()
		}
		if len(id) > 128 {
			id = id[:128]
		}
		ctx := observability.WithCorrelationID(r.Context(), id)
		w.Header().Set(observability.CorrelationHeader, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		observability.LoggerWith(r.Context(), s.log).Info("http request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Duration("duration", time.Since(start)))
	})
}

// authenticate resolves the API key to a tenant. It never distinguishes "no key"
// from "wrong key" in the response body.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, err := s.authn.Authenticate(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			s.writeError(w, r, http.StatusUnauthorized, CodeUnauthorized,
				"a valid API key is required", nil)
			return
		}
		ctx := context.WithValue(r.Context(), tenantKey, tenant)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) handleLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReady reports on every dependency the API needs to accept an event. It
// returns 503 with a per-dependency breakdown rather than a bare failure, so an
// operator can see which one is down without reading logs.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	checks := map[string]string{}
	ready := true

	if err := s.db.Ping(ctx); err != nil {
		checks["postgres"] = "unavailable"
		ready = false
	} else {
		checks["postgres"] = "ok"
	}
	if s.kafkaReady != nil {
		if err := s.kafkaReady.Ping(ctx); err != nil {
			checks["kafka"] = "unavailable"
			ready = false
		} else {
			checks["kafka"] = "ok"
		}
	}
	if s.redisReady != nil {
		if err := s.redisReady.Ping(ctx); err != nil {
			// Redis being down does not stop ingestion — events still commit to
			// PostgreSQL and the outbox. It degrades delivery, so it is reported but
			// does not fail readiness for the API.
			checks["redis"] = "degraded"
		} else {
			checks["redis"] = "ok"
		}
	}

	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"status": statusWord(ready), "checks": checks})
}

func statusWord(ok bool) string {
	if ok {
		return "ready"
	}
	return "not_ready"
}

// parsePage reads and clamps pagination parameters. An unbounded limit would let one
// request pull an entire tenant's history into memory.
func parsePage(r *http.Request) database.Page {
	const (
		defaultLimit = 50
		maxLimit     = 200
	)
	p := database.Page{Limit: defaultLimit}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			p.Limit = min(n, maxLimit)
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			p.Offset = n
		}
	}
	return p
}

// fetchOne is a small helper for the "limit+1 to detect has_more" pattern.
func hasMore[T any](items []T, limit int) ([]T, bool) {
	if len(items) > limit {
		return items[:limit], true
	}
	return items, false
}

func (s *Server) idParam(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"path parameter "+name+" must be a UUID", nil)
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) handleStoreError(w http.ResponseWriter, r *http.Request, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, database.ErrNotFound):
		s.writeError(w, r, http.StatusNotFound, CodeNotFound, notFoundMsg, nil)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		s.writeError(w, r, http.StatusServiceUnavailable, CodeUnavailable,
			"the request timed out", nil)
	default:
		observability.LoggerWith(r.Context(), s.log).Error("store error", slog.Any("error", err))
		s.writeError(w, r, http.StatusInternalServerError, CodeInternal,
			"an internal error occurred", nil)
	}
}

// Serve runs the HTTP server until ctx is cancelled, then shuts down gracefully so
// in-flight ingest transactions get to commit.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.APIAddr,
		Handler:           s.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		s.log.Info("api listening", slog.String("addr", s.cfg.APIAddr))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		s.log.Info("api shutting down")
		return srv.Shutdown(shutdownCtx)
	}
}

// limiterReadiness adapts *ratelimit.Limiter to the Readiness interface.
type limiterReadiness struct{ l *ratelimit.Limiter }

// NewLimiterReadiness wraps a Limiter for the readiness check.
func NewLimiterReadiness(l *ratelimit.Limiter) Readiness { return limiterReadiness{l: l} }

func (r limiterReadiness) Ping(ctx context.Context) error { return r.l.Ping(ctx) }
