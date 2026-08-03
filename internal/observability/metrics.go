package observability

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics is the lean HookRelay metric set. It is deliberately small: counters for
// delivery outcomes, retries, dead letters and rate-limit rejections, a latency
// histogram, and gauges fed by background pollers.
type Metrics struct {
	reg *prometheus.Registry

	EventsIngested   *prometheus.CounterVec
	DeliverySuccess  *prometheus.CounterVec
	DeliveryFailure  *prometheus.CounterVec
	RetriesScheduled *prometheus.CounterVec
	DeadLetters      *prometheus.CounterVec
	RateLimited      *prometheus.CounterVec
	DuplicateClaims  prometheus.Counter
	LeasesReclaimed  prometheus.Counter
	OutboxPublished  prometheus.Counter

	DeliveryLatency *prometheus.HistogramVec
	IngestLatency   prometheus.Histogram
	OutboxBacklog   prometheus.Gauge
	RetryBacklog    prometheus.Gauge
	InflightWorkers prometheus.Gauge
}

// NewMetrics registers the metric set on a private registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector())
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	m := &Metrics{
		reg: reg,
		EventsIngested: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_events_ingested_total",
			Help: "Events accepted by the API, labelled by result (created|idempotent_replay).",
		}, []string{"result"}),
		DeliverySuccess: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_delivery_success_total",
			Help: "Deliveries that received a 2xx from the destination.",
		}, []string{"endpoint_id"}),
		DeliveryFailure: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_delivery_failure_total",
			Help: "Failed delivery attempts, labelled by failure class.",
		}, []string{"endpoint_id", "class"}),
		RetriesScheduled: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_retries_scheduled_total",
			Help: "Retries scheduled, labelled by the reason the attempt failed.",
		}, []string{"reason"}),
		DeadLetters: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_dead_letters_total",
			Help: "Deliveries moved to dead_letter, labelled by reason.",
		}, []string{"reason"}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hookrelay_rate_limit_rejections_total",
			Help: "Rate-limit rejections, labelled by scope (tenant|endpoint|unavailable).",
		}, []string{"scope"}),
		DuplicateClaims: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "hookrelay_duplicate_claims_total",
			Help: "Kafka messages that could not acquire a delivery claim and exited without sending.",
		}),
		LeasesReclaimed: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "hookrelay_leases_reclaimed_total",
			Help: "Deliveries returned to retry_scheduled because their worker lease expired.",
		}),
		OutboxPublished: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "hookrelay_outbox_published_total",
			Help: "Outbox rows acknowledged by Kafka and marked published.",
		}),
		DeliveryLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "hookrelay_delivery_duration_seconds",
			Help:    "Wall-clock duration of a single destination HTTP request.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		}, []string{"outcome"}),
		IngestLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "hookrelay_ingest_duration_seconds",
			Help:    "Duration of the POST /v1/events transaction, from handler entry to commit.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}),
		OutboxBacklog: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hookrelay_outbox_backlog",
			Help: "Unpublished rows currently in the outbox table.",
		}),
		RetryBacklog: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hookrelay_retry_backlog",
			Help: "Deliveries in retry_scheduled whose next_attempt_at is already due.",
		}),
		InflightWorkers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hookrelay_inflight_deliveries",
			Help: "Deliveries currently being sent by this worker process.",
		}),
	}
	reg.MustRegister(
		m.EventsIngested, m.DeliverySuccess, m.DeliveryFailure, m.RetriesScheduled,
		m.DeadLetters, m.RateLimited, m.DuplicateClaims, m.LeasesReclaimed,
		m.OutboxPublished, m.DeliveryLatency, m.IngestLatency, m.OutboxBacklog,
		m.RetryBacklog, m.InflightWorkers,
	)
	return m
}

// Handler returns the /metrics HTTP handler for this registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// ServeMetrics runs a dedicated metrics listener until ctx is cancelled. Services
// that already expose an HTTP API mount Handler() instead and pass addr == "".
func (m *Metrics) ServeMetrics(ctx context.Context, addr string) error {
	if addr == "" {
		<-ctx.Done()
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	mux.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
