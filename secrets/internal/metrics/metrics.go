// Package metrics exports service metrics for Prometheus on a listener separate
// from the API. All methods are safe on a nil *Metrics, which records nothing.
package metrics

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Label values. Every label has a fixed set of values: routes are ServeMux
// patterns and methods outside the known set collapse to "other".
const (
	OpenGranted   = "granted"
	OpenPending   = "pending"
	OpenForbidden = "forbidden"
	OpenNotFound  = "not_found"
	OpenError     = "error"

	RevokeSecret = "secret"
	RevokeAccess = "access"

	CacheHit   = "hit"
	CacheMiss  = "miss"
	CacheError = "error"

	OtherRoute = "other"
)

type Metrics struct {
	registry    *prometheus.Registry
	requests    *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	created     prometheus.Counter
	opened      *prometheus.CounterVec
	decisions   *prometheus.CounterVec
	revocations *prometheus.CounterVec
	outbox      prometheus.Gauge
	cache       *prometheus.CounterVec
}

func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_secrets_http_requests_total", Help: "HTTP requests by route pattern, method and status code.",
		}, []string{"route", "method", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "vault_secrets_http_request_duration_seconds", Help: "HTTP request latency by route pattern.", Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		created: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "vault_secrets_created_total", Help: "Secrets created.",
		}),
		opened: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_secrets_open_total", Help: "Secret open attempts by result.",
		}, []string{"result"}),
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_secrets_access_decisions_total", Help: "Owner decisions on access requests.",
		}, []string{"decision"}),
		revocations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_secrets_revocations_total", Help: "Revoked secrets and revoked approved accesses.",
		}, []string{"kind"}),
		outbox: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "vault_secrets_outbox_pending", Help: "Events waiting in the PostgreSQL outbox for delivery to RabbitMQ.",
		}),
		cache: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_secrets_cache_requests_total", Help: "Redis ciphertext cache lookups by result.",
		}, []string{"result"}),
	}
	m.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.duration, m.created, m.opened, m.decisions, m.revocations, m.outbox, m.cache)
	// Pre-created series let rate() and alerts see zeros instead of gaps.
	for _, v := range []string{OpenGranted, OpenPending, OpenForbidden, OpenNotFound, OpenError} {
		m.opened.WithLabelValues(v)
	}
	for _, v := range []string{"approve", "deny"} {
		m.decisions.WithLabelValues(v)
	}
	for _, v := range []string{RevokeSecret, RevokeAccess} {
		m.revocations.WithLabelValues(v)
	}
	for _, v := range []string{CacheHit, CacheMiss, CacheError} {
		m.cache.WithLabelValues(v)
	}
	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// ObserveRequest records one HTTP request. route must be a ServeMux pattern.
func (m *Metrics) ObserveRequest(route, method string, code int, elapsed time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = OtherRoute
	}
	m.requests.WithLabelValues(route, Method(method), strconv.Itoa(code)).Inc()
	m.duration.WithLabelValues(route).Observe(elapsed.Seconds())
}

func (m *Metrics) SecretCreated() {
	if m != nil {
		m.created.Inc()
	}
}

func (m *Metrics) SecretOpened(result string) {
	if m != nil {
		m.opened.WithLabelValues(result).Inc()
	}
}

func (m *Metrics) AccessDecided(decision string) {
	if m != nil && (decision == "approve" || decision == "deny") {
		m.decisions.WithLabelValues(decision).Inc()
	}
}

func (m *Metrics) Revoked(kind string) {
	if m != nil {
		m.revocations.WithLabelValues(kind).Inc()
	}
}

// CacheLookup implements core.CacheObserver.
func (m *Metrics) CacheLookup(result string) {
	if m != nil {
		m.cache.WithLabelValues(result).Inc()
	}
}

func (m *Metrics) SetOutboxPending(n int64) {
	if m != nil {
		m.outbox.Set(float64(n))
	}
}

// Method bounds the method label: request methods are client-controlled.
func Method(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	}
	return "other"
}

// OutboxWorker refreshes the outbox gauge in the background, so a scrape never
// queries PostgreSQL. A failed count keeps the previous value.
func (m *Metrics) OutboxWorker(count func(context.Context) (int64, error), interval, timeout time.Duration, logger *slog.Logger) func(context.Context) {
	return func(ctx context.Context) {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			countCtx, cancel := context.WithTimeout(ctx, timeout)
			n, err := count(countCtx)
			cancel()
			if err == nil {
				m.SetOutboxPending(n)
			} else if ctx.Err() == nil {
				logger.Warn("outbox size query failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
}

// ServeWorker serves GET /metrics on listener until ctx is canceled. As a
// background worker it stops after the API has drained, so scrapes keep
// working during shutdown.
func (m *Metrics) ServeWorker(listener net.Listener, logger *slog.Logger) func(context.Context) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	return func(ctx context.Context) {
		served := make(chan error, 1)
		go func() { served <- server.Serve(listener) }()
		logger.Info("metrics server started", "address", listener.Addr().String())
		select {
		case <-ctx.Done():
		case err := <-served:
			if !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server failed")
			}
			return
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	}
}
