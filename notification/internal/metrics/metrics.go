// Package metrics - метрики notification для Prometheus. Реестр собственный:
// в /metrics попадают только метрики сервиса, Go runtime и процесса.
package metrics

import (
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/anAwesomeWave/simplified-vault/notification/internal/models"
	"github.com/anAwesomeWave/simplified-vault/notification/internal/notification"
)

// unknownType - метка для событий без типа или с типом, который notification
// не знает: тип приходит из сообщения, и без этого число рядов не ограничено
const unknownType = "unknown"

type Metrics struct {
	registry *prometheus.Registry
	events   *prometheus.CounterVec
	emails   *prometheus.CounterVec
}

var _ notification.Metrics = (*Metrics)(nil)

func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_notification_events_total",
			Help: "Processed events by type and result (handled, invalid, failed).",
		}, []string{"type", "result"}),
		emails: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "vault_notification_emails_total",
			Help: "Mail delivery attempts by result (sent, retry, failed).",
		}, []string{"result"}),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.events, m.emails,
	)
	// Ряды создаются заранее, чтобы rate() и алерты видели нули, а не пропуски
	for _, t := range append(eventTypes(), unknownType) {
		for _, r := range []string{notification.ResultHandled, notification.ResultInvalid, notification.ResultFailed} {
			m.events.WithLabelValues(t, r)
		}
	}
	for _, r := range []string{notification.ResultSent, notification.ResultRetry, notification.ResultFailed} {
		m.emails.WithLabelValues(r)
	}
	return m
}

// ObserveConsumer экспортирует vault_notification_consumer_ready: 1, пока
// consumer подключён к брокеру и читает очередь
func (m *Metrics) ObserveConsumer(c notification.Consumer) {
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "vault_notification_consumer_ready",
		Help: "1 if the consumer is connected to RabbitMQ and consuming, 0 otherwise.",
	}, func() float64 {
		if c.Ready() {
			return 1
		}
		return 0
	}))
}

func (m *Metrics) EventProcessed(eventType, result string) {
	m.events.WithLabelValues(normalizeType(eventType), result).Inc()
}

func (m *Metrics) EmailAttempted(result string) {
	m.emails.WithLabelValues(result).Inc()
}

// Handler отдаёт метрики в формате Prometheus
func (m *Metrics) Handler(log *slog.Logger) http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	})
}

func normalizeType(t string) string {
	for _, known := range models.EventTypes {
		if t == string(known) {
			return t
		}
	}
	return unknownType
}

func eventTypes() []string {
	types := make([]string, 0, len(models.EventTypes))
	for _, t := range models.EventTypes {
		types = append(types, string(t))
	}
	return types
}
