// Package metrics - метрики Prometheus сервиса auth.
//
// Все метрики регистрируются в собственном реестре (вместе с Go- и
// process-коллекторами) и отдаются отдельным listener'ом на METRICS_ADDR.
// Методы безопасно вызывать на nil *Metrics - так usecase и delivery
// тестируются без метрик.
package metrics

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

const namespace = "vault_auth"

// Значения label result у vault_auth_logins_total
const (
	LoginSuccess            = "success"
	LoginInvalidCredentials = "invalid_credentials"
	LoginDisabled           = "disabled"
	LoginError              = "error"
)

// Значения label result у vault_auth_registrations_total
const (
	RegisterSuccess    = "success"
	RegisterInvalid    = "invalid"
	RegisterEmailTaken = "email_taken"
	RegisterError      = "error"
)

// Значения labels action и result у vault_auth_admin_actions_total
const (
	ActionCreateUser = "create_user"
	ActionUpdateUser = "update_user"

	ResultSuccess = "success"
	ResultDenied  = "denied"
	ResultInvalid = "invalid"
	ResultError   = "error"
)

// Значения label reason у vault_auth_access_denied_total
const (
	DeniedUnauthorized = "unauthorized"
	DeniedForbidden    = "forbidden"
	DeniedDisabled     = "disabled"
)

// otherRoute - значение label route, если ServeMux не нашёл шаблон
const otherRoute = "other"

// Metrics - все метрики сервиса
type Metrics struct {
	reg *prometheus.Registry

	logins        *prometheus.CounterVec
	registrations *prometheus.CounterVec
	adminActions  *prometheus.CounterVec
	accessDenied  *prometheus.CounterVec
	httpRequests  *prometheus.CounterVec
	httpDuration  *prometheus.HistogramVec
	users         *prometheus.GaugeVec
}

// New создаёт реестр и регистрирует в нём метрики. Все допустимые значения
// labels заранее инициализируются нулём, чтобы ряды существовали с первого scrape
func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		logins: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "logins_total",
			Help: "Login attempts by result.",
		}, []string{"result"}),
		registrations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "registrations_total",
			Help: "Self-registration attempts by result.",
		}, []string{"result"}),
		adminActions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "admin_actions_total",
			Help: "Admin API actions by action and result.",
		}, []string{"action", "result"}),
		accessDenied: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "access_denied_total",
			Help: "Requests to protected endpoints rejected by authentication or authorization.",
		}, []string{"reason"}),
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "http_requests_total",
			Help: "HTTP requests by route pattern, method and status code.",
		}, []string{"route", "method", "code"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace, Name: "http_request_duration_seconds",
			Help:    "HTTP request duration by route pattern.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		users: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Name: "users",
			Help: "Number of users by role and disabled flag (refreshed from the DB periodically).",
		}, []string{"role", "disabled"}),
	}
	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.logins, m.registrations, m.adminActions, m.accessDenied,
		m.httpRequests, m.httpDuration, m.users,
	)

	for _, r := range []string{LoginSuccess, LoginInvalidCredentials, LoginDisabled, LoginError} {
		m.logins.WithLabelValues(r)
	}
	for _, r := range []string{RegisterSuccess, RegisterInvalid, RegisterEmailTaken, RegisterError} {
		m.registrations.WithLabelValues(r)
	}
	for _, a := range []string{ActionCreateUser, ActionUpdateUser} {
		for _, r := range []string{ResultSuccess, ResultDenied, ResultInvalid, ResultError} {
			m.adminActions.WithLabelValues(a, r)
		}
	}
	for _, r := range []string{DeniedUnauthorized, DeniedForbidden, DeniedDisabled} {
		m.accessDenied.WithLabelValues(r)
	}
	return m
}

// Registry - реестр метрик (для тестов)
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// Handler отдаёт метрики в формате Prometheus
func (m *Metrics) Handler(log *slog.Logger) http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{
		Registry: m.reg,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	})
}

// Login учитывает попытку входа
func (m *Metrics) Login(result string) {
	if m != nil {
		m.logins.WithLabelValues(result).Inc()
	}
}

// Registration учитывает попытку регистрации
func (m *Metrics) Registration(result string) {
	if m != nil {
		m.registrations.WithLabelValues(result).Inc()
	}
}

// AdminAction учитывает вызов админского API
func (m *Metrics) AdminAction(action, result string) {
	if m != nil {
		m.adminActions.WithLabelValues(action, result).Inc()
	}
}

// AccessDenied учитывает отказ в доступе к защищённой ручке
func (m *Metrics) AccessDenied(reason string) {
	if m != nil {
		m.accessDenied.WithLabelValues(reason).Inc()
	}
}

// ObserveHTTP учитывает HTTP-запрос. route - шаблон ServeMux (r.Pattern), а не
// путь: так число рядов ограничено числом маршрутов
func (m *Metrics) ObserveHTTP(route, method string, code int, d time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = otherRoute
	}
	m.httpRequests.WithLabelValues(route, normalizeMethod(method), strconv.Itoa(code)).Inc()
	m.httpDuration.WithLabelValues(route).Observe(d.Seconds())
}

// SetUsers обновляет vault_auth_users. Комбинации, которых нет в counts,
// получают 0, поэтому ряды не пропадают
func (m *Metrics) SetUsers(counts []models.UserCount) {
	if m == nil {
		return
	}
	values := map[models.Role]map[bool]int{}
	for _, r := range models.Roles() {
		values[r] = map[bool]int{false: 0, true: 0}
	}
	for _, c := range counts {
		if values[c.Role] == nil {
			values[c.Role] = map[bool]int{false: 0, true: 0}
		}
		values[c.Role][c.Disabled] += c.Count
	}
	for role, byDisabled := range values {
		for disabled, n := range byDisabled {
			m.users.WithLabelValues(role.String(), strconv.FormatBool(disabled)).Set(float64(n))
		}
	}
}

// UsersCounter возвращает число пользователей по ролям (обычно запрос в БД)
type UsersCounter func(ctx context.Context) ([]models.UserCount, error)

// RefreshUsers обновляет vault_auth_users сразу и затем раз в interval, пока
// не отменён ctx. Каждый запрос в БД ограничен timeout; при ошибке остаются
// прежние значения. Scrape в БД не ходит никогда
func (m *Metrics) RefreshUsers(ctx context.Context, interval, timeout time.Duration, count UsersCounter, log *slog.Logger) {
	if m == nil {
		return
	}
	refresh := func() {
		qctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		counts, err := count(qctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("metrics: count users failed", slog.String("error", err.Error()))
			}
			return
		}
		m.SetUsers(counts)
	}

	refresh()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refresh()
		}
	}
}

// normalizeMethod сводит нестандартные методы к "OTHER": метод задаёт клиент,
// и без этого число рядов было бы неограниченным
func normalizeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}
