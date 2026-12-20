package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"simple-vault/secrets/api"
	"simple-vault/secrets/internal/domain"
	"simple-vault/secrets/internal/metrics"
)

type userKey struct{}
type infoKey struct{}

// requestInfo is filled in while routing and read by the observing middleware.
type requestInfo struct{ route, userID string }

type Handler struct {
	service        domain.Service
	logger         *slog.Logger
	metrics        *metrics.Metrics
	requestTimeout time.Duration
}

// New builds the API handler; a nil m disables metrics.
func New(service domain.Service, logger *slog.Logger, m *metrics.Metrics, requestTimeout time.Duration) http.Handler {
	h := &Handler{service: service, logger: logger, metrics: m, requestTimeout: requestTimeout}
	apiMux := http.NewServeMux()
	handle := func(mux *http.ServeMux, pattern string, handler http.Handler) { mux.Handle(pattern, routed(handler)) }
	handle(apiMux, "POST /secrets", http.HandlerFunc(h.create))
	handle(apiMux, "GET /secrets", http.HandlerFunc(h.owned))
	handle(apiMux, "GET /secrets/shared", http.HandlerFunc(h.shared))
	handle(apiMux, "GET /secrets/{id}", http.HandlerFunc(h.open))
	handle(apiMux, "GET /secrets/{id}/requests", http.HandlerFunc(h.history))
	handle(apiMux, "POST /secrets/{id}/requests/{request_id}", http.HandlerFunc(h.decide))
	handle(apiMux, "DELETE /secrets/{id}/access/{user_id}", http.HandlerFunc(h.revokeAccess))
	handle(apiMux, "DELETE /secrets/{id}", http.HandlerFunc(h.revoke))
	handle(apiMux, "/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Маршрут не найден")
	}))
	mux := http.NewServeMux()
	// The outer pattern labels requests rejected before apiMux; apiMux overrides it.
	protected := h.gatewayIdentity(apiMux)
	handle(mux, "/secrets", protected)
	handle(mux, "/secrets/", protected)
	handle(mux, "GET /health/live", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	handle(mux, "GET /openapi.yaml", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write(api.OpenAPI)
	}))
	handle(mux, "GET /docs", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(api.Docs)
	}))
	handle(mux, "/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Маршрут не найден")
	}))
	return h.observe(h.middleware(mux))
}

// routed records the matched ServeMux pattern: route labels never contain raw paths.
func routed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if info, ok := r.Context().Value(infoKey{}).(*requestInfo); ok {
			info.route = r.Pattern
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// observe records metrics and writes one access log line per request. Bodies,
// headers, titles and secret text are never logged.
func (h *Handler) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		info := &requestInfo{}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), infoKey{}, info)))
		elapsed := time.Since(started)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		route := info.route
		if route == "" {
			route = metrics.OtherRoute
		}
		h.metrics.ObserveRequest(route, r.Method, status, elapsed)
		if route == "GET /health/live" && status == http.StatusOK {
			return
		}
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelWarn
		}
		h.logger.LogAttrs(r.Context(), level, "http request",
			slog.String("method", metrics.Method(r.Method)), slog.String("route", route), slog.Int("status", status),
			slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000), slog.String("user_id", info.userID),
			slog.String("client_ip", clientIP(r)))
	})
}

func (h *Handler) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		defer func() {
			if recover() != nil {
				h.logger.Error("HTTP handler panic")
				writeError(w, http.StatusInternalServerError, "internal_error", "Внутренняя ошибка")
			}
		}()
		ctx, cancel := context.WithTimeout(r.Context(), h.requestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Only the trusted gateway may reach the service and set these headers.
func (h *Handler) gatewayIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids, emails := r.Header.Values("X-User-ID"), r.Header.Values("X-User-Email")
		if len(ids) != 1 || len(emails) != 1 {
			writeError(w, http.StatusUnauthorized, "gateway_identity_required", "Отсутствуют или некорректны данные пользователя")
			return
		}
		id, idErr := uuid.Parse(ids[0])
		email, emailErr := mail.ParseAddress(emails[0])
		if idErr != nil || id == uuid.Nil || emailErr != nil || email.Address != emails[0] || len(emails[0]) > 320 {
			writeError(w, http.StatusUnauthorized, "gateway_identity_required", "Отсутствуют или некорректны данные пользователя")
			return
		}
		user := domain.User{ID: id.String(), Email: email.Address}
		if info, ok := r.Context().Value(infoKey{}).(*requestInfo); ok {
			info.userID = user.ID
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, user)))
	})
}

func user(r *http.Request) domain.User { return r.Context().Value(userKey{}).(domain.User) }

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	if mediaType := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]); !strings.EqualFold(mediaType, "application/json") {
		writeError(w, http.StatusBadRequest, "invalid_request", "Требуется Content-Type: application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Некорректное JSON-тело запроса")
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "Ожидался один JSON-объект")
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil || id == uuid.Nil {
		writeError(w, http.StatusNotFound, "not_found", "Объект не найден")
		return "", false
	}
	return id.String(), true
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var input domain.CreateInput
	if !decode(w, r, &input) {
		return
	}
	result, err := h.service.Create(r.Context(), user(r), input)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.metrics.SecretCreated()
	writeJSON(w, http.StatusCreated, result)
}

func (h *Handler) owned(w http.ResponseWriter, r *http.Request) {
	result, err := h.service.ListOwned(r.Context(), user(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	if result == nil {
		result = []domain.Owned{}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) shared(w http.ResponseWriter, r *http.Request) {
	result, err := h.service.ListShared(r.Context(), user(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	if result == nil {
		result = []domain.Shared{}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) open(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		h.metrics.SecretOpened(metrics.OpenNotFound)
		return
	}
	result, err := h.service.Open(r.Context(), user(r), id, clientIP(r))
	switch {
	case errors.Is(err, domain.ErrForbidden):
		h.metrics.SecretOpened(metrics.OpenForbidden)
	case errors.Is(err, domain.ErrNotFound):
		h.metrics.SecretOpened(metrics.OpenNotFound)
	case err != nil:
		h.metrics.SecretOpened(metrics.OpenError)
	case result == nil:
		h.metrics.SecretOpened(metrics.OpenPending)
	default:
		h.metrics.SecretOpened(metrics.OpenGranted)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if result == nil {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) history(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	result, err := h.service.History(r.Context(), user(r), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if result.Requests == nil {
		result.Requests = []domain.Request{}
	}
	if result.Views == nil {
		result.Views = []domain.View{}
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) decide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	requestID, ok := pathID(w, r, "request_id")
	if !ok {
		return
	}
	var input struct {
		Decision string `json:"decision"`
	}
	if !decode(w, r, &input) {
		return
	}
	if input.Decision != "approve" && input.Decision != "deny" {
		writeError(w, http.StatusBadRequest, "invalid_request", "decision должен быть approve или deny")
		return
	}
	result, err := h.service.Decide(r.Context(), user(r), id, requestID, input.Decision)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.metrics.AccessDecided(input.Decision)
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) revokeAccess(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	userID, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	if err := h.service.RevokeAccess(r.Context(), user(r), id, userID); err != nil {
		h.fail(w, err)
		return
	}
	h.metrics.Revoked(metrics.RevokeAccess)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := h.service.Revoke(r.Context(), user(r), id); err != nil {
		h.fail(w, err)
		return
	}
	h.metrics.Revoked(metrics.RevokeSecret)
	w.WriteHeader(http.StatusNoContent)
}

func clientIP(r *http.Request) string {
	if values := r.Header.Values("X-Real-IP"); len(values) == 1 {
		if ip := net.ParseIP(values[0]); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

func (h *Handler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_request", "Проверьте название, текст и срок жизни секрета")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Объект не найден или срок его действия истёк")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "Доступ запрещён")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "Запрос уже рассмотрен")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "timeout", "Время обработки запроса истекло")
	case errors.Is(err, context.Canceled):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "Запрос отменён")
	default:
		h.logger.Error("secrets request failed")
		writeError(w, http.StatusInternalServerError, "internal_error", "Внутренняя ошибка")
	}
}

func writeError(w http.ResponseWriter, code int, kind, message string) {
	writeJSON(w, code, struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{kind, message})
}
func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
