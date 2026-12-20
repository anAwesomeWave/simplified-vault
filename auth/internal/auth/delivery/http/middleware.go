package http

import (
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/audit"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/utils"
)

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func requestID(r *http.Request) string {
	return audit.RequestID(r.Context())
}

// clientIP - адрес клиента из X-Real-IP, который выставляет gateway. Заголовок
// должен быть ровно один и содержать IP, иначе адрес считается неизвестным
// (пустая строка). auth доступен только из сети gateway, поэтому заголовку
// можно доверять
func clientIP(r *http.Request) string {
	values := r.Header.Values("X-Real-IP")
	if len(values) != 1 {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(values[0]))
	if ip == nil {
		return ""
	}
	return ip.String()
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// logRequests логирует метод, путь, статус, длительность и IP клиента и
// считает HTTP-метрики. Тела и заголовки не логируются никогда: в них пароли
// и токены.
func logRequests(log *slog.Logger, m *metrics.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !validRequestID.MatchString(id) {
			id = uuid.NewString()
		}
		ip := clientIP(r)
		w.Header().Set("X-Request-ID", id)
		r = r.WithContext(audit.WithRequest(r.Context(), id, ip))

		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		elapsed := time.Since(start)

		// ServeMux записывает найденный шаблон в r.Pattern того же *Request.
		// Метка route - шаблон, а не путь: число рядов метрики ограничено
		m.ObserveHTTP(r.Pattern, r.Method, rec.status, elapsed)

		if r.URL.Path == "/healthz" && rec.status == http.StatusOK {
			return
		}
		log.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", elapsed.Milliseconds(),
			"request_id", id,
			"client_ip", ip,
		)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				log.Error("panic in handler", "panic", rec, "path", r.URL.Path)
				utils.WriteJSONError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
