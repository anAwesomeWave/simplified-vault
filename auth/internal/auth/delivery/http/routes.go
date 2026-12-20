package http

import (
	"log/slog"
	"net/http"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/auth"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/utils"
)

// MapAuthRouter регистрирует ручки auth.
//
// Gateway проксирует /auth/ без переписывания пути, поэтому маршруты сохраняют
// префикс /auth. /healthz лежит вне /auth/, поэтому доступен только внутри docker-сети
func MapAuthRouter(m *http.ServeMux, h auth.Handler) {
	m.HandleFunc("POST /auth/register", h.Register())
	m.HandleFunc("POST /auth/login", h.Login())
	m.HandleFunc("GET /healthz", h.Health())
	m.HandleFunc("GET /auth/openapi.yaml", serveOpenAPI)
	m.HandleFunc("GET /auth/docs", serveSwaggerUI)

	// ручки с access-токеном: права проверяются по текущей роли из БД
	m.HandleFunc("GET /auth/me", h.Me())
	m.HandleFunc("GET /auth/admin/roles", h.ListRoles())
	m.HandleFunc("GET /auth/admin/users", h.ListUsers())
	m.HandleFunc("POST /auth/admin/users", h.CreateUser())
	m.HandleFunc("PATCH /auth/admin/users/{id}", h.UpdateUser())

	// те же пути с другими методами: JSON 405 вместо текстового ответа mux
	for path, allowed := range map[string]string{
		"/auth/register":         http.MethodPost,
		"/auth/login":            http.MethodPost,
		"/auth/me":               "GET, HEAD",
		"/auth/admin/roles":      "GET, HEAD",
		"/auth/admin/users":      "GET, HEAD, POST",
		"/auth/admin/users/{id}": http.MethodPatch,
	} {
		m.HandleFunc(path, methodNotAllowed(allowed))
	}
	m.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		utils.WriteJSONError(w, http.StatusNotFound, "not_found", "resource not found")
	})
}

// NewRouter собирает роутер auth со всеми middleware. metrics может быть nil
func NewRouter(h auth.Handler, log *slog.Logger, m *metrics.Metrics) http.Handler {
	mux := http.NewServeMux()
	MapAuthRouter(mux, h)
	return recoverer(log, logRequests(log, m, securityHeaders(mux)))
}

func methodNotAllowed(allowed string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", allowed)
		utils.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}
