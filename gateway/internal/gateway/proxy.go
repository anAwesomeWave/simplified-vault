package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"simple-vault/gateway/internal/acl"
	"simple-vault/gateway/internal/auth"
	"simple-vault/gateway/internal/metrics"
	"simple-vault/gateway/internal/ratelimit"
)

type infoKey struct{}

// requestInfo is shared by the edge middleware and the API handler of one
// request. The API fills in what it learns (route, user, denial reason) and the
// edge writes the access log and metrics once the response is complete.
type requestInfo struct {
	clientIP netip.Addr
	route    string
	user     *auth.User
	denied   string
}

type Handler struct {
	authProxy      *httputil.ReverseProxy
	authTokenProxy *httputil.ReverseProxy
	secretsProxy   *httputil.ReverseProxy
	verifier       *auth.Verifier
	limiter        *ratelimit.Limiter
	logger         *slog.Logger
	transport      *http.Transport
	requestTimeout time.Duration
	policy         acl.Policy
	resolver       acl.Resolver
	metrics        *metrics.Metrics
}

type Option func(*Handler)

// WithACL enables the IP access list. Without it every client is allowed and
// the TCP peer is the client address.
func WithACL(policy acl.Policy, resolver acl.Resolver) Option {
	return func(h *Handler) { h.policy, h.resolver = policy, resolver }
}

func WithMetrics(m *metrics.Metrics) Option { return func(h *Handler) { h.metrics = m } }

func New(authURL, secretsURL *url.URL, verifier *auth.Verifier, limiter *ratelimit.Limiter, logger *slog.Logger, options ...Option) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		verifier: verifier, limiter: limiter, logger: logger, requestTimeout: 15 * time.Second,
		transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, MaxIdleConns: 100, MaxIdleConnsPerHost: 16,
			IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 3 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second,
		},
	}
	for _, option := range options {
		option(h)
	}
	h.authProxy = h.proxy(authURL, "auth", false)
	h.authTokenProxy = h.proxy(authURL, "auth", true)
	h.secretsProxy = h.proxy(secretsURL, "secrets", false)
	return h
}

func (h *Handler) CloseIdleConnections() { h.transport.CloseIdleConnections() }

// Edge wraps everything the gateway serves (API and UI): it resolves the
// client address, applies the IP ACL and records the access log and metrics.
func (h *Handler) Edge(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &requestInfo{clientIP: h.resolver.ClientIP(r), route: "ui"}
		r = r.WithContext(context.WithValue(r.Context(), infoKey{}, info))
		recorder := &statusRecorder{ResponseWriter: w}
		// Health probes come from HAProxy itself and must work in allowlist mode.
		if r.URL.Path == "/health/live" {
			info.route = "health"
			next.ServeHTTP(recorder, r)
		} else if decision := h.policy.Check(info.clientIP); !decision.Allowed {
			info.route, info.denied = routeName(r.URL.Path), "acl:"+decision.Reason
			h.metrics.Denied("acl")
			ipBlocked(recorder)
		} else {
			next.ServeHTTP(recorder, r)
		}
		h.finish(r, info, recorder.code(), time.Since(start))
	})
}

func (h *Handler) finish(r *http.Request, info *requestInfo, status int, elapsed time.Duration) {
	h.metrics.ObserveRequest(info.route, r.Method, status, elapsed)
	if info.route == "health" && status == http.StatusOK {
		return
	}
	level := slog.LevelInfo
	switch {
	case status >= 500:
		level = slog.LevelError
	case info.denied != "" || status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests:
		level = slog.LevelWarn
	}
	// Bodies, query strings and headers may carry credentials: never logged.
	attrs := []slog.Attr{
		slog.String("event", "gateway.http.request"),
		slog.String("method", r.Method), slog.String("route", info.route), slog.String("path", r.URL.Path),
		slog.Int("status", status), slog.Int64("duration_ms", elapsed.Milliseconds()),
		slog.String("client_ip", ipString(info.clientIP)),
	}
	if info.user != nil {
		attrs = append(attrs, slog.String("user_id", info.user.ID), slog.String("role", info.user.Role))
	}
	if info.denied != "" {
		attrs = append(attrs, slog.String("deny_reason", info.denied))
	}
	h.logger.LogAttrs(r.Context(), level, "http request", attrs...)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info, ok := r.Context().Value(infoKey{}).(*requestInfo)
	if !ok {
		h.Edge(http.HandlerFunc(h.ServeHTTP)).ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), h.requestTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	info.route = routeName(r.URL.Path)
	switch info.route {
	case "health":
		if !allowMethod(w, r, http.MethodGet) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "auth_register", "auth_login":
		if !allowMethod(w, r, http.MethodPost) {
			return
		}
		if info.route == "auth_login" {
			if allowed, retryAfter := h.limiter.Allow(ipString(info.clientIP)); !allowed {
				info.denied = "rate_limited"
				h.metrics.Denied("rate_limited")
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(retryAfter.Seconds())))))
				writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many login attempts")
				return
			}
		}
		h.authProxy.ServeHTTP(w, r)
	case "auth_me":
		if !allowMethod(w, r, http.MethodGet) || !h.authenticate(w, r, info, "") {
			return
		}
		h.authTokenProxy.ServeHTTP(w, r)
	case "auth_admin":
		if decision := h.policy.CheckAdmin(info.clientIP); !decision.Allowed {
			info.denied = "admin_acl:" + decision.Reason
			h.metrics.Denied("admin_acl")
			ipBlocked(w)
			return
		}
		permission := auth.PermUsersManage
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			permission = auth.PermUsersRead
		}
		if !h.authenticate(w, r, info, permission) {
			return
		}
		h.authTokenProxy.ServeHTTP(w, r)
	case "secrets":
		if !h.authenticate(w, r, info, secretsPermission(r.Method, r.URL.Path)) {
			return
		}
		h.secretsProxy.ServeHTTP(w, r)
	default:
		writeError(w, http.StatusNotFound, "not_found", "Route not found")
	}
}

// authenticate verifies the bearer token and, when permission is not empty,
// that the token grants it (RBAC). It writes the error response itself.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, info *requestInfo, permission string) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		info.denied = "unauthorized"
		h.metrics.Denied("unauthorized")
		unauthorized(w)
		return false
	}
	user, err := h.verifier.Verify(values[0])
	if err != nil {
		info.denied = "unauthorized"
		h.metrics.Denied("unauthorized")
		unauthorized(w)
		return false
	}
	info.user = &user
	if permission != "" && !user.Can(permission) {
		info.denied = "forbidden:" + permission
		h.metrics.Denied("forbidden")
		writeError(w, http.StatusForbidden, "forbidden", "Insufficient permissions")
		return false
	}
	return true
}

func routeName(path string) string {
	switch {
	case path == "/health/live":
		return "health"
	case path == "/auth/register":
		return "auth_register"
	case path == "/auth/login":
		return "auth_login"
	case path == "/auth/me":
		return "auth_me"
	case path == "/auth/admin" || strings.HasPrefix(path, "/auth/admin/"):
		return "auth_admin"
	case path == "/secrets" || strings.HasPrefix(path, "/secrets/"):
		return "secrets"
	default:
		return "not_found"
	}
}

// secretsPermission maps a secrets API call to the permission it needs:
//
//	POST /secrets                                 secrets:create
//	GET  /secrets, /secrets/shared, /secrets/{id} secrets:read
//	DELETE /secrets/{id} and everything deeper    secrets:manage
//	(history, access decisions, access revocation)
func secretsPermission(method, path string) string {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segments) == 1 && method == http.MethodPost:
		return auth.PermSecretsCreate
	case len(segments) == 1:
		return auth.PermSecretsRead
	case len(segments) == 2 && method == http.MethodDelete:
		return auth.PermSecretsManage
	case len(segments) == 2:
		return auth.PermSecretsRead
	default:
		return auth.PermSecretsManage
	}
}

func (h *Handler) proxy(target *url.URL, upstream string, forwardToken bool) *httputil.ReverseProxy {
	secrets := upstream == "secrets"
	return &httputil.ReverseProxy{
		Transport: h.transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			// Rewrite runs after hop-by-hop removal. Client Connection tokens
			// therefore cannot erase the verified identity installed below.
			for name := range p.Out.Header {
				lower := strings.ToLower(name)
				if lower == "x-user-id" || lower == "x-user-email" || lower == "x-user-role" || lower == "x-real-ip" || lower == "authorization" || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") {
					delete(p.Out.Header, name)
				}
			}
			info, _ := p.In.Context().Value(infoKey{}).(*requestInfo)
			clientIP := ""
			if info != nil {
				clientIP = ipString(info.clientIP)
			}
			p.Out.Header.Set("X-Real-IP", clientIP)
			if forwardToken {
				// auth verifies the token itself and checks the current role.
				p.Out.Header.Set("Authorization", p.In.Header.Get("Authorization"))
			}
			if secrets && info != nil && info.user != nil {
				p.Out.Header.Set("X-User-ID", info.user.ID)
				p.Out.Header.Set("X-User-Email", info.user.Email)
				p.Out.Header.Set("X-User-Role", info.user.Role)
			}
		},
		ModifyResponse: func(response *http.Response) error {
			response.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var networkError net.Error
			timeout := errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError) && networkError.Timeout()
			kind := "unavailable"
			if timeout {
				kind = "timeout"
			}
			h.metrics.UpstreamError(upstream, kind)
			// Headers, request bodies, URL queries and raw upstream errors may
			// contain credentials. Only log the failure category.
			h.logger.Warn("upstream request failed", "event", "gateway.upstream.failed", "upstream", upstream, "kind", kind, "secrets", secrets, "timeout", timeout)
			if timeout {
				writeError(w, http.StatusGatewayTimeout, "upstream_timeout", "Upstream service timed out")
				return
			}
			writeError(w, http.StatusBadGateway, "upstream_unavailable", "Upstream service is unavailable")
		},
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(data []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(data)
}

func (s *statusRecorder) Flush() {
	if flusher, ok := s.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) code() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	return false
}

func ipBlocked(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, http.StatusForbidden, "ip_blocked", "Access from this IP address is denied")
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "unauthorized", "A valid bearer token is required")
}

func writeError(w http.ResponseWriter, status int, kind, message string) {
	writeJSON(w, status, struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{kind, message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
