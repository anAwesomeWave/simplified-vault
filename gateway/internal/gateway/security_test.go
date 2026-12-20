package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"simple-vault/gateway/internal/acl"
	"simple-vault/gateway/internal/auth"
	"simple-vault/gateway/internal/metrics"
	"simple-vault/gateway/internal/ratelimit"
)

func mustPrefixes(t *testing.T, value string) acl.Prefixes {
	t.Helper()
	prefixes, err := acl.ParsePrefixes(value)
	if err != nil {
		t.Fatal(err)
	}
	return prefixes
}

// securedFixture builds a gateway with an ACL, metrics and captured JSON logs.
func securedFixture(t *testing.T, upstream http.Handler, policy acl.Policy) (*Handler, *bytes.Buffer) {
	t.Helper()
	if upstream == nil {
		upstream = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	}
	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)
	verifier, _ := verifierAndToken(t)
	logs := &bytes.Buffer{}
	resolver := acl.Resolver{Trusted: mustPrefixes(t, "10.77.2.0/24")}
	h := New(target(t, server.URL), target(t, server.URL), verifier, ratelimit.New(100, time.Minute),
		slog.New(slog.NewJSONHandler(logs, nil)), WithACL(policy, resolver), WithMetrics(metrics.New()))
	t.Cleanup(h.CloseIdleConnections)
	return h, logs
}

// viaProxy performs a request that arrives from HAProxy on behalf of client.
func viaProxy(h http.Handler, method, path, client, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
	r.RemoteAddr = "10.77.2.10:40000"
	r.Header.Set("X-Real-IP", client)
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSecretsPermissionMatrix(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"POST", "/secrets", auth.PermSecretsCreate},
		{"GET", "/secrets", auth.PermSecretsRead},
		{"GET", "/secrets/shared", auth.PermSecretsRead},
		{"GET", "/secrets/bf618afa-1bb8-47b6-b92f-9653850ec8db", auth.PermSecretsRead},
		{"DELETE", "/secrets/bf618afa-1bb8-47b6-b92f-9653850ec8db", auth.PermSecretsManage},
		{"GET", "/secrets/bf618afa-1bb8-47b6-b92f-9653850ec8db/requests", auth.PermSecretsManage},
		{"POST", "/secrets/x/requests/y", auth.PermSecretsManage},
		{"DELETE", "/secrets/x/access/y", auth.PermSecretsManage},
	} {
		if got := secretsPermission(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s = %s, want %s", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestRBACEnforcedBeforeUpstream(t *testing.T) {
	var calls atomic.Int32
	h, logs := securedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(200) }), acl.Policy{})
	reader := tokenFor(t, "reader", auth.PermSecretsRead)
	auditor := tokenFor(t, "auditor", auth.PermUsersRead)

	if w := viaProxy(h, "GET", "/secrets/shared", "198.51.100.1", reader); w.Code != 200 {
		t.Fatalf("reader must list shared secrets: %d", w.Code)
	}
	assertError(t, viaProxy(h, "POST", "/secrets", "198.51.100.1", reader), 403, "forbidden")
	assertError(t, viaProxy(h, "DELETE", "/secrets/x", "198.51.100.1", reader), 403, "forbidden")
	assertError(t, viaProxy(h, "GET", "/secrets", "198.51.100.1", auditor), 403, "forbidden")
	if w := viaProxy(h, "GET", "/auth/admin/users", "198.51.100.1", auditor); w.Code != 200 {
		t.Fatalf("auditor must read users: %d", w.Code)
	}
	assertError(t, viaProxy(h, "PATCH", "/auth/admin/users/x", "198.51.100.1", auditor), 403, "forbidden")
	assertError(t, viaProxy(h, "GET", "/auth/admin/users", "198.51.100.1", reader), 403, "forbidden")
	assertError(t, viaProxy(h, "GET", "/auth/admin/users", "198.51.100.1", ""), 401, "unauthorized")
	assertError(t, viaProxy(h, "GET", "/auth/me", "198.51.100.1", ""), 401, "unauthorized")
	if calls.Load() != 2 {
		t.Fatalf("denied requests reached upstream: %d calls", calls.Load())
	}
	if !strings.Contains(logs.String(), `"deny_reason":"forbidden:secrets:create"`) || !strings.Contains(logs.String(), `"role":"reader"`) {
		t.Fatalf("RBAC denial not logged: %s", logs.String())
	}
}

func TestAuthTokenForwardedOnlyToAccountRoutes(t *testing.T) {
	var seen atomic.Value
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get("Authorization") + "|" + r.Header.Get("X-Real-IP") + "|" + r.Header.Get("X-User-Role"))
		w.WriteHeader(200)
	})
	h, _ := securedFixture(t, upstream, acl.Policy{})
	admin := tokenFor(t, "admin", auth.PermUsersRead, auth.PermUsersManage, auth.PermSecretsRead)
	if w := viaProxy(h, "PATCH", "/auth/admin/users/x", "198.51.100.1", admin); w.Code != 200 {
		t.Fatalf("admin call failed: %d", w.Code)
	}
	if got := seen.Load().(string); got != "Bearer "+admin+"|198.51.100.1|" {
		t.Fatalf("auth must receive the token and the client IP: %q", got)
	}
	if w := viaProxy(h, "GET", "/auth/me", "198.51.100.1", admin); w.Code != 200 || !strings.HasPrefix(seen.Load().(string), "Bearer ") {
		t.Fatal("/auth/me must forward the token")
	}
	if w := viaProxy(h, "POST", "/auth/login", "198.51.100.1", admin); w.Code != 200 || strings.HasPrefix(seen.Load().(string), "Bearer ") {
		t.Fatal("login must not forward Authorization")
	}
	if w := viaProxy(h, "GET", "/secrets", "198.51.100.1", admin); w.Code != 200 || seen.Load().(string) != "|198.51.100.1|admin" {
		t.Fatalf("secrets must get identity headers, not the token: %q", seen.Load())
	}
}

func TestIPACL(t *testing.T) {
	var calls atomic.Int32
	policy := acl.Policy{
		Deny:  mustPrefixes(t, "203.0.113.0/24"),
		Admin: mustPrefixes(t, "10.0.0.0/8"),
	}
	h, logs := securedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(200) }), policy)
	admin := tokenFor(t, "admin", auth.PermUsersRead, auth.PermUsersManage)

	assertError(t, viaProxy(h, "POST", "/auth/login", "203.0.113.7", ""), 403, "ip_blocked")
	// The UI is behind the same ACL: Edge wraps the frontend as well.
	ui := h.Edge(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) }))
	assertError(t, viaProxy(ui, "GET", "/", "203.0.113.7", ""), 403, "ip_blocked")
	if w := viaProxy(h, "GET", "/health/live", "203.0.113.7", ""); w.Code != 200 {
		t.Fatal("health probe must bypass the ACL")
	}
	assertError(t, viaProxy(h, "GET", "/auth/admin/users", "198.51.100.1", admin), 403, "ip_blocked")
	if w := viaProxy(h, "GET", "/auth/admin/users", "10.1.2.3", admin); w.Code != 200 {
		t.Fatalf("admin network rejected: %d", w.Code)
	}
	if calls.Load() != 1 {
		t.Fatalf("blocked requests reached upstream: %d", calls.Load())
	}
	// A client outside the trusted proxy network cannot pick its address.
	spoofed := httptest.NewRequest("POST", "/auth/login", strings.NewReader(`{}`))
	spoofed.RemoteAddr = "203.0.113.7:5555"
	spoofed.Header.Set("X-Real-IP", "198.51.100.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, spoofed)
	assertError(t, w, 403, "ip_blocked")

	allowlist, _ := securedFixture(t, nil, acl.Policy{Allow: mustPrefixes(t, "198.51.100.0/24")})
	if w := viaProxy(allowlist, "POST", "/auth/register", "198.51.100.5", ""); w.Code != 200 {
		t.Fatal("allowlisted client rejected")
	}
	assertError(t, viaProxy(allowlist, "POST", "/auth/register", "192.0.2.5", ""), 403, "ip_blocked")

	var entry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if strings.Contains(line, "acl:denylist") {
			_ = json.Unmarshal([]byte(line), &entry)
			break
		}
	}
	if entry["client_ip"] != "203.0.113.7" || entry["level"] != "WARN" || entry["event"] != "gateway.http.request" {
		t.Fatalf("ACL denial not logged as a warning with the client IP: %v", entry)
	}
}

func TestLoginLimitUsesForwardedClientIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	t.Cleanup(server.Close)
	verifier, _ := verifierAndToken(t)
	h := New(target(t, server.URL), target(t, server.URL), verifier, ratelimit.New(1, time.Minute),
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithACL(acl.Policy{}, acl.Resolver{Trusted: mustPrefixes(t, "10.77.2.0/24")}))
	t.Cleanup(h.CloseIdleConnections)
	if w := viaProxy(h, "POST", "/auth/login", "198.51.100.1", ""); w.Code != 200 {
		t.Fatal("first login rejected")
	}
	assertError(t, viaProxy(h, "POST", "/auth/login", "198.51.100.1", ""), 429, "rate_limited")
	// Another client behind the same proxy has its own budget.
	if w := viaProxy(h, "POST", "/auth/login", "198.51.100.2", ""); w.Code != 200 {
		t.Fatal("clients behind one proxy must not share a login budget")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	m := metrics.New()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	t.Cleanup(server.Close)
	verifier, _ := verifierAndToken(t)
	h := New(target(t, server.URL), target(t, server.URL), verifier, ratelimit.New(1, time.Minute),
		slog.New(slog.NewTextHandler(io.Discard, nil)), WithMetrics(m))
	t.Cleanup(h.CloseIdleConnections)
	perform(h, "GET", "/secrets", "", "")
	perform(h, "POST", "/auth/login", "{}", "")
	perform(h, "POST", "/auth/login", "{}", "")
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		`vault_gateway_http_requests_total{code="401",method="GET",route="secrets"} 1`,
		`vault_gateway_http_requests_total{code="429",method="POST",route="auth_login"} 1`,
		`vault_gateway_denied_total{reason="unauthorized"} 1`,
		`vault_gateway_denied_total{reason="rate_limited"} 1`,
		`vault_gateway_http_request_duration_seconds_bucket{route="auth_login"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %s", want)
		}
	}
}
