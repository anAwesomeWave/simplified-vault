package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"simple-vault/secrets/internal/domain"
	"simple-vault/secrets/internal/metrics"
)

func scrape(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Body.String()
}

func TestMetricsUseRoutePatternsAndOutcomes(t *testing.T) {
	m := metrics.New()
	openErrs := []error{nil, domain.ErrForbidden, domain.ErrNotFound}
	h := New(stubService{
		open: func(context.Context, domain.User, string, string) (*domain.Opened, error) {
			err := openErrs[0]
			openErrs = openErrs[1:]
			return nil, err
		},
		create: func(context.Context, domain.User, domain.CreateInput) (domain.Created, error) {
			return domain.Created{ID: secretID}, nil
		},
		decide: func(_ context.Context, _ domain.User, _, rid, _ string) (domain.Decision, error) {
			return domain.Decision{RequestID: rid, Status: "denied"}, nil
		},
		revoke: func(context.Context, domain.User, string) error { return nil },
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), m, time.Second)
	for range 3 {
		perform(h, "GET", "/secrets/"+secretID, "")
	}
	perform(h, "GET", "/secrets/not-a-uuid", "")
	perform(h, "POST", "/secrets", `{"title":"t","text":"s"}`)
	perform(h, "POST", "/secrets/"+secretID+"/requests/"+requestID, `{"decision":"deny"}`)
	perform(h, "DELETE", "/secrets/"+secretID, "")
	perform(h, "BREW", "/unknown/"+secretID, "")
	unauthenticated := httptest.NewRequest("GET", "/secrets/"+secretID, nil)
	h.ServeHTTP(httptest.NewRecorder(), unauthenticated)

	body := scrape(t, m)
	for _, want := range []string{
		`vault_secrets_http_requests_total{code="202",method="GET",route="GET /secrets/{id}"} 1`,
		`vault_secrets_http_requests_total{code="403",method="GET",route="GET /secrets/{id}"} 1`,
		`vault_secrets_http_requests_total{code="404",method="GET",route="GET /secrets/{id}"} 2`,
		`vault_secrets_http_requests_total{code="201",method="POST",route="POST /secrets"} 1`,
		`vault_secrets_http_requests_total{code="204",method="DELETE",route="DELETE /secrets/{id}"} 1`,
		`vault_secrets_http_requests_total{code="404",method="other",route="/"} 1`,
		`vault_secrets_http_requests_total{code="401",method="GET",route="/secrets/"} 1`,
		`vault_secrets_http_request_duration_seconds_count{route="GET /secrets/{id}"} 4`,
		`vault_secrets_open_total{result="pending"} 1`,
		`vault_secrets_open_total{result="forbidden"} 1`,
		`vault_secrets_open_total{result="not_found"} 2`,
		`vault_secrets_open_total{result="granted"} 0`,
		`vault_secrets_created_total 1`,
		`vault_secrets_access_decisions_total{decision="deny"} 1`,
		`vault_secrets_revocations_total{kind="secret"} 1`,
		`vault_secrets_revocations_total{kind="access"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(body, secretID) || strings.Contains(body, "not-a-uuid") {
		t.Fatal("raw path in metric labels")
	}
}

func TestMetricsAreNotServedByAPI(t *testing.T) {
	w := httptest.NewRecorder()
	New(stubService{}, slog.New(slog.NewTextHandler(io.Discard, nil)), metrics.New(), time.Second).ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	assertError(t, w, 404, "not_found")
}

func TestRequestLogLineWithoutBody(t *testing.T) {
	var logs bytes.Buffer
	h := New(stubService{create: func(context.Context, domain.User, domain.CreateInput) (domain.Created, error) {
		return domain.Created{ID: secretID}, nil
	}}, slog.New(slog.NewJSONHandler(&logs, nil)), nil, time.Second)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/health/live", nil))
	r := httptest.NewRequest("POST", "/secrets", strings.NewReader(`{"title":"confidential-title","text":"confidential-text"}`))
	r.RemoteAddr = "192.0.2.20:12345"
	setIdentity(r)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Real-IP", "198.51.100.7")
	r.Header.Set("Authorization", "Bearer confidential-token")
	h.ServeHTTP(httptest.NewRecorder(), r)

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want one log line (health check skipped), got %q", logs.String())
	}
	if strings.Contains(lines[0], "confidential") || strings.Contains(lines[0], identity.Email) {
		t.Fatalf("log leaks request data: %s", lines[0])
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatal(err)
	}
	if entry["msg"] != "http request" || entry["method"] != "POST" || entry["route"] != "POST /secrets" || entry["status"] != float64(201) ||
		entry["user_id"] != userID || entry["client_ip"] != "198.51.100.7" {
		t.Fatalf("unexpected log entry: %v", entry)
	}
	if _, ok := entry["duration_ms"].(float64); !ok {
		t.Fatalf("duration_ms missing: %v", entry)
	}
}

func TestPanicIsLoggedAsServerError(t *testing.T) {
	var logs bytes.Buffer
	m := metrics.New()
	h := New(stubService{owned: func(context.Context, domain.User) ([]domain.Owned, error) { panic("boom") }},
		slog.New(slog.NewJSONHandler(&logs, nil)), m, time.Second)
	assertError(t, perform(h, "GET", "/secrets", ""), 500, "internal_error")
	if !strings.Contains(logs.String(), `"msg":"http request","method":"GET","route":"GET /secrets","status":500`) {
		t.Fatalf("missing request log: %s", logs.String())
	}
	if !strings.Contains(scrape(t, m), `vault_secrets_http_requests_total{code="500",method="GET",route="GET /secrets"} 1`) {
		t.Fatal("panic not counted")
	}
}
