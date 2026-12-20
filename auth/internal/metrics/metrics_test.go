package metrics

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler(slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape: %d", rec.Code)
	}
	return rec.Body.String()
}

func TestNilMetricsIsSafe(t *testing.T) {
	var m *Metrics
	m.Login(LoginSuccess)
	m.Registration(RegisterSuccess)
	m.AdminAction(ActionCreateUser, ResultSuccess)
	m.AccessDenied(DeniedForbidden)
	m.ObserveHTTP("GET /auth/me", "GET", 200, time.Millisecond)
	m.SetUsers(nil)
	m.RefreshUsers(context.Background(), time.Second, time.Second, nil, nil)
}

func TestExposition(t *testing.T) {
	m := New()
	m.Login(LoginDisabled)
	m.ObserveHTTP("GET /auth/me", "GET", 200, 20*time.Millisecond)
	m.ObserveHTTP("", "BREW", 404, time.Millisecond)
	m.SetUsers([]models.UserCount{{Role: models.RoleAdmin, Count: 1}, {Role: models.RoleUser, Disabled: true, Count: 3}})

	body := scrape(t, m)
	for _, want := range []string{
		`vault_auth_logins_total{result="disabled"} 1`,
		`vault_auth_logins_total{result="success"} 0`,
		`vault_auth_registrations_total{result="email_taken"} 0`,
		`vault_auth_admin_actions_total{action="update_user",result="denied"} 0`,
		`vault_auth_access_denied_total{reason="unauthorized"} 0`,
		`vault_auth_http_requests_total{code="200",method="GET",route="GET /auth/me"} 1`,
		`vault_auth_http_requests_total{code="404",method="OTHER",route="other"} 1`,
		`vault_auth_http_request_duration_seconds_bucket{route="GET /auth/me",le="0.025"} 1`,
		`vault_auth_users{disabled="false",role="admin"} 1`,
		`vault_auth_users{disabled="true",role="user"} 3`,
		`vault_auth_users{disabled="false",role="auditor"} 0`,
		"go_goroutines",
		"process_",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("exposition lacks %q", want)
		}
	}
}

func TestRefreshUsers(t *testing.T) {
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 10)
	fail := false
	count := func(context.Context) ([]models.UserCount, error) {
		calls <- struct{}{}
		if fail {
			return nil, errors.New("db down")
		}
		fail = true // вторая попытка падает - значения должны сохраниться
		return []models.UserCount{{Role: models.RoleReader, Count: 7}}, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.RefreshUsers(ctx, 10*time.Millisecond, time.Second, count, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	<-calls
	<-calls
	cancel()
	<-done

	if !strings.Contains(scrape(t, m), `vault_auth_users{disabled="false",role="reader"} 7`) {
		t.Fatal("users gauge was not refreshed or was reset by a failed refresh")
	}
}
