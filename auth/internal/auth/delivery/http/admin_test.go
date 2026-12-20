package http

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

var (
	adminUser   = &models.User{ID: uuid.New(), Email: "admin@company.com", Role: models.RoleAdmin}
	plainUser   = &models.User{ID: uuid.New(), Email: "user@company.com", Role: models.RoleUser}
	auditorUser = &models.User{ID: uuid.New(), Email: "aud@company.com", Role: models.RoleAuditor}
	blockedUser = &models.User{ID: uuid.New(), Email: "blocked@company.com", Role: models.RoleAdmin, Disabled: true}
)

func rbacStub() *stubUC {
	return &stubUC{actors: map[string]*models.User{
		"admin-token":   adminUser,
		"user-token":    plainUser,
		"auditor-token": auditorUser,
		"blocked-token": blockedUser,
	}}
}

// doAuth - запрос с Authorization: Bearer token (пустой token - без заголовка)
func doAuth(t *testing.T, srv *httptest.Server, method, path, token, body string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func errorCode(t *testing.T, raw []byte) string {
	t.Helper()
	var e models.ErrorResponse
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatalf("non-JSON error %q", raw)
	}
	if e.Message == "" {
		t.Fatalf("error without message: %s", raw)
	}
	return e.Error
}

func TestProtectedEndpointsRequireToken(t *testing.T) {
	srv := newServer(t, rbacStub())
	cases := []struct{ method, path, body string }{
		{"GET", "/auth/me", ""},
		{"GET", "/auth/admin/roles", ""},
		{"GET", "/auth/admin/users", ""},
		{"POST", "/auth/admin/users", `{}`},
		{"PATCH", "/auth/admin/users/" + uuid.NewString(), `{}`},
	}
	for _, tc := range cases {
		for _, token := range []string{"", "garbage"} {
			resp, raw := doAuth(t, srv, tc.method, tc.path, token, tc.body)
			if resp.StatusCode != 401 || errorCode(t, raw) != "unauthorized" || resp.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("%s %s token=%q: %d %s", tc.method, tc.path, token, resp.StatusCode, raw)
			}
		}
		resp, raw := doAuth(t, srv, tc.method, tc.path, "blocked-token", tc.body)
		if resp.StatusCode != 403 || errorCode(t, raw) != "account_disabled" {
			t.Errorf("%s %s disabled: %d %s", tc.method, tc.path, resp.StatusCode, raw)
		}
	}

	// не-Bearer схема - тоже 401
	req, _ := http.NewRequest("GET", srv.URL+"/auth/me", nil)
	req.Header.Set("Authorization", "Basic YWRtaW46YWRtaW4=")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("Basic auth: %d", resp.StatusCode)
	}
}

func TestAdminEndpointsForbiddenForUser(t *testing.T) {
	srv := newServer(t, rbacStub())
	cases := []struct {
		method, path, token, body string
	}{
		{"GET", "/auth/admin/roles", "user-token", ""},
		{"GET", "/auth/admin/users", "user-token", ""},
		{"POST", "/auth/admin/users", "user-token", `{"email":"x@company.com","password":"0123456789","role":"admin"}`},
		{"PATCH", "/auth/admin/users/" + plainUser.ID.String(), "user-token", `{"role":"admin"}`},
		// auditor может читать, но не менять
		{"POST", "/auth/admin/users", "auditor-token", `{"email":"x@company.com","password":"0123456789","role":"admin"}`},
		{"PATCH", "/auth/admin/users/" + plainUser.ID.String(), "auditor-token", `{"disabled":true}`},
	}
	for _, tc := range cases {
		resp, raw := doAuth(t, srv, tc.method, tc.path, tc.token, tc.body)
		if resp.StatusCode != 403 || errorCode(t, raw) != "forbidden" {
			t.Errorf("%s %s as %s: %d %s", tc.method, tc.path, tc.token, resp.StatusCode, raw)
		}
	}
}

func TestMe(t *testing.T) {
	srv := newServer(t, rbacStub())
	resp, raw := doAuth(t, srv, "GET", "/auth/me", "auditor-token", "")
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var me models.MeResponse
	_ = json.Unmarshal(raw, &me)
	want := models.MeResponse{UserID: auditorUser.ID.String(), Email: "aud@company.com", Role: "auditor", Permissions: []string{"users:read"}}
	if me.UserID != want.UserID || me.Email != want.Email || me.Role != want.Role || me.Disabled ||
		len(me.Permissions) != 1 || me.Permissions[0] != "users:read" {
		t.Fatalf("me = %+v", me)
	}
	if !bytes.Contains(raw, []byte(`"disabled":false`)) {
		t.Fatalf("disabled must always be present: %s", raw)
	}
}

func TestListRoles(t *testing.T) {
	srv := newServer(t, rbacStub())
	resp, raw := doAuth(t, srv, "GET", "/auth/admin/roles", "auditor-token", "")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var roles []models.RoleInfo
	_ = json.Unmarshal(raw, &roles)
	if len(roles) != 4 || roles[0].Role != "admin" || len(roles[0].Permissions) != 5 {
		t.Fatalf("roles = %+v", roles)
	}
}

func TestListUsersHandler(t *testing.T) {
	uc := rbacStub()
	created := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	uc.list = []*models.User{
		{ID: adminUser.ID, Email: adminUser.Email, Role: models.RoleAdmin, PasswordHash: "$argon2id$secret", CreatedAt: created},
		{ID: plainUser.ID, Email: plainUser.Email, Role: models.RoleUser, Disabled: true, CreatedAt: created.Add(time.Hour)},
	}
	srv := newServer(t, uc)

	resp, raw := doAuth(t, srv, "GET", "/auth/admin/users", "auditor-token", "")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if bytes.Contains(raw, []byte("argon2id")) {
		t.Fatal("password hash leaked")
	}
	var users []map[string]any
	_ = json.Unmarshal(raw, &users)
	if len(users) != 2 || users[0]["id"] != adminUser.ID.String() || users[0]["email"] != "admin@company.com" ||
		users[0]["role"] != "admin" || users[0]["disabled"] != false || users[0]["created_at"] != "2026-11-03T10:00:00Z" ||
		users[1]["disabled"] != true {
		t.Fatalf("users = %v", users)
	}
	if uc.gotActor != auditorUser {
		t.Fatal("actor is not passed to usecase")
	}

	// пустой список - [] , а не null
	uc.list = nil
	_, raw = doAuth(t, srv, "GET", "/auth/admin/users", "admin-token", "")
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("empty list = %s", raw)
	}
}

func TestCreateUserHandler(t *testing.T) {
	uc := rbacStub()
	uc.userID = uuid.New()
	srv := newServer(t, uc)

	resp, raw := doAuth(t, srv, "POST", "/auth/admin/users", "admin-token", `{"email":"r@company.com","password":"0123456789","role":"reader"}`)
	if resp.StatusCode != 201 || !bytes.Contains(raw, []byte(`"user_id":"`+uc.userID.String()+`"`)) {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if uc.gotCreate != (models.CreateUserRequest{Email: "r@company.com", Password: "0123456789", Role: "reader"}) || uc.gotActor != adminUser {
		t.Fatalf("usecase got %+v by %v", uc.gotCreate, uc.gotActor)
	}

	for err, want := range map[error]struct {
		status int
		code   string
	}{
		serverErrors.ErrInvalidRole:      {400, "invalid_role"},
		serverErrors.ErrEmailTaken:       {409, "email_taken"},
		serverErrors.ErrInvalidEmail:     {400, "invalid_email"},
		serverErrors.ErrPasswordTooShort: {400, "password_too_short"},
		errors.New("pq: down"):           {500, "internal_error"},
	} {
		uc.err = err
		resp, raw := doAuth(t, srv, "POST", "/auth/admin/users", "admin-token", `{"email":"r@company.com","password":"0123456789","role":"x"}`)
		if resp.StatusCode != want.status || errorCode(t, raw) != want.code {
			t.Errorf("%v: %d %s; want %d %s", err, resp.StatusCode, raw, want.status, want.code)
		}
	}
}

func TestUpdateUserHandler(t *testing.T) {
	uc := rbacStub()
	target := uuid.New()
	uc.updated = &models.User{ID: target, Email: "t@company.com", Role: models.RoleReader, Disabled: true, CreatedAt: time.Now()}
	srv := newServer(t, uc)

	resp, raw := doAuth(t, srv, "PATCH", "/auth/admin/users/"+target.String(), "admin-token", `{"role":"reader","disabled":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	if got["id"] != target.String() || got["role"] != "reader" || got["disabled"] != true {
		t.Fatalf("body = %v", got)
	}
	if uc.gotID != target || *uc.gotUpdate.Role != "reader" || !*uc.gotUpdate.Disabled {
		t.Fatalf("usecase got %v %+v", uc.gotID, uc.gotUpdate)
	}

	// отсутствующее поле - nil, а не нулевое значение
	_, _ = doAuth(t, srv, "PATCH", "/auth/admin/users/"+target.String(), "admin-token", `{"disabled":false}`)
	if uc.gotUpdate.Role != nil || uc.gotUpdate.Disabled == nil || *uc.gotUpdate.Disabled {
		t.Fatalf("partial body parsed as %+v", uc.gotUpdate)
	}

	for err, want := range map[error]struct {
		status int
		code   string
	}{
		serverErrors.ErrSelfModification: {409, "self_modification"},
		serverErrors.ErrInvalidRole:      {400, "invalid_role"},
		serverErrors.ErrUserNotFound:     {404, "not_found"},
		serverErrors.ErrEmptyUpdate:      {400, "invalid_request"},
	} {
		uc.err = err
		resp, raw := doAuth(t, srv, "PATCH", "/auth/admin/users/"+target.String(), "admin-token", `{"role":"admin"}`)
		if resp.StatusCode != want.status || errorCode(t, raw) != want.code {
			t.Errorf("%v: %d %s; want %d %s", err, resp.StatusCode, raw, want.status, want.code)
		}
	}

	uc.err = nil
	resp, raw = doAuth(t, srv, "PATCH", "/auth/admin/users/not-a-uuid", "admin-token", `{"role":"admin"}`)
	if resp.StatusCode != 404 || errorCode(t, raw) != "not_found" {
		t.Fatalf("bad id: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doAuth(t, srv, "PATCH", "/auth/admin/users/"+target.String(), "admin-token", `{"disabled":"yes"}`)
	if resp.StatusCode != 400 || errorCode(t, raw) != "invalid_json" {
		t.Fatalf("bad body: %d %s", resp.StatusCode, raw)
	}
}

func TestAdminRoutingMethodNotAllowed(t *testing.T) {
	srv := newServer(t, rbacStub())
	cases := map[string]string{
		"POST /auth/me":                                "GET, HEAD",
		"DELETE /auth/admin/users":                     "GET, HEAD, POST",
		"POST /auth/admin/roles":                       "GET, HEAD",
		"GET /auth/admin/users/" + uuid.NewString():    "PATCH",
		"DELETE /auth/admin/users/" + uuid.NewString(): "PATCH",
	}
	for req, allow := range cases {
		method, path, _ := strings.Cut(req, " ")
		resp, raw := doAuth(t, srv, method, path, "admin-token", "")
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != allow || errorCode(t, raw) != "method_not_allowed" {
			t.Errorf("%s: %d allow=%q %s", req, resp.StatusCode, resp.Header.Get("Allow"), raw)
		}
	}
}

// События безопасности: client_ip из X-Real-IP, отказ в доступе - WARN с actor_id
func TestAccessDeniedEventAndClientIP(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	m := metrics.New()
	srv := httptest.NewServer(NewRouter(NewHandler(rbacStub(), log, m), log, m))
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest("GET", srv.URL+"/auth/admin/users", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	req.Header.Set("X-Real-IP", "198.51.100.23")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	var denied, access map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec map[string]any
		_ = json.Unmarshal([]byte(line), &rec)
		switch rec["msg"] {
		case "auth.access.denied":
			denied = rec
		case "http request":
			access = rec
		}
	}
	if denied == nil || denied["event"] != "auth.access.denied" || denied["level"] != "WARN" ||
		denied["actor_id"] != plainUser.ID.String() || denied["reason"] != "forbidden" ||
		denied["path"] != "/auth/admin/users" || denied["client_ip"] != "198.51.100.23" {
		t.Fatalf("denied event = %v", denied)
	}
	if access == nil || access["client_ip"] != "198.51.100.23" {
		t.Fatalf("access log = %v", access)
	}
	if strings.Contains(buf.String(), "user-token") {
		t.Fatal("token leaked into the log")
	}

	// метки route - шаблон ServeMux, а не путь
	rec := httptest.NewRecorder()
	m.Handler(log).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{
		`vault_auth_http_requests_total{code="403",method="GET",route="GET /auth/admin/users"} 1`,
		`vault_auth_access_denied_total{reason="forbidden"} 1`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

func TestClientIP(t *testing.T) {
	cases := []struct {
		values []string
		want   string
	}{
		{nil, ""},
		{[]string{"203.0.113.5"}, "203.0.113.5"},
		{[]string{" 2001:db8::1 "}, "2001:db8::1"},
		{[]string{"203.0.113.5, 10.0.0.1"}, ""},
		{[]string{"203.0.113.5", "10.0.0.1"}, ""},
		{[]string{"evil\nforged"}, ""},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		for _, v := range tc.values {
			r.Header.Add("X-Real-IP", v)
		}
		if got := clientIP(r); got != tc.want {
			t.Errorf("clientIP(%q) = %q, want %q", tc.values, got, tc.want)
		}
	}
}
