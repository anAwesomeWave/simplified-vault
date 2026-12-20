package usecase

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	dto "github.com/prometheus/client_model/go"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/audit"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

func ptr[T any](v T) *T { return &v }

// counter возвращает значение счётчика name с labels из реестра m
func counter(t *testing.T, m *metrics.Metrics, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
	next:
		for _, metric := range f.GetMetric() {
			for _, lp := range metric.GetLabel() {
				if labels[lp.GetName()] != lp.GetValue() {
					continue next
				}
			}
			return metricValue(metric)
		}
	}
	t.Fatalf("metric %s%v not found", name, labels)
	return 0
}

func metricValue(m *dto.Metric) float64 {
	if c := m.GetCounter(); c != nil {
		return c.GetValue()
	}
	return m.GetGauge().GetValue()
}

// events разбирает JSON-лог и возвращает записи с полем event
func events(buf *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["event"] != nil {
			out = append(out, rec)
		}
	}
	return out
}

func TestLoginDisabledUser(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	var logBuf bytes.Buffer
	m := metrics.New()
	uc := NewAuthUC(repo, hasher, fakeIssuer{}, fakeVerifier{}, slog.New(slog.NewJSONHandler(&logBuf, nil)), m)
	repo.add("blocked@company.com", models.RoleUser, true)

	ctx := audit.WithRequest(ctx, "req-1", "203.0.113.7")
	if _, err := uc.Login(ctx, creds("blocked@company.com", "s3cret-pass")); !errors.Is(err, serverErrors.ErrAccountDisabled) {
		t.Fatalf("correct password: err = %v, want ErrAccountDisabled", err)
	}
	// неверный пароль заблокированного - обычный 401, блокировка не раскрывается
	if _, err := uc.Login(ctx, creds("blocked@company.com", "wrong-pass!")); !errors.Is(err, serverErrors.ErrInvalidCredentials) {
		t.Fatalf("wrong password: err = %v, want ErrInvalidCredentials", err)
	}

	if got := counter(t, m, "vault_auth_logins_total", map[string]string{"result": "disabled"}); got != 1 {
		t.Errorf("logins{disabled} = %v", got)
	}
	if got := counter(t, m, "vault_auth_logins_total", map[string]string{"result": "invalid_credentials"}); got != 1 {
		t.Errorf("logins{invalid_credentials} = %v", got)
	}

	evs := events(&logBuf)
	if len(evs) != 2 {
		t.Fatalf("events = %v", evs)
	}
	if evs[0]["event"] != audit.LoginFailed || evs[0]["reason"] != "disabled" || evs[0]["level"] != "WARN" ||
		evs[0]["client_ip"] != "203.0.113.7" || evs[0]["email"] != "blocked@company.com" {
		t.Errorf("event = %v", evs[0])
	}
	if strings.Contains(logBuf.String(), "s3cret-pass") || strings.Contains(logBuf.String(), "wrong-pass") {
		t.Fatal("password leaked into the log")
	}
}

func TestLoginEvents(t *testing.T) {
	repo := newFakeRepo()
	var logBuf bytes.Buffer
	uc := NewAuthUC(repo, &fakeHasher{}, fakeIssuer{}, fakeVerifier{}, slog.New(slog.NewJSONHandler(&logBuf, nil)), nil)
	u := repo.add("ivan@company.com", models.RoleReader, false)

	if _, err := uc.Login(ctx, creds("ivan@company.com", "s3cret-pass")); err != nil {
		t.Fatal(err)
	}
	long := "  " + strings.Repeat("X", 400) + "@company.com"
	_, _ = uc.Login(ctx, creds(long, "whatever-pass"))

	evs := events(&logBuf)
	if len(evs) != 2 {
		t.Fatalf("events = %v", evs)
	}
	if evs[0]["event"] != audit.LoginSucceeded || evs[0]["user_id"] != u.ID.String() || evs[0]["role"] != "reader" || evs[0]["level"] != "INFO" {
		t.Errorf("success event = %v", evs[0])
	}
	if email, _ := evs[1]["email"].(string); len(email) != models.MaxEmailLength || email != strings.Repeat("x", 254) {
		t.Errorf("failed event email = %q (len %d)", email, len(email))
	}
	if evs[1]["reason"] != "invalid_credentials" {
		t.Errorf("failed event = %v", evs[1])
	}
	if strings.Contains(logBuf.String(), "token:") {
		t.Fatal("token leaked into the log")
	}
}

func TestAuthenticate(t *testing.T) {
	repo := newFakeRepo()
	uc := newUC(repo, &fakeHasher{})
	active := repo.add("a@company.com", models.RoleUser, false)
	blocked := repo.add("b@company.com", models.RoleUser, true)

	if u, err := uc.Authenticate(ctx, "token:"+active.ID.String()); err != nil || u.ID != active.ID {
		t.Fatalf("active: %v, %v", u, err)
	}
	// роль берётся из БД, а не из токена: понижение действует сразу
	active.Role = models.RoleReader
	if u, _ := uc.Authenticate(ctx, "token:"+active.ID.String()); u.Role != models.RoleReader {
		t.Fatalf("role = %q, want current role from DB", u.Role)
	}
	if u, err := uc.Authenticate(ctx, "token:"+blocked.ID.String()); !errors.Is(err, serverErrors.ErrAccountDisabled) || u == nil || u.ID != blocked.ID {
		t.Fatalf("disabled: %v, %v", u, err)
	}
	for _, tok := range []string{"garbage", "token:" + uuid.NewString()} {
		if _, err := uc.Authenticate(ctx, tok); !errors.Is(err, serverErrors.ErrUnauthorized) {
			t.Errorf("Authenticate(%q) err = %v, want ErrUnauthorized", tok, err)
		}
	}
	repo.err = errors.New("db down")
	if _, err := uc.Authenticate(ctx, "token:"+active.ID.String()); err == nil || errors.Is(err, serverErrors.ErrUnauthorized) {
		t.Fatalf("db error must not look like 401: %v", err)
	}
}

func TestAdminCreateUser(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	var logBuf bytes.Buffer
	m := metrics.New()
	uc := NewAuthUC(repo, hasher, fakeIssuer{}, fakeVerifier{}, slog.New(slog.NewJSONHandler(&logBuf, nil)), m)
	admin := repo.add("admin@company.com", models.RoleAdmin, false)
	user := repo.add("user@company.com", models.RoleUser, false)

	id, err := uc.CreateUser(ctx, admin, models.CreateUserRequest{Email: "Aud@Company.com", Password: "0123456789", Role: "auditor"})
	if err != nil {
		t.Fatal(err)
	}
	created := repo.users["aud@company.com"]
	if created == nil || created.ID != id || created.Role != models.RoleAuditor || created.PasswordHash != "hash:0123456789" {
		t.Fatalf("created = %+v", created)
	}

	cases := []struct {
		name  string
		actor *models.User
		req   models.CreateUserRequest
		want  error
	}{
		{"no permission", user, models.CreateUserRequest{Email: "x@company.com", Password: "0123456789", Role: "user"}, serverErrors.ErrForbidden},
		{"invalid role", admin, models.CreateUserRequest{Email: "x@company.com", Password: "0123456789", Role: "root"}, serverErrors.ErrInvalidRole},
		{"empty role", admin, models.CreateUserRequest{Email: "x@company.com", Password: "0123456789"}, serverErrors.ErrInvalidRole},
		{"invalid email", admin, models.CreateUserRequest{Email: "bad", Password: "0123456789", Role: "user"}, serverErrors.ErrInvalidEmail},
		{"short password", admin, models.CreateUserRequest{Email: "x@company.com", Password: "short", Role: "user"}, serverErrors.ErrPasswordTooShort},
		{"email taken", admin, models.CreateUserRequest{Email: "user@company.com", Password: "0123456789", Role: "user"}, serverErrors.ErrEmailTaken},
	}
	for _, tc := range cases {
		if _, err := uc.CreateUser(ctx, tc.actor, tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}

	for result, want := range map[string]float64{"success": 1, "denied": 1, "invalid": 5, "error": 0} {
		if got := counter(t, m, "vault_auth_admin_actions_total", map[string]string{"action": "create_user", "result": result}); got != want {
			t.Errorf("admin_actions{create_user,%s} = %v, want %v", result, got, want)
		}
	}
	evs := events(&logBuf)
	if len(evs) != 1 || evs[0]["event"] != audit.AdminUserCreated || evs[0]["actor_id"] != admin.ID.String() ||
		evs[0]["user_id"] != id.String() || evs[0]["role"] != "auditor" || evs[0]["email"] != "aud@company.com" {
		t.Fatalf("events = %v", evs)
	}
}

func TestAdminUpdateUser(t *testing.T) {
	repo := newFakeRepo()
	var logBuf bytes.Buffer
	uc := NewAuthUC(repo, &fakeHasher{}, fakeIssuer{}, fakeVerifier{}, slog.New(slog.NewJSONHandler(&logBuf, nil)), nil)
	admin := repo.add("admin@company.com", models.RoleAdmin, false)
	auditor := repo.add("aud@company.com", models.RoleAuditor, false)
	target := repo.add("user@company.com", models.RoleUser, false)

	got, err := uc.UpdateUser(ctx, admin, target.ID, models.UpdateUserRequest{Role: ptr("reader"), Disabled: ptr(true)})
	if err != nil || got.Role != models.RoleReader || !got.Disabled {
		t.Fatalf("update = %+v, %v", got, err)
	}
	got, err = uc.UpdateUser(ctx, admin, target.ID, models.UpdateUserRequest{Disabled: ptr(false)})
	if err != nil || got.Role != models.RoleReader || got.Disabled {
		t.Fatalf("partial update = %+v, %v", got, err)
	}
	// повторить себе текущие значения можно
	if _, err := uc.UpdateUser(ctx, admin, admin.ID, models.UpdateUserRequest{Role: ptr("admin"), Disabled: ptr(false)}); err != nil {
		t.Fatalf("no-op self update: %v", err)
	}

	cases := []struct {
		name  string
		actor *models.User
		id    uuid.UUID
		req   models.UpdateUserRequest
		want  error
	}{
		{"auditor cannot manage", auditor, target.ID, models.UpdateUserRequest{Role: ptr("admin")}, serverErrors.ErrForbidden},
		{"empty", admin, target.ID, models.UpdateUserRequest{}, serverErrors.ErrEmptyUpdate},
		{"invalid role", admin, target.ID, models.UpdateUserRequest{Role: ptr("superuser")}, serverErrors.ErrInvalidRole},
		{"unknown id", admin, uuid.New(), models.UpdateUserRequest{Disabled: ptr(true)}, serverErrors.ErrUserNotFound},
		{"self demote", admin, admin.ID, models.UpdateUserRequest{Role: ptr("user")}, serverErrors.ErrSelfModification},
		{"self disable", admin, admin.ID, models.UpdateUserRequest{Disabled: ptr(true)}, serverErrors.ErrSelfModification},
	}
	for _, tc := range cases {
		if _, err := uc.UpdateUser(ctx, tc.actor, tc.id, tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	if admin.Role != models.RoleAdmin || admin.Disabled || auditor.Role != models.RoleAuditor {
		t.Fatal("rejected updates must not change anything")
	}

	evs := events(&logBuf)
	if len(evs) != 3 || evs[0]["event"] != audit.AdminUserUpdated || evs[0]["actor_id"] != admin.ID.String() ||
		evs[0]["user_id"] != target.ID.String() || evs[0]["role"] != "reader" || evs[0]["disabled"] != true {
		t.Fatalf("events = %v", evs)
	}
}

func TestListUsers(t *testing.T) {
	repo := newFakeRepo()
	uc := newUC(repo, &fakeHasher{})
	auditor := repo.add("aud@company.com", models.RoleAuditor, false)
	reader := repo.add("r@company.com", models.RoleReader, false)

	users, err := uc.ListUsers(ctx, auditor)
	if err != nil || len(users) != 2 {
		t.Fatalf("auditor: %v, %v", users, err)
	}
	if _, err := uc.ListUsers(ctx, reader); !errors.Is(err, serverErrors.ErrForbidden) {
		t.Fatalf("reader: err = %v, want ErrForbidden", err)
	}
}

func TestEnsureAdmin(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	uc := newUC(repo, hasher)
	reads := 0
	password := func() (string, error) { reads++; return "admin-password-1", nil }

	created, err := uc.EnsureAdmin(ctx, " Root@Company.com ", password)
	if err != nil || !created {
		t.Fatalf("first: %v, %v", created, err)
	}
	u := repo.users["root@company.com"]
	if u == nil || u.Role != models.RoleAdmin || u.PasswordHash != "hash:admin-password-1" {
		t.Fatalf("admin = %+v", u)
	}

	// второй старт: пароль не читается и не меняется
	created, err = uc.EnsureAdmin(ctx, "root@company.com", func() (string, error) { reads++; return "other-password-2", nil })
	if err != nil || created || reads != 1 || u.PasswordHash != "hash:admin-password-1" {
		t.Fatalf("second: created=%v err=%v reads=%d hash=%s", created, err, reads, u.PasswordHash)
	}

	if _, err := uc.EnsureAdmin(ctx, "new@company.com", func() (string, error) { return "short", nil }); !errors.Is(err, serverErrors.ErrPasswordTooShort) {
		t.Fatalf("short password: %v", err)
	}
	if _, err := uc.EnsureAdmin(ctx, "new@company.com", func() (string, error) { return "", errors.New("no file") }); err == nil {
		t.Fatal("expected error when password file is missing")
	}
}

// гонка двух реплик: вторая видит ErrEmailTaken и считает это успехом
type racingRepo struct{ *fakeRepo }

func (r racingRepo) CreateUser(context.Context, *models.User) error {
	return serverErrors.ErrEmailTaken
}

func TestEnsureAdminConcurrentReplica(t *testing.T) {
	uc := NewAuthUC(racingRepo{newFakeRepo()}, &fakeHasher{}, fakeIssuer{}, fakeVerifier{}, nil, nil)
	created, err := uc.EnsureAdmin(ctx, "root@company.com", func() (string, error) { return "admin-password-1", nil })
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
}
