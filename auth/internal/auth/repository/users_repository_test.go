package repository

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/db/postgres"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

// Интеграционный тест. Запускается, только если задан AUTH_TEST_DB_HOST, например:
//
//	docker run --rm -d -p 55432:5432 -e POSTGRES_PASSWORD=test postgres:17-alpine
//	AUTH_TEST_DB_HOST=127.0.0.1 AUTH_TEST_DB_PORT=55432 go test ./internal/auth/repository/...
func TestUsersRepo(t *testing.T) {
	host := os.Getenv("AUTH_TEST_DB_HOST")
	if host == "" {
		t.Skip("AUTH_TEST_DB_HOST not set")
	}
	port, _ := strconv.Atoi(envOr("AUTH_TEST_DB_PORT", "5432"))
	ctx := context.Background()

	pool, err := postgres.NewPostgresPool(ctx, postgres.Config{
		Host:     host,
		Port:     port,
		User:     envOr("AUTH_TEST_DB_USER", "postgres"),
		Password: envOr("AUTH_TEST_DB_PASSWORD", "test"),
		Database: envOr("AUTH_TEST_DB_NAME", "postgres"),
		SSLMode:  "disable",
	}, 30*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// дважды: миграции должны быть идемпотентными
	for i := 0; i < 2; i++ {
		if err := postgres.Migrate(ctx, pool); err != nil {
			t.Fatalf("migrate #%d: %v", i+1, err)
		}
	}

	repo := NewUsersRepo(pool)
	email := models.Email("it-" + uuid.NewString() + "@example.com")
	user := &models.User{ID: uuid.New(), Email: email, PasswordHash: "$argon2id$x", Role: models.RoleReader, CreatedAt: time.Now().UTC()}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM users WHERE email = $1", email.String()) })

	if err := repo.CreateUser(ctx, user); err != nil {
		t.Fatalf("create: %v", err)
	}
	dup := *user
	dup.ID = uuid.New()
	if err := repo.CreateUser(ctx, &dup); !errors.Is(err, serverErrors.ErrEmailTaken) {
		t.Fatalf("duplicate create err = %v, want ErrEmailTaken", err)
	}

	got, err := repo.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.ID != user.ID || got.Email != user.Email || got.PasswordHash != user.PasswordHash ||
		got.Role != models.RoleReader || got.Disabled {
		t.Fatalf("got %+v, want %+v", got, user)
	}
	if byID, err := repo.GetUserByID(ctx, user.ID); err != nil || byID.Email != email {
		t.Fatalf("get by id: %+v, %v", byID, err)
	}
	if _, err := repo.GetUserByID(ctx, uuid.New()); !errors.Is(err, serverErrors.ErrUserNotFound) {
		t.Fatalf("missing id err = %v, want ErrUserNotFound", err)
	}

	disabled := true
	updated, err := repo.UpdateUser(ctx, user.ID, nil, &disabled)
	if err != nil || updated.Role != models.RoleReader || !updated.Disabled {
		t.Fatalf("update disabled: %+v, %v", updated, err)
	}
	admin := models.RoleAdmin
	updated, err = repo.UpdateUser(ctx, user.ID, &admin, nil)
	if err != nil || updated.Role != models.RoleAdmin || !updated.Disabled {
		t.Fatalf("update role: %+v, %v", updated, err)
	}
	if _, err := repo.UpdateUser(ctx, uuid.New(), &admin, nil); !errors.Is(err, serverErrors.ErrUserNotFound) {
		t.Fatalf("update missing err = %v, want ErrUserNotFound", err)
	}
	bogus := models.Role("root")
	if _, err := repo.UpdateUser(ctx, user.ID, &bogus, nil); err == nil {
		t.Fatal("CHECK users_role_valid must reject unknown roles")
	}

	list, err := repo.ListUsers(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for i, u := range list {
		found = found || u.ID == user.ID
		if i > 0 && u.CreatedAt.Before(list[i-1].CreatedAt) {
			t.Fatal("list is not ordered by created_at")
		}
	}
	if !found {
		t.Fatal("created user is not listed")
	}
	counts, err := repo.CountUsers(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	n := 0
	for _, c := range counts {
		if c.Role == models.RoleAdmin && c.Disabled {
			n += c.Count
		}
	}
	if n < 1 {
		t.Fatalf("counts = %+v", counts)
	}
	if _, err := repo.GetUserByEmail(ctx, "missing-"+email); !errors.Is(err, serverErrors.ErrUserNotFound) {
		t.Fatalf("missing err = %v, want ErrUserNotFound", err)
	}
	if err := repo.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
