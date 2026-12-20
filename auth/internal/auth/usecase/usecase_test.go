package usecase

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

// Фейковые реализации контрактов auth.Repository, auth.PasswordHasher и
// auth.TokenIssuer: usecase тестируется без БД и криптографии.

type fakeRepo struct {
	users map[models.Email]*models.User
	err   error
}

func newFakeRepo() *fakeRepo { return &fakeRepo{users: map[models.Email]*models.User{}} }

func (r *fakeRepo) CreateUser(_ context.Context, u *models.User) error {
	if r.err != nil {
		return r.err
	}
	if _, ok := r.users[u.Email]; ok {
		return serverErrors.ErrEmailTaken
	}
	r.users[u.Email] = u
	return nil
}

func (r *fakeRepo) GetUserByEmail(_ context.Context, email models.Email) (*models.User, error) {
	if r.err != nil {
		return nil, r.err
	}
	u, ok := r.users[email]
	if !ok {
		return nil, serverErrors.ErrUserNotFound
	}
	return u, nil
}

func (r *fakeRepo) GetUserByID(_ context.Context, id uuid.UUID) (*models.User, error) {
	if r.err != nil {
		return nil, r.err
	}
	for _, u := range r.users {
		if u.ID == id {
			return u, nil
		}
	}
	return nil, serverErrors.ErrUserNotFound
}

func (r *fakeRepo) ListUsers(context.Context) ([]*models.User, error) {
	if r.err != nil {
		return nil, r.err
	}
	out := make([]*models.User, 0, len(r.users))
	for _, u := range r.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b *models.User) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (r *fakeRepo) UpdateUser(ctx context.Context, id uuid.UUID, role *models.Role, disabled *bool) (*models.User, error) {
	u, err := r.GetUserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if role != nil {
		u.Role = *role
	}
	if disabled != nil {
		u.Disabled = *disabled
	}
	return u, nil
}

func (r *fakeRepo) CountUsers(context.Context) ([]models.UserCount, error) { return nil, r.err }

func (r *fakeRepo) Ping(context.Context) error { return r.err }

// add кладёт пользователя прямо в репозиторий (пароль - "s3cret-pass")
func (r *fakeRepo) add(email string, role models.Role, disabled bool) *models.User {
	u := models.NewUser(models.Email(email), "hash:s3cret-pass", role, time.Now())
	u.Disabled = disabled
	r.users[u.Email] = u
	return u
}

type fakeHasher struct {
	hashCalls, dummyCalls int
}

func (h *fakeHasher) Hash(_ context.Context, pw string) (string, error) {
	h.hashCalls++
	return "hash:" + pw, nil
}

func (h *fakeHasher) Verify(_ context.Context, pw, encoded string) (bool, error) {
	return encoded == "hash:"+pw, nil
}

func (h *fakeHasher) VerifyDummy(context.Context, string) { h.dummyCalls++ }

type fakeIssuer struct{}

func (fakeIssuer) Issue(u *models.User) (string, error) { return "token:" + u.ID.String(), nil }
func (fakeIssuer) TTL() time.Duration                   { return 15 * time.Minute }

// fakeVerifier принимает токены вида "token:<uuid>" (их выпускает fakeIssuer)
type fakeVerifier struct{}

func (fakeVerifier) Verify(token string) (uuid.UUID, error) {
	id, err := uuid.Parse(strings.TrimPrefix(token, "token:"))
	if err != nil || !strings.HasPrefix(token, "token:") {
		return uuid.Nil, serverErrors.ErrUnauthorized
	}
	return id, nil
}

func newUC(repo *fakeRepo, hasher *fakeHasher) *authUC {
	return NewAuthUC(repo, hasher, fakeIssuer{}, fakeVerifier{}, nil, nil).(*authUC)
}

var ctx = context.Background()

func creds(email, password string) models.Credentials {
	return models.Credentials{Email: email, Password: password}
}

func TestRegister(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	uc := newUC(repo, hasher)

	id, err := uc.Register(ctx, creds(" Anna@Company.com ", "0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	u, ok := repo.users["anna@company.com"]
	if !ok {
		t.Fatal("user is not stored under normalized email")
	}
	if u.ID != id || u.PasswordHash != "hash:0123456789" || u.Role != models.RoleUser || u.Disabled {
		t.Fatalf("stored user = %+v", u)
	}

	if _, err := uc.Register(ctx, creds("anna@company.com", "another-password")); !errors.Is(err, serverErrors.ErrEmailTaken) {
		t.Fatalf("duplicate err = %v, want ErrEmailTaken", err)
	}
}

func TestRegisterValidation(t *testing.T) {
	cases := []struct {
		email, password string
		want            error
	}{
		{"bad", "0123456789", serverErrors.ErrInvalidEmail},
		{"a@b.co", "short", serverErrors.ErrPasswordTooShort},
		{"a@b.co", strings.Repeat("x", models.MaxPasswordBytes+1), serverErrors.ErrPasswordTooLong},
	}
	for _, tc := range cases {
		hasher := &fakeHasher{}
		_, err := newUC(newFakeRepo(), hasher).Register(ctx, creds(tc.email, tc.password))
		if !errors.Is(err, tc.want) {
			t.Errorf("err = %v, want %v", err, tc.want)
		}
		if hasher.hashCalls != 0 {
			t.Error("invalid input must be rejected before hashing")
		}
	}
}

func TestRegisterRepoError(t *testing.T) {
	repo := newFakeRepo()
	repo.err = errors.New("db down")
	_, err := newUC(repo, &fakeHasher{}).Register(ctx, creds("a@b.co", "0123456789"))
	if err == nil || errors.Is(err, serverErrors.ErrEmailTaken) || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("err = %v", err)
	}
}

func TestLogin(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	uc := newUC(repo, hasher)
	id, _ := uc.Register(ctx, creds("ivan@company.com", "s3cret-pass"))

	token, err := uc.Login(ctx, creds("IVAN@company.com", "s3cret-pass"))
	if err != nil {
		t.Fatal(err)
	}
	want := models.AccessToken{AccessToken: "token:" + id.String(), TokenType: "Bearer", ExpiresIn: 900}
	if *token != want {
		t.Fatalf("token = %+v, want %+v", *token, want)
	}
}

func TestLoginInvalidCredentials(t *testing.T) {
	repo, hasher := newFakeRepo(), &fakeHasher{}
	uc := newUC(repo, hasher)
	_, _ = uc.Register(ctx, creds("ivan@company.com", "s3cret-pass"))

	cases := []struct {
		name, email, password string
		dummy                 bool // должен ли вызываться VerifyDummy
	}{
		{"wrong password", "ivan@company.com", "wrong-pass!", false},
		{"unknown email", "nobody@company.com", "s3cret-pass", true},
		{"invalid email", "garbage", "s3cret-pass", true},
		{"huge password", "ivan@company.com", strings.Repeat("x", models.MaxPasswordBytes+1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := hasher.dummyCalls
			_, err := uc.Login(ctx, creds(tc.email, tc.password))
			if !errors.Is(err, serverErrors.ErrInvalidCredentials) {
				t.Fatalf("err = %v, want ErrInvalidCredentials", err)
			}
			if called := hasher.dummyCalls > before; called != tc.dummy {
				t.Fatalf("VerifyDummy called = %v, want %v", called, tc.dummy)
			}
		})
	}
}

func TestLoginRepoError(t *testing.T) {
	repo := newFakeRepo()
	repo.err = errors.New("db down")
	_, err := newUC(repo, &fakeHasher{}).Login(ctx, creds("a@b.co", "0123456789"))
	if err == nil || errors.Is(err, serverErrors.ErrInvalidCredentials) {
		t.Fatalf("err = %v; infrastructure errors must not look like bad credentials", err)
	}
}

func TestCheckHealth(t *testing.T) {
	repo := newFakeRepo()
	uc := newUC(repo, &fakeHasher{})
	if err := uc.CheckHealth(ctx); err != nil {
		t.Fatal(err)
	}
	repo.err = errors.New("db down")
	if err := uc.CheckHealth(ctx); err == nil {
		t.Fatal("expected error")
	}
}
