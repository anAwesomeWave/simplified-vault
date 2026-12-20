package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

func TestIssueAndVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := newJWTIssuer(key, "auth", "secrets", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	iss.now = func() time.Time { return fixed }

	u := &models.User{ID: uuid.MustParse("6b1f0c1e-0000-4000-8000-000000000001"), Email: "anna@company.com", Role: models.RoleAdmin}
	signed, err := iss.Issue(u)
	if err != nil {
		t.Fatal(err)
	}

	var claims Claims
	_, err = jwt.ParseWithClaims(signed, &claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer("auth"),
		jwt.WithAudience("secrets"),
		jwt.WithTimeFunc(func() time.Time { return fixed.Add(time.Minute) }),
	)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if claims.UserID != "6b1f0c1e-0000-4000-8000-000000000001" || claims.Subject != claims.UserID {
		t.Errorf("user_id/sub = %q/%q", claims.UserID, claims.Subject)
	}
	if claims.Email != "anna@company.com" {
		t.Errorf("email = %q", claims.Email)
	}
	if got := claims.ExpiresAt.Sub(claims.IssuedAt.Time); got != 15*time.Minute {
		t.Errorf("lifetime = %v, want 15m", got)
	}
	if claims.ID == "" {
		t.Error("jti is empty")
	}
	if claims.Role != "admin" {
		t.Errorf("role = %q", claims.Role)
	}
	wantPerms := []string{"secrets:create", "secrets:manage", "secrets:read", "users:manage", "users:read"}
	if !slices.Equal(claims.Permissions, wantPerms) {
		t.Errorf("permissions = %v, want %v", claims.Permissions, wantPerms)
	}

	// Через 15 минут токен истёк.
	_, err = jwt.ParseWithClaims(signed, &Claims{}, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithTimeFunc(func() time.Time { return fixed.Add(16 * time.Minute) }),
	)
	if err == nil {
		t.Fatal("expected token to be expired")
	}
}

func TestNewIssuerRejectsWeakKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newJWTIssuer(key, "auth", "secrets", time.Minute); err == nil {
		t.Fatal("expected error for 1024-bit key")
	}
}

func TestParseRSAPrivateKeyPEM(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)

	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	for name, data := range map[string][]byte{"pkcs1": pkcs1, "pkcs8": pkcs8} {
		got, err := ParseRSAPrivateKeyPEM(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Equal(key) {
			t.Fatalf("%s: key mismatch", name)
		}
	}
	if _, err := ParseRSAPrivateKeyPEM([]byte("garbage")); err == nil {
		t.Fatal("expected error for garbage input")
	}
}

// Claims role и permissions должны быть в самом JSON токена: их читает gateway
func TestIssueClaimsJSON(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	iss, _ := newJWTIssuer(key, "auth", "secrets", 15*time.Minute)
	for _, role := range models.Roles() {
		signed, err := iss.Issue(&models.User{ID: uuid.New(), Email: "a@b.co", Role: role})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(signed, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		_ = json.Unmarshal(payload, &raw)
		if raw["role"] != string(role) {
			t.Errorf("%s: role claim = %v", role, raw["role"])
		}
		perms, _ := raw["permissions"].([]any)
		if len(perms) != len(role.Permissions()) {
			t.Errorf("%s: permissions claim = %v", role, raw["permissions"])
		}
	}
	if _, err := iss.Issue(&models.User{ID: uuid.New(), Email: "a@b.co"}); err == nil {
		t.Fatal("token without a role must not be issued")
	}
}

func TestVerifier(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	fixed := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	newIssuer := func(k *rsa.PrivateKey, issuer, aud string) *jwtIssuer {
		i, err := newJWTIssuer(k, issuer, aud, 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		i.now = func() time.Time { return fixed }
		return i
	}
	v, err := newJWTVerifier(&key.PublicKey, "auth", "secrets")
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return fixed.Add(time.Minute) }

	id := uuid.New()
	user := &models.User{ID: id, Email: "a@b.co", Role: models.RoleUser}
	good, _ := newIssuer(key, "auth", "secrets").Issue(user)
	if got, err := v.Verify(good); err != nil || got != id {
		t.Fatalf("Verify(good) = %v, %v", got, err)
	}

	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	wrongKey, _ := newIssuer(otherKey, "auth", "secrets").Issue(user)
	wrongIss, _ := newIssuer(key, "evil", "secrets").Issue(user)
	wrongAud, _ := newIssuer(key, "auth", "other").Issue(user)
	hs256, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{UserID: id.String(),
		RegisteredClaims: jwt.RegisteredClaims{Issuer: "auth", Subject: id.String(), Audience: jwt.ClaimStrings{"secrets"},
			ExpiresAt: jwt.NewNumericDate(fixed.Add(time.Hour))}}).SignedString([]byte("secret"))
	noExp, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, Claims{UserID: id.String(), Role: "admin",
		RegisteredClaims: jwt.RegisteredClaims{Issuer: "auth", Subject: id.String(), Audience: jwt.ClaimStrings{"secrets"}}}).SignedString(key)
	badSub, _ := jwt.NewWithClaims(jwt.SigningMethodRS256, Claims{UserID: id.String(), Role: "admin",
		RegisteredClaims: jwt.RegisteredClaims{Issuer: "auth", Subject: uuid.NewString(), Audience: jwt.ClaimStrings{"secrets"},
			ExpiresAt: jwt.NewNumericDate(fixed.Add(time.Hour))}}).SignedString(key)

	for name, tok := range map[string]string{
		"garbage": "garbage", "wrong key": wrongKey, "wrong iss": wrongIss, "wrong aud": wrongAud,
		"HS256": hs256, "no exp": noExp, "sub mismatch": badSub,
	} {
		if _, err := v.Verify(tok); !errors.Is(err, serverErrors.ErrUnauthorized) {
			t.Errorf("%s: err = %v, want ErrUnauthorized", name, err)
		}
	}

	v.now = func() time.Time { return fixed.Add(16 * time.Minute) }
	if _, err := v.Verify(good); !errors.Is(err, serverErrors.ErrUnauthorized) {
		t.Errorf("expired: err = %v", err)
	}
}
