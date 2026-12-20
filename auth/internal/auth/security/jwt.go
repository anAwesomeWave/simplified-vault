package security

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/auth"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

const minRSABits = 2048

// Claims — полезная нагрузка JWT.
//
// role и permissions - роль пользователя на момент входа и её права
// (отсортированы). Gateway отклоняет токены без role
type Claims struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	jwt.RegisteredClaims
}

// jwtIssuer подписывает access-токены приватным RSA-ключом (RS256). Gateway
// проверяет их публичным ключом и берёт user_id, email, role и permissions из claims
type jwtIssuer struct {
	key      *rsa.PrivateKey
	issuer   string
	audience string
	ttl      time.Duration
	now      func() time.Time
}

// NewJWTIssuer создаёт выпускающего токены. Токены получают iss=issuer, aud=audience
// и истекают через ttl
func NewJWTIssuer(key *rsa.PrivateKey, issuer, audience string, ttl time.Duration) (auth.TokenIssuer, error) {
	i, err := newJWTIssuer(key, issuer, audience, ttl)
	if err != nil {
		return nil, err // явный nil: типизированный nil в интерфейсе не равен nil
	}
	return i, nil
}

func newJWTIssuer(key *rsa.PrivateKey, issuer, audience string, ttl time.Duration) (*jwtIssuer, error) {
	if key == nil {
		return nil, errors.New("token: nil private key")
	}
	if key.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("token: RSA key must be at least %d bits, got %d", minRSABits, key.N.BitLen())
	}
	if ttl <= 0 {
		return nil, errors.New("token: ttl must be positive")
	}
	return &jwtIssuer{key: key, issuer: issuer, audience: audience, ttl: ttl, now: time.Now}, nil
}

// TTL возвращает срок жизни токена.
func (i *jwtIssuer) TTL() time.Duration { return i.ttl }

// Issue возвращает подписанный токен для пользователя.
func (i *jwtIssuer) Issue(u *models.User) (string, error) {
	if !u.Role.Valid() {
		return "", fmt.Errorf("token: user has unknown role %q", u.Role)
	}
	userID := u.ID.String()
	now := i.now().UTC().Truncate(time.Second)
	claims := Claims{
		UserID:      userID,
		Email:       u.Email.String(),
		Role:        u.Role.String(),
		Permissions: u.Role.PermissionStrings(),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{i.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(i.ttl)),
			ID:        uuid.NewString(),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(i.key)
	if err != nil {
		return "", fmt.Errorf("token: sign: %w", err)
	}
	return signed, nil
}

// jwtVerifier проверяет access-токены публичной половиной ключа auth теми же
// правилами, что и gateway: только RS256, обязательные exp, iss и aud
type jwtVerifier struct {
	key      *rsa.PublicKey
	issuer   string
	audience string
	now      func() time.Time
}

// NewJWTVerifier создаёт проверяющего токены, выпущенные NewJWTIssuer
func NewJWTVerifier(key *rsa.PublicKey, issuer, audience string) (auth.TokenVerifier, error) {
	v, err := newJWTVerifier(key, issuer, audience)
	if err != nil {
		return nil, err // явный nil: типизированный nil в интерфейсе не равен nil
	}
	return v, nil
}

func newJWTVerifier(key *rsa.PublicKey, issuer, audience string) (*jwtVerifier, error) {
	if key == nil {
		return nil, errors.New("token: nil public key")
	}
	if key.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("token: RSA key must be at least %d bits, got %d", minRSABits, key.N.BitLen())
	}
	if issuer == "" || audience == "" {
		return nil, errors.New("token: issuer and audience are required")
	}
	return &jwtVerifier{key: key, issuer: issuer, audience: audience, now: time.Now}, nil
}

// Verify проверяет токен и возвращает id пользователя. Любая ошибка проверки -
// ErrUnauthorized (подробности клиенту не нужны)
func (v *jwtVerifier) Verify(token string) (uuid.UUID, error) {
	var claims Claims
	_, err := jwt.ParseWithClaims(token, &claims,
		func(*jwt.Token) (any, error) { return v.key, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(v.now),
	)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %v", serverErrors.ErrUnauthorized, err)
	}
	id, err := uuid.Parse(claims.UserID)
	if err != nil || claims.Subject != claims.UserID {
		return uuid.Nil, fmt.Errorf("%w: bad user_id/sub", serverErrors.ErrUnauthorized)
	}
	return id, nil
}

// LoadRSAPrivateKey читает приватный RSA-ключ в PEM (PKCS#1 или PKCS#8) из файла.
func LoadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("token: read private key: %w", err)
	}
	return ParseRSAPrivateKeyPEM(data)
}

// ParseRSAPrivateKeyPEM разбирает приватный RSA-ключ в PEM (PKCS#1 или PKCS#8).
func ParseRSAPrivateKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("token: no PEM block found in private key")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("token: parse PKCS#8 key: %w", err)
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("token: private key is not RSA")
		}
		return rk, nil
	default:
		return nil, fmt.Errorf("token: unsupported PEM block %q", block.Type)
	}
}
