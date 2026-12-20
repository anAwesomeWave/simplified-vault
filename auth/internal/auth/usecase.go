// Package auth — слой контрактов фичи auth.
//
// Здесь только интерфейсы: delivery.go, usecase.go, repository.go и
// security.go. Реализации лежат в подпакетах delivery/http, usecase,
// repository и security и зависят друг от друга только через эти
// интерфейсы. Собираются они вместе в internal/server.
package auth

import (
	"context"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

type UseCase interface {
	// Register регистрирует пользователя с ролью user и возвращает его id. Ошибки:
	// ErrInvalidEmail, ErrPasswordTooShort, ErrPasswordTooLong, ErrEmailTaken
	Register(ctx context.Context, request models.Credentials) (uuid.UUID, error)
	// Login проверяет учётные данные и выпускает access-токен. Некорректный email,
	// неизвестный email и неверный пароль одинаково дают ErrInvalidCredentials;
	// верный пароль заблокированного пользователя - ErrAccountDisabled
	Login(ctx context.Context, request models.Credentials) (*models.AccessToken, error)
	// CheckHealth проверяет, что зависимости сервиса (БД) доступны
	CheckHealth(ctx context.Context) error

	// Authenticate проверяет access-токен и возвращает ТЕКУЩЕЕ состояние его
	// пользователя из БД. ErrUnauthorized - токен невалиден или пользователя нет;
	// ErrAccountDisabled - пользователь заблокирован (тогда возвращается и он сам,
	// чтобы его id попал в журнал)
	Authenticate(ctx context.Context, token string) (*models.User, error)
	// ListUsers - все пользователи по created_at. Нужно право users:read, иначе ErrForbidden
	ListUsers(ctx context.Context, actor *models.User) ([]*models.User, error)
	// CreateUser создаёт пользователя с заданной ролью. Нужно право users:manage.
	// Ошибки: как у Register, плюс ErrInvalidRole, ErrForbidden
	CreateUser(ctx context.Context, actor *models.User, request models.CreateUserRequest) (uuid.UUID, error)
	// UpdateUser меняет роль и/или блокировку пользователя. Нужно право users:manage.
	// Ошибки: ErrEmptyUpdate, ErrInvalidRole, ErrUserNotFound, ErrSelfModification, ErrForbidden
	UpdateUser(ctx context.Context, actor *models.User, id uuid.UUID, request models.UpdateUserRequest) (*models.User, error)
	// EnsureAdmin создаёт администратора с email, если такого пользователя ещё нет.
	// Пароль читается через password только при создании; пароль существующего
	// пользователя не меняется никогда. created=false - пользователь уже был
	EnsureAdmin(ctx context.Context, email string, password func() (string, error)) (created bool, err error)
}
