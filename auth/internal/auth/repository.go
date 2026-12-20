package auth

import (
	"context"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

type Repository interface {
	// CreateUser сохраняет пользователя (с ролью и флагом disabled), ErrEmailTaken - email уже занят
	CreateUser(ctx context.Context, user *models.User) error
	// GetUserByEmail ищет пользователя по нормализованному email, ErrUserNotFound - его нет
	GetUserByEmail(ctx context.Context, email models.Email) (*models.User, error)
	// GetUserByID ищет пользователя по id, ErrUserNotFound - его нет
	GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error)
	// ListUsers возвращает всех пользователей в порядке created_at
	ListUsers(ctx context.Context) ([]*models.User, error)
	// UpdateUser меняет роль и/или флаг disabled (nil - не менять) и возвращает
	// пользователя после изменения, ErrUserNotFound - его нет
	UpdateUser(ctx context.Context, id uuid.UUID, role *models.Role, disabled *bool) (*models.User, error)
	// CountUsers считает пользователей по ролям и флагу disabled (для метрик)
	CountUsers(ctx context.Context) ([]models.UserCount, error)
	// Ping проверяет доступность БД
	Ping(ctx context.Context) error
}
