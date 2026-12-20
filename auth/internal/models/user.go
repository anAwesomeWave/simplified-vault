package models

import (
	"time"

	"github.com/google/uuid"
)

// User - учётная запись пользователя
type User struct {
	ID           uuid.UUID
	Email        Email
	PasswordHash string // argon2id в формате PHC
	Role         Role
	Disabled     bool // заблокированный пользователь не может войти и вызывать защищённые ручки
	CreatedAt    time.Time
}

// NewUser создаёт нового активного пользователя со случайным id (UUID v4)
func NewUser(email Email, passwordHash string, role Role, now time.Time) *User {
	return &User{
		ID:           uuid.New(),
		Email:        email,
		PasswordHash: passwordHash,
		Role:         role,
		CreatedAt:    now.UTC(),
	}
}

// UserCount - число пользователей с данной ролью и статусом блокировки (для метрик)
type UserCount struct {
	Role     Role
	Disabled bool
	Count    int
}
