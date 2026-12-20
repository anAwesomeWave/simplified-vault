package models

import "time"

// CreateUserRequest - тело POST /auth/admin/users
type CreateUserRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// UpdateUserRequest - тело PATCH /auth/admin/users/{id}. nil - поле не меняется,
// хотя бы одно поле должно быть задано
type UpdateUserRequest struct {
	Role     *string `json:"role"`
	Disabled *bool   `json:"disabled"`
}

// UserResponse - пользователь в ответах админского API. Хэш пароля сюда не попадает
type UserResponse struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// NewUserResponse собирает представление пользователя для API
func NewUserResponse(u *User) UserResponse {
	return UserResponse{
		ID:        u.ID.String(),
		Email:     u.Email.String(),
		Role:      u.Role.String(),
		Disabled:  u.Disabled,
		CreatedAt: u.CreatedAt.UTC(),
	}
}
