package models

// Credentials - тело запросов POST /auth/register и POST /auth/login
type Credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// RegisterResponse - ответ POST /auth/register
type RegisterResponse struct {
	UserID string `json:"user_id"`
}

// AccessToken - ответ POST /auth/login
type AccessToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"` // секунды
}

// ErrorResponse - единый формат ошибок API из спецификации
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// MeResponse - ответ GET /auth/me: текущее состояние пользователя из БД
type MeResponse struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	Disabled    bool     `json:"disabled"`
}

// NewMeResponse собирает ответ GET /auth/me
func NewMeResponse(u *User) MeResponse {
	return MeResponse{
		UserID:      u.ID.String(),
		Email:       u.Email.String(),
		Role:        u.Role.String(),
		Permissions: u.Role.PermissionStrings(),
		Disabled:    u.Disabled,
	}
}
