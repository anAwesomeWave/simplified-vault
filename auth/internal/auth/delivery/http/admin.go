package http

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/audit"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/utils"
)

// actorHandler - обработчик защищённой ручки; actor - аутентифицированный
// пользователь в его текущем состоянии из БД
type actorHandler func(w http.ResponseWriter, r *http.Request, actor *models.User)

// protect проверяет access-токен (Authorization: Bearer) и право perm у ТЕКУЩЕЙ
// роли пользователя из БД. perm == "" - достаточно аутентификации. action -
// метка админского действия для метрики vault_auth_admin_actions_total
// (пусто - ручка только на чтение).
//
// Gateway токен уже проверил, но auth проверяет его сам: доверять заголовкам
// от соседа по сети нельзя, а роль в токене может быть устаревшей
func (h *handler) protect(perm models.Permission, action string, next actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			h.deny(w, r, nil, metrics.DeniedUnauthorized, action, perm)
			return
		}
		actor, err := h.uc.Authenticate(r.Context(), token)
		switch {
		case errors.Is(err, serverErrors.ErrUnauthorized):
			h.deny(w, r, nil, metrics.DeniedUnauthorized, action, perm)
			return
		case errors.Is(err, serverErrors.ErrAccountDisabled):
			h.deny(w, r, actor, metrics.DeniedDisabled, action, perm)
			return
		case err != nil:
			h.fail(w, r, "authenticate", err)
			return
		}
		if perm != "" && !actor.Role.Has(perm) {
			h.deny(w, r, actor, metrics.DeniedForbidden, action, perm)
			return
		}
		next(w, r, actor)
	}
}

// deny отвечает 401/403, пишет событие auth.access.denied и считает метрики
func (h *handler) deny(w http.ResponseWriter, r *http.Request, actor *models.User, reason, action string, perm models.Permission) {
	h.metrics.AccessDenied(reason)
	if action != "" {
		h.metrics.AdminAction(action, metrics.ResultDenied)
	}

	attrs := []slog.Attr{slog.String("path", r.URL.Path), slog.String("reason", reason)}
	if actor != nil {
		attrs = append(attrs, slog.String("actor_id", actor.ID.String()), slog.String("role", actor.Role.String()))
	}
	if perm != "" {
		attrs = append(attrs, slog.String("required_permission", string(perm)))
	}
	audit.Log(r.Context(), h.log, slog.LevelWarn, audit.AccessDenied, attrs...)

	switch reason {
	case metrics.DeniedUnauthorized:
		w.Header().Set("WWW-Authenticate", "Bearer")
		utils.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", serverErrors.ErrUnauthorized.Error())
	case metrics.DeniedDisabled:
		utils.WriteJSONError(w, http.StatusForbidden, "account_disabled", serverErrors.ErrAccountDisabled.Error())
	default:
		utils.WriteJSONError(w, http.StatusForbidden, "forbidden",
			serverErrors.ErrForbidden.Error()+": requires "+string(perm))
	}
}

// bearerToken достаёт токен из заголовка Authorization: Bearer <jwt>
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// Me - GET /auth/me: текущий пользователь из БД (а не из claims токена)
func (h *handler) Me() http.HandlerFunc {
	return h.protect("", "", func(w http.ResponseWriter, _ *http.Request, actor *models.User) {
		w.Header().Set("Cache-Control", "no-store")
		utils.WriteJSONResponse(w, http.StatusOK, models.NewMeResponse(actor))
	})
}

// ListRoles - GET /auth/admin/roles (users:read): матрица ролей и прав
func (h *handler) ListRoles() http.HandlerFunc {
	return h.protect(models.PermUsersRead, "", func(w http.ResponseWriter, _ *http.Request, _ *models.User) {
		w.Header().Set("Cache-Control", "no-store")
		utils.WriteJSONResponse(w, http.StatusOK, models.RoleInfos())
	})
}

// ListUsers - GET /auth/admin/users (users:read): все пользователи по created_at
func (h *handler) ListUsers() http.HandlerFunc {
	return h.protect(models.PermUsersRead, "", func(w http.ResponseWriter, r *http.Request, actor *models.User) {
		users, err := h.uc.ListUsers(r.Context(), actor)
		if err != nil {
			h.fail(w, r, "list users", err)
			return
		}
		out := make([]models.UserResponse, 0, len(users))
		for _, u := range users {
			out = append(out, models.NewUserResponse(u))
		}
		w.Header().Set("Cache-Control", "no-store")
		utils.WriteJSONResponse(w, http.StatusOK, out)
	})
}

// CreateUser - POST /auth/admin/users (users:manage): 201 {"user_id"}
func (h *handler) CreateUser() http.HandlerFunc {
	return h.protect(models.PermUsersManage, metrics.ActionCreateUser, func(w http.ResponseWriter, r *http.Request, actor *models.User) {
		var request models.CreateUserRequest
		if !decodeJSON(w, r, &request) {
			h.metrics.AdminAction(metrics.ActionCreateUser, metrics.ResultInvalid)
			return
		}
		id, err := h.uc.CreateUser(r.Context(), actor, request)
		if err != nil {
			h.fail(w, r, "create user", err)
			return
		}
		utils.WriteJSONResponse(w, http.StatusCreated, models.RegisterResponse{UserID: id.String()})
	})
}

// UpdateUser - PATCH /auth/admin/users/{id} (users:manage): роль и/или блокировка
func (h *handler) UpdateUser() http.HandlerFunc {
	return h.protect(models.PermUsersManage, metrics.ActionUpdateUser, func(w http.ResponseWriter, r *http.Request, actor *models.User) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			h.metrics.AdminAction(metrics.ActionUpdateUser, metrics.ResultInvalid)
			utils.WriteJSONError(w, http.StatusNotFound, "not_found", serverErrors.ErrUserNotFound.Error())
			return
		}
		var request models.UpdateUserRequest
		if !decodeJSON(w, r, &request) {
			h.metrics.AdminAction(metrics.ActionUpdateUser, metrics.ResultInvalid)
			return
		}
		user, err := h.uc.UpdateUser(r.Context(), actor, id, request)
		if err != nil {
			h.fail(w, r, "update user", err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		utils.WriteJSONResponse(w, http.StatusOK, models.NewUserResponse(user))
	})
}
