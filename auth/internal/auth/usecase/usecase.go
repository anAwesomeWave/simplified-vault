package usecase

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/audit"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/auth"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

type authUC struct {
	repo     auth.Repository
	hasher   auth.PasswordHasher
	tokens   auth.TokenIssuer
	verifier auth.TokenVerifier
	log      *slog.Logger     // журнал событий безопасности; nil - не писать
	metrics  *metrics.Metrics // nil - метрики не считаются
	now      func() time.Time
}

// NewAuthUC собирает usecase. log и m могут быть nil (тесты)
func NewAuthUC(repo auth.Repository, hasher auth.PasswordHasher, tokens auth.TokenIssuer,
	verifier auth.TokenVerifier, log *slog.Logger, m *metrics.Metrics,
) auth.UseCase {
	return &authUC{
		repo:     repo,
		hasher:   hasher,
		tokens:   tokens,
		verifier: verifier,
		log:      log,
		metrics:  m,
		now:      time.Now,
	}
}

// Register проверяет email и пароль, хэширует пароль и сохраняет пользователя
// с ролью user (ФТ-1, ФТ-2).
//
// Отдельной проверки «email уже есть» перед вставкой нет: уникальность гарантирует
// уникальный индекс в БД, так что две одновременные регистрации на один адрес
// не создадут двух пользователей
func (uc *authUC) Register(ctx context.Context, request models.Credentials) (uuid.UUID, error) {
	user, err := uc.newUser(ctx, request.Email, request.Password, models.DefaultRole)
	if err != nil {
		uc.metrics.Registration(registrationResult(err))
		return uuid.Nil, err
	}
	uc.metrics.Registration(metrics.RegisterSuccess)
	audit.Log(ctx, uc.log, slog.LevelInfo, audit.RegisterSucceeded,
		slog.String("user_id", user.ID.String()),
		slog.String("email", user.Email.String()),
	)
	return user.ID, nil
}

// newUser валидирует данные, хэширует пароль и сохраняет пользователя с ролью role
func (uc *authUC) newUser(ctx context.Context, rawEmail, password string, role models.Role) (*models.User, error) {
	email, err := models.NewEmail(rawEmail)
	if err != nil {
		return nil, err
	}
	if err := models.ValidatePassword(password); err != nil {
		return nil, err
	}

	hash, err := uc.hasher.Hash(ctx, password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	user := models.NewUser(email, hash, role, uc.now())
	if err := uc.repo.CreateUser(ctx, user); err != nil {
		if errors.Is(err, serverErrors.ErrEmailTaken) {
			return nil, serverErrors.ErrEmailTaken
		}
		return nil, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// Login проверяет учётные данные и выпускает access-токен (ФТ-3).
//
// Если сверять пароль не с чем (email некорректный или не найден), вызывается
// VerifyDummy, чтобы время ответа не выдавало, зарегистрирован ли адрес.
// Блокировка проверяется только после верного пароля: иначе по ответу 403
// можно было бы узнать, что адрес зарегистрирован
func (uc *authUC) Login(ctx context.Context, request models.Credentials) (*models.AccessToken, error) {
	user, err := uc.checkCredentials(ctx, request)
	switch {
	case errors.Is(err, serverErrors.ErrInvalidCredentials):
		uc.loginFailed(ctx, request.Email, metrics.LoginInvalidCredentials)
		return nil, err
	case err != nil:
		uc.metrics.Login(metrics.LoginError)
		return nil, err
	case user.Disabled:
		uc.loginFailed(ctx, request.Email, metrics.LoginDisabled)
		return nil, serverErrors.ErrAccountDisabled
	}

	token, err := uc.tokens.Issue(user)
	if err != nil {
		uc.metrics.Login(metrics.LoginError)
		return nil, fmt.Errorf("login: issue token: %w", err)
	}
	uc.metrics.Login(metrics.LoginSuccess)
	audit.Log(ctx, uc.log, slog.LevelInfo, audit.LoginSucceeded,
		slog.String("user_id", user.ID.String()),
		slog.String("email", user.Email.String()),
		slog.String("role", user.Role.String()),
	)
	return &models.AccessToken{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   int(uc.tokens.TTL() / time.Second),
	}, nil
}

// checkCredentials возвращает пользователя, если пароль верный, иначе ErrInvalidCredentials
func (uc *authUC) checkCredentials(ctx context.Context, request models.Credentials) (*models.User, error) {
	email, err := models.NewEmail(request.Email)
	if err != nil || len(request.Password) > models.MaxPasswordBytes {
		uc.hasher.VerifyDummy(ctx, request.Password)
		return nil, serverErrors.ErrInvalidCredentials
	}

	user, err := uc.repo.GetUserByEmail(ctx, email)
	if errors.Is(err, serverErrors.ErrUserNotFound) {
		uc.hasher.VerifyDummy(ctx, request.Password)
		return nil, serverErrors.ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("login: get user: %w", err)
	}

	ok, err := uc.hasher.Verify(ctx, request.Password, user.PasswordHash)
	if err != nil {
		return nil, fmt.Errorf("login: verify password: %w", err)
	}
	if !ok {
		return nil, serverErrors.ErrInvalidCredentials
	}
	return user, nil
}

func (uc *authUC) loginFailed(ctx context.Context, rawEmail, reason string) {
	uc.metrics.Login(reason)
	audit.Log(ctx, uc.log, slog.LevelWarn, audit.LoginFailed,
		slog.String("email", audit.EmailForLog(rawEmail)),
		slog.String("reason", reason),
	)
}

func (uc *authUC) CheckHealth(ctx context.Context) error {
	return uc.repo.Ping(ctx)
}

// Authenticate проверяет токен и загружает пользователя из БД: роль и блокировка
// берутся текущие, а не из токена, поэтому понижение роли действует сразу
func (uc *authUC) Authenticate(ctx context.Context, token string) (*models.User, error) {
	id, err := uc.verifier.Verify(token)
	if err != nil {
		return nil, serverErrors.ErrUnauthorized
	}
	user, err := uc.repo.GetUserByID(ctx, id)
	if errors.Is(err, serverErrors.ErrUserNotFound) {
		return nil, serverErrors.ErrUnauthorized
	}
	if err != nil {
		return nil, fmt.Errorf("authenticate: get user: %w", err)
	}
	if user.Disabled {
		return user, serverErrors.ErrAccountDisabled
	}
	return user, nil
}

func (uc *authUC) ListUsers(ctx context.Context, actor *models.User) ([]*models.User, error) {
	if !can(actor, models.PermUsersRead) {
		return nil, serverErrors.ErrForbidden
	}
	users, err := uc.repo.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return users, nil
}

func (uc *authUC) CreateUser(ctx context.Context, actor *models.User, request models.CreateUserRequest) (uuid.UUID, error) {
	id, err := uc.createUser(ctx, actor, request)
	uc.metrics.AdminAction(metrics.ActionCreateUser, adminResult(err))
	return id, err
}

func (uc *authUC) createUser(ctx context.Context, actor *models.User, request models.CreateUserRequest) (uuid.UUID, error) {
	if !can(actor, models.PermUsersManage) {
		return uuid.Nil, serverErrors.ErrForbidden
	}
	role, err := models.ParseRole(request.Role)
	if err != nil {
		return uuid.Nil, err
	}
	user, err := uc.newUser(ctx, request.Email, request.Password, role)
	if err != nil {
		return uuid.Nil, err
	}
	audit.Log(ctx, uc.log, slog.LevelInfo, audit.AdminUserCreated,
		slog.String("actor_id", actor.ID.String()),
		slog.String("user_id", user.ID.String()),
		slog.String("email", user.Email.String()),
		slog.String("role", user.Role.String()),
	)
	return user.ID, nil
}

func (uc *authUC) UpdateUser(ctx context.Context, actor *models.User, id uuid.UUID, request models.UpdateUserRequest) (*models.User, error) {
	user, err := uc.updateUser(ctx, actor, id, request)
	uc.metrics.AdminAction(metrics.ActionUpdateUser, adminResult(err))
	return user, err
}

func (uc *authUC) updateUser(ctx context.Context, actor *models.User, id uuid.UUID, request models.UpdateUserRequest) (*models.User, error) {
	if !can(actor, models.PermUsersManage) {
		return nil, serverErrors.ErrForbidden
	}
	if request.Role == nil && request.Disabled == nil {
		return nil, serverErrors.ErrEmptyUpdate
	}
	var role *models.Role
	if request.Role != nil {
		r, err := models.ParseRole(*request.Role)
		if err != nil {
			return nil, err
		}
		role = &r
	}
	// Себе нельзя сменить роль и нельзя себя заблокировать: иначе последний
	// администратор может запереть систему. Повторить текущие значения можно
	if actor.ID == id && ((role != nil && *role != actor.Role) || (request.Disabled != nil && *request.Disabled)) {
		return nil, serverErrors.ErrSelfModification
	}

	user, err := uc.repo.UpdateUser(ctx, id, role, request.Disabled)
	if errors.Is(err, serverErrors.ErrUserNotFound) {
		return nil, serverErrors.ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("update user: %w", err)
	}
	audit.Log(ctx, uc.log, slog.LevelInfo, audit.AdminUserUpdated,
		slog.String("actor_id", actor.ID.String()),
		slog.String("user_id", user.ID.String()),
		slog.String("role", user.Role.String()),
		slog.Bool("disabled", user.Disabled),
	)
	return user, nil
}

// EnsureAdmin создаёт администратора при первом старте. Две реплики auth могут
// стартовать одновременно: ErrEmailTaken значит, что администратора уже создала
// другая, и это успех
func (uc *authUC) EnsureAdmin(ctx context.Context, rawEmail string, password func() (string, error)) (bool, error) {
	email, err := models.NewEmail(rawEmail)
	if err != nil {
		return false, fmt.Errorf("bootstrap admin: %w", err)
	}
	_, err = uc.repo.GetUserByEmail(ctx, email)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, serverErrors.ErrUserNotFound) {
		return false, fmt.Errorf("bootstrap admin: get user: %w", err)
	}

	pw, err := password()
	if err != nil {
		return false, fmt.Errorf("bootstrap admin: %w", err)
	}
	if _, err := uc.newUser(ctx, email.String(), pw, models.RoleAdmin); err != nil {
		if errors.Is(err, serverErrors.ErrEmailTaken) {
			return false, nil
		}
		return false, fmt.Errorf("bootstrap admin: %w", err)
	}
	return true, nil
}

func can(actor *models.User, p models.Permission) bool {
	return actor != nil && !actor.Disabled && actor.Role.Has(p)
}

func registrationResult(err error) string {
	switch {
	case errors.Is(err, serverErrors.ErrEmailTaken):
		return metrics.RegisterEmailTaken
	case isValidationError(err):
		return metrics.RegisterInvalid
	default:
		return metrics.RegisterError
	}
}

func adminResult(err error) string {
	switch {
	case err == nil:
		return metrics.ResultSuccess
	case errors.Is(err, serverErrors.ErrForbidden), errors.Is(err, serverErrors.ErrSelfModification):
		return metrics.ResultDenied
	case isValidationError(err), errors.Is(err, serverErrors.ErrEmailTaken),
		errors.Is(err, serverErrors.ErrInvalidRole), errors.Is(err, serverErrors.ErrEmptyUpdate),
		errors.Is(err, serverErrors.ErrUserNotFound):
		return metrics.ResultInvalid
	default:
		return metrics.ResultError
	}
}

func isValidationError(err error) bool {
	return errors.Is(err, serverErrors.ErrInvalidEmail) ||
		errors.Is(err, serverErrors.ErrPasswordTooShort) ||
		errors.Is(err, serverErrors.ErrPasswordTooLong)
}
