package repository

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/auth"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

// uniqueViolation - код ошибки Postgres при нарушении уникального индекса
const uniqueViolation = "23505"

// usersRepo хранит пользователей в auth_db. Ошибки pgx наружу не выходят:
// они переводятся в ошибки из server_errors
type usersRepo struct {
	pool *pgxpool.Pool
}

func NewUsersRepo(pool *pgxpool.Pool) auth.Repository {
	return &usersRepo{pool: pool}
}

// userColumns - колонки users в порядке, который ожидает scanUser
const userColumns = `id, email, password_hash, role, disabled, created_at`

func (r *usersRepo) CreateUser(ctx context.Context, user *models.User) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO users (`+userColumns+`) VALUES ($1, $2, $3, $4, $5, $6)`,
		user.ID, user.Email.String(), user.PasswordHash, user.Role.String(), user.Disabled, user.CreatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		return serverErrors.ErrEmailTaken
	}
	return err
}

func (r *usersRepo) GetUserByEmail(ctx context.Context, email models.Email) (*models.User, error) {
	return r.getUser(ctx, `SELECT `+userColumns+` FROM users WHERE email = $1`, email.String())
}

func (r *usersRepo) GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
	return r.getUser(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id)
}

func (r *usersRepo) ListUsers(ctx context.Context) ([]*models.User, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := []*models.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (r *usersRepo) UpdateUser(ctx context.Context, id uuid.UUID, role *models.Role, disabled *bool) (*models.User, error) {
	var roleArg *string
	if role != nil {
		s := role.String()
		roleArg = &s
	}
	return r.getUser(ctx,
		`UPDATE users SET role = COALESCE($2, role), disabled = COALESCE($3, disabled)
		 WHERE id = $1 RETURNING `+userColumns,
		id, roleArg, disabled)
}

func (r *usersRepo) CountUsers(ctx context.Context) ([]models.UserCount, error) {
	rows, err := r.pool.Query(ctx, `SELECT role, disabled, count(*) FROM users GROUP BY role, disabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var counts []models.UserCount
	for rows.Next() {
		var (
			c    models.UserCount
			role string
		)
		if err := rows.Scan(&role, &c.Disabled, &c.Count); err != nil {
			return nil, err
		}
		c.Role = models.Role(role)
		counts = append(counts, c)
	}
	return counts, rows.Err()
}

func (r *usersRepo) getUser(ctx context.Context, sql string, args ...any) (*models.User, error) {
	u, err := scanUser(r.pool.QueryRow(ctx, sql, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, serverErrors.ErrUserNotFound
	}
	return u, err
}

// scanUser читает строку с колонками userColumns. Email и роль в БД уже
// проверены (CHECK-ограничения), повторная валидация не нужна
func scanUser(row pgx.Row) (*models.User, error) {
	var (
		user           models.User
		rawEmail, role string
	)
	if err := row.Scan(&user.ID, &rawEmail, &user.PasswordHash, &role, &user.Disabled, &user.CreatedAt); err != nil {
		return nil, err
	}
	user.Email = models.Email(rawEmail)
	user.Role = models.Role(role)
	return &user, nil
}

func (r *usersRepo) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}
