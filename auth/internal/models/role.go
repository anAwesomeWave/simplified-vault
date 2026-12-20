package models

import (
	"slices"

	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

// Permission - право на действие. Значения попадают в JWT (claim permissions)
// и проверяются gateway и auth, поэтому менять их можно только вместе с ними
type Permission string

const (
	PermSecretsCreate Permission = "secrets:create" // создавать секреты
	PermSecretsRead   Permission = "secrets:read"   // читать секреты по ссылке
	PermSecretsManage Permission = "secrets:manage" // просматривать и удалять свои секреты
	PermUsersRead     Permission = "users:read"     // смотреть пользователей и роли
	PermUsersManage   Permission = "users:manage"   // создавать пользователей, менять роли, блокировать
)

// Role - роль пользователя. Набор ролей фиксирован, права выводятся из роли
type Role string

const (
	RoleAdmin   Role = "admin"
	RoleUser    Role = "user"
	RoleReader  Role = "reader"
	RoleAuditor Role = "auditor"
)

// DefaultRole получает каждый, кто зарегистрировался сам (POST /auth/register)
const DefaultRole = RoleUser

// roleOrder - порядок ролей в ответах API. Список должен совпадать с CHECK
// users_role_valid в миграции 0002_rbac.sql (это проверяет тест в db/postgres)
var roleOrder = []Role{RoleAdmin, RoleUser, RoleReader, RoleAuditor}

// rolePermissions - матрица «роль → права», единственный источник истины.
// Списки отсортированы
var rolePermissions = map[Role][]Permission{
	RoleAdmin:   {PermSecretsCreate, PermSecretsManage, PermSecretsRead, PermUsersManage, PermUsersRead},
	RoleUser:    {PermSecretsCreate, PermSecretsManage, PermSecretsRead},
	RoleReader:  {PermSecretsRead},
	RoleAuditor: {PermUsersRead},
}

// Roles возвращает все роли в порядке для API
func Roles() []Role { return slices.Clone(roleOrder) }

// ParseRole проверяет, что строка - известная роль, иначе ErrInvalidRole.
// Регистр важен: "Admin" - не роль
func ParseRole(s string) (Role, error) {
	r := Role(s)
	if !r.Valid() {
		return "", serverErrors.ErrInvalidRole
	}
	return r, nil
}

// Valid сообщает, известна ли роль
func (r Role) Valid() bool {
	_, ok := rolePermissions[r]
	return ok
}

// Permissions возвращает отсортированную копию прав роли; для неизвестной роли - пустой список
func (r Role) Permissions() []Permission {
	return slices.Clone(rolePermissions[r])
}

// PermissionStrings - права роли строками (для JWT и JSON), отсортированы
func (r Role) PermissionStrings() []string {
	perms := rolePermissions[r]
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	return out
}

// Has сообщает, есть ли у роли право p
func (r Role) Has(p Permission) bool {
	return slices.Contains(rolePermissions[r], p)
}

func (r Role) String() string { return string(r) }

// RoleInfo - элемент ответа GET /auth/admin/roles
type RoleInfo struct {
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

// RoleInfos возвращает матрицу ролей для API
func RoleInfos() []RoleInfo {
	out := make([]RoleInfo, 0, len(roleOrder))
	for _, r := range roleOrder {
		out = append(out, RoleInfo{Role: string(r), Permissions: r.PermissionStrings()})
	}
	return out
}
