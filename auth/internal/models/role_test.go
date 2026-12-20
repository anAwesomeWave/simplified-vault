package models

import (
	"errors"
	"slices"
	"strings"
	"testing"

	serverErrors "github.com/anAwesomeWave/simplified-vault/auth/internal/server_errors"
)

// Матрица ролей - часть контракта с gateway и фронтендом
func TestRoleMatrix(t *testing.T) {
	want := map[Role][]string{
		RoleAdmin:   {"secrets:create", "secrets:manage", "secrets:read", "users:manage", "users:read"},
		RoleUser:    {"secrets:create", "secrets:manage", "secrets:read"},
		RoleReader:  {"secrets:read"},
		RoleAuditor: {"users:read"},
	}
	if len(Roles()) != len(want) {
		t.Fatalf("Roles() = %v", Roles())
	}
	for role, perms := range want {
		if got := role.PermissionStrings(); !slices.Equal(got, perms) {
			t.Errorf("%s permissions = %v, want %v", role, got, perms)
		}
		for _, p := range []Permission{PermSecretsCreate, PermSecretsRead, PermSecretsManage, PermUsersRead, PermUsersManage} {
			if role.Has(p) != slices.Contains(perms, string(p)) {
				t.Errorf("%s.Has(%s) = %v", role, p, role.Has(p))
			}
		}
	}
	if DefaultRole != RoleUser {
		t.Errorf("DefaultRole = %q, want user", DefaultRole)
	}
}

func TestPermissionsSortedAndCopied(t *testing.T) {
	for _, r := range Roles() {
		if !slices.IsSorted(r.PermissionStrings()) {
			t.Errorf("%s permissions are not sorted", r)
		}
	}
	p := RoleAdmin.Permissions()
	p[0] = "hacked"
	if RoleAdmin.Permissions()[0] == "hacked" {
		t.Fatal("Permissions must return a copy")
	}
}

func TestParseRole(t *testing.T) {
	for _, r := range Roles() {
		if got, err := ParseRole(string(r)); err != nil || got != r {
			t.Errorf("ParseRole(%q) = %q, %v", r, got, err)
		}
	}
	for _, s := range []string{"", "Admin", "root", " user"} {
		if _, err := ParseRole(s); !errors.Is(err, serverErrors.ErrInvalidRole) {
			t.Errorf("ParseRole(%q) err = %v, want ErrInvalidRole", s, err)
		}
		if Role(s).Valid() || len(Role(s).Permissions()) != 0 {
			t.Errorf("unknown role %q must have no permissions", s)
		}
	}
}

func TestRoleInfos(t *testing.T) {
	infos := RoleInfos()
	var names []string
	for _, i := range infos {
		names = append(names, i.Role)
	}
	if !slices.Equal(names, []string{"admin", "user", "reader", "auditor"}) {
		t.Fatalf("roles order = %v", names)
	}
	// текст ErrInvalidRole перечисляет роли литералом (цикл импортов), сверяем
	if !strings.HasSuffix(serverErrors.ErrInvalidRole.Error(), strings.Join(names, ", ")) {
		t.Errorf("ErrInvalidRole = %q, want it to list %v", serverErrors.ErrInvalidRole, names)
	}
}
