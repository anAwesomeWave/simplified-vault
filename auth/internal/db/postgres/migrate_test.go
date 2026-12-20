package postgres

import (
	"regexp"
	"slices"
	"testing"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

// CHECK users_role_valid в миграции должен разрешать ровно роли из models
func TestRBACMigrationMatchesRoles(t *testing.T) {
	sql, err := migrations.ReadFile("migrations/0002_rbac.sql")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`CHECK \(role IN \(([^)]*)\)\)`).FindSubmatch(sql)
	if m == nil {
		t.Fatal("role CHECK constraint not found in 0002_rbac.sql")
	}
	var got []string
	for _, q := range regexp.MustCompile(`'([a-z]+)'`).FindAllSubmatch(m[1], -1) {
		got = append(got, string(q[1]))
	}
	var want []string
	for _, r := range models.Roles() {
		want = append(want, r.String())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("CHECK roles = %v, models.Roles() = %v", got, want)
	}
}
