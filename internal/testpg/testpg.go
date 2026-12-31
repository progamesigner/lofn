// Package testpg isolates each test in its own PostgreSQL schema.
package testpg

import (
	"crypto/rand"
	"database/sql"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/amacneil/dbmate/v2/pkg/dbmate"
	_ "github.com/amacneil/dbmate/v2/pkg/driver/postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func URL(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("LOFN_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Fatal("LOFN_TEST_POSTGRES_URL is required")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	name := "test_" + strings.ToLower(rand.Text())
	if _, err := db.Exec("CREATE SCHEMA " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + name + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	m := dbmate.New(u)
	m.MigrationsDir = []string{"../../migrations"}
	m.AutoDumpSchema = false
	m.UseMigrationLock = true
	m.Log = io.Discard
	if err := m.Migrate(); err != nil {
		t.Fatal(err)
	}
	return u.String()
}
