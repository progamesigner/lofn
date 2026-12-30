package store_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/testpg"
)

func TestConcurrentOpen(t *testing.T) {
	dsn := testpg.URL(t)
	done := make(chan error, 2)
	for range 2 {
		go func() {
			s, err := store.Open(t.Context(), dsn)
			if err == nil {
				err = s.Close()
			}
			done <- err
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestRejectIncompatibleSchema(t *testing.T) {
	for _, version := range []int{1, 999} {
		dsn := testpg.URL(t)
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err = db.Exec("CREATE TABLE schema_version(version integer NOT NULL)"); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec("INSERT INTO schema_version VALUES($1)", version); err != nil {
			t.Fatal(err)
		}
		s, err := store.Open(t.Context(), dsn)
		if err == nil {
			s.Close()
			t.Errorf("accepted version %d", version)
		} else if !strings.Contains(err.Error(), "version") {
			t.Error(err)
		}
		var tables int
		if err := db.QueryRow("SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()").Scan(&tables); err != nil || tables != 1 {
			t.Errorf("tables=%d err=%v", tables, err)
		}
	}
}
