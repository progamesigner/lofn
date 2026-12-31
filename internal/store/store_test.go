package store_test

import (
	"database/sql"
	"strings"
	"testing"

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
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
		v := table.SchemaVersion
		if _, err = v.UPDATE(v.Version).SET(version).WHERE(pg.Bool(true)).Exec(db); err != nil {
			t.Fatal(err)
		}
		s, err := store.Open(t.Context(), dsn)
		if err == nil {
			s.Close()
			t.Errorf("accepted version %d", version)
		} else if !strings.Contains(err.Error(), "version") {
			t.Error(err)
		}
		var got int
		if err := store.Row(db, v.SELECT(v.Version)).Scan(&got); err != nil || got != version {
			t.Errorf("version=%d err=%v", got, err)
		}
	}
}
