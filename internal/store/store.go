package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct {
	db *sql.DB
}

func Open(ctx context.Context, dsn string) (*Store, error) {
	if dsn == "" {
		return nil, errors.New("LOFN_DATABASE_URL is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	s := &Store{db: db}
	if err := s.prepare(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) DB() *sql.DB { return s.db }

// Begin serializes commands through commit, including schema creation.
func Begin(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	return begin(ctx, db, false)
}

func begin(ctx context.Context, db *sql.DB, migrating bool) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if migrating {
		if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint)`); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Store) prepare(ctx context.Context) error {
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var empty bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = current_schema()::regnamespace)`).Scan(&empty); err != nil {
		return err
	}
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	version := 1
	if !empty {
		if err := tx.QueryRowContext(ctx, "SELECT max(version) FROM schema_version").Scan(&version); err != nil {
			return err
		}
		if version == 1 {
			return errors.New("database version 1 (Lofn v0.1.0) is incompatible; use an empty database")
		}
		if version < 1 || version > len(files)+1 {
			return fmt.Errorf("unsupported database version %d, latest is %d", version, len(files)+1)
		}
	}
	for i, file := range files {
		n := i + 2
		if !strings.HasPrefix(file.Name(), fmt.Sprintf("%03d_", n)) {
			return fmt.Errorf("unexpected migration %s", file.Name())
		}
		if n <= version {
			continue
		}
		data, err := migrations.ReadFile("migrations/" + file.Name())
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(data)); err != nil {
			return fmt.Errorf("migration %s: %w", file.Name(), err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version(version) VALUES ($1)", n); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ID rejects alternate spellings so a public ID has only one representation.
func ID(prefix, value string) *uuid.UUID {
	raw, ok := strings.CutPrefix(value, prefix)
	id, err := uuid.Parse(raw)
	if !ok || err != nil || id.String() != raw {
		return nil
	}
	return &id
}

func Hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func Code(tenant string) string { return tenant + "." + rand.Text() }

func Tenant(code string) string {
	tenant, _, _ := strings.Cut(code, ".")
	return tenant
}

func Audit(tx *sql.Tx, tenant, actor, action, target string) error {
	_, err := tx.Exec("INSERT INTO audit_event(tenant_id,actor,action,target) VALUES($1,$2,$3,$4)", ID("ten_", tenant), actor, action, target)
	return err
}

func AuditMember(tx *sql.Tx, tenant, member, action, target string) error {
	var user string
	if err := tx.QueryRow("SELECT 'usr_'||user_id FROM membership WHERE tenant_id=$1 AND id=$2", ID("ten_", tenant), member).Scan(&user); err != nil {
		return err
	}
	return Audit(tx, tenant, user, action, target)
}

func Invite(tx *sql.Tx, tenant, creator, recovery string) (string, error) {
	t, m, u := ID("ten_", tenant), ID("", creator), ID("usr_", recovery)
	if tenant != "" && t == nil || creator != "" && m == nil || recovery != "" && u == nil {
		return "", errors.New("invalid invite ID")
	}
	if _, err := tx.Exec("DELETE FROM invite WHERE tenant_id IS NOT DISTINCT FROM $1 AND expires<=now()", t); err != nil {
		return "", err
	}
	code := Code(tenant)
	_, err := tx.Exec("INSERT INTO invite(hash,tenant_id,creator,recovery) VALUES($1,$2,$3,$4)", Hash(code), t, m, u)
	if err != nil {
		return "", err
	}
	if creator == "" {
		return code, Audit(tx, tenant, "cli", "invite", recovery)
	}
	return code, AuditMember(tx, tenant, creator, "invite", recovery)
}
