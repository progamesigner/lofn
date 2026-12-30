package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed schema.sql
var schema string

const schemaVersion = 1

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
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint)`); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Store) prepare(ctx context.Context) error {
	tx, err := Begin(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var empty bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = current_schema()::regnamespace)`).Scan(&empty); err != nil {
		return err
	}
	if empty {
		if _, err := tx.ExecContext(ctx, schema+fmt.Sprintf("INSERT INTO schema_version (version) VALUES (%d)", schemaVersion)); err != nil {
			return err
		}
		return tx.Commit()
	}
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&version); err != nil {
		return err
	}
	if version != schemaVersion {
		return fmt.Errorf("database schema is version %d, but this lofn needs %d", version, schemaVersion)
	}
	return nil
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
	_, err := tx.Exec("INSERT INTO audit_events(tenant_id,actor,action,target) VALUES(NULLIF($1,''),$2,$3,$4)", tenant, actor, action, target)
	return err
}

func AuditMember(tx *sql.Tx, tenant, member, action, target string) error {
	var user string
	if err := tx.QueryRow("SELECT user_id FROM memberships WHERE tenant_id=$1 AND id=$2", tenant, member).Scan(&user); err != nil {
		return err
	}
	return Audit(tx, tenant, user, action, target)
}

func Invite(tx *sql.Tx, tenant, creator, recovery string) (string, error) {
	if _, err := tx.Exec("DELETE FROM invites WHERE tenant_id IS NOT DISTINCT FROM NULLIF($1,'') AND expires<=now()", tenant); err != nil {
		return "", err
	}
	code := Code(tenant)
	_, err := tx.Exec("INSERT INTO invites(hash,tenant_id,creator,recovery) VALUES($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''))", Hash(code), tenant, creator, recovery)
	if err != nil {
		return "", err
	}
	if creator == "" {
		return code, Audit(tx, tenant, "cli", "invite", recovery)
	}
	return code, AuditMember(tx, tenant, creator, "invite", recovery)
}
