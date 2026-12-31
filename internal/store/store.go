package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
)

//go:generate go tool jet -dsn=$DATABASE_URL -path=../db -skip-model -ignore-tables=schema_migrations

func init() {
	// Resolve tables through the connection's search_path.
	table.UseSchema("")
}

func Row(db interface{ QueryRow(string, ...any) *sql.Row }, stmt pg.Statement) *sql.Row {
	query, args := stmt.Sql()
	return db.QueryRow(query, args...)
}

func Ref(prefix, value string) pg.StringExpression {
	id := ID(prefix, value)
	if id == nil {
		return pg.CAST(pg.NULL).AS_UUID()
	}
	return pg.UUID(id)
}

const silence = 10 * time.Second

// conn fails when PostgreSQL stays silent, whichever query is waiting; a long reply keeps it alive.
type conn struct{ net.Conn }

func (c conn) Read(b []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(silence))
	n, err := c.Conn.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		_ = c.Close() // pgx may read again, which would start another wait
	}
	return n, err
}

func (c conn) Write(b []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(silence))
	return c.Conn.Write(b)
}

func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, errors.New("database URL is required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	// A vanished replica must lose its lock before callers give up at 5s.
	if _, ok := cfg.RuntimeParams["idle_in_transaction_session_timeout"]; !ok {
		cfg.RuntimeParams["idle_in_transaction_session_timeout"] = "3s"
	}
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: silence}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return conn{c}, nil
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(10)
	var version int
	v := table.SchemaVersion
	query, args := pg.SELECT(pg.MAX(v.Version)).FROM(v).Sql()
	if err := db.QueryRowContext(ctx, query, args...).Scan(&version); err != nil {
		_ = db.Close()
		return nil, err
	}
	if version != 2 {
		_ = db.Close()
		return nil, fmt.Errorf("unsupported database version %d", version)
	}
	return db, nil
}

func Unlocked(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	return db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// Begin serializes commands through commit.
func Begin(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := Unlocked(ctx, db)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint)`); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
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
	a := table.AuditEvent
	_, err := a.INSERT(a.TenantID, a.Actor, a.Action, a.Target).
		VALUES(ID("ten_", tenant), actor, action, target).Exec(tx)
	return err
}

func AuditMember(tx *sql.Tx, tenant, member, action, target string) error {
	var user string
	m := table.Membership
	if err := Row(tx, pg.SELECT(pg.String("usr_").CONCAT(m.UserID)).FROM(m).
		WHERE(m.TenantID.EQ(Ref("ten_", tenant)).AND(m.ID.EQ(Ref("", member))))).Scan(&user); err != nil {
		return err
	}
	return Audit(tx, tenant, user, action, target)
}

func Invite(tx *sql.Tx, tenant, creator, recovery string) (string, error) {
	t, m, u := ID("ten_", tenant), ID("", creator), ID("usr_", recovery)
	if tenant != "" && t == nil || creator != "" && m == nil || recovery != "" && u == nil {
		return "", errors.New("invalid invite ID")
	}
	i := table.Invite
	if _, err := i.DELETE().WHERE(i.TenantID.IS_NOT_DISTINCT_FROM(Ref("ten_", tenant)).AND(i.Expires.LT_EQ(pg.NOW()))).Exec(tx); err != nil {
		return "", err
	}
	code := Code(tenant)
	_, err := i.INSERT(i.Hash, i.TenantID, i.Creator, i.Recovery).VALUES(Hash(code), t, m, u).Exec(tx)
	if err != nil {
		return "", err
	}
	if creator == "" {
		return code, Audit(tx, tenant, "cli", "invite", recovery)
	}
	return code, AuditMember(tx, tenant, creator, "invite", recovery)
}
