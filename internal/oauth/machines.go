package oauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	pg "github.com/go-jet/jet/v2/postgres"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/token"
)

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string          `json:"code"`
		Key  jose.JSONWebKey `json:"key"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil || !token.Public(in.Key) {
		failure(w, sql.ErrNoRows)
		return
	}
	data, err := json.Marshal(in.Key)
	if err != nil {
		failure(w, err)
		return
	}
	t := store.Tenant(in.Code)
	tx, err := store.Begin(r.Context(), s.db)
	if err != nil {
		failure(w, err)
		return
	}
	defer tx.Rollback()
	var creator, id string
	e, i := table.EnrollmentCode, table.Instance
	code := pg.CTE("code")
	consume := e.DELETE().WHERE(pg.AND(e.TenantID.EQ(store.Ref("ten_", t)), e.Hash.EQ(pg.String(store.Hash(in.Code))), e.Expires.GT(pg.NOW()))).
		RETURNING(e.TenantID, e.Creator, e.Name, e.Services)
	insert := i.INSERT(i.TenantID, i.Creator, i.Name, i.Services, i.PublicKey).
		QUERY(pg.SELECT(e.TenantID.From(code), e.Creator.From(code), e.Name.From(code), e.Services.From(code), pg.Json(string(data))).FROM(code)).
		RETURNING(i.Creator, pg.String("ins_").CONCAT(i.ID))
	err = store.Row(tx, pg.WITH(code.AS(consume))(insert)).Scan(&creator, &id)
	if err == nil {
		err = store.AuditMember(tx, t, creator, "enrolled", id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		failure(w, err)
		return
	}
	writeJSON(w, 201, map[string]string{"tenant": t, "client_id": id})
}

func instance(tx *sql.Tx, t, id, resource string) (jose.JSONWebKey, string, error) {
	var data []byte
	var name string
	var k jose.JSONWebKey
	i, m := table.Instance, table.Membership
	err := store.Row(tx, pg.SELECT(i.PublicKey, i.Name).
		FROM(i.INNER_JOIN(m, m.TenantID.EQ(i.TenantID).AND(m.ID.EQ(i.Creator)))).
		WHERE(pg.AND(i.TenantID.EQ(store.Ref("ten_", t)), i.ID.EQ(store.Ref("ins_", id)),
			i.RevokedAt.IS_NULL(), m.RevokedAt.IS_NULL(), pg.BoolExp(pg.Func("jsonb_exists", i.Services, pg.String(resource)))))).Scan(&data, &name)
	if err != nil {
		return k, "", err
	}
	return k, name, json.Unmarshal(data, &k)
}

func (s *Server) assertion(tx *sql.Tx, f url.Values, service bool) (token.Claims, error) {
	var c token.Claims
	if f.Get("client_assertion_type") != token.AssertionType {
		return c, invalidClient
	}
	j, err := token.Parse(f.Get("client_assertion"))
	if err != nil || j.UnsafeClaimsWithoutVerification(&c) != nil {
		return c, invalidClient
	}
	var key jose.JSONWebKey
	if service {
		svc, ok := s.cfg.Services[c.Issuer]
		if !ok {
			return c, invalidClient
		}
		key = svc.Key
	} else {
		key, _, err = instance(tx, c.Tenant, c.Issuer, f.Get("resource"))
		if errors.Is(err, sql.ErrNoRows) {
			return c, invalidClient
		}
		if err != nil {
			return c, err
		}
	}
	if j.Claims(key.Key, &c) != nil || c.Subject != c.Issuer || c.Audience != s.cfg.Issuer || c.ID == "" || f.Has("client_id") && f.Get("client_id") != c.Issuer {
		return c, invalidClient
	}
	a := table.Assertion
	// Read the shared clock after the insert, or cleanup could let a stalled replay through.
	var clock time.Time
	err = store.Row(tx, a.INSERT(a.Issuer, a.Jti, a.Expires).VALUES(c.Issuer, c.ID, time.Unix(c.Expires, 0)).
		ON_CONFLICT().DO_NOTHING().RETURNING(pg.Func("clock_timestamp"))).Scan(&clock)
	if errors.Is(err, sql.ErrNoRows) {
		return c, invalidClient
	}
	if err != nil {
		return c, err
	}
	now := clock.Unix()
	if c.Expires <= now || c.Expires > now+60 {
		return c, invalidClient
	}
	old := pg.SELECT(a.ID).FROM(a).WHERE(a.Expires.LT_EQ(pg.TimestampzT(time.Unix(now, 0)))).FOR(pg.UPDATE().SKIP_LOCKED())
	if _, err = a.DELETE().WHERE(a.ID.IN(old)).Exec(tx); err != nil {
		return c, err
	}
	return c, nil
}

func (s *Server) machine(tx *sql.Tx, f url.Values) (token.Claims, error) {
	resource := f.Get("resource")
	svc, ok := s.cfg.Services[resource]
	if !ok || len(f["resource"]) != 1 {
		return token.Claims{}, sql.ErrNoRows
	}
	a, err := s.assertion(tx, f, false)
	return token.Claims{Kind: "instance", Tenant: a.Tenant, Client: a.Issuer, Subject: a.Issuer, Audience: resource, Scope: strings.Join(svc.Scopes, " ")}, err
}

func (s *Server) introspect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil {
		failure(w, invalidClient)
		return
	}
	tx, err := store.Unlocked(r.Context(), s.db)
	if err != nil {
		failure(w, err)
		return
	}
	defer tx.Rollback()
	a, err := s.assertion(tx, r.PostForm, true)
	if err != nil {
		failure(w, err)
		return
	}
	c, verify := token.Verify(r.PostForm.Get("token"), s.keys, s.cfg.Issuer, a.Issuer)
	var name string
	active := false
	if verify == nil {
		if c.Kind == "instance" {
			_, name, err = instance(tx, c.Tenant, c.Subject, a.Issuer)
			if err == nil {
				err = s.checkScope(c)
			}
		} else {
			var g token.Claims
			g, err = s.grant(tx, c.Tenant, c.Grant, c.Client, url.Values{"resource": {a.Issuer}})
			if err == nil && g.Subject != c.Subject {
				err = sql.ErrNoRows
			}
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			failure(w, err)
			return
		}
		active = err == nil
	}
	if err = tx.Commit(); err != nil {
		failure(w, err)
		return
	}
	if !active {
		writeJSON(w, 200, map[string]bool{"active": false})
		return
	}
	writeJSON(w, 200, struct {
		Active bool   `json:"active"`
		Name   string `json:"name,omitempty"`
		token.Claims
	}{true, name, c})
}
