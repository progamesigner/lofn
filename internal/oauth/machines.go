package oauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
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
	err = tx.QueryRow(`WITH code AS (DELETE FROM enrollment_code WHERE tenant_id=$1 AND hash=$2 AND expires>now() RETURNING *)
 INSERT INTO instance(tenant_id,creator,name,services,public_key)
 SELECT tenant_id,creator,name,services,$3 FROM code RETURNING creator,'ins_'||id`, store.ID("ten_", t), store.Hash(in.Code), data).Scan(&creator, &id)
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
	err := tx.QueryRow(`SELECT i.public_key,i.name FROM instance i JOIN membership m ON m.tenant_id=i.tenant_id AND m.id=i.creator
 WHERE i.tenant_id=$1 AND i.id=$2 AND i.revoked_at IS NULL AND m.revoked_at IS NULL AND i.services ? $3`, store.ID("ten_", t), store.ID("ins_", id), resource).Scan(&data, &name)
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
	now := time.Now().Unix()
	if j.Claims(key.Key, &c) != nil || c.Subject != c.Issuer || c.Audience != s.cfg.Issuer || c.ID == "" || c.Expires <= now || c.Expires > now+60 || f.Has("client_id") && f.Get("client_id") != c.Issuer {
		return c, invalidClient
	}
	if _, err = tx.Exec("DELETE FROM assertion WHERE expires<=$1", time.Unix(now, 0)); err != nil {
		return c, err
	}
	res, err := tx.Exec("INSERT INTO assertion(issuer,jti,expires) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", c.Issuer, c.ID, time.Unix(c.Expires, 0))
	if err != nil {
		return c, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return c, err
	}
	if n == 0 {
		return c, invalidClient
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
	tx, err := store.Begin(r.Context(), s.db)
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
