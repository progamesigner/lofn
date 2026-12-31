package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/token"
)

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
	case errors.Is(err, invalidClient):
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
	default:
		writeJSON(w, 500, map[string]string{"error": "server_error"})
	}
}

var invalidClient = errors.New("invalid client")

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		failure(w, sql.ErrNoRows)
		return
	}
	f := r.PostForm
	kind := f.Get("grant_type")
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	if kind != "client_credentials" {
		if kind != "authorization_code" && kind != "refresh_token" {
			writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
			return
		}
		c, err := s.client(r, id)
		if errors.Is(err, errClientLookup) {
			failure(w, err)
			return
		}
		if err != nil || c.secretHash != "" && subtle.ConstantTimeCompare([]byte(store.Hash(secret)), []byte(c.secretHash)) != 1 {
			failure(w, invalidClient)
			return
		}
	}
	begin := store.Begin
	if kind == "client_credentials" {
		begin = store.Unlocked
	}
	tx, err := begin(r.Context(), s.db)
	if err != nil {
		failure(w, err)
		return
	}
	defer tx.Rollback()
	var claims token.Claims
	var refresh string
	switch kind {
	case "client_credentials":
		claims, err = s.machine(tx, f)
	case "authorization_code":
		claims, refresh, err = s.exchangeCode(tx, id, f)
	case "refresh_token":
		claims, refresh, err = s.refresh(tx, id, f)
	}
	if err != nil {
		failure(w, err)
		return
	}
	claims.Issuer = s.cfg.Issuer
	access, err := token.Sign(s.signing, claims)
	if err != nil {
		failure(w, err)
		return
	}
	if err = tx.Commit(); err != nil {
		failure(w, err)
		return
	}
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 600, "scope": claims.Scope}
	if refresh != "" {
		out["refresh_token"] = refresh
	}
	writeJSON(w, 200, out)
}

func (s *Server) grant(tx *sql.Tx, t, id, client string, f url.Values) (token.Claims, error) {
	c := token.Claims{Tenant: t, Grant: id, Client: client}
	g, m, a := table.OAuthGrant, table.Membership, table.Agent
	var authTime time.Time
	subject := pg.COALESCE(pg.String("agt_").CONCAT(g.Agent), pg.String("usr_").CONCAT(m.UserID))
	clientID := pg.StringExp(pg.COALESCE(pg.String("rc_").CONCAT(g.ClientID), g.ExternalClient))
	err := store.Row(tx, pg.SELECT(g.Resource, g.Scope, subject, g.AuthTime).
		FROM(g.INNER_JOIN(m, m.TenantID.EQ(g.TenantID).AND(m.ID.EQ(g.MemberID))).
			LEFT_JOIN(a, a.TenantID.EQ(g.TenantID).AND(a.ID.EQ(g.Agent)))).
		WHERE(pg.AND(g.TenantID.EQ(store.Ref("ten_", t)), g.ID.EQ(store.Ref("gr_", id)), clientID.EQ(pg.String(client)),
			g.RevokedAt.IS_NULL(), m.RevokedAt.IS_NULL(), g.Agent.IS_NULL().OR(a.RevokedAt.IS_NULL())))).Scan(&c.Audience, &c.Scope, &c.Subject, &authTime)
	if err != nil {
		return c, err
	}
	_, first := s.cfg.Apps[client]
	if strings.HasPrefix(c.Subject, "usr_") != first {
		return c, sql.ErrNoRows
	}
	if first {
		c.Kind = "user"
		c.AuthTime = authTime.Unix()
	} else {
		c.Kind = "agent"
	}
	if f.Has("resource") && (len(f["resource"]) != 1 || f.Get("resource") != c.Audience) {
		return c, sql.ErrNoRows
	}
	return c, s.checkScope(c)
}

func (s *Server) checkScope(c token.Claims) error {
	for _, v := range strings.Fields(c.Scope) {
		if !slices.Contains(s.cfg.Services[c.Audience].Scopes, v) {
			return sql.ErrNoRows
		}
	}
	return nil
}

func revoke(tx *sql.Tx, c token.Claims) error {
	g := table.OAuthGrant
	if _, err := g.UPDATE(g.RevokedAt, g.UpdatedAt).SET(pg.NOW(), pg.NOW()).
		WHERE(pg.AND(g.TenantID.EQ(store.Ref("ten_", c.Tenant)), g.ID.EQ(store.Ref("gr_", c.Grant)), g.RevokedAt.IS_NULL())).Exec(tx); err != nil {
		return err
	}
	if err := store.Audit(tx, c.Tenant, c.Client, "replay", c.Grant); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return sql.ErrNoRows
}

func save(tx *sql.Tx, c token.Claims, raw string) error {
	o := table.OAuthToken
	if _, err := o.DELETE().WHERE(o.TenantID.EQ(store.Ref("ten_", c.Tenant)).AND(o.Expires.LT_EQ(pg.NOW()))).Exec(tx); err != nil {
		return err
	}
	_, err := o.INSERT(o.TenantID, o.Hash, o.GrantID).VALUES(store.ID("ten_", c.Tenant), store.Hash(raw), store.ID("gr_", c.Grant)).Exec(tx)
	return err
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *Server) exchangeCode(tx *sql.Tx, id string, f url.Values) (token.Claims, string, error) {
	raw := f.Get("code")
	t, h := store.Tenant(raw), store.Hash(raw)
	var grant, uri, challenge string
	var used bool
	o := table.OAuthCode
	match := o.TenantID.EQ(store.Ref("ten_", t)).AND(o.Hash.EQ(pg.String(h)))
	err := store.Row(tx, pg.SELECT(pg.String("gr_").CONCAT(o.GrantID), o.RedirectURI, o.Challenge, o.Used).
		FROM(o).WHERE(match.AND(o.Expires.GT(pg.NOW())))).Scan(&grant, &uri, &challenge, &used)
	if err != nil {
		return token.Claims{}, "", err
	}
	c, err := s.grant(tx, t, grant, id, f)
	if err != nil {
		return c, "", err
	}
	v := f.Get("code_verifier")
	sum := sha256.Sum256([]byte(v))
	if !verifierPattern.MatchString(v) || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || f.Has("redirect_uri") && f.Get("redirect_uri") != uri {
		return c, "", sql.ErrNoRows
	}
	if used {
		return c, "", revoke(tx, c)
	}
	if _, err = o.UPDATE(o.Used, o.UpdatedAt).SET(true, pg.NOW()).WHERE(match.AND(pg.NOT(o.Used))).Exec(tx); err != nil {
		return c, "", err
	}
	next := store.Code(t)
	return c, next, save(tx, c, next)
}

func successor(key []byte, raw string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("lofn/refresh/v1/" + raw))
	return store.Tenant(raw) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) refresh(tx *sql.Tx, id string, f url.Values) (token.Claims, string, error) {
	raw := f.Get("refresh_token")
	t, h := store.Tenant(raw), store.Hash(raw)
	var grant string
	var key []byte
	var recent, expired bool
	o := table.OAuthToken
	match := o.TenantID.EQ(store.Ref("ten_", t)).AND(o.Hash.EQ(pg.String(h)))
	clock := pg.TimestampzExp(pg.Func("clock_timestamp"))
	retry := pg.COALESCE(o.Used.GT_EQ(clock.SUB(pg.INTERVAL(30, pg.SECOND))), pg.Bool(false))
	err := store.Row(tx, pg.SELECT(pg.String("gr_").CONCAT(o.GrantID), o.RetryKey, retry, o.Expires.LT_EQ(clock)).
		FROM(o).WHERE(match).FOR(pg.UPDATE())).Scan(&grant, &key, &recent, &expired)
	if err != nil {
		return token.Claims{}, "", err
	}
	c, err := s.grant(tx, t, grant, id, f)
	if err != nil {
		return c, "", err
	}
	if key != nil {
		next := successor(key, raw)
		var unused bool
		if err = store.Row(tx, pg.SELECT(o.Used.IS_NULL()).FROM(o).
			WHERE(pg.AND(o.TenantID.EQ(store.Ref("ten_", t)), o.Hash.EQ(pg.String(store.Hash(next))), o.GrantID.EQ(store.Ref("gr_", grant))))).Scan(&unused); err != nil {
			return c, "", err
		}
		if recent && unused {
			return c, next, nil
		}
		return c, "", revoke(tx, c)
	}
	if expired {
		return c, "", sql.ErrNoRows
	}
	key = make([]byte, 32)
	rand.Read(key)
	if _, err = o.UPDATE(o.Used, o.RetryKey, o.UpdatedAt).SET(clock, key, pg.NOW()).
		WHERE(match.AND(o.Used.IS_NULL())).Exec(tx); err != nil {
		return c, "", err
	}
	next := successor(key, raw)
	return c, next, save(tx, c, next)
}
