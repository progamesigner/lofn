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
	tx, err := store.Begin(r.Context(), s.db)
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
	err := tx.QueryRow(`SELECT g.resource,g.scope,coalesce('agt_'||g.agent,'usr_'||m.user_id),floor(extract(epoch FROM g.auth_time))::bigint
 FROM oauth_grant g JOIN membership m ON m.tenant_id=g.tenant_id AND m.id=g.member_id
 LEFT JOIN agent a ON a.tenant_id=g.tenant_id AND a.id=g.agent
 WHERE g.tenant_id=$1 AND g.id=$2 AND coalesce('rc_'||g.client_id,g.external_client)=$3 AND g.revoked_at IS NULL AND m.revoked_at IS NULL
 AND (g.agent IS NULL OR a.revoked_at IS NULL) FOR UPDATE OF g`, store.ID("ten_", t), store.ID("gr_", id), client).Scan(&c.Audience, &c.Scope, &c.Subject, &c.AuthTime)
	if err != nil {
		return c, err
	}
	_, first := s.cfg.Apps[client]
	if strings.HasPrefix(c.Subject, "usr_") != first {
		return c, sql.ErrNoRows
	}
	if first {
		c.Kind = "user"
	} else {
		c.Kind = "agent"
		c.AuthTime = 0
	}
	if f.Has("resource") && (len(f["resource"]) != 1 || f.Get("resource") != c.Audience) {
		return c, sql.ErrNoRows
	}
	for _, v := range strings.Fields(c.Scope) {
		if !slices.Contains(s.cfg.Services[c.Audience].Scopes, v) {
			return c, sql.ErrNoRows
		}
	}
	return c, nil
}

func revoke(tx *sql.Tx, c token.Claims) error {
	if _, err := tx.Exec("UPDATE oauth_grant SET revoked_at=now(),updated_at=now() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL", store.ID("ten_", c.Tenant), store.ID("gr_", c.Grant)); err != nil {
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
	if _, err := tx.Exec("DELETE FROM oauth_token WHERE tenant_id=$1 AND expires<=now()", store.ID("ten_", c.Tenant)); err != nil {
		return err
	}
	_, err := tx.Exec("INSERT INTO oauth_token(tenant_id,hash,grant_id) VALUES($1,$2,$3)", store.ID("ten_", c.Tenant), store.Hash(raw), store.ID("gr_", c.Grant))
	return err
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *Server) exchangeCode(tx *sql.Tx, id string, f url.Values) (token.Claims, string, error) {
	raw := f.Get("code")
	t, h := store.Tenant(raw), store.Hash(raw)
	var grant, uri, challenge string
	var used bool
	err := tx.QueryRow("SELECT 'gr_'||grant_id,redirect_uri,challenge,used FROM oauth_code WHERE tenant_id=$1 AND hash=$2 AND expires>now()", store.ID("ten_", t), h).Scan(&grant, &uri, &challenge, &used)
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
	if _, err = tx.Exec("UPDATE oauth_code SET used=true,updated_at=now() WHERE NOT used AND tenant_id=$1 AND hash=$2", store.ID("ten_", t), h); err != nil {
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
	err := tx.QueryRow(`SELECT 'gr_'||grant_id,retry_key,coalesce(used>=clock_timestamp()-interval '30 seconds',false),expires<=clock_timestamp()
 FROM oauth_token WHERE tenant_id=$1 AND hash=$2 FOR UPDATE`, store.ID("ten_", t), h).Scan(&grant, &key, &recent, &expired)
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
		if err = tx.QueryRow("SELECT used IS NULL FROM oauth_token WHERE tenant_id=$1 AND hash=$2 AND grant_id=$3", store.ID("ten_", t), store.Hash(next), store.ID("gr_", grant)).Scan(&unused); err != nil {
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
	if _, err = tx.Exec("UPDATE oauth_token SET used=clock_timestamp(),retry_key=$3,updated_at=now() WHERE used IS NULL AND tenant_id=$1 AND hash=$2", store.ID("ten_", t), h, key); err != nil {
		return c, "", err
	}
	next := successor(key, raw)
	return c, next, save(tx, c, next)
}
