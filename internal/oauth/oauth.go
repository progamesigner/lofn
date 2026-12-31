package oauth

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	pg "github.com/go-jet/jet/v2/postgres"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/netguard"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/token"
	"github.com/progamesigner/lofn/internal/web"
)

const (
	registrationTTL   = 24 * time.Hour
	maxClients        = 1000
	registrationBurst = 20
)

type Service struct {
	Scopes []string        `json:"scopes"`
	Key    jose.JSONWebKey `json:"key"`
}

type Config struct {
	Issuer   string             `json:"issuer"`
	Services map[string]Service `json:"services"`
	Apps     map[string]Client  `json:"apps"`
}

type Server struct {
	db      *sql.DB
	cfg     Config
	fetch   *http.Client
	web     *web.Server
	signing jose.JSONWebKey
	keys    jose.JSONWebKeySet
}

func New(db *sql.DB, cfg Config, keys jose.JSONWebKeySet) (*Server, error) {
	if len(keys.Keys) == 0 || keys.Keys[0].IsPublic() {
		return nil, errors.New("first signing key must be private")
	}
	s := &Server{db: db, cfg: cfg, fetch: netguard.Client(10 * time.Second), signing: keys.Keys[0]}
	for _, k := range keys.Keys {
		if k.KeyID == "" || len(s.keys.Key(k.KeyID)) != 0 || !token.Public(k.Public()) {
			return nil, errors.New("expected unique P-256 signing keys with kid")
		}
		s.keys.Keys = append(s.keys.Keys, k.Public())
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || cfg.Issuer != "https://"+u.Host {
		return nil, errors.New("expected HTTPS issuer origin")
	}
	var services []string
	for id, v := range cfg.Services {
		if !strings.HasPrefix(id, "https://") || !token.Public(v.Key) || len(v.Scopes) == 0 {
			return nil, errors.New("invalid service")
		}
		services = append(services, id)
	}
	for id, c := range cfg.Apps {
		if id == "" || strings.HasPrefix(id, "rc_") || strings.Contains(id, ":") || len(c.RedirectURIs) == 0 || slices.ContainsFunc(c.RedirectURIs, func(uri string) bool { return !validRedirect(uri) }) {
			return nil, errors.New("invalid first-party app")
		}
	}
	slices.Sort(services)
	s.web, err = web.New(db, cfg.Issuer, services)
	return s, err
}

func (s *Server) Routes(mux *http.ServeMux) {
	s.web.Routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.db.PingContext(r.Context()) != nil {
			w.WriteHeader(503)
		}
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.keys)
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.serverMetadata)
	mux.HandleFunc("POST /oauth/register", s.register)
	mux.HandleFunc("GET /oauth/authorize", s.authorize)
	s.web.Handle(mux, "GET /oauth/authorize/continue", s.continueAuth)
	s.web.Handle(mux, "POST /oauth/authorize", s.consent)
	mux.HandleFunc("POST /oauth/token", s.token)
	mux.HandleFunc("POST /oauth/introspect", s.introspect)
	mux.HandleFunc("POST /v1/enroll", s.enroll)
}

type Client struct {
	ID           string   `json:"client_id" yaml:"-"`
	Name         string   `json:"client_name" yaml:"client_name"`
	RedirectURIs []string `json:"redirect_uris" yaml:"redirect_uris"`
	secretHash   string
}

func random(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) serverMetadata(w http.ResponseWriter, r *http.Request) {
	var scopes []string
	for _, svc := range s.cfg.Services {
		for _, v := range svc.Scopes {
			if !slices.Contains(scopes, v) {
				scopes = append(scopes, v)
			}
		}
	}
	slices.Sort(scopes)
	iss := s.cfg.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                           iss,
		"jwks_uri":                         iss + "/.well-known/jwks.json",
		"introspection_endpoint":           iss + "/oauth/introspect",
		"authorization_endpoint":           iss + "/oauth/authorize",
		"token_endpoint":                   iss + "/oauth/token",
		"registration_endpoint":            iss + "/oauth/register",
		"response_types_supported":         []string{"code"},
		"grant_types_supported":            []string{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"},
		"token_endpoint_auth_methods_supported":            []string{"none", "client_secret_post", "client_secret_basic", "private_key_jwt"},
		"scopes_supported":                                 scopes,
		"client_id_metadata_document_supported":            true,
		"authorization_response_iss_parameter_supported":   true,
	})
}

func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "#") || !validURLHost(u) {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return isLoopback(u.Hostname())
	}
	return false
}

func isLoopback(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

func validURLHost(u *url.URL) bool {
	if u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		_, err := strconv.ParseUint(port, 10, 16)
		return err == nil
	}
	return true
}

func clientName(name string) string {
	if len(name) <= 100 {
		return name
	}
	end := 100
	for !utf8.RuneStart(name[end]) {
		end--
	}
	return name[:end]
}

func hasGrant() pg.BoolExpression {
	g := table.OAuthGrant
	return pg.EXISTS(pg.SELECT(g.ID).FROM(g).WHERE(g.ClientID.EQ(table.OAuthClient.ID).AND(g.RevokedAt.IS_NULL())))
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": "body must be JSON"})
		return
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 || slices.ContainsFunc(in.RedirectURIs, func(u string) bool { return !validRedirect(u) }) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri", "error_description": "redirect_uris must be 1 to 10 https or localhost URLs"})
		return
	}
	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "Unnamed client"
	}
	name = clientName(name)
	method := in.AuthMethod
	if method == "" {
		method = "none"
	}
	if method != "none" && method != "client_secret_post" && method != "client_secret_basic" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic"})
		return
	}
	tx, err := store.Begin(r.Context(), s.db)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	defer tx.Rollback()
	now := time.Now()
	client := table.OAuthClient
	if _, err := client.DELETE().WHERE(client.CreatedAt.LT_EQ(pg.TimestampzT(now.Add(-registrationTTL))).AND(pg.NOT(hasGrant()))).
		ExecContext(r.Context(), tx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	var n, recent int
	burst := pg.CASE().WHEN(client.CreatedAt.GT(pg.TimestampzT(now.Add(-time.Minute)))).THEN(client.ID)
	query, args := pg.SELECT(pg.COUNT(client.ID), pg.COUNT(burst)).FROM(client).Sql()
	if err := tx.QueryRowContext(r.Context(), query, args...).Scan(&n, &recent); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if recent >= registrationBurst {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	if n >= maxClients {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_metadata", "error_description": "too many registered clients"})
		return
	}
	var id string
	secret, secretHash := "", ""
	if method != "none" {
		secret = random("rcs_", 32)
		secretHash = store.Hash(secret)
	}
	uris, _ := json.Marshal(in.RedirectURIs)
	query, args = client.INSERT(client.SecretHash, client.Name, client.RedirectUris, client.CreatedAt).
		VALUES(secretHash, name, uris, now).RETURNING(pg.String("rc_").CONCAT(client.ID)).Sql()
	if err := tx.QueryRowContext(r.Context(), query, args...).Scan(&id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	out := map[string]any{
		"client_id": id, "client_name": name, "redirect_uris": in.RedirectURIs, "client_id_issued_at": now.Unix(),
		"token_endpoint_auth_method": method, "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	}
	if secret != "" {
		out["client_secret"], out["client_secret_expires_at"] = secret, 0
	}
	writeJSON(w, http.StatusCreated, out)
}

func isMetadataURL(id string) bool {
	u, err := url.Parse(id)
	if err != nil || !validURLHost(u) || u.Path == "" || u.Path == "/" || strings.Contains(id, "#") {
		return false
	}
	return u.Scheme == "https"
}

var errClientLookup = errors.New("client database unavailable")

func (s *Server) client(r *http.Request, id string) (Client, error) {
	if c, ok := s.cfg.Apps[id]; ok {
		c.ID = id
		return c, nil
	}
	if isMetadataURL(id) {
		if r.Method == http.MethodGet {
			return s.metadataClient(r, id)
		}
		return Client{ID: id}, nil
	}
	var c Client
	var uris []byte
	c.ID = id
	client := table.OAuthClient
	query, args := pg.SELECT(client.Name, client.RedirectUris, client.SecretHash).FROM(client).
		WHERE(client.ID.EQ(store.Ref("rc_", id)).AND(client.CreatedAt.GT(pg.TimestampzT(time.Now().Add(-registrationTTL))).OR(hasGrant()))).Sql()
	err := s.db.QueryRowContext(r.Context(), query, args...).Scan(&c.Name, &uris, &c.secretHash)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, errors.New("unknown client_id")
	}
	if err != nil || json.Unmarshal(uris, &c.RedirectURIs) != nil {
		return Client{}, errClientLookup
	}
	return c, nil
}

func (s *Server) metadataClient(r *http.Request, id string) (Client, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, id, nil)
	if err != nil {
		return Client{}, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := s.fetch.Do(req)
	if err != nil {
		return Client{}, fmt.Errorf("cannot fetch client metadata: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Client{}, fmt.Errorf("client metadata returned HTTP %d", res.StatusCode)
	}
	var c Client
	if err := json.NewDecoder(io.LimitReader(res.Body, 64*1024)).Decode(&c); err != nil {
		return Client{}, errors.New("client metadata is not JSON")
	}
	if c.ID != id {
		return Client{}, errors.New("client metadata client_id does not match its URL")
	}
	if len(c.RedirectURIs) == 0 || slices.ContainsFunc(c.RedirectURIs, func(u string) bool { return !validRedirect(u) }) {
		return Client{}, errors.New("client metadata redirect_uris must be https or localhost URLs")
	}
	if c.Name == "" {
		u, _ := url.Parse(id)
		c.Name = u.Host
	}
	c.Name = clientName(c.Name)
	return c, nil
}

func errorRedirect(redirectURI, state, iss, code, desc string) string {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", iss)
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	iss := s.cfg.Issuer
	c, err := s.client(r, q.Get("client_id"))
	if errors.Is(err, errClientLookup) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" && len(c.RedirectURIs) == 1 {
		redirect = c.RedirectURIs[0]
	}
	if !slices.Contains(c.RedirectURIs, redirect) {
		// Never redirect to an address the client did not register.
		http.Error(w, "redirect_uri is not registered for this client", 400)
		return
	}
	state := q.Get("state")
	fail := func(code, desc string) {
		http.Redirect(w, r, errorRedirect(redirect, state, iss, code, desc), http.StatusFound)
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "response_type must be code")
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		fail("invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	}
	resource := q.Get("resource")
	svc, ok := s.cfg.Services[resource]
	if !ok || len(q["resource"]) != 1 {
		fail("invalid_target", "one service required")
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	if len(scopes) == 0 {
		scopes = svc.Scopes
	}
	for _, scope := range scopes {
		if !slices.Contains(svc.Scopes, scope) {
			fail("invalid_scope", "unknown scope")
			return
		}
	}
	_, first := s.cfg.Apps[c.ID]
	u, _ := url.Parse(redirect)
	req := Request{ClientID: c.ID, ClientName: c.Name, RedirectHost: u.Host, Redirect: redirect, State: state, Challenge: q.Get("code_challenge"), Resource: resource, Scope: strings.Join(scopes, " "), First: first}
	data, err := json.Marshal(req)
	if err != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	var id string
	a := table.OAuthRequest
	expired := pg.CTE("expired").AS(a.DELETE().WHERE(a.Expires.LT_EQ(pg.NOW())))
	query, args := pg.WITH(expired)(a.INSERT(a.Data).VALUES(data).RETURNING(pg.String("ar_").CONCAT(a.ID))).Sql()
	if err = s.db.QueryRowContext(r.Context(), query, args...).Scan(&id); err != nil {
		http.Error(w, "database unavailable", 500)
		return
	}
	http.Redirect(w, r, "/oauth/authorize/continue?request="+id, 303)
}
