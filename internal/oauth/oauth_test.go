package oauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	virtual "github.com/descope/virtualwebauthn"
	pg "github.com/go-jet/jet/v2/postgres"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/testpg"
	"github.com/progamesigner/lofn/internal/token"
)

const (
	issuer   = "https://auth.example.org"
	service  = "https://hub.example.org/mcp"
	other    = "https://syn.example.org"
	redirect = "https://app.example.org/return"
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

type pair struct {
	t        *testing.T
	db       *sql.DB
	a, b     http.Handler
	one, two *Server
	keys     map[string]jose.JSONWebKey
}

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func key(t *testing.T) jose.JSONWebKey {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, e)
	return jose.JSONWebKey{Key: k, KeyID: rand.Text(), Algorithm: "ES256"}
}

func setup(t *testing.T) *pair {
	p := &pair{t: t, keys: map[string]jose.JSONWebKey{}}
	cfg := Config{Issuer: issuer, Apps: map[string]Client{"native": {Name: "Native", RedirectURIs: []string{redirect}}}, Services: map[string]Service{}}
	for _, id := range []string{service, other} {
		k := key(t)
		p.keys[id] = k
		cfg.Services[id] = Service{[]string{"read", "write"}, k.Public()}
	}
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key(t)}}
	dsn := testpg.URL(t)
	start := func() (*Server, http.Handler) {
		db, e := store.Open(t.Context(), dsn)
		check(t, e)
		t.Cleanup(func() { db.Close() })
		p.db = db
		s, e := New(p.db, cfg, keys)
		check(t, e)
		m := http.NewServeMux()
		s.Routes(m)
		return s, m
	}
	p.one, p.a = start()
	p.two, p.b = start()
	return p
}

type form = url.Values
type response = httptest.ResponseRecorder

func call(h http.Handler, path string, body any, cookies ...*http.Cookie) *response {
	method, raw, typ := "GET", "", ""
	switch v := body.(type) {
	case form:
		method, raw, typ = "POST", v.Encode(), "application/x-www-form-urlencoded"
	case string:
		method, raw, typ = "POST", v, "application/json"
	}
	r := httptest.NewRequest(method, issuer+path, strings.NewReader(raw))
	r.Header.Set("Content-Type", typ)
	r.Header.Set("Origin", issuer)
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *response, code int) *response {
	t.Helper()
	if w.Code != code {
		t.Fatalf("want %d got %d: %.200s", code, w.Code, w.Body.String())
	}
	return w
}

func field(t *testing.T, w *response, name string) string {
	t.Helper()
	var result map[string]any
	check(t, json.Unmarshal(w.Body.Bytes(), &result))
	v, ok := result[name].(string)
	if !ok || v == "" {
		t.Fatalf("missing %s", name)
	}
	return v
}

func (p *pair) invite(recovery string) string {
	tx, e := store.Begin(p.t.Context(), p.db)
	check(p.t, e)
	defer tx.Rollback()
	code, e := store.Invite(tx, "", "", recovery)
	check(p.t, e)
	check(p.t, tx.Commit())
	return code
}

type person struct {
	id     string
	auth   virtual.Authenticator
	cred   virtual.Credential
	cookie *http.Cookie
}

var rp = virtual.RelyingParty{Name: "Lofn", ID: "auth.example.org", Origin: issuer}

func (p *pair) begin(code, action string, u *person) (string, *http.Cookie) {
	t := p.t
	w := expect(t, call(p.a, "/passkey/begin", form{"action": {action}, "name": {"Alice"}, "code": {code}}, u.cookie), 200)
	cookie := w.Result().Cookies()[0]
	if action == "login" {
		opts, e := virtual.ParseAssertionOptions(w.Body.String())
		check(t, e)
		return virtual.CreateAssertionResponse(rp, u.auth, u.cred, *opts), cookie
	}
	opts, e := virtual.ParseAttestationOptions(w.Body.String())
	check(t, e)
	u.id = opts.UserID
	u.auth = virtual.NewAuthenticatorWithOptions(virtual.AuthenticatorOptions{UserHandle: []byte(u.id)})
	u.cred = virtual.NewCredential(virtual.KeyTypeEC2)
	return virtual.CreateAttestationResponse(rp, u.auth, u.cred, *opts), cookie
}

func (p *pair) passkey(code, action string, u *person) {
	raw, c := p.begin(code, action, u)
	w := expect(p.t, call(p.b, "/passkey/finish", raw, c, u.cookie), 204)
	u.cookie = w.Result().Cookies()[0]
}

func (p *pair) user() person {
	var u person
	p.passkey(p.invite(""), "register", &u)
	return u
}

func (p *pair) tenant(u person) string {
	w := expect(p.t, call(p.a, "/", form{"action": {"tenant"}, "name": {"personal"}}, u.cookie), 303)
	return strings.TrimPrefix(w.Header().Get("Location"), "/?tenant=")
}

func (p *pair) client() string {
	w := expect(p.t, call(p.a, "/oauth/register", `{"client_id":"native","kind":"user","client_name":"Native","redirect_uris":["`+redirect+`"]}`), 201)
	return field(p.t, w, "client_id")
}

func (p *pair) authorize(u person, tenant, client string) string {
	t := p.t
	sum := sha256.Sum256([]byte(verifier))
	q := form{"response_type": {"code"}, "client_id": {client}, "resource": {service}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "kind": {"user"}}
	w := expect(t, call(p.a, "/oauth/authorize?"+q.Encode(), nil, u.cookie), 303)
	path := w.Header().Get("Location")
	v := expect(t, call(p.b, path+"&tenant="+tenant, nil, u.cookie), 200)
	if !strings.Contains(v.Body.String(), "read write") {
		t.Fatal("missing scopes")
	}
	id := strings.TrimPrefix(path, "/oauth/authorize/continue?request=")
	w = expect(t, call(p.b, "/oauth/authorize", form{"request": {id}, "tenant": {tenant}, "action": {"approve"}, "kind": {"user"}, "name": {"Helper"}}, u.cookie), 303)
	target, e := url.Parse(w.Header().Get("Location"))
	check(t, e)
	return target.Query().Get("code")
}

func exchange(id, code string) form {
	return form{"client_id": {id}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "kind": {"user"}}
}

func refresh(id, raw string) form {
	return form{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {raw}, "kind": {"user"}}
}

func (p *pair) connect(u person, tenant, client string) *response {
	p.t.Helper()
	return expect(p.t, call(p.a, "/oauth/token", exchange(client, p.authorize(u, tenant, client))), 200)
}

func (p *pair) claims(w *response) token.Claims {
	c, e := token.Verify(field(p.t, w, "access_token"), p.one.keys, issuer, service)
	check(p.t, e)
	return c
}

func TestRestartDuringLoginAndAuthorization(t *testing.T) {
	p := setup(t)
	u := p.user()
	u.cookie = nil
	p.passkey("", "login", &u)
	tenant := p.tenant(u)
	expect(t, call(p.a, "/?tenant="+tenant, nil, u.cookie), 200)
	w := p.connect(u, tenant, "native")
	c := p.claims(w)
	if c.Kind != "user" || c.AuthTime == 0 || c.Subject != u.id {
		t.Fatal("wrong identity")
	}
	next := expect(t, call(p.b, "/oauth/token", refresh("native", field(t, w, "refresh_token"))), 200)
	if p.claims(next).AuthTime != c.AuthTime {
		t.Fatal("auth_time changed")
	}
}

func (p *pair) race(path string, a, b any, ca, cb *http.Cookie, status ...int) []*response {
	p.t.Helper()
	start := make(chan struct{})
	out := make(chan *response, 2)
	go func() { <-start; out <- call(p.a, path, a, ca) }()
	go func() { <-start; out <- call(p.b, path, b, cb) }()
	close(start)
	results := []*response{<-out, <-out}
	slices.SortFunc(results, func(a, b *response) int { return a.Code - b.Code })
	for i, w := range results {
		expect(p.t, w, status[i])
	}
	return results
}

func (p *pair) code(u person, tenant, action string) string {
	w := expect(p.t, call(p.a, "/", form{"tenant": {tenant}, "action": {action}, "service": {service}, "name": {"Laptop"}}, u.cookie), 200)
	m := regexp.MustCompile(`<code>([^<]+)</code>`).FindStringSubmatch(w.Body.String())
	if m == nil {
		p.t.Fatal("missing code")
	}
	return strings.TrimPrefix(m[1], issuer+"/invite?code=")
}

func enrollment(t *testing.T, code string, k jose.JSONWebKey) string {
	data, e := json.Marshal(map[string]any{"code": code, "key": k.Public()})
	check(t, e)
	return string(data)
}

func TestOneUseInviteEnrollmentAuthorizationAcrossServers(t *testing.T) {
	p := setup(t)
	code := p.invite("")
	a, ca := p.begin(code, "register", &person{})
	b, cb := p.begin(code, "register", &person{})
	ws := p.race("/passkey/finish", a, b, ca, cb, 204, 403)
	u := person{cookie: ws[0].Result().Cookies()[0]}
	tenant := p.tenant(u)
	code = p.code(u, tenant, "enroll")
	p.race("/v1/enroll", enrollment(t, code, key(t)), enrollment(t, code, key(t)), nil, nil, 201, 400)
	code = p.code(u, tenant, "invite")
	for _, cookie := range []*http.Cookie{u.cookie, p.user().cookie} {
		expect(t, call(p.a, "/invite", form{"code": {code}}, cookie), 303)
	}
	client := p.client()
	f := exchange(client, p.authorize(u, tenant, client))
	p.race("/oauth/token", f, f, nil, nil, 200, 400)
}

func TestRefreshRetryAcrossServers(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	for _, expired := range []bool{true, false} {
		client := p.client()
		old := refresh(client, field(t, p.connect(u, tenant, client), "refresh_token"))
		ws := p.race("/oauth/token", old, old, nil, nil, 200, 200)
		next := field(t, ws[0], "refresh_token")
		if next != field(t, ws[1], "refresh_token") || next == old.Get("refresh_token") {
			t.Fatal("divergent rotation")
		}
		if expired {
			o := table.OAuthToken
			_, e := o.UPDATE(o.Used).SET(pg.NOW().SUB(pg.INTERVAL(31, pg.SECOND))).
				WHERE(o.TenantID.EQ(store.Ref("ten_", tenant)).AND(o.Hash.EQ(pg.String(store.Hash(old.Get("refresh_token")))))).Exec(p.db)
			check(t, e)
		} else {
			w := expect(t, call(p.a, "/oauth/token", refresh(client, next)), 200)
			next = field(t, w, "refresh_token")
		}
		expect(t, call(p.b, "/oauth/token", old), 400)
		expect(t, call(p.a, "/oauth/token", refresh(client, next)), 400)
		p.active(field(t, ws[0], "access_token"), service, false)
	}
}

func assertion(t *testing.T, id, tenant string, key jose.JSONWebKey) form {
	raw, e := token.Sign(key, token.Claims{Issuer: id, Subject: id, Audience: issuer, Tenant: tenant})
	check(t, e)
	return form{"client_id": {id}, "client_assertion": {raw}, "client_assertion_type": {token.AssertionType}, "grant_type": {"client_credentials"}, "resource": {service}}
}

func (p *pair) active(raw, audience string, want bool) json.RawMessage {
	p.t.Helper()
	f := assertion(p.t, audience, "", p.keys[audience])
	f.Set("token", raw)
	w := expect(p.t, call(p.b, "/oauth/introspect", f), 200)
	var v struct {
		Active *bool
		Name   json.RawMessage
	}
	check(p.t, json.Unmarshal(w.Body.Bytes(), &v))
	if v.Active == nil || *v.Active != want {
		p.t.Fatalf("want active=%t", want)
	}
	expect(p.t, call(p.a, "/oauth/introspect", f), 401)
	return v.Name
}

func TestTokenBoundToService(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	raw := field(t, p.connect(u, tenant, "native"), "access_token")
	if _, e := token.Verify(raw, p.one.keys, issuer, other); e == nil {
		t.Fatal("accepted by another service")
	}
	if p.active(raw, service, true) != nil {
		t.Fatal("user introspection included name")
	}
	p.active(raw, other, false)
	expect(t, call(p.a, "/oauth/introspect", form{"token": {raw}}), 401)
	f := exchange("native", p.authorize(u, tenant, "native"))
	f.Set("resource", other)
	expect(t, call(p.b, "/oauth/token", f), 400)
}

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestDynamicAndMetadataAppsOnlyIssueAgent(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	meta := "https://app.example.org/client"
	for _, s := range []*Server{p.one, p.two} {
		s.fetch = &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"client_id":"` + meta + `","kind":"user","redirect_uris":["` + redirect + `"]}`))}, nil
		})}
	}
	for _, client := range []string{p.client(), meta} {
		w := p.connect(u, tenant, client)
		for range 2 {
			c := p.claims(w)
			if c.Kind != "agent" || !strings.HasPrefix(c.Subject, "agt_") || c.AuthTime != 0 {
				t.Fatal("unexpected identity")
			}
			f := refresh(client, field(t, w, "refresh_token"))
			f.Set("sub", u.id)
			w = expect(t, call(p.b, "/oauth/token", f), 200)
		}
	}
}

func (p *pair) machine(u person, tenant string) (string, jose.JSONWebKey) {
	k := key(p.t)
	w := expect(p.t, call(p.b, "/v1/enroll", enrollment(p.t, p.code(u, tenant, "enroll"), k)), 201)
	return field(p.t, w, "client_id"), k
}

func action(tenant, what, id string) form {
	return form{"tenant": {tenant}, "action": {what}, "id": {id}}
}

func (p *pair) join(owner, member person, tenant string) string {
	code := p.code(owner, tenant, "invite")
	expect(p.t, call(p.b, "/invite", form{"code": {code}}, member.cookie), 303)
	var id string
	m := table.Membership
	check(p.t, store.Row(p.db, m.SELECT(m.ID).WHERE(pg.AND(m.TenantID.EQ(store.Ref("ten_", tenant)), m.UserID.EQ(store.Ref("usr_", member.id)), m.RevokedAt.IS_NULL()))).Scan(&id))
	return id
}

func TestMachineServices(t *testing.T) {
	p := setup(t)
	owner, member := p.user(), p.user()
	tenant := p.tenant(owner)
	otherTenant := p.tenant(member)
	p.join(owner, member, tenant)
	id, k := p.machine(member, tenant)
	request := func(status int) *response {
		return expect(t, call(p.b, "/oauth/token", assertion(t, id, tenant, k)), status)
	}
	page := expect(t, call(p.a, "/?tenant="+tenant, nil, owner.cookie), 200).Body.String()
	if !strings.Contains(page, `value="`+service+`" checked`) || !strings.Contains(page, `value="services"`) {
		t.Fatal("missing machine service selection")
	}
	raw := field(t, request(200), "access_token")
	f := action(otherTenant, "services", id)
	f.Set("service", other)
	expect(t, call(p.a, "/", f, member.cookie), 403)
	f.Set("tenant", tenant)
	expect(t, call(p.a, "/", f, member.cookie), 403)
	p.active(raw, service, true)
	expect(t, call(p.a, "/", f, owner.cookie), 303)
	p.active(raw, service, false)
	request(401)
	f.Add("service", service)
	expect(t, call(p.a, "/", f, owner.cookie), 303)
	raw = field(t, request(200), "access_token")
	p.active(raw, service, true)
	p.two.cfg.Services[service] = Service{[]string{"read"}, p.two.cfg.Services[service].Key}
	p.active(raw, service, false)
}

func TestRevocationImmediatelyStopsExchangeAndIntrospection(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	for _, what := range []string{"grant", "revoke-agent"} {
		client := p.client()
		w := p.connect(u, tenant, client)
		c := p.claims(w)
		id := c.Grant
		if what == "revoke-agent" {
			id = c.Subject
		}
		raw := field(t, w, "access_token")
		p.active(raw, service, true)
		expect(t, call(p.a, "/", action(tenant, what, id), u.cookie), 303)
		p.active(raw, service, false)
		expect(t, call(p.b, "/oauth/token", refresh(client, field(t, w, "refresh_token"))), 400)
	}
	id, k := p.machine(u, tenant)
	f := assertion(t, id, tenant, k)
	ws := p.race("/oauth/token", f, f, nil, nil, 200, 401)
	raw := field(t, ws[0], "access_token")
	if name := p.active(raw, service, true); string(name) != `"Laptop"` {
		t.Fatalf("unexpected instance name %s", name)
	}
	expect(t, call(p.a, "/", action(tenant, "machine", id), u.cookie), 303)
	expect(t, call(p.b, "/oauth/token", assertion(t, id, tenant, k)), 401)
	p.active(raw, service, false)
	member := p.user()
	mid := p.join(u, member, tenant)
	agent := p.connect(member, tenant, p.client())
	user := p.connect(member, tenant, "native")
	id, k = p.machine(member, tenant)
	pending := p.code(member, tenant, "enroll")
	machine := expect(t, call(p.a, "/oauth/token", assertion(t, id, tenant, k)), 200)
	confirm := expect(t, call(p.b, "/?tenant="+tenant+"&remove="+mid, nil, u.cookie), 200)
	for _, v := range []string{"Helper", "Laptop"} {
		if !strings.Contains(confirm.Body.String(), v) {
			t.Fatal("missing " + v)
		}
	}
	expect(t, call(p.a, "/", action(tenant, "remove", mid), u.cookie), 303)
	for _, w := range []*response{agent, user, machine} {
		p.active(field(t, w, "access_token"), service, false)
	}
	expect(t, call(p.b, "/oauth/token", refresh("native", field(t, user, "refresh_token"))), 400)
	expect(t, call(p.b, "/v1/enroll", enrollment(t, pending, key(t))), 400)
	expect(t, call(p.b, "/oauth/token", assertion(t, id, tenant, k)), 401)
	mid = p.join(u, member, tenant)
	p.active(field(t, user, "access_token"), service, false)
	expect(t, call(p.a, "/", action(tenant, "promote", mid), u.cookie), 303)
	invite := p.code(member, tenant, "invite")
	expect(t, call(p.a, "/", action(tenant, "demote", mid), u.cookie), 303)
	expect(t, call(p.b, "/invite", form{"code": {invite}}, p.user().cookie), 403)
}

func TestTenantIsolation(t *testing.T) {
	p := setup(t)
	alice, bob, member := p.user(), p.user(), p.user()
	a, b := p.tenant(alice), p.tenant(bob)
	p.join(alice, member, a)
	client := p.client()
	wa := p.connect(alice, a, client)
	wb := p.connect(bob, b, client)
	c := p.claims(wb)
	machine, k := p.machine(alice, a)
	mb, _ := p.machine(bob, b)
	var mid, keyID string
	m, pk := table.Membership, table.Passkey
	check(t, store.Row(p.db, m.SELECT(m.ID).WHERE(m.TenantID.EQ(store.Ref("ten_", b)).AND(m.UserID.EQ(store.Ref("usr_", bob.id))))).Scan(&mid))
	check(t, store.Row(p.db, pk.SELECT(pg.ENCODE(pk.CredentialID, pg.String("hex"))).WHERE(pk.UserID.EQ(store.Ref("usr_", bob.id)))).Scan(&keyID))
	device := func(u person) string {
		var id string
		s := table.Session
		check(t, store.Row(p.db, s.SELECT(s.ID).WHERE(s.Hash.EQ(pg.String(store.Hash(u.cookie.Value))))).Scan(&id))
		return id
	}
	machineToken := expect(t, call(p.b, "/oauth/token", assertion(t, machine, a, k)), 200)
	people := []struct {
		name   string
		cookie *http.Cookie
		bearer string
	}{
		{"owner", alice.cookie, ""}, {"member", member.cookie, ""},
		{"user", nil, field(t, p.connect(alice, a, "native"), "access_token")},
		{"agent", nil, field(t, wa, "access_token")}, {"instance", nil, field(t, machineToken, "access_token")},
	}
	actions := map[string]string{"promote": mid, "demote": mid, "remove": mid, "grant": c.Grant, "machine": mb, "revoke-agent": c.Subject, "device": device(bob), "passkey": keyID}
	for _, actor := range people {
		t.Run(actor.name, func(t *testing.T) {
			request := func(method, path string, f form) *response {
				r := httptest.NewRequest(method, issuer+path, strings.NewReader(f.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", issuer)
				if actor.cookie != nil {
					r.AddCookie(actor.cookie)
				} else {
					r.Header.Set("Authorization", "Bearer "+actor.bearer)
				}
				w := httptest.NewRecorder()
				p.a.ServeHTTP(w, r)
				return w
			}
			for _, path := range []string{"/?tenant=" + b, "/?tenant=" + b + "&remove=" + mid} {
				w := request("GET", path, nil)
				if actor.cookie != nil {
					expect(t, w, 403)
				}
				for _, value := range []string{mid, mb, c.Subject, c.Grant, keyID, "Laptop", "Helper"} {
					if strings.Contains(w.Body.String(), value) {
						t.Fatal("cross-tenant read")
					}
				}
			}
			for _, tenant := range []string{a, b} {
				for op, id := range actions {
					expect(t, request("POST", "/", action(tenant, op, id)), 403)
				}
			}
			for _, op := range []string{"invite", "enroll", "agent"} {
				f := action(b, op, "")
				f.Set("name", "test")
				f.Set("service", service)
				expect(t, request("POST", "/", f), 403)
			}
		})
	}
	g := table.OAuthGrant
	if _, err := g.UPDATE(g.Agent).SET(store.ID("agt_", p.claims(wa).Subject)).
		WHERE(g.TenantID.EQ(store.Ref("ten_", b)).AND(g.ID.EQ(store.Ref("gr_", c.Grant)))).Exec(p.db); err == nil {
		t.Fatal("cross-tenant foreign key")
	}
	p.active(field(t, wb, "access_token"), service, true)
}

func TestDatabaseAndLogsContainNoCredentials(t *testing.T) {
	var logs bytes.Buffer
	original := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(original)
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	client := p.client()
	code := p.authorize(u, tenant, client)
	invite := p.code(u, tenant, "invite")
	enroll := p.code(u, tenant, "enroll")
	_, challenge := p.begin("", "login", &u)
	secrets := []string{code, invite, enroll, u.cookie.Value, challenge.Value}
	dump := func() {
		t.Helper()
		name, schema := pg.StringColumn("tablename"), pg.StringColumn("schemaname")
		catalog := pg.NewTable("pg_catalog", "pg_tables", "", name, schema)
		query, args := catalog.SELECT(name).WHERE(schema.EQ(pg.StringExp(pg.Func("current_schema")))).Sql()
		rows, e := p.db.Query(query, args...)
		check(t, e)
		var tables []string
		for rows.Next() {
			var table string
			check(t, rows.Scan(&table))
			tables = append(tables, table)
		}
		check(t, rows.Err())
		if len(tables) == 0 {
			t.Fatal("empty schema")
		}
		for _, table := range tables {
			var data string
			rows := pg.NewTable("", table, "t")
			all := pg.CAST(pg.Func("json_agg", pg.StringColumn("t"))).AS_TEXT()
			check(t, store.Row(p.db, rows.SELECT(pg.COALESCE(all, pg.String("")))).Scan(&data))
			for _, raw := range secrets {
				if strings.Contains(data, raw) || strings.Contains(logs.String(), raw) {
					t.Fatalf("credential exposed in %s or logs", table)
				}
			}
		}
	}
	dump()
	w := expect(t, call(p.a, "/oauth/token", exchange(client, code)), 200)
	for range 2 {
		raw := field(t, w, "refresh_token")
		secrets = append(secrets, raw, field(t, w, "access_token"))
		w = expect(t, call(p.b, "/oauth/token", refresh(client, raw)), 200)
	}
	secrets = append(secrets, field(t, w, "refresh_token"), field(t, w, "access_token"))
	dump()
}

func TestRecoveryAndSecurityChecks(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	agent := p.connect(u, tenant, p.client())
	id, k := p.machine(u, tenant)
	var mid, pk string
	m, keys := table.Membership, table.Passkey
	check(t, store.Row(p.db, m.SELECT(m.ID).WHERE(m.TenantID.EQ(store.Ref("ten_", tenant)))).Scan(&mid))
	check(t, store.Row(p.db, keys.SELECT(pg.ENCODE(keys.CredentialID, pg.String("hex"))).WHERE(keys.UserID.EQ(store.Ref("usr_", u.id)))).Scan(&pk))
	for _, f := range []form{action(tenant, "remove", mid), action(tenant, "demote", mid), action("", "passkey", pk)} {
		expect(t, call(p.a, "/", f, u.cookie), 403)
	}
	r := httptest.NewRequest("POST", issuer+"/", strings.NewReader(action(tenant, "invite", "").Encode()))
	r.AddCookie(u.cookie)
	r.Header.Set("Origin", "https://other.example.org")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	p.b.ServeHTTP(w, r)
	expect(t, w, 403)
	sessions := table.Session
	_, e := sessions.UPDATE(sessions.Verified).SET(pg.NOW().SUB(pg.INTERVAL(6, pg.MINUTE))).WHERE(sessions.UserID.EQ(store.Ref("usr_", u.id))).Exec(p.db)
	check(t, e)
	edit := action(tenant, "services", id)
	edit.Set("service", other)
	page := expect(t, call(p.a, "/?tenant="+tenant, edit, u.cookie), 403).Body.String()
	if !strings.Contains(page, "Verify your passkey again") || !strings.Contains(page, `value="login"`) {
		t.Error("missing passkey verification prompt")
	}
	for _, op := range []string{"invite", "agent", "enroll", "promote"} {
		f := action(tenant, op, mid)
		f.Set("name", "test")
		f.Set("service", service)
		expect(t, call(p.a, "/", f, u.cookie), 403)
	}
	add := expect(t, call(p.a, "/passkey/begin", form{"action": {"add"}}, u.cookie), 403)
	if add.Header().Get("Lofn-Reverify") != "true" {
		t.Error("missing passkey verification request")
	}
	q := form{"response_type": {"code"}, "client_id": {p.client()}, "resource": {service}, "code_challenge": {"test"}, "code_challenge_method": {"S256"}}
	_, request, _ := strings.Cut(expect(t, call(p.a, "/oauth/authorize?"+q.Encode(), nil), 303).Header().Get("Location"), "request=")
	page = expect(t, call(p.a, "/oauth/authorize", form{"request": {request}, "action": {"approve"}}, u.cookie), 200).Body.String()
	if !strings.Contains(page, `value="login"`) || !strings.Contains(page, request) {
		t.Error("missing passkey verification on consent")
	}
	p.passkey("", "login", &u)
	expect(t, call(p.a, "/?tenant="+tenant, nil, u.cookie), 200)
	old := u
	invite, enroll := p.code(u, tenant, "invite"), p.code(u, tenant, "enroll")
	p.passkey(p.invite(u.id), "recover", &u)
	expect(t, call(p.a, "/invite", form{"code": {invite}}, p.user().cookie), 403)
	expect(t, call(p.a, "/v1/enroll", enrollment(t, enroll, key(t))), 400)
	expect(t, call(p.a, "/", action(tenant, "invite", ""), old.cookie), 403)
	old.cookie = nil
	raw, c := p.begin("", "login", &old)
	expect(t, call(p.a, "/passkey/finish", raw, c), 403)
	p.active(field(t, agent, "access_token"), service, true)
	expect(t, call(p.b, "/oauth/token", assertion(t, id, tenant, k)), 200)
	u.auth.Options.UserNotVerified = true
	raw, c = p.begin("", "login", &u)
	expect(t, call(p.a, "/passkey/finish", raw, c, u.cookie), 403)
}

func TestFormPostsPreserveSameOrigin(t *testing.T) {
	p := setup(t)
	w := expect(t, call(p.a, "/invite?code="+p.invite(""), nil), 200)
	if w.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatal("form submissions need the issuer Origin")
	}
}

func TestSigningKeyRotation(t *testing.T) {
	p := setup(t)
	old, next := p.one.signing, key(t)
	cfg := p.one.cfg
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{next, old.Public()}}
	s, e := New(p.db, cfg, keys)
	check(t, e)
	mux := http.NewServeMux()
	s.Routes(mux)
	w := expect(t, call(mux, "/.well-known/jwks.json", nil), 200)
	var public jose.JSONWebKeySet
	check(t, json.Unmarshal(w.Body.Bytes(), &public))
	for _, k := range public.Keys {
		if !k.IsPublic() {
			t.Fatal("private JWKS")
		}
	}
	for _, k := range []jose.JSONWebKey{old, next} {
		raw, e := token.Sign(k, token.Claims{Issuer: issuer, Audience: service, Subject: "agt_example", Kind: "agent", Client: "client", Scope: "read", Tenant: "ten_example"})
		check(t, e)
		_, e = token.Verify(raw, public, issuer, service)
		check(t, e)
	}
}

func TestAssertionLifetimeAndIssuerAudience(t *testing.T) {
	p := setup(t)
	k := p.keys[service]
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, nil)
	check(t, e)
	for _, tc := range []struct {
		aud    any
		ttl    int64
		status int
	}{
		{issuer, 61, 401}, {issuer, 0, 401}, {issuer + "/oauth/token", 60, 401}, {[]string{issuer}, 60, 401}, {issuer, 60, 200},
	} {
		now := time.Now().Unix()
		raw, e := jwt.Signed(signer).Claims(map[string]any{"aud": tc.aud, "iss": service, "sub": service, "iat": now, "exp": now + tc.ttl, "jti": rand.Text()}).Serialize()
		check(t, e)
		f := form{"client_assertion_type": {token.AssertionType}, "client_assertion": {raw}, "token": {"invalid"}}
		expect(t, call(p.a, "/oauth/introspect", f), tc.status)
	}
}

func TestOnlyOneServerFinishesLogin(t *testing.T) {
	p := setup(t)
	u := p.user()
	u.cookie = nil
	raw, c := p.begin("", "login", &u)
	p.race("/passkey/finish", raw, raw, c, c, 204, 403)
}

func TestAddExcludesRegisteredPasskeys(t *testing.T) {
	p := setup(t)
	u := p.user()
	for _, action := range []string{"add", "recover"} {
		w := expect(t, call(p.a, "/passkey/begin", form{"action": {action}, "code": {p.invite(u.id)}}, u.cookie), 200)
		opts, e := virtual.ParseAttestationOptions(w.Body.String())
		check(t, e)
		if u.cred.IsExcludedForAttestation(*opts) != (action == "add") {
			t.Errorf("wrong exclusions for %s", action)
		}
	}
}

func TestRecoveryRevokesUserGrants(t *testing.T) {
	p := setup(t)
	u := p.user()
	a := p.connect(u, p.tenant(u), "native")
	b := p.connect(u, p.tenant(u), "native")
	p.passkey(p.invite(u.id), "recover", &u)
	for _, w := range []*response{a, b} {
		expect(t, call(p.a, "/oauth/token", refresh("native", field(t, w, "refresh_token"))), 400)
		p.active(field(t, w, "access_token"), service, false)
	}
}

func TestClockSkew(t *testing.T) {
	p := setup(t)
	now := time.Now().Unix()
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.keys[service]}, nil)
	check(t, e)
	raw, e := jwt.Signed(signer).Claims(token.Claims{Issuer: service, Subject: service, Audience: issuer, ID: rand.Text(), Issued: now + 10, Expires: now + 40}).Serialize()
	check(t, e)
	f := form{"client_assertion_type": {token.AssertionType}, "client_assertion": {raw}, "token": {"invalid"}}
	if call(p.a, "/oauth/introspect", f).Code != 200 {
		t.Error("rejected assertion from a fast clock")
	}
	signer, e = jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.one.signing}, new(jose.SignerOptions).WithType("at+jwt"))
	check(t, e)
	raw, e = jwt.Signed(signer).Claims(token.Claims{Issuer: issuer, Audience: service, Subject: "usr_test", Tenant: "ten_test", Scope: "read", Client: "native", Kind: "user", ID: rand.Text(), Issued: now + 10, Expires: now + 610}).Serialize()
	check(t, e)
	if _, e = token.Verify(raw, p.one.keys, issuer, service); e != nil {
		t.Error("rejected token from a fast clock")
	}
	j, e := token.Parse(assertion(t, service, "", p.keys[service]).Get("client_assertion"))
	check(t, e)
	var c token.Claims
	check(t, j.Claims(p.one.cfg.Services[service].Key.Key, &c))
	if c.Expires-c.Issued != 30 {
		t.Error("expected 30 second assertion")
	}
}

func TestAssertionsUseDatabaseClock(t *testing.T) {
	p := setup(t)
	f := assertion(t, service, "", p.keys[service])
	f.Set("token", "invalid")
	p.two.db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE FUNCTION clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$SELECT pg_catalog.clock_timestamp() + interval '31 seconds'$$",
		"SELECT set_config('search_path', current_schema() || ',pg_catalog', false)",
	} {
		_, e := p.two.db.Exec(q)
		check(t, e)
	}
	expect(t, call(p.b, "/oauth/introspect", f), 401)
	expect(t, call(p.a, "/oauth/introspect", f), 200)
}

func TestReadinessHasDeadline(t *testing.T) {
	p := setup(t)
	p.one.db.SetMaxOpenConns(1)
	c, e := p.one.db.Conn(t.Context())
	check(t, e)
	defer time.AfterFunc(8*time.Second, func() { c.Close() }).Stop()
	expect(t, call(p.a, "/healthz", nil), 200)
	expect(t, call(p.a, "/readyz", nil), 503)
	check(t, c.Close())
	expect(t, call(p.a, "/readyz", nil), 200)
}

func TestCleanupCannotAllowStalledReplay(t *testing.T) {
	p := setup(t)
	p.two.db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE FUNCTION clock_timestamp() RETURNS timestamptz LANGUAGE plpgsql AS $$DECLARE v timestamptz := pg_catalog.clock_timestamp(); BEGIN PERFORM pg_sleep(4); RETURN v; END$$",
		"SELECT set_config('search_path', current_schema() || ',pg_catalog', false)",
	} {
		_, e := p.two.db.Exec(q)
		check(t, e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.keys[service]}, nil)
	check(t, e)
	expires := time.Now().Unix() + 3
	raw, e := jwt.Signed(signer).Claims(token.Claims{Issuer: service, Subject: service, Audience: issuer, ID: rand.Text(), Expires: expires}).Serialize()
	check(t, e)
	f := form{"client_assertion_type": {token.AssertionType}, "client_assertion": {raw}, "token": {"invalid"}}
	expect(t, call(p.a, "/oauth/introspect", f), 200)
	replay := make(chan *response, 1)
	go func() { replay <- call(p.b, "/oauth/introspect", f) }()
	time.Sleep(time.Until(time.Unix(expires, 2e8)))
	next := assertion(t, service, "", p.keys[service])
	next.Set("token", "invalid")
	expect(t, call(p.a, "/oauth/introspect", next), 200)
	expect(t, <-replay, 401)
}

func TestMetadataFetchedOnlyAtAuthorization(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	const id = "https://app.example.org/client"
	calls := 0
	for _, s := range []*Server{p.one, p.two} {
		s.fetch = &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			calls++
			if calls > 1 {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"client_id":"` + id + `","redirect_uris":["` + redirect + `"]}`))}, nil
		})}
	}
	w := p.connect(u, tenant, id)
	expect(t, call(p.b, "/oauth/token", refresh(id, field(t, w, "refresh_token"))), 200)
	if calls != 1 {
		t.Fatalf("metadata fetched %d times", calls)
	}
}

func TestClientNamesStayUTF8(t *testing.T) {
	p := setup(t)
	const id = "https://app.example.org/client"
	name := strings.Repeat("台", 40)
	data := `{"client_id":"` + id + `","client_name":"` + name + `","redirect_uris":["` + redirect + `"]}`
	t.Run("register", func(t *testing.T) {
		w := expect(t, call(p.a, "/oauth/register", data), 201)
		if field(t, w, "client_name") != strings.Repeat("台", 33) {
			t.Fatal("bad registered name")
		}
	})
	t.Run("metadata", func(t *testing.T) {
		p.one.fetch = &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
		})}
		c, e := p.one.metadataClient(httptest.NewRequest("GET", issuer, nil), id)
		check(t, e)
		if c.Name != strings.Repeat("台", 33) {
			t.Fatal("bad metadata name")
		}
	})
}

func TestInsertsRemoveExpiredRows(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	client := p.client()
	create := func() {
		p.code(u, tenant, "invite")
		p.code(u, tenant, "enroll")
		p.connect(u, tenant, client)
	}
	create()
	tables := []pg.Table{table.OAuthCode, table.OAuthToken, table.Session, table.Invite, table.EnrollmentCode}
	expires := pg.TimestampzColumn("expires")
	past := pg.NOW().SUB(pg.INTERVAL(1, pg.MINUTE))
	for _, tbl := range tables {
		res, e := tbl.UPDATE(expires).SET(past).WHERE(pg.Bool(true)).Exec(p.db)
		check(t, e)
		n, e := res.RowsAffected()
		check(t, e)
		if n == 0 {
			t.Fatal("missing " + tbl.TableName())
		}
	}
	u.cookie = nil
	p.passkey("", "login", &u)
	create()
	r := table.OAuthRequest
	_, e := r.INSERT(r.Data, r.Expires).VALUES("{}", past).Exec(p.db)
	check(t, e)
	q := form{"response_type": {"code"}, "client_id": {client}, "resource": {service}, "code_challenge": {"test"}, "code_challenge_method": {"S256"}}
	expect(t, call(p.a, "/oauth/authorize?"+q.Encode(), nil, u.cookie), 303)
	for _, tbl := range append(tables, r) {
		var expired, live int
		count := func(cond pg.BoolExpression) pg.Expression { return pg.COUNT(pg.CASE().WHEN(cond).THEN(expires)) }
		check(t, store.Row(p.db, tbl.SELECT(count(expires.LT_EQ(pg.NOW())), count(expires.GT(pg.NOW())))).Scan(&expired, &live))
		if expired != 0 || live == 0 {
			t.Errorf("%s: %d expired, %d live", tbl.TableName(), expired, live)
		}
	}
}

func TestVerifyChecksAccessTokenEnvelope(t *testing.T) {
	p := setup(t)
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.one.signing}, new(jose.SignerOptions).WithType("at+jwt"))
	check(t, e)
	raw, e := jwt.Signed(signer).Claims(map[string]any{"iss": issuer, "aud": service, "exp": time.Now().Unix() + 600}).Serialize()
	check(t, e)
	_, e = token.Verify(raw, p.one.keys, issuer, service)
	check(t, e)
}

func TestMetadataAdvertisesES256(t *testing.T) {
	p := setup(t)
	w := expect(t, call(p.a, "/.well-known/oauth-authorization-server", nil), 200)
	var meta struct {
		Algorithms []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	}
	check(t, json.Unmarshal(w.Body.Bytes(), &meta))
	if !slices.Equal(meta.Algorithms, []string{"ES256"}) {
		t.Fatalf("algorithms %v", meta.Algorithms)
	}
}

func TestAuditActorsUseUserID(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	p.code(u, tenant, "invite")
	p.connect(u, tenant, p.client())
	p.machine(u, tenant)
	for _, action := range []string{"invite", "agent", "enroll", "enrolled", "connect"} {
		var actor string
		a := table.AuditEvent
		check(t, store.Row(p.db, a.SELECT(a.Actor).WHERE(a.TenantID.EQ(store.Ref("ten_", tenant)).AND(a.Action.EQ(pg.String(action))))).Scan(&actor))
		if actor != u.id {
			t.Errorf("%s actor %s", action, actor)
		}
	}
}

func TestRegistrationCleanup(t *testing.T) {
	p := setup(t)
	u := p.user()
	a, b := p.tenant(u), p.tenant(u)
	client := p.client()
	p.connect(u, a, client)
	w := p.connect(u, b, client)
	clientsTable, g := table.OAuthClient, table.OAuthGrant
	_, err := clientsTable.UPDATE(clientsTable.CreatedAt).SET(pg.NOW().SUB(pg.INTERVAL(25, pg.HOUR))).WHERE(pg.Bool(true)).Exec(p.db)
	check(t, err)
	for i, tenant := range []string{a, b} {
		_, err = g.UPDATE(g.RevokedAt, g.UpdatedAt).SET(pg.NOW(), pg.NOW()).WHERE(g.TenantID.EQ(store.Ref("ten_", tenant))).Exec(p.db)
		check(t, err)
		p.client()
		if i == 0 {
			expect(t, call(p.b, "/oauth/token", refresh(client, field(t, w, "refresh_token"))), 200)
		}
		var clients, grants int
		check(t, store.Row(p.db, clientsTable.SELECT(pg.COUNT(clientsTable.ID)).WHERE(clientsTable.ID.EQ(store.Ref("rc_", client)))).Scan(&clients))
		check(t, store.Row(p.db, g.SELECT(pg.COUNT(g.ID))).Scan(&grants))
		if clients != 1-i || grants != 2 {
			t.Fatalf("after %d revocations: %d clients, %d grants", i+1, clients, grants)
		}
	}
}

func TestCredentialConstraints(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	p.connect(u, tenant, p.client())
	p.code(u, tenant, "enroll")
	i, m, e, o := table.Invite, table.Membership, table.EnrollmentCode, table.OAuthToken
	for _, q := range []pg.Statement{
		i.INSERT(i.Hash, i.Creator).VALUES("missing tenant", pg.Func("uuidv7")),
		i.INSERT(i.Hash, i.TenantID, i.Creator, i.Recovery).QUERY(m.SELECT(pg.String("mixed"), m.TenantID, m.ID, m.UserID)),
		e.UPDATE(e.Services).SET("{}").WHERE(pg.Bool(true)),
		o.UPDATE(o.Used).SET(pg.NOW()).WHERE(pg.Bool(true)),
		o.UPDATE(o.RetryKey).SET([]byte("key")).WHERE(pg.Bool(true)),
	} {
		_, err := q.Exec(p.db)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Errorf("%s: expected CHECK violation, got %v", q.DebugSql(), err)
		}
	}
}

func TestRemovalPreviewWithUnknownMember(t *testing.T) {
	p := setup(t)
	u := p.user()
	tenant := p.tenant(u)
	expect(t, call(p.a, "/?tenant="+tenant+"&remove=unknown", nil, u.cookie), 200)
}
