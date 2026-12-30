package web

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/progamesigner/lofn/internal/store"
)

type Server struct {
	DB       *sql.DB
	Issuer   string
	Services []string
	wa       *webauthn.WebAuthn
}

func New(db *sql.DB, issuer string, services []string) (*Server, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "Lofn", RPID: u.Hostname(), RPOrigins: []string{issuer},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, err
	}
	return &Server{db, issuer, services, wa}, nil
}

type Session struct {
	User, ID, Name string
	Verified       time.Time
}

func (s Session) Fresh() bool { return time.Since(s.Verified) <= 5*time.Minute }

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie("__Host-" + name)
	if err != nil {
		return ""
	}
	return c.Value
}

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-" + name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func Current(tx *sql.Tx, r *http.Request) (Session, error) {
	var u Session
	err := tx.QueryRow(`SELECT 'usr_'||user_id,s.id,name,verified FROM session s JOIN "user" u ON u.id=s.user_id WHERE hash=$1 AND expires>now()`, store.Hash(cookie(r, "session"))).Scan(&u.User, &u.ID, &u.Name, &u.Verified)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, nil
	}
	return u, err
}

type Handler func(http.ResponseWriter, *http.Request, *sql.Tx, Session) error

func (s *Server) Handle(mux *http.ServeMux, pattern string, h Handler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
		if r.Method == "POST" && r.Header.Get("Origin") != s.Issuer {
			http.Error(w, "invalid origin", 403)
			return
		}
		// Read the bounded body before taking the shared transaction lock.
		if r.Method == "POST" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "invalid request", 400)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		tx, err := store.Begin(r.Context(), s.DB)
		if err == nil {
			defer tx.Rollback()
			var u Session
			u, err = Current(tx, r)
			if err == nil {
				err = h(w, r, tx, u)
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Unavailable or expired", 403)
		} else if err != nil {
			http.Error(w, "Request failed", 500)
		}
	})
}

func (s *Server) Routes(m *http.ServeMux) {
	s.Handle(m, "GET /{$}", s.home)
	s.Handle(m, "GET /invite", s.home)
	s.Handle(m, "POST /invite", s.accept)
	s.Handle(m, "POST /{$}", s.manage)
	s.Handle(m, "POST /passkey/begin", s.begin)
	s.Handle(m, "POST /passkey/finish", s.finish)
}

type user struct {
	ID, Name string
	Keys     []webauthn.Credential
}

func (u user) WebAuthnID() []byte { return []byte(u.ID) }

func (u user) WebAuthnName() string { return u.Name }

func (u user) WebAuthnDisplayName() string { return u.Name }

func (u user) WebAuthnCredentials() []webauthn.Credential { return u.Keys }

func load(tx *sql.Tx, id string) (user, error) {
	u := user{ID: id}
	if err := tx.QueryRow(`SELECT name FROM "user" WHERE id=$1`, store.ID("usr_", id)).Scan(&u.Name); err != nil {
		return u, err
	}
	rows, err := tx.Query("SELECT credential FROM passkey WHERE user_id=$1", store.ID("usr_", id))
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var k webauthn.Credential
		if err = rows.Scan(&data); err != nil {
			return u, err
		}
		if err = json.Unmarshal(data, &k); err != nil {
			return u, err
		}
		u.Keys = append(u.Keys, k)
	}
	return u, rows.Err()
}

type ceremony struct {
	Data                                           *webauthn.SessionData
	Action, ID, Name, Key, Session, Invite, Tenant string
}

func invite(tx *sql.Tx, tenant, hash string) (string, error) {
	var recovery string
	err := tx.QueryRow(`SELECT coalesce('usr_'||recovery,'') FROM invite WHERE tenant_id IS NOT DISTINCT FROM $1 AND hash=$2 AND expires>now()`, store.ID("ten_", tenant), hash).Scan(&recovery)
	return recovery, err
}

func (s *Server) begin(w http.ResponseWriter, r *http.Request, tx *sql.Tx, current Session) error {
	c := ceremony{Action: r.PostFormValue("action"), Key: r.PostFormValue("key"), Session: current.ID}
	var opts any
	var err error
	switch c.Action {
	case "login":
		opts, c.Data, err = s.wa.BeginDiscoverableLogin()
	case "add", "register", "recover":
		var u user
		if c.Action == "add" {
			if !current.Fresh() {
				return sql.ErrNoRows
			}
			u, err = load(tx, current.User)
		} else {
			code := r.PostFormValue("code")
			c.Invite = store.Hash(code)
			c.Tenant = store.Tenant(code)
			id, e := invite(tx, c.Tenant, c.Invite)
			if e != nil {
				return e
			}
			if c.Action == "recover" && id != "" {
				u, err = load(tx, id)
			} else if c.Action == "register" && id == "" && r.PostFormValue("name") != "" {
				u.Name = r.PostFormValue("name")
				err = tx.QueryRow("SELECT 'usr_'||uuidv7()").Scan(&u.ID)
			} else {
				return sql.ErrNoRows
			}
		}
		if err != nil {
			return err
		}
		c.ID, c.Name = u.ID, u.Name
		var options []webauthn.RegistrationOption
		if c.Action == "add" {
			options = append(options, webauthn.WithExclusions(webauthn.Credentials(u.Keys).CredentialDescriptors()))
		}
		opts, c.Data, err = s.wa.BeginRegistration(u, options...)
	default:
		return sql.ErrNoRows
	}
	if err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	id := rand.Text()
	if _, err = tx.Exec("DELETE FROM webauthn_session WHERE expires<=now()"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO webauthn_session(hash,data) VALUES($1,$2)", store.Hash(id), data); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	setCookie(w, "challenge", id, 300)
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(opts)
}

func consume(tx *sql.Tx, tenant, hash, id string) error {
	var recovery string
	if err := tx.QueryRow(`DELETE FROM invite WHERE tenant_id IS NOT DISTINCT FROM $1 AND hash=$2 AND expires>now() RETURNING coalesce('usr_'||recovery,'')`, store.ID("ten_", tenant), hash).Scan(&recovery); err != nil {
		return err
	}
	if recovery != "" && recovery != id {
		return sql.ErrNoRows
	}
	if tenant != "" {
		if _, err := tx.Exec("INSERT INTO membership(tenant_id,user_id,role) VALUES($1,$2,'member')", store.ID("ten_", tenant), store.ID("usr_", id)); err != nil {
			return err
		}
	}
	return store.Audit(tx, tenant, id, "accept", id)
}

func (s *Server) accept(w http.ResponseWriter, r *http.Request, tx *sql.Tx, current Session) error {
	code := r.PostFormValue("code")
	tenant := store.Tenant(code)
	if current.User == "" || tenant == "" {
		return sql.ErrNoRows
	}
	if err := consume(tx, tenant, store.Hash(code), current.User); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	http.Redirect(w, r, "/?tenant="+tenant, 303)
	return nil
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, tx *sql.Tx, current Session) error {
	var data []byte
	var c ceremony
	if err := tx.QueryRow("DELETE FROM webauthn_session WHERE hash=$1 AND expires>now() RETURNING data", store.Hash(cookie(r, "challenge"))).Scan(&data); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if current.ID != c.Session {
		return sql.ErrNoRows
	}
	var k *webauthn.Credential
	var err error
	if c.Action == "login" {
		var u webauthn.User
		u, k, err = s.wa.FinishPasskeyLogin(func(_, handle []byte) (webauthn.User, error) { return load(tx, string(handle)) }, *c.Data, r)
		if err != nil {
			return sql.ErrNoRows
		}
		c.ID = string(u.WebAuthnID())
		if current.User != "" && current.User != c.ID {
			return sql.ErrNoRows
		}
	} else {
		if c.Action == "add" && !current.Fresh() {
			return sql.ErrNoRows
		}
		k, err = s.wa.FinishRegistration(user{ID: c.ID, Name: c.Name}, *c.Data, r)
		if err != nil {
			return sql.ErrNoRows
		}
		if c.Action == "register" {
			if _, err = tx.Exec(`INSERT INTO "user"(id,name) VALUES($1,$2)`, store.ID("usr_", c.ID), c.Name); err != nil {
				return err
			}
		}
		if c.Invite != "" {
			if err = consume(tx, c.Tenant, c.Invite, c.ID); err != nil {
				return err
			}
		}
		if c.Action == "recover" {
			for _, q := range []string{
				"DELETE FROM session WHERE user_id=$1",
				"DELETE FROM passkey WHERE user_id=$1",
				"DELETE FROM invite WHERE tenant_id IS NULL AND recovery=$1",
				`UPDATE oauth_grant g SET revoked_at=now(),updated_at=now() FROM membership m
 WHERE g.tenant_id=m.tenant_id AND g.member_id=m.id AND m.user_id=$1 AND g.agent IS NULL AND g.revoked_at IS NULL`,
			} {
				if _, err = tx.Exec(q, store.ID("usr_", c.ID)); err != nil {
					return err
				}
			}
		}
	}
	data, err = json.Marshal(k)
	if err != nil {
		return err
	}
	if c.Action == "login" {
		_, err = tx.Exec("UPDATE passkey SET credential=$1,last_used=now(),updated_at=now() WHERE user_id=$2 AND credential_id=$3", data, store.ID("usr_", c.ID), k.ID)
	} else {
		if c.Key == "" {
			c.Key = "Passkey"
		}
		_, err = tx.Exec("INSERT INTO passkey(credential_id,user_id,name,credential) VALUES($1,$2,$3,$4)", k.ID, store.ID("usr_", c.ID), c.Key, data)
	}
	if err != nil {
		return err
	}
	if err = store.Audit(tx, c.Tenant, c.ID, c.Action, c.ID); err != nil {
		return err
	}
	session := rand.Text()
	if current.ID != "" {
		if _, err = tx.Exec("DELETE FROM session WHERE id=$1 AND user_id=$2", current.ID, store.ID("usr_", current.User)); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM session WHERE expires<=now()"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO session(hash,user_id) VALUES($1,$2)", store.Hash(session), store.ID("usr_", c.ID)); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	setCookie(w, "session", session, 30*86400)
	w.WriteHeader(204)
	return nil
}

//go:embed home.html
var homeHTML string
var page = template.Must(template.New("home").Parse(homeHTML))
