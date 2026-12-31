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

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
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
	s, user := table.Session, table.User
	err := store.Row(tx, pg.SELECT(pg.String("usr_").CONCAT(s.UserID), s.ID, user.Name, s.Verified).
		FROM(s.INNER_JOIN(user, user.ID.EQ(s.UserID))).
		WHERE(s.Hash.EQ(pg.String(store.Hash(cookie(r, "session")))).AND(s.Expires.GT(pg.NOW())))).Scan(&u.User, &u.ID, &u.Name, &u.Verified)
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
	userID := store.Ref("usr_", id)
	if err := store.Row(tx, pg.SELECT(table.User.Name).FROM(table.User).WHERE(table.User.ID.EQ(userID))).Scan(&u.Name); err != nil {
		return u, err
	}
	k := table.Passkey
	query, args := pg.SELECT(k.Credential).FROM(k).WHERE(k.UserID.EQ(userID)).Sql()
	rows, err := tx.Query(query, args...)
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

func validInvite(tenant, hash string) pg.BoolExpression {
	i := table.Invite
	return pg.AND(i.TenantID.IS_NOT_DISTINCT_FROM(store.Ref("ten_", tenant)), i.Hash.EQ(pg.String(hash)), i.Expires.GT(pg.NOW()))
}

func invite(tx *sql.Tx, tenant, hash string) (string, error) {
	var recovery string
	i := table.Invite
	err := store.Row(tx, pg.SELECT(pg.COALESCE(pg.String("usr_").CONCAT(i.Recovery), pg.String(""))).
		FROM(i).WHERE(validInvite(tenant, hash))).Scan(&recovery)
	return recovery, err
}

func requireVerification(w http.ResponseWriter) error {
	w.Header().Set("Lofn-Reverify", "true")
	http.Error(w, "Verify your passkey again", http.StatusForbidden)
	return nil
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
				return requireVerification(w)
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
				err = store.Row(tx, pg.SELECT(pg.String("usr_").CONCAT(pg.Func("uuidv7")))).Scan(&u.ID)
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
	challenge := table.WebauthnSession
	if _, err = challenge.DELETE().WHERE(challenge.Expires.LT_EQ(pg.NOW())).Exec(tx); err != nil {
		return err
	}
	if _, err = challenge.INSERT(challenge.Hash, challenge.Data).VALUES(store.Hash(id), data).Exec(tx); err != nil {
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
	i := table.Invite
	if err := store.Row(tx, i.DELETE().WHERE(validInvite(tenant, hash)).
		RETURNING(pg.COALESCE(pg.String("usr_").CONCAT(i.Recovery), pg.String("")))).Scan(&recovery); err != nil {
		return err
	}
	if recovery != "" && recovery != id {
		return sql.ErrNoRows
	}
	if tenant != "" {
		m := table.Membership
		if _, err := m.INSERT(m.TenantID, m.UserID, m.Role).VALUES(store.ID("ten_", tenant), store.ID("usr_", id), "member").Exec(tx); err != nil {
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
	_, err := Membership(tx, tenant, current.User)
	if errors.Is(err, sql.ErrNoRows) {
		if err = consume(tx, tenant, store.Hash(code), current.User); err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		return err
	}
	http.Redirect(w, r, "/?tenant="+tenant, 303)
	return nil
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, tx *sql.Tx, current Session) error {
	var data []byte
	var c ceremony
	challenge := table.WebauthnSession
	if err := store.Row(tx, challenge.DELETE().
		WHERE(challenge.Hash.EQ(pg.String(store.Hash(cookie(r, "challenge")))).AND(challenge.Expires.GT(pg.NOW()))).
		RETURNING(challenge.Data)).Scan(&data); err != nil {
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
			return requireVerification(w)
		}
		k, err = s.wa.FinishRegistration(user{ID: c.ID, Name: c.Name}, *c.Data, r)
		if err != nil {
			return sql.ErrNoRows
		}
		if c.Action == "register" {
			if _, err = table.User.INSERT(table.User.ID, table.User.Name).VALUES(store.ID("usr_", c.ID), c.Name).Exec(tx); err != nil {
				return err
			}
		}
		if c.Invite != "" {
			if err = consume(tx, c.Tenant, c.Invite, c.ID); err != nil {
				return err
			}
		}
		if c.Action == "recover" {
			userID := store.Ref("usr_", c.ID)
			g, m, i, e := table.OAuthGrant, table.Membership, table.Invite, table.EnrollmentCode
			for _, q := range []pg.Statement{
				table.Session.DELETE().WHERE(table.Session.UserID.EQ(userID)),
				table.Passkey.DELETE().WHERE(table.Passkey.UserID.EQ(userID)),
				i.DELETE().WHERE(i.TenantID.IS_NULL().AND(i.Recovery.EQ(userID))),
				i.DELETE().USING(m).WHERE(pg.AND(i.TenantID.EQ(m.TenantID), i.Creator.EQ(m.ID), m.UserID.EQ(userID))),
				e.DELETE().USING(m).WHERE(pg.AND(e.TenantID.EQ(m.TenantID), e.Creator.EQ(m.ID), m.UserID.EQ(userID))),
				g.UPDATE(g.RevokedAt, g.UpdatedAt).SET(pg.NOW(), pg.NOW()).FROM(m).
					WHERE(pg.AND(g.TenantID.EQ(m.TenantID), g.MemberID.EQ(m.ID), m.UserID.EQ(userID), g.Agent.IS_NULL(), g.RevokedAt.IS_NULL())),
			} {
				if _, err = q.Exec(tx); err != nil {
					return err
				}
			}
		}
	}
	data, err = json.Marshal(k)
	if err != nil {
		return err
	}
	p := table.Passkey
	if c.Action == "login" {
		_, err = p.UPDATE(p.Credential, p.LastUsed, p.UpdatedAt).SET(data, pg.NOW(), pg.NOW()).
			WHERE(p.UserID.EQ(store.Ref("usr_", c.ID)).AND(p.CredentialID.EQ(pg.Bytea(k.ID)))).Exec(tx)
	} else {
		if c.Key == "" {
			c.Key = "Passkey"
		}
		_, err = p.INSERT(p.CredentialID, p.UserID, p.Name, p.Credential).VALUES(k.ID, store.ID("usr_", c.ID), c.Key, data).Exec(tx)
	}
	if err != nil {
		return err
	}
	if err = store.Audit(tx, c.Tenant, c.ID, c.Action, c.ID); err != nil {
		return err
	}
	session := rand.Text()
	sessions := table.Session
	if current.ID != "" {
		if _, err = sessions.DELETE().WHERE(sessions.ID.EQ(store.Ref("", current.ID)).AND(sessions.UserID.EQ(store.Ref("usr_", current.User)))).Exec(tx); err != nil {
			return err
		}
	}
	if _, err = sessions.DELETE().WHERE(sessions.Expires.LT_EQ(pg.NOW())).Exec(tx); err != nil {
		return err
	}
	if _, err = sessions.INSERT(sessions.Hash, sessions.UserID).VALUES(store.Hash(session), store.ID("usr_", c.ID)).Exec(tx); err != nil {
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
