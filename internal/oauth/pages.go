package oauth

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/web"
)

//go:embed consent.html
var consentHTML string
var consentPage = template.Must(template.New("consent").Parse(consentHTML))

type Request struct {
	ClientID, ClientName, RedirectHost, Redirect, State, Challenge, Resource, Scope string
	First                                                                           bool
}

func request(tx *sql.Tx, id string) (Request, error) {
	var data []byte
	var req Request
	a := table.OAuthRequest
	err := store.Row(tx, pg.SELECT(a.Data).FROM(a).WHERE(a.ID.EQ(store.Ref("ar_", id)).AND(a.Expires.GT(pg.NOW())))).Scan(&data)
	if err != nil {
		return req, err
	}
	return req, json.Unmarshal(data, &req)
}

func (s *Server) continueAuth(w http.ResponseWriter, r *http.Request, tx *sql.Tx, u web.Session) error {
	q := r.URL.Query()
	id, t := q.Get("request"), q.Get("tenant")
	req, err := request(tx, id)
	if err != nil {
		return err
	}
	if u.User == "" || (!req.First && !u.Fresh()) {
		return web.Login(w, "/oauth/authorize/continue?request="+url.QueryEscape(id))
	}
	tenants, err := web.Tenants(tx, u.User)
	if err != nil {
		return err
	}
	var agents []web.Item
	if t != "" {
		m, e := web.Membership(tx, t, u.User)
		if e != nil {
			return e
		}
		if !req.First {
			agents, err = m.Agents(tx)
			if err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return consentPage.Execute(w, struct {
		Request
		ID, Tenant      string
		Tenants, Agents []web.Item
	}{req, id, t, tenants, agents})
}

func (s *Server) consent(w http.ResponseWriter, r *http.Request, tx *sql.Tx, u web.Session) error {
	f := r.PostFormValue
	id, t := f("request"), f("tenant")
	req, err := request(tx, id)
	if err != nil {
		return err
	}
	if u.User == "" || (!req.First && !u.Fresh()) {
		return sql.ErrNoRows
	}
	a := table.OAuthRequest
	if _, err = a.DELETE().WHERE(a.ID.EQ(store.Ref("ar_", id))).Exec(tx); err != nil {
		return err
	}
	if f("action") == "deny" {
		if err = tx.Commit(); err != nil {
			return err
		}
		http.Redirect(w, r, errorRedirect(req.Redirect, req.State, s.cfg.Issuer, "access_denied", "declined"), 303)
		return nil
	}
	if f("action") != "approve" {
		return sql.ErrNoRows
	}
	m, err := web.Membership(tx, t, u.User)
	if err != nil {
		return err
	}
	var agent string
	if !req.First {
		agent, err = m.Agent(tx, f("agent"), f("name"))
		if err != nil {
			return err
		}
	}
	client := store.ID("rc_", req.ClientID)
	var external *string
	if !strings.HasPrefix(req.ClientID, "rc_") {
		external = &req.ClientID
	} else {
		c := table.OAuthClient
		if err = store.Row(tx, pg.SELECT(c.ID).FROM(c).WHERE(c.ID.EQ(store.Ref("rc_", req.ClientID)))).Scan(new(string)); err != nil {
			return err
		}
	}
	var grant string
	tenant := store.ID("ten_", t)
	g := table.OAuthGrant
	if err = store.Row(tx, g.INSERT(g.TenantID, g.MemberID, g.Agent, g.ClientID, g.ExternalClient, g.ClientName, g.Resource, g.Scope, g.AuthTime).
		VALUES(tenant, m.ID, store.ID("agt_", agent), client, external, req.ClientName, req.Resource, req.Scope, u.Verified).
		RETURNING(pg.String("gr_").CONCAT(g.ID))).Scan(&grant); err != nil {
		return err
	}
	code := store.Code(t)
	c := table.OAuthCode
	if _, err = c.DELETE().WHERE(c.TenantID.EQ(pg.UUID(tenant)).AND(c.Expires.LT_EQ(pg.NOW()))).Exec(tx); err != nil {
		return err
	}
	if _, err = c.INSERT(c.TenantID, c.Hash, c.GrantID, c.RedirectURI, c.Challenge).
		VALUES(tenant, store.Hash(code), store.ID("gr_", grant), req.Redirect, req.Challenge).Exec(tx); err != nil {
		return err
	}
	if err = store.Audit(tx, t, u.User, "connect", grant); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	target, err := url.Parse(req.Redirect)
	if err != nil {
		return err
	}
	q := target.Query()
	q.Set("code", code)
	q.Set("iss", s.cfg.Issuer)
	if req.State != "" {
		q.Set("state", req.State)
	}
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), 303)
	return nil
}
