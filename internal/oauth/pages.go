package oauth

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"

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
	err := tx.QueryRow("SELECT data FROM oauth_requests WHERE id=$1 AND expires>now()", id).Scan(&data)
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
	if _, err = tx.Exec("DELETE FROM oauth_requests WHERE id=$1", id); err != nil {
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
	grant, code := random("gr_", 18), store.Code(t)
	if _, err = tx.Exec(`INSERT INTO oauth_grants(tenant_id,id,member_id,agent,client_id,client_name,resource,scope,auth_time)
 VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8,$9)`, t, grant, m.ID, agent, req.ClientID, req.ClientName, req.Resource, req.Scope, u.Verified.Unix()); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM oauth_codes WHERE tenant_id=$1 AND expires<=now()", t); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO oauth_codes(tenant_id,hash,grant_id,redirect_uri,challenge) VALUES($1,$2,$3,$4,$5)", t, store.Hash(code), grant, req.Redirect, req.Challenge); err != nil {
		return err
	}
	if strings.HasPrefix(req.ClientID, "rc_") {
		if _, err = tx.Exec("UPDATE oauth_clients SET connected=true WHERE id=$1", req.ClientID); err != nil {
			return err
		}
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
