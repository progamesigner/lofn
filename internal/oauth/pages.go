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
	err := tx.QueryRow("SELECT data FROM oauth_request WHERE id=$1 AND expires>now()", store.ID("ar_", id)).Scan(&data)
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
	if _, err = tx.Exec("DELETE FROM oauth_request WHERE id=$1", store.ID("ar_", id)); err != nil {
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
	if strings.HasPrefix(req.ClientID, "rc_") {
		if err = tx.QueryRow("SELECT 1 FROM oauth_client WHERE id=$1", client).Scan(new(int)); err != nil {
			return err
		}
	}
	var grant string
	tenant := store.ID("ten_", t)
	if err = tx.QueryRow(`INSERT INTO oauth_grant(tenant_id,member_id,agent,client_id,external_client,client_name,resource,scope,auth_time)
 VALUES($1,$2,$3,$4,CASE WHEN $4::uuid IS NULL THEN $5::text END,$6,$7,$8,$9) RETURNING 'gr_'||id`,
		tenant, m.ID, store.ID("agt_", agent), client, req.ClientID, req.ClientName, req.Resource, req.Scope, u.Verified).Scan(&grant); err != nil {
		return err
	}
	code := store.Code(t)
	if _, err = tx.Exec("DELETE FROM oauth_code WHERE tenant_id=$1 AND expires<=now()", tenant); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO oauth_code(tenant_id,hash,grant_id,redirect_uri,challenge) VALUES($1,$2,$3,$4,$5)", tenant, store.Hash(code), store.ID("gr_", grant), req.Redirect, req.Challenge); err != nil {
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
