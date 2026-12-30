package web

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/progamesigner/lofn/internal/store"
)

type Item struct{ ID, Name string }

type Member struct {
	Tenant, ID string
	Owner      bool
}

func Membership(tx *sql.Tx, tenant, user string) (Member, error) {
	m := Member{Tenant: tenant}
	err := tx.QueryRow("SELECT id,role='owner' FROM memberships WHERE tenant_id=$1 AND user_id=$2 AND NOT revoked", tenant, user).Scan(&m.ID, &m.Owner)
	return m, err
}

func list(tx *sql.Tx, q string, args ...any) ([]Item, error) {
	rows, err := tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Item
	for rows.Next() {
		var i Item
		if err = rows.Scan(&i.ID, &i.Name); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func Tenants(tx *sql.Tx, id string) ([]Item, error) {
	return list(tx, "SELECT t.id,t.name FROM tenants t JOIN memberships m ON m.tenant_id=t.id WHERE m.user_id=$1 AND NOT m.revoked ORDER BY name", id)
}

func (m Member) Agents(tx *sql.Tx) ([]Item, error) {
	return list(tx, "SELECT id,name FROM agents WHERE tenant_id=$1 AND NOT revoked AND (creator=$2 OR $3)", m.Tenant, m.ID, m.Owner)
}

func (m Member) machines(tx *sql.Tx) ([]Item, error) {
	return list(tx, "SELECT id,name FROM instances WHERE tenant_id=$1 AND NOT revoked AND (creator=$2 OR $3)", m.Tenant, m.ID, m.Owner)
}

func (m Member) Agent(tx *sql.Tx, id, name string) (string, error) {
	if id != "" {
		err := tx.QueryRow("SELECT id FROM agents WHERE tenant_id=$1 AND id=$2 AND NOT revoked AND (creator=$3 OR $4)", m.Tenant, id, m.ID, m.Owner).Scan(&id)
		return id, err
	}
	if strings.TrimSpace(name) == "" {
		return "", sql.ErrNoRows
	}
	id = "agt_" + rand.Text()
	if _, err := tx.Exec("INSERT INTO agents(tenant_id,id,creator,name) VALUES($1,$2,$3,$4)", m.Tenant, id, m.ID, name); err != nil {
		return "", err
	}
	return id, store.AuditMember(tx, m.Tenant, m.ID, "agent", id)
}

type view struct {
	Session
	Member                                                    Member
	Services                                                  []string
	Tenants, Keys, Devices, Agents, Machines, Members, Grants []Item
	Code, Result, Remove, Return                              string
	Recover, Join                                             bool
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, tx *sql.Tx, u Session) error {
	q := r.URL.Query()
	v := view{Session: u, Services: s.Services}
	var err error
	if r.URL.Path == "/invite" {
		v.Code = q.Get("code")
		id, e := invite(tx, store.Tenant(v.Code), store.Hash(v.Code))
		if e != nil {
			return e
		}
		v.Recover = id != ""
		v.Join = store.Tenant(v.Code) != ""
	} else if u.User != "" {
		v.Tenants, err = Tenants(tx, u.User)
		if err != nil {
			return err
		}
		v.Keys, err = list(tx, "SELECT encode(id,'hex'),name||' · '||last_used::text FROM passkeys WHERE user_id=$1", u.User)
		if err != nil {
			return err
		}
		v.Devices, err = list(tx, "SELECT id,verified::text FROM sessions WHERE user_id=$1 AND expires>now()", u.User)
		if err != nil {
			return err
		}
		if t := q.Get("tenant"); t != "" {
			m, e := Membership(tx, t, u.User)
			if e != nil {
				return e
			}
			v.Member = m
			if v.Remove = q.Get("remove"); v.Remove != "" {
				if !m.Owner {
					return sql.ErrNoRows
				}
				m = Member{Tenant: t, ID: v.Remove}
			} else {
				v.Members, err = list(tx, `SELECT m.id,u.name||' · '||m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND NOT revoked`, t)
				if err != nil {
					return err
				}
				v.Grants, err = list(tx, `SELECT g.id,g.client_name||' · '||resource FROM oauth_grants g LEFT JOIN agents a ON a.tenant_id=g.tenant_id AND a.id=g.agent WHERE g.tenant_id=$1 AND NOT g.revoked AND (g.member_id=$2 OR a.creator=$2 OR $3)`, t, m.ID, m.Owner)
				if err != nil {
					return err
				}
			}
			v.Agents, err = m.Agents(tx)
			if err != nil {
				return err
			}
			v.Machines, err = m.machines(tx)
			if err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return page.Execute(w, v)
}

func change(tx *sql.Tx, q string, args ...any) error {
	res, err := tx.Exec(q, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Server) manage(w http.ResponseWriter, r *http.Request, tx *sql.Tx, u Session) error {
	if u.User == "" {
		return sql.ErrNoRows
	}
	f := r.PostFormValue
	action, id, t, name := f("action"), f("id"), f("tenant"), strings.TrimSpace(f("name"))
	if !u.Fresh() && slices.Contains([]string{"invite", "enroll", "agent", "passkey", "promote"}, action) {
		return sql.ErrNoRows
	}
	var result string
	var err error
	switch action {
	case "device":
		t = ""
		err = change(tx, "DELETE FROM sessions WHERE user_id=$1 AND id=$2", u.User, id)
	case "passkey":
		t = ""
		err = change(tx, "DELETE FROM passkeys WHERE user_id=$1 AND encode(id,'hex')=$2 AND (SELECT count(*) FROM passkeys WHERE user_id=$1)>1", u.User, id)
		id = u.User
	case "tenant":
		if name == "" {
			return sql.ErrNoRows
		}
		t = "ten_" + rand.Text()
		id = t
		if _, err = tx.Exec("INSERT INTO tenants VALUES($1,$2)", t, name); err == nil {
			_, err = tx.Exec("INSERT INTO memberships(tenant_id,id,user_id,role) VALUES($1,$2,$3,'owner')", t, rand.Text(), u.User)
		}
	default:
		m, e := Membership(tx, t, u.User)
		if e != nil {
			return e
		}
		switch action {
		case "invite":
			if !m.Owner {
				return sql.ErrNoRows
			}
			result, err = store.Invite(tx, t, m.ID, "")
			result = s.Issuer + "/invite?code=" + result
		case "agent":
			_, err = m.Agent(tx, "", name)
		case "enroll":
			services := r.PostForm["service"]
			if len(services) == 0 || name == "" {
				return sql.ErrNoRows
			}
			for _, svc := range services {
				if !slices.Contains(s.Services, svc) {
					return sql.ErrNoRows
				}
			}
			data, e := json.Marshal(services)
			if e != nil {
				return e
			}
			result = store.Code(t)
			id = m.ID
			if _, err = tx.Exec("DELETE FROM enrollment_codes WHERE tenant_id=$1 AND expires<=now()", t); err != nil {
				return err
			}
			_, err = tx.Exec("INSERT INTO enrollment_codes(tenant_id,hash,creator,name,services) VALUES($1,$2,$3,$4,$5)", t, store.Hash(result), m.ID, name, data)
		case "revoke-agent", "machine":
			table := "agents"
			if action == "machine" {
				table = "instances"
			}
			err = change(tx, "UPDATE "+table+" SET revoked=true WHERE tenant_id=$1 AND id=$2 AND NOT revoked AND (creator=$3 OR $4)", t, id, m.ID, m.Owner)
			if err == nil && action == "revoke-agent" {
				_, err = tx.Exec("UPDATE oauth_grants SET revoked=true WHERE tenant_id=$1 AND agent=$2", t, id)
			}
		case "grant":
			err = change(tx, `UPDATE oauth_grants SET revoked=true WHERE tenant_id=$1 AND id=$2 AND NOT revoked AND (member_id=$3 OR $4 OR agent IN (SELECT id FROM agents WHERE tenant_id=$1 AND creator=$3))`, t, id, m.ID, m.Owner)
		case "promote", "demote", "remove":
			if !m.Owner {
				return sql.ErrNoRows
			}
			if action == "promote" {
				err = change(tx, "UPDATE memberships SET role='owner' WHERE tenant_id=$1 AND id=$2 AND NOT revoked", t, id)
				break
			}
			err = change(tx, `UPDATE memberships SET role='member',revoked=$3 WHERE tenant_id=$1 AND id=$2 AND NOT revoked AND (role!='owner' OR EXISTS(SELECT FROM memberships WHERE tenant_id=$1 AND id!=$2 AND role='owner' AND NOT revoked))`, t, id, action == "remove")
			if err == nil && action == "remove" {
				for _, q := range []string{
					"UPDATE agents SET revoked=true WHERE tenant_id=$1 AND creator=$2",
					"UPDATE instances SET revoked=true WHERE tenant_id=$1 AND creator=$2",
					"DELETE FROM enrollment_codes WHERE tenant_id=$1 AND creator=$2",
					"DELETE FROM invites WHERE tenant_id=$1 AND creator=$2",
					"UPDATE oauth_grants SET revoked=true WHERE tenant_id=$1 AND (member_id=$2 OR agent IN (SELECT id FROM agents WHERE tenant_id=$1 AND creator=$2))",
				} {
					if _, err = tx.Exec(q, t, id); err != nil {
						return err
					}
				}
			}
		default:
			return sql.ErrNoRows
		}
	}
	if err != nil {
		return err
	}
	if action != "invite" && action != "agent" {
		if err = store.Audit(tx, t, u.User, action, id); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if result != "" {
		return page.Execute(w, view{Result: result})
	}
	if action == "remove" {
		t = ""
	}
	http.Redirect(w, r, "/?tenant="+t, 303)
	return nil
}

func Login(w http.ResponseWriter, back string) error { return page.Execute(w, view{Return: back}) }
