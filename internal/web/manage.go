package web

import (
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
	err := tx.QueryRow("SELECT id,role='owner' FROM membership WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL", store.ID("ten_", tenant), store.ID("usr_", user)).Scan(&m.ID, &m.Owner)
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
	return list(tx, "SELECT 'ten_'||t.id,t.name FROM tenant t JOIN membership m ON m.tenant_id=t.id WHERE m.user_id=$1 AND m.revoked_at IS NULL ORDER BY name", store.ID("usr_", id))
}

func (m Member) Agents(tx *sql.Tx) ([]Item, error) {
	return list(tx, "SELECT 'agt_'||id,name FROM agent WHERE tenant_id=$1 AND revoked_at IS NULL AND (creator=$2 OR $3)", store.ID("ten_", m.Tenant), store.ID("", m.ID), m.Owner)
}

type machine struct {
	Item
	Services []string
}

func (m machine) Allows(service string) bool { return slices.Contains(m.Services, service) }

func (m Member) machines(tx *sql.Tx) ([]machine, error) {
	rows, err := tx.Query("SELECT 'ins_'||id,name,services FROM instance WHERE tenant_id=$1 AND revoked_at IS NULL AND (creator=$2 OR $3)", store.ID("ten_", m.Tenant), store.ID("", m.ID), m.Owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var machines []machine
	for rows.Next() {
		var item machine
		var data []byte
		if err := rows.Scan(&item.ID, &item.Name, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &item.Services); err != nil {
			return nil, err
		}
		machines = append(machines, item)
	}
	return machines, rows.Err()
}

func (m Member) Agent(tx *sql.Tx, id, name string) (string, error) {
	if id != "" {
		err := tx.QueryRow("SELECT 'agt_'||id FROM agent WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL AND (creator=$3 OR $4)", store.ID("ten_", m.Tenant), store.ID("agt_", id), m.ID, m.Owner).Scan(&id)
		return id, err
	}
	if strings.TrimSpace(name) == "" {
		return "", sql.ErrNoRows
	}
	if err := tx.QueryRow("INSERT INTO agent(tenant_id,creator,name) VALUES($1,$2,$3) RETURNING 'agt_'||id", store.ID("ten_", m.Tenant), m.ID, name).Scan(&id); err != nil {
		return "", err
	}
	return id, store.AuditMember(tx, m.Tenant, m.ID, "agent", id)
}

type view struct {
	Session
	Member                                          Member
	Services                                        []string
	Tenants, Keys, Devices, Agents, Members, Grants []Item
	Machines                                        []machine
	Code, Result, Remove, Return                    string
	Recover, Join                                   bool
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
		v.Keys, err = list(tx, "SELECT encode(credential_id,'hex'),name||' · '||last_used::text FROM passkey WHERE user_id=$1", store.ID("usr_", u.User))
		if err != nil {
			return err
		}
		v.Devices, err = list(tx, "SELECT id,verified::text FROM session WHERE user_id=$1 AND expires>now()", store.ID("usr_", u.User))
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
				v.Members, err = list(tx, `SELECT m.id,u.name||' · '||m.role FROM membership m JOIN "user" u ON u.id=m.user_id WHERE m.tenant_id=$1 AND revoked_at IS NULL`, store.ID("ten_", t))
				if err != nil {
					return err
				}
				v.Grants, err = list(tx, `SELECT 'gr_'||g.id,g.client_name||' · '||resource FROM oauth_grant g LEFT JOIN agent a ON a.tenant_id=g.tenant_id AND a.id=g.agent WHERE g.tenant_id=$1 AND g.revoked_at IS NULL AND (g.member_id=$2 OR a.creator=$2 OR $3)`, store.ID("ten_", t), m.ID, m.Owner)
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
	if !u.Fresh() && slices.Contains([]string{"invite", "enroll", "services", "agent", "passkey", "promote"}, action) {
		return sql.ErrNoRows
	}
	var result string
	var err error
	switch action {
	case "device":
		t = ""
		err = change(tx, "DELETE FROM session WHERE user_id=$1 AND id=$2", store.ID("usr_", u.User), store.ID("", id))
	case "passkey":
		t = ""
		err = change(tx, "DELETE FROM passkey WHERE user_id=$1 AND encode(credential_id,'hex')=$2 AND (SELECT count(*) FROM passkey WHERE user_id=$1)>1", store.ID("usr_", u.User), id)
		id = u.User
	case "tenant":
		if name == "" {
			return sql.ErrNoRows
		}
		if err = tx.QueryRow("INSERT INTO tenant(name) VALUES($1) RETURNING 'ten_'||id", name).Scan(&t); err == nil {
			id = t
			_, err = tx.Exec("INSERT INTO membership(tenant_id,user_id,role) VALUES($1,$2,'owner')", store.ID("ten_", t), store.ID("usr_", u.User))
		}
	default:
		m, e := Membership(tx, t, u.User)
		if e != nil {
			return e
		}
		tenant := store.ID("ten_", t)
		switch action {
		case "invite":
			if !m.Owner {
				return sql.ErrNoRows
			}
			result, err = store.Invite(tx, t, m.ID, "")
			result = s.Issuer + "/invite?code=" + result
		case "agent":
			_, err = m.Agent(tx, "", name)
		case "enroll", "services":
			services := r.PostForm["service"]
			if len(services) == 0 || action == "enroll" && name == "" || action == "services" && !m.Owner {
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
			if action == "services" {
				err = change(tx, "UPDATE instance SET services=$1,updated_at=now() WHERE tenant_id=$2 AND id=$3 AND revoked_at IS NULL", data, tenant, store.ID("ins_", id))
				break
			}
			result = store.Code(t)
			id = m.ID
			if _, err = tx.Exec("DELETE FROM enrollment_code WHERE tenant_id=$1 AND expires<=now()", tenant); err != nil {
				return err
			}
			_, err = tx.Exec("INSERT INTO enrollment_code(tenant_id,hash,creator,name,services) VALUES($1,$2,$3,$4,$5)", tenant, store.Hash(result), m.ID, name, data)
		case "revoke-agent", "machine":
			table, prefix := "agent", "agt_"
			if action == "machine" {
				table, prefix = "instance", "ins_"
			}
			err = change(tx, "UPDATE "+table+" SET revoked_at=now(),updated_at=now() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL AND (creator=$3 OR $4)", tenant, store.ID(prefix, id), m.ID, m.Owner)
			if err == nil && action == "revoke-agent" {
				_, err = tx.Exec("UPDATE oauth_grant SET revoked_at=now(),updated_at=now() WHERE tenant_id=$1 AND agent=$2 AND revoked_at IS NULL", tenant, store.ID("agt_", id))
			}
		case "grant":
			err = change(tx, `UPDATE oauth_grant SET revoked_at=now(),updated_at=now() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL AND (member_id=$3 OR $4 OR agent IN (SELECT id FROM agent WHERE tenant_id=$1 AND creator=$3))`, tenant, store.ID("gr_", id), m.ID, m.Owner)
		case "promote", "demote", "remove":
			if !m.Owner {
				return sql.ErrNoRows
			}
			if action == "promote" {
				err = change(tx, "UPDATE membership SET role='owner',updated_at=now() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL", tenant, store.ID("", id))
				break
			}
			err = change(tx, `UPDATE membership SET role='member',revoked_at=CASE WHEN $3 THEN now() END,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL AND (role!='owner' OR EXISTS(SELECT FROM membership WHERE tenant_id=$1 AND id!=$2 AND role='owner' AND revoked_at IS NULL))`, tenant, store.ID("", id), action == "remove")
			if err == nil && action == "remove" {
				for _, q := range []string{
					"UPDATE agent SET revoked_at=now(),updated_at=now() WHERE revoked_at IS NULL AND tenant_id=$1 AND creator=$2",
					"UPDATE instance SET revoked_at=now(),updated_at=now() WHERE revoked_at IS NULL AND tenant_id=$1 AND creator=$2",
					"DELETE FROM enrollment_code WHERE tenant_id=$1 AND creator=$2",
					"DELETE FROM invite WHERE tenant_id=$1 AND creator=$2",
					"UPDATE oauth_grant SET revoked_at=now(),updated_at=now() WHERE revoked_at IS NULL AND tenant_id=$1 AND (member_id=$2 OR agent IN (SELECT id FROM agent WHERE tenant_id=$1 AND creator=$2))",
				} {
					if _, err = tx.Exec(q, tenant, id); err != nil {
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
