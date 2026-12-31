package web

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	pg "github.com/go-jet/jet/v2/postgres"
	"github.com/progamesigner/lofn/internal/db/lofn/public/table"
	"github.com/progamesigner/lofn/internal/store"
)

type Item struct{ ID, Name string }

type Member struct {
	Tenant, ID string
	Owner      bool
}

func Membership(tx *sql.Tx, tenant, user string) (Member, error) {
	m := Member{Tenant: tenant}
	member := table.Membership
	err := store.Row(tx, pg.SELECT(member.ID, member.Role.EQ(pg.String("owner"))).FROM(member).
		WHERE(pg.AND(member.TenantID.EQ(store.Ref("ten_", tenant)), member.UserID.EQ(store.Ref("usr_", user)), member.RevokedAt.IS_NULL()))).Scan(&m.ID, &m.Owner)
	return m, err
}

func list(tx *sql.Tx, stmt pg.SelectStatement) ([]Item, error) {
	q, args := stmt.Sql()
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
	t, m := table.Tenant, table.Membership
	return list(tx, pg.SELECT(pg.String("ten_").CONCAT(t.ID), t.Name).FROM(t.INNER_JOIN(m, m.TenantID.EQ(t.ID))).
		WHERE(m.UserID.EQ(store.Ref("usr_", id)).AND(m.RevokedAt.IS_NULL())).ORDER_BY(t.Name.ASC()))
}

func (m Member) agents() pg.BoolExpression {
	a := table.Agent
	return pg.AND(a.TenantID.EQ(store.Ref("ten_", m.Tenant)), a.RevokedAt.IS_NULL(), a.Creator.EQ(store.Ref("", m.ID)).OR(pg.Bool(m.Owner)))
}

func (m Member) instances() pg.BoolExpression {
	i := table.Instance
	return pg.AND(i.TenantID.EQ(store.Ref("ten_", m.Tenant)), i.RevokedAt.IS_NULL(), i.Creator.EQ(store.Ref("", m.ID)).OR(pg.Bool(m.Owner)))
}

func (m Member) Agents(tx *sql.Tx) ([]Item, error) {
	a := table.Agent
	return list(tx, pg.SELECT(pg.String("agt_").CONCAT(a.ID), a.Name).FROM(a).WHERE(m.agents()))
}

type machine struct {
	Item
	Services []string
}

func (m machine) Allows(service string) bool { return slices.Contains(m.Services, service) }

func (m Member) machines(tx *sql.Tx) ([]machine, error) {
	i := table.Instance
	query, args := pg.SELECT(pg.String("ins_").CONCAT(i.ID), i.Name, i.Services).FROM(i).WHERE(m.instances()).Sql()
	rows, err := tx.Query(query, args...)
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
	a := table.Agent
	if id != "" {
		err := store.Row(tx, pg.SELECT(pg.String("agt_").CONCAT(a.ID)).FROM(a).WHERE(m.agents().AND(a.ID.EQ(store.Ref("agt_", id))))).Scan(&id)
		return id, err
	}
	if strings.TrimSpace(name) == "" {
		return "", sql.ErrNoRows
	}
	if err := store.Row(tx, a.INSERT(a.TenantID, a.Creator, a.Name).VALUES(store.ID("ten_", m.Tenant), m.ID, name).
		RETURNING(pg.String("agt_").CONCAT(a.ID))).Scan(&id); err != nil {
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
	Recover, Join, Reverify                         bool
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
		p, sessions := table.Passkey, table.Session
		user := store.Ref("usr_", u.User)
		v.Keys, err = list(tx, pg.SELECT(pg.ENCODE(p.CredentialID, pg.String("hex")), pg.CONCAT(p.Name, pg.String(" · "), p.LastUsed)).
			FROM(p).WHERE(p.UserID.EQ(user)))
		if err != nil {
			return err
		}
		v.Devices, err = list(tx, pg.SELECT(sessions.ID, pg.CAST(sessions.Verified).AS_TEXT()).FROM(sessions).
			WHERE(sessions.UserID.EQ(user).AND(sessions.Expires.GT(pg.NOW()))))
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
				member, users := table.Membership, table.User
				tenant := store.Ref("ten_", t)
				v.Members, err = list(tx, pg.SELECT(member.ID, pg.CONCAT(users.Name, pg.String(" · "), member.Role)).
					FROM(member.INNER_JOIN(users, users.ID.EQ(member.UserID))).
					WHERE(member.TenantID.EQ(tenant).AND(member.RevokedAt.IS_NULL())))
				if err != nil {
					return err
				}
				g, a := table.OAuthGrant, table.Agent
				id := store.Ref("", m.ID)
				v.Grants, err = list(tx, pg.SELECT(pg.String("gr_").CONCAT(g.ID), pg.CONCAT(g.ClientName, pg.String(" · "), g.Resource)).
					FROM(g.LEFT_JOIN(a, a.TenantID.EQ(g.TenantID).AND(a.ID.EQ(g.Agent)))).
					WHERE(pg.AND(g.TenantID.EQ(tenant), g.RevokedAt.IS_NULL(), pg.OR(g.MemberID.EQ(id), a.Creator.EQ(id), pg.Bool(m.Owner)))))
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

func revokeGrants(tenant, member pg.StringExpression, owner bool, match pg.BoolExpression) pg.Statement {
	g, a := table.OAuthGrant, table.Agent
	agents := pg.SELECT(a.ID).FROM(a).WHERE(a.TenantID.EQ(tenant).AND(a.Creator.EQ(member)))
	return g.UPDATE(g.RevokedAt, g.UpdatedAt).SET(pg.NOW(), pg.NOW()).
		WHERE(pg.AND(g.TenantID.EQ(tenant), g.RevokedAt.IS_NULL(), match, pg.OR(g.MemberID.EQ(member), pg.Bool(owner), g.Agent.IN(agents))))
}

func change(tx *sql.Tx, q pg.Statement) error {
	res, err := q.Exec(tx)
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
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		return page.Execute(w, view{Reverify: true})
	}
	var result string
	var err error
	switch action {
	case "device":
		t = ""
		d := table.Session
		err = change(tx, d.DELETE().WHERE(d.UserID.EQ(store.Ref("usr_", u.User)).AND(d.ID.EQ(store.Ref("", id)))))
	case "passkey":
		t = ""
		p := table.Passkey
		owned := p.UserID.EQ(store.Ref("usr_", u.User))
		count := pg.SELECT(pg.COUNT(p.ID)).FROM(p).WHERE(owned)
		err = change(tx, p.DELETE().WHERE(pg.AND(owned, pg.ENCODE(p.CredentialID, pg.String("hex")).EQ(pg.String(id)), pg.IntExp(count).GT(pg.Int(1)))))
		id = u.User
	case "tenant":
		if name == "" {
			return sql.ErrNoRows
		}
		tenants, members := table.Tenant, table.Membership
		if err = store.Row(tx, tenants.INSERT(tenants.Name).VALUES(name).RETURNING(pg.String("ten_").CONCAT(tenants.ID))).Scan(&t); err == nil {
			id = t
			_, err = members.INSERT(members.TenantID, members.UserID, members.Role).VALUES(store.ID("ten_", t), store.ID("usr_", u.User), "owner").Exec(tx)
		}
	default:
		m, e := Membership(tx, t, u.User)
		if e != nil {
			return e
		}
		tenant := store.Ref("ten_", t)
		a, i, g := table.Agent, table.Instance, table.OAuthGrant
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
				err = change(tx, i.UPDATE(i.Services, i.UpdatedAt).SET(data, pg.NOW()).
					WHERE(pg.AND(i.TenantID.EQ(tenant), i.ID.EQ(store.Ref("ins_", id)), i.RevokedAt.IS_NULL())))
				break
			}
			result = store.Code(t)
			id = m.ID
			code := table.EnrollmentCode
			if _, err = code.DELETE().WHERE(code.TenantID.EQ(tenant).AND(code.Expires.LT_EQ(pg.NOW()))).Exec(tx); err != nil {
				return err
			}
			_, err = code.INSERT(code.TenantID, code.Hash, code.Creator, code.Name, code.Services).
				VALUES(tenant, store.Hash(result), m.ID, name, data).Exec(tx)
		case "machine":
			err = change(tx, i.UPDATE(i.RevokedAt, i.UpdatedAt).SET(pg.NOW(), pg.NOW()).
				WHERE(m.instances().AND(i.ID.EQ(store.Ref("ins_", id)))))
		case "revoke-agent":
			agent := store.Ref("agt_", id)
			err = change(tx, a.UPDATE(a.RevokedAt, a.UpdatedAt).SET(pg.NOW(), pg.NOW()).WHERE(m.agents().AND(a.ID.EQ(agent))))
			if err == nil {
				_, err = g.UPDATE(g.RevokedAt, g.UpdatedAt).SET(pg.NOW(), pg.NOW()).
					WHERE(pg.AND(g.TenantID.EQ(tenant), g.Agent.EQ(agent), g.RevokedAt.IS_NULL())).Exec(tx)
			}
		case "grant":
			err = change(tx, revokeGrants(tenant, store.Ref("", m.ID), m.Owner, g.ID.EQ(store.Ref("gr_", id))))
		case "promote", "demote", "remove":
			if !m.Owner {
				return sql.ErrNoRows
			}
			member := table.Membership
			target := store.Ref("", id)
			active := member.TenantID.EQ(tenant).AND(member.RevokedAt.IS_NULL())
			match := active.AND(member.ID.EQ(target))
			if action == "promote" {
				err = change(tx, member.UPDATE(member.Role, member.UpdatedAt).SET("owner", pg.NOW()).WHERE(match))
				break
			}
			owner := member.Role.EQ(pg.String("owner"))
			another := pg.SELECT(member.ID).FROM(member).WHERE(pg.AND(active, owner, member.ID.NOT_EQ(target)))
			var revoked pg.Expression = pg.NULL
			if action == "remove" {
				revoked = pg.NOW()
			}
			err = change(tx, member.UPDATE(member.Role, member.RevokedAt, member.UpdatedAt).SET("member", revoked, pg.NOW()).
				WHERE(match.AND(pg.NOT(owner).OR(pg.EXISTS(another)))))
			if err == nil {
				invite := table.Invite
				_, err = invite.DELETE().WHERE(invite.TenantID.EQ(tenant).AND(invite.Creator.EQ(target))).Exec(tx)
			}
			if err == nil && action == "remove" {
				code := table.EnrollmentCode
				removed := Member{Tenant: t, ID: id}
				for _, q := range []pg.Statement{
					a.UPDATE(a.RevokedAt, a.UpdatedAt).SET(pg.NOW(), pg.NOW()).WHERE(removed.agents()),
					i.UPDATE(i.RevokedAt, i.UpdatedAt).SET(pg.NOW(), pg.NOW()).WHERE(removed.instances()),
					code.DELETE().WHERE(code.TenantID.EQ(tenant).AND(code.Creator.EQ(target))),
					revokeGrants(tenant, target, false, pg.Bool(true)),
				} {
					if _, err = q.Exec(tx); err != nil {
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
