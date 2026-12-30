CREATE TABLE schema_version(version integer NOT NULL);
CREATE TABLE users(id text PRIMARY KEY, name text NOT NULL);
CREATE TABLE passkeys(id bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users,
 name text NOT NULL, credential jsonb NOT NULL, last_used timestamptz NOT NULL DEFAULT now());
CREATE TABLE sessions(hash text PRIMARY KEY, id text UNIQUE NOT NULL, user_id text NOT NULL REFERENCES users,
 verified timestamptz NOT NULL DEFAULT now(), expires timestamptz NOT NULL DEFAULT now()+interval '30 days');
CREATE TABLE webauthn_sessions(hash text PRIMARY KEY, data jsonb NOT NULL,
 expires timestamptz NOT NULL DEFAULT now()+interval '5 minutes');
CREATE TABLE tenants(id text PRIMARY KEY, name text NOT NULL);
CREATE TABLE memberships(tenant_id text REFERENCES tenants, id text, user_id text NOT NULL REFERENCES users,
 role text NOT NULL CHECK(role IN ('owner','member')), revoked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,id));
CREATE UNIQUE INDEX active_member ON memberships(tenant_id,user_id) WHERE NOT revoked;
CREATE TABLE invites(hash text PRIMARY KEY, tenant_id text REFERENCES tenants, creator text,
 recovery text REFERENCES users, expires timestamptz NOT NULL DEFAULT now()+interval '24 hours',
 FOREIGN KEY(tenant_id,creator) REFERENCES memberships);
CREATE TABLE agents(tenant_id text REFERENCES tenants,id text,creator text NOT NULL,name text NOT NULL,
 revoked boolean NOT NULL DEFAULT false,PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,creator) REFERENCES memberships);
CREATE TABLE instances(tenant_id text REFERENCES tenants,id text,creator text NOT NULL,name text NOT NULL,
 services jsonb NOT NULL, public_key jsonb NOT NULL, revoked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,creator) REFERENCES memberships);
CREATE TABLE enrollment_codes(tenant_id text REFERENCES tenants,hash text,creator text NOT NULL,name text NOT NULL,
 services jsonb NOT NULL,expires timestamptz NOT NULL DEFAULT now()+interval '10 minutes',
 PRIMARY KEY(tenant_id,hash),FOREIGN KEY(tenant_id,creator) REFERENCES memberships);
CREATE TABLE assertions(issuer text,jti text,expires bigint NOT NULL,PRIMARY KEY(issuer,jti));
CREATE TABLE oauth_clients(id text PRIMARY KEY, secret_hash text NOT NULL,name text NOT NULL,
 redirect_uris text NOT NULL,created_ms bigint NOT NULL,connected boolean NOT NULL DEFAULT false);
CREATE TABLE oauth_requests(id text PRIMARY KEY,data jsonb NOT NULL,expires timestamptz NOT NULL DEFAULT now()+interval '15 minutes');
CREATE TABLE oauth_grants(tenant_id text REFERENCES tenants,id text,member_id text NOT NULL,agent text,
 client_id text NOT NULL,client_name text NOT NULL,resource text NOT NULL,scope text NOT NULL,
 auth_time bigint NOT NULL,revoked boolean NOT NULL DEFAULT false,PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,member_id) REFERENCES memberships,FOREIGN KEY(tenant_id,agent) REFERENCES agents);
CREATE TABLE oauth_codes(tenant_id text,hash text,grant_id text NOT NULL,redirect_uri text NOT NULL,
 challenge text NOT NULL,expires timestamptz NOT NULL DEFAULT now()+interval '5 minutes',used boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,hash),FOREIGN KEY(tenant_id,grant_id) REFERENCES oauth_grants);
CREATE TABLE oauth_tokens(tenant_id text,hash text,grant_id text NOT NULL,used timestamptz,retry_key bytea,
 expires timestamptz NOT NULL DEFAULT now()+interval '60 days',
 PRIMARY KEY(tenant_id,hash),FOREIGN KEY(tenant_id,grant_id) REFERENCES oauth_grants);
CREATE TABLE audit_events(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,at timestamptz NOT NULL DEFAULT now(),
 tenant_id text REFERENCES tenants,actor text NOT NULL,action text NOT NULL,target text NOT NULL);
