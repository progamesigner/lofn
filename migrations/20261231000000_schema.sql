-- migrate:up
CREATE TABLE schema_version(
 version integer PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE "user"(
 id uuid PRIMARY KEY DEFAULT uuidv7(), name text NOT NULL CHECK(name <> ''),
 created_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE passkey(
 id uuid PRIMARY KEY DEFAULT uuidv7(), credential_id bytea UNIQUE NOT NULL,
 user_id uuid NOT NULL REFERENCES "user" ON DELETE CASCADE,
 name text NOT NULL, credential jsonb NOT NULL, last_used timestamptz NOT NULL DEFAULT now(),
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX passkey_user ON passkey(user_id);

CREATE TABLE session(
 hash text PRIMARY KEY, id uuid UNIQUE NOT NULL DEFAULT uuidv7(),
 user_id uuid NOT NULL REFERENCES "user" ON DELETE CASCADE,
 verified timestamptz NOT NULL DEFAULT now(), expires timestamptz NOT NULL DEFAULT now()+interval '30 days',
 created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX session_user_id ON session(user_id);
CREATE INDEX session_expiry ON session(expires);

CREATE TABLE webauthn_session(
 hash text PRIMARY KEY, data jsonb NOT NULL,
 expires timestamptz NOT NULL DEFAULT now()+interval '5 minutes',
 created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX webauthn_session_expiry ON webauthn_session(expires);

CREATE TABLE tenant(
 id uuid PRIMARY KEY DEFAULT uuidv7(), name text NOT NULL CHECK(name <> ''),
 created_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE membership(
 id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL REFERENCES tenant ON DELETE RESTRICT,
 user_id uuid NOT NULL REFERENCES "user" ON DELETE RESTRICT,
 role text NOT NULL CHECK(role IN ('owner','member')), revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id));
COMMENT ON COLUMN membership.revoked_at IS 'NULL while the membership is active.';
CREATE UNIQUE INDEX active_member ON membership(tenant_id,user_id) WHERE revoked_at IS NULL;
CREATE INDEX membership_user ON membership(user_id);

CREATE TABLE invite(
 hash text PRIMARY KEY, tenant_id uuid REFERENCES tenant ON DELETE RESTRICT, creator uuid,
 recovery uuid REFERENCES "user" ON DELETE RESTRICT,
 expires timestamptz NOT NULL DEFAULT now()+interval '24 hours',
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((tenant_id IS NULL) = (creator IS NULL) AND (recovery IS NULL OR tenant_id IS NULL)),
 FOREIGN KEY(tenant_id,creator) REFERENCES membership(tenant_id,id) ON DELETE RESTRICT);
COMMENT ON COLUMN invite.tenant_id IS 'NULL for CLI registration or account recovery.';
COMMENT ON COLUMN invite.creator IS 'NULL when the CLI issued the invite.';
COMMENT ON COLUMN invite.recovery IS 'NULL unless recovering an existing account.';
CREATE INDEX invite_creator ON invite(tenant_id,creator);
CREATE INDEX invite_recovery ON invite(recovery);
CREATE INDEX invite_expiry ON invite(tenant_id,expires);

CREATE TABLE agent(
 id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL REFERENCES tenant ON DELETE RESTRICT,
 creator uuid NOT NULL, name text NOT NULL CHECK(name <> ''), revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id), FOREIGN KEY(tenant_id,creator) REFERENCES membership(tenant_id,id) ON DELETE RESTRICT);
COMMENT ON COLUMN agent.revoked_at IS 'NULL while the agent is active.';
CREATE INDEX agent_creator ON agent(tenant_id,creator);

CREATE TABLE instance(
 id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL REFERENCES tenant ON DELETE RESTRICT,
 creator uuid NOT NULL, name text NOT NULL CHECK(name <> ''), services jsonb NOT NULL CHECK(jsonb_typeof(services) = 'array' AND services <> '[]'),
 public_key jsonb NOT NULL, revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id), FOREIGN KEY(tenant_id,creator) REFERENCES membership(tenant_id,id) ON DELETE RESTRICT);
COMMENT ON COLUMN instance.revoked_at IS 'NULL while the instance is active.';
CREATE INDEX instance_creator ON instance(tenant_id,creator);

CREATE TABLE enrollment_code(
 hash text PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenant ON DELETE RESTRICT,
 creator uuid NOT NULL, name text NOT NULL CHECK(name <> ''), services jsonb NOT NULL CHECK(jsonb_typeof(services) = 'array' AND services <> '[]'),
 expires timestamptz NOT NULL DEFAULT now()+interval '10 minutes',
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(tenant_id,creator) REFERENCES membership(tenant_id,id) ON DELETE RESTRICT);
CREATE INDEX enrollment_creator ON enrollment_code(tenant_id,creator);
CREATE INDEX enrollment_expiry ON enrollment_code(tenant_id,expires);

CREATE TABLE assertion(
 id uuid PRIMARY KEY DEFAULT uuidv7(), issuer text NOT NULL, jti text NOT NULL,
 expires timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(issuer,jti));
CREATE INDEX assertion_expiry ON assertion(expires);

CREATE TABLE oauth_client(
 id uuid PRIMARY KEY DEFAULT uuidv7(), secret_hash text NOT NULL,
 name text NOT NULL CHECK(octet_length(name) BETWEEN 1 AND 100),
 redirect_uris jsonb NOT NULL CHECK(jsonb_array_length(redirect_uris) BETWEEN 1 AND 10),
 created_at timestamptz NOT NULL DEFAULT now());

CREATE TABLE oauth_request(
 id uuid PRIMARY KEY DEFAULT uuidv7(), data jsonb NOT NULL,
 expires timestamptz NOT NULL DEFAULT now()+interval '15 minutes',
 created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX oauth_request_expiry ON oauth_request(expires);

CREATE TABLE oauth_grant(
 id uuid PRIMARY KEY DEFAULT uuidv7(), tenant_id uuid NOT NULL REFERENCES tenant ON DELETE RESTRICT,
 member_id uuid NOT NULL, agent uuid, client_id uuid, external_client text, client_name text NOT NULL,
 resource text NOT NULL, scope text NOT NULL, auth_time timestamptz NOT NULL, revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((client_id IS NULL) <> (external_client IS NULL)), UNIQUE(tenant_id,id),
 FOREIGN KEY(tenant_id,member_id) REFERENCES membership(tenant_id,id) ON DELETE RESTRICT,
 FOREIGN KEY(tenant_id,agent) REFERENCES agent(tenant_id,id) ON DELETE RESTRICT);
COMMENT ON COLUMN oauth_grant.agent IS 'NULL for a first-party user grant.';
COMMENT ON COLUMN oauth_grant.revoked_at IS 'NULL while the grant is active.';
COMMENT ON COLUMN oauth_grant.client_id IS 'Registration ID retained after cleanup. NULL for external clients.';
COMMENT ON COLUMN oauth_grant.external_client IS 'Configured ID or metadata URL. NULL for dynamic clients.';
CREATE INDEX grant_member ON oauth_grant(tenant_id,member_id);
CREATE INDEX grant_agent ON oauth_grant(tenant_id,agent);
CREATE INDEX grant_active_client ON oauth_grant(client_id) WHERE revoked_at IS NULL;

CREATE TABLE oauth_code(
 hash text PRIMARY KEY, tenant_id uuid NOT NULL, grant_id uuid NOT NULL, redirect_uri text NOT NULL,
 challenge text NOT NULL, expires timestamptz NOT NULL DEFAULT now()+interval '5 minutes',
 used boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(tenant_id,grant_id) REFERENCES oauth_grant(tenant_id,id) ON DELETE CASCADE);
CREATE INDEX oauth_code_grant ON oauth_code(tenant_id,grant_id);
CREATE INDEX oauth_code_expiry ON oauth_code(tenant_id,expires);

CREATE TABLE oauth_token(
 hash text PRIMARY KEY, tenant_id uuid NOT NULL, grant_id uuid NOT NULL, used timestamptz, retry_key bytea,
 expires timestamptz NOT NULL DEFAULT now()+interval '60 days',
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((used IS NULL) = (retry_key IS NULL)),
 FOREIGN KEY(tenant_id,grant_id) REFERENCES oauth_grant(tenant_id,id) ON DELETE CASCADE);
COMMENT ON COLUMN oauth_token.used IS 'NULL until first use.';
COMMENT ON COLUMN oauth_token.retry_key IS 'NULL until first use creates a retry key.';
CREATE INDEX oauth_token_grant ON oauth_token(tenant_id,grant_id);
CREATE INDEX oauth_token_expiry ON oauth_token(tenant_id,expires);

CREATE TABLE audit_event(
 id uuid PRIMARY KEY DEFAULT uuidv7(), created_at timestamptz NOT NULL DEFAULT now(),
 tenant_id uuid REFERENCES tenant ON DELETE RESTRICT, actor text NOT NULL,
 action text NOT NULL, target text NOT NULL, UNIQUE(tenant_id,id));
COMMENT ON COLUMN audit_event.tenant_id IS 'NULL for actions outside a tenant.';

INSERT INTO schema_version(version) VALUES (2);

-- migrate:down
DROP TABLE audit_event, oauth_token, oauth_code, oauth_grant, oauth_request, oauth_client,
 assertion, enrollment_code, instance, agent, invite, membership, tenant, webauthn_session,
 session, passkey, "user", schema_version;
