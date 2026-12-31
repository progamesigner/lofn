# Lofn

Lofn signs people, agents and machines in to Odin services. People use passkeys.
Each access token identifies one tenant, one identity and one service.

## Run

Use Go 1.27.5 and PostgreSQL 18. Copy [lofn.example.yaml](lofn.example.yaml)
to `lofn.yaml` in the working directory or set `LOFN_CONFIG_FILE` to its path.
Lofn expands `${VAR}` in strings after parsing YAML. Unknown fields and unset
variables are errors. Use the same settings on both replicas.

The example reads three environment variables.

- `LOFN_DATABASE_URL` connects to the database with Lofn's own role.
- `LOFN_SIGNING_KEYS` is a secret JSON Web Key Set. Use P-256 keys with distinct
  `kid` values. The first key must be private. Lofn signs with it and publishes
  the public parts of all keys. Create a key with the commands
  below in an empty directory outside the checkout. The second one prints the value.
- `HUB_PUBLIC_JWK` is the example service's public P-256 key in JSON. The
  service keeps its private key.

```sh
go run github.com/go-jose/go-jose/v4/jose-util@v4.1.9 generate-key --use sig --alg ES256
printf '{"keys":[%s]}\n' "$(cat jwk-sig-*-priv.json)"
```

Start with an empty database. **Only when upgrading from v0.2.1**, run this
command once before the first migration to mark the existing schema as applied.

```sh
psql "$LOFN_DATABASE_URL" -c "CREATE TABLE schema_migrations (version varchar PRIMARY KEY); INSERT INTO schema_migrations VALUES ('20261231000000')"
```

Keep `schema_version` for v0.2.1 replicas and rollbacks. Run dbmate before
starting each replica. The migration lock lets replicas start concurrently.

```sh
DATABASE_URL="$LOFN_DATABASE_URL" go tool dbmate --migrations-dir migrations --no-dump-schema --migration-lock migrate
go build -ldflags "-X main.version=v$(cat VERSION)" ./cmd/lofn
./lofn serve
```

The image includes `/dbmate` and `/migrations`. Serve the public HTTPS origin
through a proxy to port 7841.

Run `lofn invite` with the same configuration to print a one-time link.
Open it within 24 hours, register a passkey and create a tenant. Owners can
invite members from the tenant page. Its address ends with the tenant ID that
services such as Syn need, after `?tenant=`. For recovery, run
`lofn invite --recover usr_…`. Recovery replaces passkeys, signs out all old sessions, revokes
first-party app connections and cancels pending invites and enrollment codes
the user created. Agents and machines stay connected.

## Enroll a machine

Download the [release binary](https://github.com/progamesigner/lofn/releases)
for Linux or macOS (amd64 or arm64) or Windows (amd64). On Linux and macOS,
rename it to `lofn` and run `chmod +x lofn`. On Windows, rename it to
`lofn.exe`. Put it on PATH.

Choose a tenant, name the machine and select its services. Run `lofn enroll`
on the machine and paste the code within ten minutes. Set `LOFN_ISSUER` to
Lofn's origin first, such as `https://auth.example.org`. The private key
stays in `lofn/machine.json` under the OS user config directory.
Set `LOFN_MACHINE_FILE` to use a different file for both enrollment and token requests.

```sh
lofn token https://hub.example.org/mcp
```

Workstations need no YAML file. A tenant owner can select services under
**Machines** and click **Save services** within five minutes of passkey
verification. Keep at least one service selected or revoke the machine.
The next token request uses the new selection. Introspection returns
`active: false` for existing tokens for a removed service. The machine keeps
its ID and key.

## Connect an app

Discover endpoints at `/.well-known/oauth-authorization-server`. Use the
authorization code flow with S256 PKCE and one `resource` URL. Omitting `scope`
requests every configured scope for that service. Configured apps represent
users. Dynamically registered apps and client metadata URLs represent agents.
A dynamic registration expires after 24 hours unless it has an active connection.

Keep the latest refresh token for up to 60 days. If the response was lost,
retry within 30 seconds. Reusing the old token later or after using its
successor revokes the connection.

## Verify an access token

Cache `/.well-known/jwks.json` for five minutes. Select the key by `kid` and
verify the ES256 signature, `typ` (`at+jwt`), `iss`, your exact `aud` and `exp`.
Offline verification can accept revoked tokens for up to ten minutes.

For immediate revocation checks, POST form fields `token`, `client_assertion_type`
(`urn:ietf:params:oauth:client-assertion-type:jwt-bearer`) and `client_assertion`
to `/oauth/introspect`. Sign a fresh ES256 assertion with the service key.
Use the service URL for `iss` and `sub`, the Lofn issuer string for `aud`, a
unique `jti` and an `exp` 30 seconds ahead, as the CLI does. Lofn accepts an
expiry after its current time and at most 60 seconds ahead. It ignores `iat`
to allow for clock skew. The response must have `active` set to the boolean
`true`. For machines it also includes the registered `name`, which the access
token omits.

With either method, check these fields before granting access. Deny access on
any error or missing field.

- `kind` is an identity type the operation allows (`user`, `agent` or `instance`).
- `tenant` matches the tenant that owns the requested resource.
- `sub` identifies a principal authorized for that resource in that tenant.
- `scope` contains the required scope as a complete space-delimited entry.

Only user tokens carry `auth_time`. There is no Lofn client library.

To rotate keys, publish the new public key on all replicas. Wait five minutes,
then put its private key first. Keep the old public key until ten minutes after
the last replica stops signing with it.

## Development

Set `LOFN_TEST_POSTGRES_URL` to a disposable PostgreSQL 18 database named
`lofn` and run `go test -race ./...`. After changing migrations, apply them
to that database and run `DATABASE_URL="$LOFN_TEST_POSTGRES_URL" go generate ./internal/store`.
Commit the generated files under `internal/db`.

## License

The source code and documentation for Lofn are licensed under the [Apache License 2.0](LICENSE).
