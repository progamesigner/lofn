# Lofn

Lofn signs people, agents and machines in to Odin services. People use passkeys.
Each access token identifies one tenant, one identity and one service.

## Run

Build with Go 1.27.5 and give Lofn an empty PostgreSQL 18 database and its own role.
Each replica applies pending migrations under a shared advisory lock at startup.
Lofn rejects databases created by v0.1.0 and schemas newer than the binary.

```sh
go build -ldflags "-X main.version=v$(cat VERSION)" ./cmd/lofn
./lofn serve
```

Serve the public HTTPS origin through a proxy to port 7841. Set these environment
variables on each replica. Use the same database and keys on both.

- `LOFN_DATABASE_URL` is the PostgreSQL connection string.
- `LOFN_SIGNING_KEYS` is a secret JSON Web Key Set. Use P-256 keys with distinct
  `kid` values. The first key must be private. Lofn signs with it and publishes
  the public parts of all keys.
- `LOFN_CONFIG` is a JSON object. Replace the coordinates below with the service's
  public JWK. The service keeps its private key.

```json
{
  "issuer": "https://auth.example.org",
  "services": {
    "https://hub.example.org/mcp": {
      "scopes": ["read", "write"],
      "key": {"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}
    }
  },
  "apps": {
    "vegtam": {
      "client_name": "Vegtam",
      "redirect_uris": ["https://vegtam.example.org/callback"]
    }
  }
}
```

Run `lofn invite` with the database URL and config to print a one-time link.
Open it within 24 hours, register a passkey and create a tenant. Owners can
invite members from the tenant page. For recovery, run `lofn invite --recover
usr_…`. Recovery replaces passkeys, signs out all old sessions and revokes
first-party app connections. Agents and machines stay connected.

## Enroll a machine

Choose a tenant, name the machine and select its services. Run `lofn enroll`
on the machine and paste the code within ten minutes. Set `LOFN_ISSUER` to
Lofn's origin first, such as `https://auth.example.org`. The private key
stays in `lofn/machine.json` under the OS user config directory.
Set `LOFN_MACHINE_FILE` to use a different file for both enrollment and token requests.

```sh
lofn token https://hub.example.org/mcp
```

## Connect an app

Discover endpoints at `/.well-known/oauth-authorization-server`. Use the
authorization code flow with S256 PKCE and one `resource` URL. Omitting `scope`
requests every configured scope for that service. Configured apps represent
users. Dynamically registered apps and client metadata URLs represent agents.

Keep the latest refresh token for up to 60 days. If the response was lost,
retry within 30 seconds. Reusing the old token later or after using its
successor revokes the connection.

## Verify an access token

Cache `/.well-known/jwks.json` for five minutes. Select the key by `kid` and
verify the ES256 signature, `typ` (`at+jwt`), `iss`, your exact `aud` and `exp`.
Check `kind` (`user`, `agent` or `instance`), `sub`, `tenant` and the required
space-separated scopes before granting access. Only user tokens carry
`auth_time`. Offline verification can accept revoked tokens for up to ten minutes.

For immediate revocation checks, POST form fields `token`, `client_assertion_type`
(`urn:ietf:params:oauth:client-assertion-type:jwt-bearer`) and `client_assertion`
to `/oauth/introspect`. Sign a fresh ES256 assertion with the service key.
Use the service URL for `iss` and `sub`, the Lofn issuer string for `aud`, a
unique `jti` and an `exp` 30 seconds ahead, as the CLI does. Lofn accepts an
expiry after its current time and at most 60 seconds ahead. It ignores `iat`
to allow for clock skew. Require `active` to be true. Other audiences always return false.
For active tokens with `kind` set to `instance`, the introspection response
also includes the machine's registered `name`. The access token omits it.

To rotate keys, publish the new public key on all replicas. Wait five minutes,
then put its private key first. Keep the old public key until ten minutes after
the last replica stops signing with it.

## License

The source code and documentation for Lofn are licensed under the [Apache License 2.0](LICENSE).
