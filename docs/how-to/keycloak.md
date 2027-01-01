# Sign users in with Keycloak

Step by step: a Keycloak realm and client for byward, roles and groups for the
[access gate](access-gate.md), and the proxy settings. The general OIDC guide, with every setting, is
[oidc.md](oidc.md).
The data directory, the keys and starting the proxy are in [run byward](run-byward.md).

> Verified on 2026-12-02 with Keycloak 26.8.2 and the byward v0.5.0-rc.1 image, over https with a
> private CA and without `--dev`: sign-in, the role and group gates,
> refresh, revoke, and both a client secret and `private_key_jwt` (an RSA key with
> `BYWARD_OIDC_CLIENT_KEY_ALG=RS256`). Use the image `ghcr.io/byward-dev/byward:v0.10.0` or a later
> release. The local trial below was run on
> 2026-11-14 with Keycloak 26.8.2 `start-dev`, both with the v0.2.0-rc.1 release binary
> (darwin/arm64) and with a build of `main`.

## Try it on your machine

The whole path on one machine, over plain http on `localhost`: Keycloak in Docker, the MCP reference
server, the `byward` binary, and a short client. Production uses https throughout (sections 1–5).

**Why the binary, and why `--dev`.** byward refuses an http public URL and an http issuer, except on
a loopback host (`localhost`, `127.0.0.1`) with `--dev` ([what `--dev` relaxes](deploy.md#what---dev-relaxes)).
Inside a container, Keycloak is not on a loopback host, so the image refuses
`http://keycloak:8080/…` even with `--dev`. Your browser and byward must also see the same issuer
URL, which a Docker network name breaks. So run the `byward` binary on the host. To run the image
instead, give Keycloak https with a CA the container trusts ([trust a private CA](private-ca.md))
and a host name both your browser and the container resolve.

1. **Keycloak**, with a throwaway admin, on port 8180:

   ```sh
   docker run --rm -d --name byward-keycloak -p 127.0.0.1:8180:8080 \
     -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
     quay.io/keycloak/keycloak:26.8.2 start-dev
   ```

2. **The realm, client, mappers, role and two users** (sections 1 and 2 by hand, or this script with
   Keycloak's `kcadm.sh`). `alice` gets the role, `bob` does not:

   ```sh
   kc() { docker exec byward-keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
   kc config credentials --server http://localhost:8080 --realm master --user admin --password admin
   kc create realms -s realm=byward -s enabled=true
   CID=$(kc create clients -r byward -i -s clientId=byward -s publicClient=false -s standardFlowEnabled=true \
     -s directAccessGrantsEnabled=false -s 'redirectUris=["http://localhost:8080/callback/keycloak"]')
   kc create clients/$CID/protocol-mappers/models -r byward -s name=roles -s protocol=openid-connect \
     -s protocolMapper=oidc-usermodel-realm-role-mapper \
     -s 'config={"claim.name":"roles","multivalued":"true","id.token.claim":"true","access.token.claim":"true","jsonType.label":"String"}'
   kc create clients/$CID/protocol-mappers/models -r byward -s name=groups -s protocol=openid-connect \
     -s protocolMapper=oidc-group-membership-mapper \
     -s 'config={"claim.name":"groups","full.path":"true","id.token.claim":"true","access.token.claim":"true"}'
   kc create roles -r byward -s name=byward.user
   for u in alice bob; do
     kc create users -r byward -s username=$u -s enabled=true -s email=$u@example.com -s emailVerified=true \
       -s firstName=$u -s lastName=Example
     kc set-password -r byward --username $u --new-password "change-me-$u"
   done
   kc add-roles -r byward --uusername alice --rolename byward.user
   (umask 077; kc get clients/$CID/client-secret -r byward --fields value --format csv --noquotes > keycloak-client-secret)
   ```

   `kcadm.sh` runs inside the container, so it reaches Keycloak at `http://localhost:8080`.

3. **The MCP reference server** ([what it is](run-byward.md)), for the binary on this host; no Docker
   network is needed:

   ```sh
   docker run --rm -d --name byward-upstream -p 127.0.0.1:3001:3001 \
     node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 \
     npx -y @modelcontextprotocol/server-everything@2.0.0 streamableHttp
   ```

4. **The keys**: [create the keys](run-byward.md#2-create-the-keys) in `./byward-data`.
5. **byward**, the [binary](run-byward.md#4-start-the-proxy) on the host, with this `byward.env`:

   ```sh
   BYWARD_DEV=true
   BYWARD_PUBLIC_URL=http://localhost:8080/mcp
   BYWARD_UPSTREAM_URL=http://127.0.0.1:3001/mcp
   BYWARD_IDP=keycloak
   BYWARD_OIDC_ISSUER=http://localhost:8180/realms/byward
   BYWARD_OIDC_CLIENT_ID=byward
   BYWARD_GATE_ROLES=byward.user
   # BYWARD_INTERNAL_LISTEN=127.0.0.1:9190   # uncomment if port 9090 is taken
   ```

   ```sh
   set -a; . ./byward.env; set +a
   export BYWARD_DATA_DIR="$PWD/byward-data" BYWARD_OIDC_CLIENT_SECRET_FILE="$PWD/keycloak-client-secret"
   ./byward check --offline && ./byward
   ```

   The startup log, and `check --offline`, list the relaxations `--dev` applied: secret file
   permissions, the http public URL and, since v0.3.0, the http IdP issuer. v0.2.0 does not list
   the issuer.
6. **Check it**: in another shell with the same settings, `./byward doctor`. It checks Keycloak's
   discovery and, since v0.3.0, that Keycloak accepts the client ID and the secret. In v0.2.0 a wrong
   secret shows only at the first sign-in, as byward's "Signing in failed." page and an
   `IdP alert: the operator must act` log line with `alert` `credential_rejected`. Then sign in with
   [`mcp-check.py`](run-byward.md#without-an-ai-client): `uv run --script mcp-check.py
   http://localhost:8080/mcp`, open the URL it prints, allow on byward's consent page, and sign in as
   `alice`. It prints `echo: Echo: hello through byward`.

   Then run it again and sign in as `bob` in a **private browser window** (or sign out of Keycloak
   first, at `http://localhost:8180/realms/byward/account`): otherwise Keycloak still has alice's
   session and signs her in again without asking. byward shows bob "You don't have access to this
   server", and the audit log has `access_denied` with `reason` `role`. `mcp-check.py` gets no
   answer for a refused user; it stops after 120 s with a message saying so.
7. **Clean up**: stop byward, then `docker rm -f byward-keycloak byward-upstream` (both were started
   with `--rm`, so this stops and removes them).

## 1. The realm and the client

In the Keycloak admin console (`/admin`), create the realm if your users are not in one yet:
**Manage realms › Create realm**, name `byward`. Then, in that realm:

1. **Clients › Create client**: type **OpenID Connect**, client ID `byward`.
2. **Capability config**: **Client authentication** on (byward is a confidential client; a public
   client is refused), **Standard flow** on, **Direct access grants** off.
3. **Login settings › Valid redirect URIs**: `https://<public host>/callback/keycloak`. byward logs the
   exact URI at startup ("register this redirect URI with the IdP app").
4. **Credentials** tab: keep **Client Id and Secret** and copy the secret into a file only the proxy's
   user can read, or use a key (section 4). `kcadm.sh` can write it for you, as in the local trial
   above (`kc get clients/<id>/client-secret`).

## 2. Roles and groups in the token

byward's gate reads the top-level `roles` and `groups` claims of the ID token. Keycloak puts realm roles
elsewhere by default, so add two mappers: **Clients › byward › Client scopes › byward-dedicated ›
Configure a new mapper** for the first; once one exists, the button is **Add mapper › By
configuration**.

| Mapper type | Name | Token Claim Name | Settings |
|---|---|---|---|
| **User Realm Role** | roles | `roles` | Multivalued on, Add to ID token on |
| **Group Membership** | groups | `groups` | Add to ID token on; Full group path as you like (below) |

Then create the role and give it to your users:

1. **Realm roles › Create role**, for example `byward.user`.
2. For each user: **Users › Add user** (or open an existing one); on its **Credentials** tab,
   **Set password** (with **Temporary** off for a test user); on its **Role mapping** tab,
   **Assign role** and pick `byward.user`. Or put the users in a group (**Groups**, create one, then
   the user's **Groups** tab › **Join Group**) and gate on the group.

- **Group values must match the claim exactly.** With **Full group path** on (the default), the claim
  holds paths such as `/byward-users`, so set `BYWARD_GATE_GROUPS=/byward-users`; `byward-users` alone
  matches nobody. Turn Full group path off to use bare names.
- The realm-role mapper also sends Keycloak's default roles (`default-roles-<realm>`, `offline_access`,
  `uma_authorization`). They reach the upstream in the identity assertion and `X-Byward-Roles` if you
  assert roles; gate on your own role, never on those.

## 3. Configure byward

```sh
BYWARD_IDP=keycloak
BYWARD_OIDC_ISSUER=https://keycloak.example.com/realms/byward
BYWARD_OIDC_CLIENT_ID=byward
BYWARD_OIDC_CLIENT_SECRET_FILE=/run/secrets/keycloak-client-secret
BYWARD_GATE_ROLES=byward.user          # or BYWARD_GATE_GROUPS=/byward-users
```

The issuer is the realm URL exactly as Keycloak's discovery document states it
(`https://<host>/realms/<realm>/.well-known/openid-configuration`), and must use https.

**A Keycloak behind a private CA:** the image trusts the CAs Go finds. Mount your CA file and point
`SSL_CERT_FILE` at it:

```sh
docker run … -v /etc/pki/my-ca.pem:/etc/byward/ca.pem:ro -e SSL_CERT_FILE=/etc/byward/ca.pem …
```

The file needs only your CA. Go still reads the image's public bundle in `/etc/ssl/certs`, so
public IdPs and upstreams keep working. Details, Kubernetes and the pitfalls are in
[trust a private CA](private-ca.md).

## 4. A key instead of the secret (`private_key_jwt`)

1. Make an RSA (2048 bits or more) or EC P-256 key: `openssl genpkey -algorithm RSA -pkeyopt
   rsa_keygen_bits:2048 -out keycloak-client.pem`, readable only by the proxy's user.
2. **Credentials** tab: **Client Authenticator** = **Signed JWT** (not *Signed JWT - Federated* or
   *Signed JWT with Client Secret*), **Signature algorithm** = the
   algorithm byward signs with: **PS256** for an RSA key by default, **RS256** if you set
   `BYWARD_OIDC_CLIENT_KEY_ALG=RS256` (since v0.3.0), **ES256** for an EC key. If they differ, Keycloak refuses the
   sign-in and byward logs an IdP alert, `credential_rejected`. When Keycloak answers with the OAuth
   error `invalid_client`, the alert's fix names the algorithm byward signed with.
3. **Keys** tab: give Keycloak the public key, as a JWKS URL or by importing it, with a key ID.
4. Settings: replace the secret with

   ```sh
   BYWARD_OIDC_CLIENT_KEY_FILE=/run/secrets/keycloak-client.pem
   BYWARD_OIDC_CLIENT_KEY_ID=<the key ID Keycloak has for it>
   ```

## 5. Check it

- `byward check --offline`, then `byward doctor`: "discovery … matches the configured issuer", and
  "client credential": Keycloak accepted the client ID and the secret or key. A wrong secret fails
  with `unauthorized_client`, a wrong key with `invalid_client`, each with the setting to fix. (The
  client credential check is new in v0.3.0.)
- Sign in from an MCP client, or with [`mcp-check.py`](run-byward.md#without-an-ai-client). A user
  without the role or group gets "You don't have access to this server." and the audit has
  `access_denied` with `reason` `role` or `group`. The client receives no error redirect; it waits
  until its own sign-in times out (`mcp-check.py` after 120 s). To try a second user, use a private
  browser window or sign out of Keycloak first, or Keycloak signs the first user in again.
- A failed `login` with `reason` "the user declined to sign in" is a user who cancelled or denied
  consent at Keycloak: for a sign-in, those are the only refusals Keycloak sends back as
  `access_denied`; one it does not translate comes back as `server_error`, an IdP failure
  (`OIDCLoginProtocol.translateError` in Keycloak's source, #1034).
- Refresh: Keycloak returns an ID token on refresh, which byward needs to recheck the gate. byward gives
  a refresh token to every client that registered the `refresh_token` grant, whether or not it asks
  for `offline_access` ([ADR-0006](../adr/0006-token-model.md), amended for #287).

## 6. Downstream API

An upstream that calls another API as the user (a downstream API) can get a token for it from byward:
byward's client exchanges the user's Keycloak access token for one whose only audience is that API
(RFC 8693 token exchange, Keycloak's "Standard token exchange", since Keycloak 26.2). byward sends it
as on the [downstream APIs page](downstream-apis.md#6-keycloak-and-other-oidc-idps-token-exchange).
The downstream API is a client in the realm; here its client ID is `downstream-api`.

In the admin console, realm `byward`:

1. **byward in its own tokens.** Clients → `byward` → **Client scopes** → `byward-dedicated` →
   **Configure a new mapper** → **Audience**: Name `aud-byward`, Included Client Audience `byward`,
   Add to access token **On** → Save. Keycloak's documented rule is that the exchanging client is in
   the token's `aud`. byward's own token also exchanges without this mapper, under the exception for
   a client's own token (measured on 26.8.2), but the mapper keeps the setup within the rule.
2. **A client scope that adds the downstream API.** Client scopes → **Create client scope**: Name
   `downstream-api`, Type **None** → Save. Its **Mappers** → **Configure a new mapper** →
   **Audience**: Included Client Audience `downstream-api`, Add to access token **On** → Save. Then
   Clients → `byward` → **Client scopes** → **Add client scope** → `downstream-api` → **Optional**.
3. **The switch.** Clients → `byward` → **Settings** → Capability config → **Standard Token
   Exchange** **On** → Save.

Then:

```sh
BYWARD_OBO_AUDIENCE=downstream-api   # the downstream API's client ID
BYWARD_OBO_SCOPES=downstream-api     # the client scope from step 2
```

byward refuses to start with the audience but no scope: without the client scope, Keycloak does not
add the audience.

**Token lifetime.** Keycloak's access tokens last 5 minutes by default, and while byward hands out
downstream tokens, its own access tokens last no longer than the user's Keycloak token, less a
minute: about 4 minutes, so clients refresh often. Raise the lifespan on byward's client alone:
Clients → `byward` → **Advanced** → Advanced settings → **Access Token Lifespan**, 15 minutes or
more. The exchanged token never outlives the Keycloak token it came from.

When Keycloak refuses (measured on 26.8.2, the version the integration test runs):

| Keycloak's answer | Cause | byward's reason |
|---|---|---|
| 400 `invalid_scope` | the client scope is not on byward's client (step 2) | `consent_required` |
| 403 `access_denied` | a client other than the one the user's token was issued to, and not in its `aud`, exchanges it | `consent_required` |
| 400 `invalid_request` | the switch is off (step 3); the client scope has no Audience mapper for `BYWARD_OBO_AUDIENCE`; or the user's Keycloak session ended (a logout, a disabled user) | `failed` |
| 401 `unauthorized_client` | a wrong client secret (measured); a wrong key is refused with `invalid_client` at sign-in, which byward answers the same way | `failed`, with the `credential_rejected` alert |

byward's error log names the outcome, Keycloak's error code and the steps above. It never logs
Keycloak's own description, which can name the user.

## See also

- [Serve users from several identity providers](several-identity-providers.md): federate at the IdP, or run one byward per IdP.
