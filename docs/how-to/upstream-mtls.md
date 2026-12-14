# Present a client certificate to the upstream (mTLS)

Some HTTP upstreams accept only a client that presents a certificate. byward can present one, and can
trust such an upstream through your own CA bundle instead of the system roots ([#189](https://github.com/byward-dev/byward/issues/189)).
In a service mesh that encrypts and authenticates the hop for you, you need neither.

> Needs byward v0.9.0 or later.

## Settings

| Setting | Resources file key | Value |
|---|---|---|
| `BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE` | `upstream-tls-client-cert-file` | One PEM file: the client certificate, any intermediates, and its unencrypted private key. |
| `BYWARD_UPSTREAM_TLS_CA_FILE` | `upstream-tls-ca-file` | Absolute path to a PEM bundle of the CA certificates the upstream's certificate chains to. |

- Both are per upstream: in a [resources file](several-resources.md), each resource's upstream,
  and each entry in a gateway resource's `upstreams`, has its own, and no other upstream presents
  that certificate or trusts that bundle.
- Both need an `https` upstream URL. With an `http` one they are refused at startup: no TLS is
  spoken, so the certificate would never be presented.
- The certificate file is a secret's file. It is checked like every other one: mode `0600`, owned by
  the proxy's user, or on a read-only mount (`--dev` relaxes this). A stdio upstream's processes are
  kept out of it, as they are kept out of every secret file. Under `--dev`, a certificate given
  inline rather than in a file is refused, because byward could not read it again when it is renewed.
- With `BYWARD_UPSTREAM_TLS_CA_FILE`, that upstream is trusted only through the bundle: the system
  roots, and `SSL_CERT_FILE` or `SSL_CERT_DIR`, no longer count for it. Every other connection (the
  IdP, and other upstreams without a CA file of their own) keeps the system roots. Without the setting, the upstream is verified against the system roots; to add a
  private CA for every outbound connection instead, see [trust a private CA](private-ca.md).

- **Through an `https://` proxy:** when `HTTPS_PROXY` names an `https://` proxy, Go speaks TLS to that
  proxy with the upstream's settings. With `BYWARD_UPSTREAM_TLS_CA_FILE`, the proxy must chain to that
  bundle too; with a client certificate, the proxy is offered it if it asks for one (the certificate, never the key). `byward doctor` warns
  about this. To avoid it, give the proxy an `http://` URL (the tunnel to the upstream is still TLS)
  or list the upstream's host in `NO_PROXY`.

```jsonc
{
  "resources": [{
    "name": "files", "path": "/files",
    "upstream-url": "https://files.internal:8443/mcp",
    "upstream-tls-client-cert-file": "/run/secrets/files-client.pem",
    "upstream-tls-ca-file": "/etc/byward/files-ca.pem"
  }]
}
```

## What byward checks

| When | Refused | Reported |
|---|---|---|
| Startup and `byward check --offline` | An unreadable or empty certificate file; an encrypted key; a key that does not match the certificate; a certificate in the chain that has expired or is not valid yet; a key file the secret-file check refuses; a CA file that cannot be read or holds no PEM certificate | |
| `byward doctor` | The same files as startup, except a certificate's dates, which it reports instead | "upstream TLS client certificate" fails a certificate that has expired or is not valid yet (saying from when a running proxy presents it), warns within 30 days of the chain's earliest expiry, and otherwise says when it expires. "upstream TLS CA bundle" names the subject of each certificate the upstream is trusted through. "upstream" warns when an `https://` proxy gets the upstream's TLS settings |

Errors name the setting as you gave it and the file by its role, never its path or contents.

## Renewal

Replace the certificate file; there is no restart. byward checks the file when a new connection
to the upstream asks for a client certificate, and reads it again if it has changed, as for [its own TLS certificate](tls.md#renewal):

- A file that cannot be used (half written, a key that does not match, expired) is never presented:
  byward keeps the previous certificate and logs one warning, naming the fault but not the path.
- A new certificate is logged with its subject and end date.
- A certificate whose start date (NotBefore) is still ahead is presented from that moment on, not
  earlier: the upstream checks the start date against its own clock. Until then byward keeps
  presenting the previous one. (byward's own TLS certificate is served up to 5 minutes early.)
- Connections to the upstream are reused, so a connection opened before the renewal keeps the
  certificate it presented. Each new connection presents the renewed one. An idle connection closes
  after 90 seconds.

The CA bundle is read once, at startup. Restart byward to trust a changed bundle.
