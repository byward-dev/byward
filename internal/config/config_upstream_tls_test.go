package config

import (
	"slices"
	"strings"
	"testing"
)

// withHTTPS is env with its upstream URL made https.
func withHTTPS(env []string) []string {
	for i, e := range env {
		if strings.HasPrefix(e, "BYWARD_UPSTREAM_URL=") {
			env[i] = "BYWARD_UPSTREAM_URL=https://upstream:9443/mcp"
		}
	}
	return env
}

// #189: the client certificate and the CA bundle reach the upstream as the files the server reads,
// the certificate's listed as a secret's file, and each is refused where it could not work: with an http upstream, which speaks no TLS; the CA
// bundle by a relative path; the certificate given inline, with no file to read again, or as an
// empty file.
func TestTheUpstreamsTLSFilesAreReadOnlyWhereTheyWork(t *testing.T) {
	files := func(p string) ([]byte, error) {
		if p == "/run/secrets/client.pem" {
			return []byte("PEM"), nil
		}
		if p == "/run/secrets/empty.pem" {
			return nil, nil
		}
		return baseFiles(p)
	}
	cert, ca := "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=/run/secrets/client.pem", "BYWARD_UPSTREAM_TLS_CA_FILE=/etc/byward/upstream-ca.pem"

	c, _, err := Load(nil, append(withHTTPS(slices.Clone(base)), cert, ca), files)
	if err != nil {
		t.Fatal(err)
	}
	if u := c.DefaultResource.Upstream; u.TLSClientCertFile != "/run/secrets/client.pem" || u.TLSCAFile != "/etc/byward/upstream-ca.pem" {
		t.Fatalf("client certificate file %q, CA file %q", u.TLSClientCertFile, u.TLSCAFile)
	}
	// A secret's file: its permissions are checked, and stdio isolation keeps every upstream process
	// out of it (security invariant 24).
	if !slices.Contains(c.SecretFiles(), SecretFile{From: "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE", Path: "/run/secrets/client.pem"}) {
		t.Errorf("the client certificate's file is not among the secret files: %v", c.SecretFiles())
	}

	for _, tc := range []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{"a client certificate for an http upstream", nil, append(slices.Clone(base), cert),
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: want it only with an https BYWARD_UPSTREAM_URL; got it with an http one: an http upstream speaks no TLS"},
		{"a CA bundle for an http upstream", nil, append(slices.Clone(base), ca),
			"BYWARD_UPSTREAM_TLS_CA_FILE: want it only with an https BYWARD_UPSTREAM_URL; got it with an http one: an http upstream speaks no TLS"},
		{"a CA bundle by a relative path", nil, append(withHTTPS(slices.Clone(base)), "BYWARD_UPSTREAM_TLS_CA_FILE=ca.pem"),
			"BYWARD_UPSTREAM_TLS_CA_FILE: want an absolute path"},
		{"a certificate file that cannot be read", nil, append(withHTTPS(slices.Clone(base)), "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=/run/secrets/missing.pem"),
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: want the path of a file holding the secret, such as /run/secrets/upstream-tls-client-cert; got a value (24 characters, not shown): it cannot be read: file does not exist"},
		{"an empty certificate file", nil, append(withHTTPS(slices.Clone(base)), "BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE=/run/secrets/empty.pem"),
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT_FILE: the file is empty"},
		{"a certificate inline, under --dev", []string{"--dev"}, append(withHTTPS(slices.Clone(base)), "BYWARD_UPSTREAM_TLS_CLIENT_CERT=PEM"),
			"BYWARD_UPSTREAM_TLS_CLIENT_CERT: want it in a file; got it inline: byward reads the file again when it changes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(tc.args, tc.env, files)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v\nwant one containing %q", err, tc.want)
			}
		})
	}
}
