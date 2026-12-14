package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/servingcert"
)

// upstreamTLS is the relay's TLS with an https upstream (#189): the client certificate it presents,
// read again when its file changes, and the CA bundle it trusts the upstream with, which replaces the
// system roots for this upstream alone. nil when neither is set. An error names the setting as the
// operator gave it, never its path (security invariant 2).
func upstreamTLS(cfg *config.Config, u *config.Upstream, log *slog.Logger, now func() time.Time) (*tls.Config, error) {
	if u.TLSClientCertFile == "" && u.TLSCAFile == "" {
		return nil, nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if u.TLSCAFile != "" {
		roots, err := upstreamRoots(u)
		if err != nil {
			return nil, caFileError(cfg, u, err)
		}
		c.RootCAs = x509.NewCertPool()
		for _, root := range roots {
			c.RootCAs.AddCert(root)
		}
	}
	if u.TLSClientCertFile != "" {
		rl, err := servingcert.Load(servingcert.Files{Cert: u.TLSClientCertFile, Key: u.TLSClientCertFile},
			servingcert.Options{Now: now, Log: log, CheckKey: secretCheck(cfg), Client: true})
		if err != nil {
			return nil, clientCertError(cfg, u, err)
		}
		// Certificates stays empty, so every handshake asks GetClientCertificate, which reloads changed files.
		c.GetClientCertificate = rl.GetClientCertificate
	}
	return c, nil
}

// readUpstreamTLS reads an upstream's TLS files as startup does, without checking the certificate's
// validity at a time: check --offline and doctor refuse what no time would fix, as startup does
// (checkUpstream), and doctor reports the validity as a check.
func readUpstreamTLS(cfg *config.Config, u *config.Upstream) error {
	if f := u.TLSClientCertFile; f != "" {
		if _, err := servingcert.Read(servingcert.Files{Cert: f, Key: f}); err != nil {
			return clientCertError(cfg, u, err)
		}
	}
	if u.TLSCAFile != "" {
		if _, err := upstreamRoots(u); err != nil {
			return caFileError(cfg, u, err)
		}
	}
	return nil
}

// clientCertError names the client certificate's setting as the operator gave it (#619).
func clientCertError(cfg *config.Config, u *config.Upstream, err error) error {
	return fmt.Errorf("%s: %w (see docs/how-to/upstream-mtls.md)", cfg.ValuesOfUpstream(u).NameAsGiven("upstream-tls-client-cert"), err)
}

// caFileError names the CA bundle's setting as the operator gave it.
func caFileError(cfg *config.Config, u *config.Upstream, err error) error {
	return fmt.Errorf("%s: %w", cfg.ValuesOfUpstream(u).NameAsGiven("upstream-tls-ca-file"), err)
}

// upstreamRoots are the certificates in an upstream's CA bundle, at least one. An error never names
// the path.
func upstreamRoots(u *config.Upstream) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(u.TLSCAFile)
	if err != nil {
		return nil, logging.FileError(err)
	}
	roots := doctor.Roots(data)
	if len(roots) == 0 {
		return nil, errors.New("the file holds no PEM certificate (CERTIFICATE blocks)")
	}
	return roots, nil
}

// upstreamTLSChecks are doctor's checks of an upstream's TLS files (#189), read as the next
// connection would read them: the client certificate's expiry and the CA bundle's certificates. A
// gateway resource's upstream is named in each message, since the result names only the resource.
func upstreamTLSChecks(u *config.Upstream, now time.Time) []doctor.Result {
	var out []doctor.Result
	if f := u.TLSClientCertFile; f != "" {
		out = append(out, upstreamClientCertExpiry(f, now))
	}
	if u.TLSCAFile != "" {
		out = append(out, upstreamCABundle(u))
	}
	if u.Name != "" {
		for i := range out {
			out[i].Message = "upstream " + u.Name + ": " + out[i].Message
		}
	}
	return out
}

// unpresentableFix is the fix for a client certificate file the proxy cannot present.
const unpresentableFix = "replace the file with a valid certificate, its chain and its key; a running proxy keeps presenting its previous certificate, and a restart fails (docs/how-to/upstream-mtls.md)"

// upstreamClientCertExpiry is the "upstream TLS client certificate" check: it names the chain's
// certificate that expires first, and fails a file the proxy could not present now. It is the second
// copy of servingCertExpiry's layout, for the upstream's certificate.
func upstreamClientCertExpiry(path string, now time.Time) doctor.Result {
	r := doctor.CheckUpstreamClientCertificate.NewResult()
	p, err := servingcert.Read(servingcert.Files{Cert: path, Key: path})
	if err != nil {
		r.Status, r.Message = doctor.Fail, "the upstream's TLS client certificate cannot be presented: "+err.Error()
		r.Fix = unpresentableFix
		return r
	}
	name, notAfter := p.FirstExpiry()
	err = p.Validity(now, 0) // the upstream checks NotBefore with no leeway, as the reloader does (Options.Client)
	at, notYet := servingcert.ServableAt(err)
	switch e := doctor.ExpiryAt(notAfter, now); {
	case err != nil && notYet:
		r.Status, r.Message = doctor.Fail, "the upstream's TLS client certificate is not valid yet: "+err.Error()
		r.Fix = "a running proxy presents it from " + at.UTC().Format(time.RFC3339) + " on, and a restart before then fails; replace it if that date is wrong (docs/how-to/upstream-mtls.md)"
	case err != nil:
		r.Status, r.Message = doctor.Fail, "the upstream's TLS client certificate cannot be presented: "+err.Error()
		r.Fix = unpresentableFix
	case e.Status != doctor.Pass: // Fail is Validity's case above
		r.Status, r.Message = doctor.Warn, name+" expires on "+e.Date+", "+e.In
		r.Fix = "renew it before then; the proxy presents the renewed file from the next connection on (docs/how-to/upstream-mtls.md)"
	default:
		r.Status, r.Message = doctor.Pass, "the upstream's TLS client certificate is valid until "+e.Date+", when "+name+" expires"
	}
	return r
}

// upstreamCABundle is the "upstream TLS CA bundle" check: the subjects of the certificates the
// upstream is trusted through, the only ones for this upstream.
func upstreamCABundle(u *config.Upstream) doctor.Result {
	r := doctor.CheckUpstreamCABundle.NewResult()
	roots, err := upstreamRoots(u)
	if err != nil {
		r.Status, r.Message = doctor.Fail, "the upstream's CA bundle cannot be read: "+err.Error()
		r.Fix = "give a PEM file of the CA certificates the upstream's certificate chains to (docs/how-to/upstream-mtls.md)"
		return r
	}
	subjects := make([]string, len(roots))
	for i, c := range roots {
		subjects[i] = c.Subject.String()
	}
	r.Status, r.Message = doctor.Pass, "the upstream is trusted only through: "+strings.Join(subjects, "; ")
	return r
}
