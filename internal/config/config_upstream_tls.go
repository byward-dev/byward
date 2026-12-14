package config

// upstreamTLS reads the HTTP upstream's TLS settings (#189): the client certificate file the relay
// presents, and the CA bundle it trusts the upstream with instead of the system roots. Both need an
// https upstream URL, where TLS is spoken; the server reads the files at start.
func upstreamTLS(u *Upstream, v *Values) []error {
	var errs []error
	if cert := v.value("upstream-tls-client-cert"); cert.Source != SourceDefault {
		if cert.Path == "" { // inline, under --dev: no file to read again when it is renewed
			errs = append(errs, refusedMeaning(cert, whole, "it inline", "it in a file", "byward reads the file again when it changes"))
		}
		if err := v.emptySecret("upstream-tls-client-cert"); err != nil {
			errs = append(errs, err)
		}
		u.TLSClientCertFile = cert.Path
	}
	if u.TLSCAFile = parseText(v.value("upstream-tls-ca-file")); u.TLSCAFile != "" {
		if err := absolute(v, "upstream-tls-ca-file", u.TLSCAFile); err != nil {
			errs = append(errs, err)
		}
	}
	if u.URL.Scheme != "https" {
		for _, name := range []string{"upstream-tls-client-cert", "upstream-tls-ca-file"} {
			if val := v.value(name); val.Source != SourceDefault {
				errs = append(errs, refusedMeaning(val, whole, "it with an http one", "it only with an https "+v.NameAsGiven("upstream-url"),
					"an http upstream speaks no TLS"))
			}
		}
	}
	return errs
}
