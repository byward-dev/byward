package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/apptoken"
	"github.com/byward-dev/byward/internal/broker"
	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/gate"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/entra"
	"github.com/byward-dev/byward/internal/idp/oidc"
)

// identityProvider is the IdP users sign in with (BYWARD_IDP): its adapter, the name that labels
// its callback path, audit records and metrics, and how the consent page, the gate and doctor see it.
type identityProvider struct {
	name     string // the BYWARD_IDP value: /callback/<name>
	redirect string // the callback URL to register at the IdP
	label    string // for the consent page ("You'll sign in with <label> next")
	adapter  broker.IdP
	entra    *entra.Provider // the Entra adapter, for On-Behalf-Of (ADR-0017); nil for any other IdP
	oidc     *oidc.Provider  // the oidc adapter, for the token exchange (ADR-0033); nil for Entra
	scope    string          // the scope sent to the IdP, for the consent page's technical details
	gateIdP  string          // gate.Entra, gate.Google or gate.Generic
	// warnings are logged at every start and reported by check and doctor.
	warnings []Warning
	// userKey checks and canonicalises an operator's user key for revoke-user, as the IdP's
	// subjects look.
	userKey func(string) (string, bool)
	// logFailedKeyReloads has the adapter log failed reloads of the IdP's signing keys, and with an OIDC
	// IdP failed reads and changes of its discovery document; the serving proxy calls it before the
	// adapter is used.
	logFailedKeyReloads func(*slog.Logger)
	// diagnose is doctor's check of the IdP.
	diagnose func(ctx context.Context, now time.Time) []doctor.Result
	// startWarnings are the warnings logged at startup and reported by check that doctor reports
	// through diagnose instead, as a result of the IdP class: those that depend on the time, and a
	// client key algorithm the IdP refuses (#306), unless doctor's probe shows the IdP accepted the
	// key. Nil when there are none.
	startWarnings func(now time.Time) []Warning
	// appTokens verifies app-only tokens for BYWARD_APP_TOKENS (ADR-0022); Entra only, else nil.
	appTokens apptoken.Verifier
	// startRefusal, when set, is why the proxy must not start at now (an expired certificate);
	// serving and check refuse, doctor reports it as a result and revoke-user ignores it.
	startRefusal func(now time.Time) error
	// credentialDesc describes the client credential for check and doctor (#306); "" for Entra,
	// whose doctor checks its credential itself.
	credentialDesc string
}

// refusal is ip.startRefusal at now, or nil.
func (ip *identityProvider) refusal(now time.Time) error {
	if ip.startRefusal == nil {
		return nil
	}
	return ip.startRefusal(now)
}

// startWarningsAt is ip.startWarnings at now, or none.
func (ip *identityProvider) startWarningsAt(now time.Time) []Warning {
	if ip.startWarnings == nil {
		return nil
	}
	return ip.startWarnings(now)
}

// newIdentityProvider builds the configured adapter from settings alone; discovery stays lazy.
// Errors name the settings family at fault. idpHTTP reaches the IdP (nil: the default client);
// the IdP is the operator's, so it is not behind the SSRF guard.
func newIdentityProvider(cfg *config.Config, idpHTTP *http.Client) (*identityProvider, error) {
	redirect := config.RedirectURL(cfg.PublicURL, cfg.IdP)
	if cfg.IdP == "entra" {
		return newEntraIdentityProvider(cfg, idpHTTP, redirect)
	}
	return newOIDCIdentityProvider(cfg, idpHTTP, redirect)
}

// newEntraProvider is entra.New; tests replace it to reach a fake IdP through its HTTP client
// (named IdP endpoints are never configurable).
var newEntraProvider = entra.New

// newEntraIdentityProvider is Entra (ADR-0012), with its own doctor checks, the credential's expiry
// warning, and the refusal to start with an expired certificate.
func newEntraIdentityProvider(cfg *config.Config, idpHTTP *http.Client, redirect string) (*identityProvider, error) {
	auth, diag, certExpires, err := entraClientAuth(cfg)
	if err != nil {
		return nil, err
	}
	p, err := newEntraProvider(entra.Config{Tenant: cfg.EntraTenant, ClientID: cfg.EntraClientID,
		ClientAuth: auth, RedirectURL: redirect, HTTPClient: idpHTTP})
	if err != nil {
		return nil, fmt.Errorf("entra settings (BYWARD_ENTRA_*): %w", err)
	}
	return &identityProvider{name: cfg.IdP, redirect: redirect, label: "Microsoft Entra", adapter: p, entra: p, scope: p.Scope(), gateIdP: gate.Entra, userKey: entra.UserKey, appTokens: p,
		logFailedKeyReloads: p.LogFailedKeyReloads,
		diagnose: func(ctx context.Context, now time.Time) []doctor.Result {
			out := p.Diagnose(ctx, diag)
			switch {
			case cfg.EntraClientSecret != "": // a secret and a certificate expire; a federated token renews itself
				out = append(out, secretExpiry(cfg, now))
			case !certExpires.IsZero():
				out = append(out, doctor.CertificateExpiry(diag.CredentialSetting, certExpires, now))
			}
			return out
		},
		startWarnings: func(now time.Time) []Warning {
			w, ok := expiryWarning(cfg, now)
			if !certExpires.IsZero() {
				w, ok = warningOf(doctor.CertificateExpiry(diag.CredentialSetting, certExpires, now), diag.CredentialSetting)
			}
			if ok {
				return []Warning{w}
			}
			return nil
		},
		startRefusal: func(now time.Time) error {
			if certExpires.IsZero() {
				return nil
			}
			if e := doctor.ExpiryAt(certExpires, now); e.Status == doctor.Fail {
				return fmt.Errorf("%s: the certificate expired on %s: make and upload a new one (docs/how-to/entra-certificate.md)", diag.CredentialSetting, e.Date)
			}
			return nil
		}}, nil
}

// newOIDCIdentityProvider is the generic OIDC adapter with the configured preset (ADR-0011 §2).
func newOIDCIdentityProvider(cfg *config.Config, idpHTTP *http.Client, redirect string) (*identityProvider, error) {
	auth, credentialDesc, err := oidcClientAuth(cfg)
	if err != nil {
		return nil, err
	}
	preset := ""
	if slices.Contains(config.OIDCPresets, cfg.IdP) {
		preset = cfg.IdP
	}
	hd := ""
	if oidc.Presets[preset].HostedDomains && len(cfg.GateHostedDomains) == 1 {
		hd = cfg.GateHostedDomains[0] // the hd hint at Google only; the gate list is the rule (ADR-0015, #1022)
	}
	keyAlgSetting := config.Setting{Name: "oidc-client-key-alg"}.Env()
	// config's one decision about an http issuer on loopback (#355): the adapter is relaxed by it,
	// and doctor's discovery fix asks for https only without it.
	loopbackHTTP := cfg.OIDCLoopbackHTTP
	exchangeAuth, err := oboClientAuth(cfg) // nil: the sign-in client's, unless an exchange client is configured (ADR-0033 §4)
	if err != nil {
		return nil, err
	}
	p, err := oidc.New(oidc.Config{Preset: preset, Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientAuth: auth, KeyAlgSetting: keyAlgSetting, RedirectURL: redirect,
		Scopes: cfg.OIDCScopes, Audience: cfg.OIDCAudience, SubjectClaim: cfg.OIDCSubjectClaim, RolesClaim: cfg.OIDCRolesClaim, GroupsClaim: cfg.OIDCGroupsClaim, HostedDomainHint: hd,
		AllowLoopbackHTTP: loopbackHTTP, HTTPClient: idpHTTP, ExchangeClientID: cfg.OBOClientID, ExchangeClientAuth: exchangeAuth,
		ExchangeSecretSetting: cfg.Values.NameAsGiven("obo-client-secret")})
	if err != nil {
		return nil, fmt.Errorf("oidc settings (BYWARD_OIDC_*): %w", err)
	}
	// An algorithm the preset's IdP refuses without advertising it, so only the preset can tell
	// (#306); signing is unchanged, startup and check warn, and doctor's credential check adds it
	// (withCredential).
	var refused *Warning
	if info, ok := auth.(idp.AssertionInfo); ok && slices.Contains(oidc.Presets[preset].RefusedAssertionAlgs, info.SigningAlgorithm()) {
		refused = &Warning{Message: "the client key signs with " + info.SigningAlgorithm() + ", which " + oidc.Presets[preset].Label +
			" refuses for client assertions", Setting: keyAlgSetting, Fix: oidc.RefusedAssertionAdvice(info.SigningAlgorithm(), oidc.Presets[preset])}
	}
	ip := &identityProvider{name: cfg.IdP, redirect: redirect, label: oidcLabel(cfg), adapter: p, oidc: p, scope: p.Scope(), gateIdP: gate.Generic, userKey: p.UserKey,
		credentialDesc: credentialDesc, logFailedKeyReloads: p.LogFailedKeyReloads,
		diagnose: func(ctx context.Context, _ time.Time) []doctor.Result {
			out := append(diagnoseExchangeDiscovery(ctx, cfg, p, diagnoseDiscovery(ctx, p, cfg.ShownIssuer(), loopbackHTTP)), p.DiagnoseKeys(ctx))
			out = append(out, withCredential(p.DiagnoseClient(ctx, oidcDiagnosis(cfg)), credentialDesc, refused))
			return append(out, diagnoseIDJAG(ctx, cfg, p)...)
		}}
	if oidc.Presets[preset].HostedDomains {
		ip.gateIdP = gate.Google // the gate's kind for an IdP with hosted domains
	}
	for _, w := range p.Warnings() {
		ip.warnings = append(ip.warnings, Warning{Message: w, Setting: "BYWARD_OIDC_SUBJECT_CLAIM", Fix: "use sub, which the IdP never reassigns (ADR-0011 §2)"})
	}
	if refused != nil { // doctor reports it through the credential check (withCredential), not twice
		ip.startWarnings = func(time.Time) []Warning { return []Warning{*refused} }
	}
	return ip, nil
}

// withCredential is doctor's probe of the oidc credential (#288) naming the credential (#306).
// Unless the probe passed, a key algorithm the preset refuses (refused, nil if none) is added to
// what the probe found, keeping its own fix: a probe that could not run becomes a warning, and a
// refused key's fix that already leads with the refusal (naming refused.Setting) is left as it is.
func withCredential(r doctor.Result, credentialDesc string, refused *Warning) doctor.Result {
	r.Message += "; the credential: " + credentialDesc
	if refused == nil || r.Status == doctor.Pass || strings.Contains(r.Fix, refused.Setting) {
		return r
	}
	if r.Status == doctor.Skip {
		r.Status = doctor.Warn
	}
	r.Message += "; " + refused.Message
	if r.Fix != "" {
		r.Fix += "; "
	}
	r.Fix += warningFix(*refused)
	return r
}

// oidcLabel is BYWARD_OIDC_NAME, else the preset's name, else the issuer's host.
func oidcLabel(cfg *config.Config) string {
	if cfg.OIDCName != "" {
		return cfg.OIDCName
	}
	if l := oidc.Presets[cfg.IdP].Label; l != "" {
		return l
	}
	if u, err := url.Parse(cfg.OIDCIssuer); err == nil && u.Host != "" {
		return u.Host
	}
	return "your identity provider"
}

// gateRoles are the app roles any access gate names, the proxy's and each resource's own (ADR-0035
// §6), each once: the app registration must define them all.
func gateRoles(cfg *config.Config) []string {
	var roles []string
	lists := [][]string{cfg.GateRoles}
	for _, r := range cfg.Resources {
		lists = append(lists, r.Gate.Roles)
	}
	for _, role := range slices.Concat(lists...) {
		if !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	return roles
}

// appRoles are the app roles app-only callers need, without duplicates, for doctor: the flat
// settings', or beside a resources file those of every caller set a resource's gate-app-callers
// names (ADR-0036 §7 as amended). Each role once, as gateRoles keeps them (a second copy).
func appRoles(cfg *config.Config) []string {
	var roles []string
	add := func(rs []string) {
		for _, role := range rs {
			if !slices.Contains(roles, role) {
				roles = append(roles, role)
			}
		}
	}
	add(cfg.AppRoles)
	for _, r := range cfg.Resources {
		for _, n := range r.AppCallers {
			add(cfg.Callers[n].AppRoles)
		}
	}
	return roles
}

// entraClientAuth is the Entra app's credential (ADR-0012 §5), the one config allowed: the client
// secret, the federated token file or the certificate, which is loaded here; the certificate's end
// date (zero for the other kinds), for its expiry checks, so the key stays inside the ClientAuth;
// and the settings doctor names in its fixes for it.
func entraClientAuth(cfg *config.Config) (idp.ClientAuth, entra.Diagnosis, time.Time, error) {
	d := entra.Diagnosis{TenantSetting: config.Setting{Name: "entra-tenant"}.Env(), ClientIDSetting: config.Setting{Name: "entra-client-id"}.Env(),
		GateRoles: gateRoles(cfg), AppRoles: appRoles(cfg)}
	switch {
	case cfg.EntraFederatedTokenFile != "": // re-read on every request, never cached
		d.CredentialKind, d.CredentialSetting = entra.CredentialFederated, cfg.Values.NameAsGiven("entra-federated-token-file")
		return idp.AssertionFile(cfg.EntraFederatedTokenFile), d, time.Time{}, nil
	case cfg.EntraClientCertificate != "":
		d.CredentialKind, d.CredentialSetting = entra.CredentialCertificate, cfg.Values.NameAsGiven("entra-client-certificate")
		cert, err := entra.LoadCertificate([]byte(cfg.EntraClientCertificate))
		if err != nil {
			return nil, d, time.Time{}, fmt.Errorf("%s: %w (docs/how-to/entra-certificate.md)", d.CredentialSetting, err)
		}
		auth, err := cert.ClientAuth()
		if err != nil {
			return nil, d, time.Time{}, fmt.Errorf("%s: %w (docs/how-to/entra-certificate.md)", d.CredentialSetting, err)
		}
		return auth, d, cert.X509.NotAfter, nil
	}
	d.CredentialKind, d.CredentialSetting = entra.CredentialSecret, cfg.Values.NameAsGiven("entra-client-secret")
	return idp.ClientSecret(cfg.EntraClientSecret), d, time.Time{}, nil
}

// oidcDiagnosis names the settings of the oidc client and its credential, for doctor's fixes.
func oidcDiagnosis(cfg *config.Config) oidc.Diagnosis {
	d := oidc.Diagnosis{ClientIDSetting: config.Setting{Name: "oidc-client-id"}.Env(), CredentialSetting: cfg.Values.NameAsGiven("oidc-client-secret")}
	if cfg.OIDCClientKey != "" {
		d.CredentialSetting, d.KeyCredential = cfg.Values.NameAsGiven("oidc-client-key"), true
	}
	return d
}

// oidcClientAuth is the proxy's credential at an oidc IdP, a client secret or private_key_jwt with a
// PEM key, and its description for check and doctor, which names no secret. Config refuses neither
// or both.
func oidcClientAuth(cfg *config.Config) (idp.ClientAuth, string, error) {
	if cfg.OIDCClientKey == "" {
		return idp.ClientSecret(cfg.OIDCClientSecret), "a client secret", nil
	}
	auth, err := privateKeyJWT(cfg, cfg.OIDCClientKey, cfg.OIDCClientKeyID, cfg.OIDCClientKeyAlg, "oidc-client-key", "oidc-client-key-alg")
	if err != nil {
		return nil, "", err
	}
	info, ok := auth.(idp.AssertionInfo)
	if !ok {
		return auth, "private_key_jwt", nil
	}
	return auth, describeClientAssertion(info), nil
}

// oboClientAuth is the exchange client's credential (BYWARD_OBO_CLIENT_ID), a client secret or
// private_key_jwt with a PEM key (#775); nil when the sign-in client makes the exchange. Config
// refuses neither or both with a client ID.
func oboClientAuth(cfg *config.Config) (idp.ClientAuth, error) {
	switch {
	case cfg.OBOClientID == "":
		return nil, nil
	case cfg.OBOClientKey == "":
		return idp.ClientSecret(cfg.OBOClientSecret), nil
	}
	return privateKeyJWT(cfg, cfg.OBOClientKey, cfg.OBOClientKeyID, cfg.OBOClientKeyAlg, "obo-client-key", "obo-client-key-alg")
}

// privateKeyJWT is a private_key_jwt credential from a PEM key, its key ID and algorithm ("" for the
// key type's default), for the sign-in client and the exchange client alike; an error names
// keySetting, or algSetting for an algorithm the key cannot sign with.
func privateKeyJWT(cfg *config.Config, pemKey, keyID, alg, keySetting, algSetting string) (idp.ClientAuth, error) {
	key, err := idp.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven(keySetting), err)
	}
	auth, err := idp.PrivateKeyJWTWithAlg(key, nil, keyID, alg)
	switch {
	case errors.Is(err, idp.ErrClientKeyAlg):
		return nil, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven(algSetting), err)
	case err != nil:
		return nil, fmt.Errorf("%s: %w", cfg.Values.NameAsGiven(keySetting), err)
	}
	return auth, nil
}

// describeClientAssertion describes a private_key_jwt credential: its signing algorithm and key ID.
func describeClientAssertion(info idp.AssertionInfo) string {
	d := "private_key_jwt signed with " + info.SigningAlgorithm()
	if info.KeyID() != "" {
		d += ", key ID " + info.KeyID()
	}
	return d
}

// diagnoseExchangeDiscovery adds to a passing discovery result, with the token exchange on, a warning
// when the document does not list its grant (ADR-0033 §4): a finding, never a refusal.
func diagnoseExchangeDiscovery(ctx context.Context, cfg *config.Config, p *oidc.Provider, results []doctor.Result) []doctor.Result {
	var settings []string // each resource's obo-audience that turns the exchange on
	for _, u := range cfg.Upstreams() {
		if u.OBOAudience != "" {
			settings = append(settings, cfg.ValuesOfUpstream(u).Named("obo-audience"))
		}
	}
	if len(settings) == 0 || len(results) != 1 || results[0].Status != doctor.Pass {
		return results
	}
	if listed, err := p.AdvertisesTokenExchange(ctx); err == nil && !listed {
		r := &results[0]
		r.Status = doctor.Warn
		r.Message += "; it does not list the token-exchange grant " + strings.Join(settings, ", ") + " needs"
		r.Fix = unadvertisedExchangeFix
	}
	return results
}

// diagnoseIDJAG is doctor's check of ID-JAG redemption, with BYWARD_ID_JAG on (ADR-0034): the ID-JAG
// issuer and its keys, and a warning for each resource whose upstream needs the user's IdP token,
// which refuses ID-JAGs (ADR-0036 §7): one per such upstream, named as eachUpstream names its rows,
// since each names its own upstream's setting (#1006).
func diagnoseIDJAG(ctx context.Context, cfg *config.Config, p *oidc.Provider) []doctor.Result {
	if !cfg.IDJAG {
		return nil
	}
	out := []doctor.Result{p.DiagnoseIDJAG(ctx)}
	for res, u := range cfg.Upstreams() {
		if u.DownstreamTokens() {
			r := doctor.CheckIDJAGIssuer.Result(doctor.Warn,
				"this resource refuses ID-JAGs: its upstream needs the user's IdP token (On-Behalf-Of or token exchange), which an ID-JAG does not carry",
				"its callers sign in instead; an agent that redeems ID-JAGs needs a resource without "+cfg.ValuesOfUpstream(u).Named("obo-audience")+" (ADR-0036 §7)").For(res.Name)
			r.Upstream = u.Name
			out = append(out, r)
		}
	}
	return out
}

// diagnoseDiscovery is doctor's check of an oidc IdP: discovery, and that config's issuer matches
// (ADR-0011 §7). shown is that issuer as doctor names it, through its shape (Config.ShownIssuer), never
// as given. loopbackHTTP is config's relaxation for an
// http issuer on loopback under --dev, read once beside the adapter's (#355): only then does the fix
// not ask for https.
func diagnoseDiscovery(ctx context.Context, p idp.Readiness, shown string, loopbackHTTP bool) []doctor.Result {
	r := doctor.CheckDiscovery.NewResult()
	if err := p.Ready(ctx); err != nil {
		r.Status, r.Message = doctor.Fail, "the IdP's discovery document at "+shown+" failed: "+err.Error()
		r.Fix = "BYWARD_OIDC_ISSUER: set it exactly as the IdP's discovery document states its issuer"
		if !loopbackHTTP {
			r.Fix += ", over https"
		}
		return []doctor.Result{r}
	}
	r.Status, r.Message = doctor.Pass, "discovery at "+shown+" matches the configured issuer"
	return []doctor.Result{r}
}
