package entra

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/idp"
)

// Diagnosis is what Diagnose needs besides the adapter's own configuration.
type Diagnosis struct {
	// TenantSetting and ClientIDSetting name the settings, for the fixes.
	TenantSetting, ClientIDSetting string
	// CredentialKind is the app's credential, CredentialSecret, CredentialFederated or
	// CredentialCertificate (ADR-0012 §5), and CredentialSetting the setting that gave it, as the
	// operator gave it: its file setting, or its inline variable under --dev. Every fix about a
	// credential is chosen by the kind, so none is about another kind's.
	CredentialKind, CredentialSetting string
	// GateRoles are the access gate's app roles, which the app registration must define.
	GateRoles []string
	// AppRoles are the app gate's roles when app-only tokens are on (ADR-0022), beside a resources
	// file those of the caller sets the gates name (ADR-0036 §7), else nil; the app registration
	// must define them for applications, and the idtyp claim is then required.
	AppRoles []string
}

// AADSTS codes doctor names a fix for; the descriptions are Microsoft's error-code reference.
const (
	codeTenantNotFound    = 90002   // InvalidTenantName
	codeResourceNotFound  = 500011  // InvalidResourceServicePrincipalNotFound
	codeAppNotFound       = 700016  // UnauthorizedClient_DoesNotMatchRequest
	codeInvalidSecret     = 7000215 // invalid client secret
	codeExpiredSecret     = 7000222 // InvalidClientSecretExpiredKeysProvided
	codeAppNotAssigned    = 501051  // the app holds no role on a resource that requires assignment
	codeBadAssertion      = 700027  // "Client assertion failed signature validation"
	codeAuthFailed        = 50012   // AuthenticationFailed, e.g. "Thumbprint of the signing certificate isn't authorized"
	codeSubjectNameCert   = 700030  // "Invalid certificate - subject name in certificate isn't authorized"
	codeNoThumbprint      = 5002723 // a client assertion without a thumbprint (ADR-0012, real tenant)
	appIDURIPrefix        = "api://"
	graphResource         = "https://graph.microsoft.com"
	defaultScopeSuffix    = "/.default"
	accessTokenVersionFix = "set api.requestedAccessTokenVersion to 2 on the app registration (docs/how-to/quickstart-entra.md step 1.2)"
	reachFix              = "check that the proxy's host can reach " + Authority + " (DNS, firewall, outbound proxy)"
	rewriteFix            = "check that the proxy's host reaches " + Authority + " directly, not through a proxy that rewrites responses"
)

// Diagnose is doctor's Entra part (ADR-0012 §10): the tenant's discovery document and issuer, its
// signing keys, and client-credentials probes that validate the tenant, the client ID and the
// credential without any app permission, then a check of the token Entra issues for the app's own
// resource. The redirect URI and the app roles can be read only through the Microsoft Graph API,
// which the proxy never calls (ADR-0012 §8); those results are skips that say how to check by hand.
func (p *Provider) Diagnose(ctx context.Context, d Diagnosis) []doctor.Result {
	out := []doctor.Result{p.diagnoseTenant(ctx, d), p.diagnoseKeys(ctx)}
	cred, claims := p.diagnoseCredential(ctx, d)
	out = append(out, cred...)
	out = append(out, claims...)
	return append(out, p.manualChecks(d)...)
}

func (p *Provider) diagnoseTenant(ctx context.Context, d Diagnosis) doctor.Result {
	check := doctor.CheckEntraTenant
	var m struct {
		Issuer string `json:"issuer"`
	}
	fix := "set " + d.TenantSetting + " to your tenant ID: az account show --query tenantId -o tsv"
	if err := p.fetch.GetJSON(ctx, p.endpoint("/v2.0/.well-known/openid-configuration"), &m); err != nil {
		return check.Result(doctor.Fail, "no discovery document for tenant "+p.cfg.Tenant+": "+err.Error(), fix)
	}
	want := issuerFor(p.cfg.Tenant)
	if p.cfg.Tenant == Organizations {
		want = organizationsIssuer
	}
	if m.Issuer != want {
		return check.Result(doctor.Fail, fmt.Sprintf("the discovery document names issuer %q, want %q", m.Issuer, want), fix)
	}
	return check.Result(doctor.Pass, "discovery document found, issuer "+m.Issuer, "")
}

// diagnoseKeys reads the tenant's key set as sign-in does (idp.KeySetCheck).
func (p *Provider) diagnoseKeys(ctx context.Context) doctor.Result {
	keys := idp.KeySetCheck{Check: doctor.CheckEntraSigningKeys, Set: "the tenant's key set", Keys: "the tenant's signing keys", ReachFix: reachFix, RewriteFix: rewriteFix}
	r, _ := keys.Diagnose(ctx, p.fetch, p.endpoint("/discovery/v2.0/keys"))
	return r
}

// diagnoseCredential requests an app-only token for api://<client-id>/.default. A token means Entra
// accepted the tenant, the client ID and the credential. AADSTS501051 (assignment required, and the
// app holds no role on itself) proves nothing about the credential: Entra may answer it to a secret or
// a certificate before it checks the credential (#1105), and to a federated token it does not trust.
// So a secret or a certificate is first tried for a Microsoft Graph token, which needs no assignment:
// the credential alone decided every such request tried on a real tenant (#1116). That token is
// dropped unread, and no Graph API is called. Only a token, or a code about the credential itself
// (refusesCredential), settles the credential there: any other answer, such as a Conditional Access
// policy's, or none, leaves it to the app's own resource. A federated token was never tried so, and
// is tried for the app's own resource only.
func (p *Provider) diagnoseCredential(ctx context.Context, d Diagnosis) (cred, claims []doctor.Result) {
	check := doctor.CheckEntraAppAndCredential
	resource := appIDURIPrefix + p.cfg.ClientID
	if p.cfg.Tenant == Organizations {
		// Microsoft documents the client-credentials tenant only "in GUID or domain-name format",
		// and organizations mode has no home tenant setting to send instead.
		return []doctor.Result{check.Result(doctor.Skip, "not probed: client credentials need the app's home tenant, and organizations mode names none",
				p.credentialByHand(d)+fmt.Sprintf(", and az ad app show --id %s --query api.requestedAccessTokenVersion is 2", p.cfg.ClientID))},
			nil
	}
	probe := func(resource string) (*idp.TokenResponse, error) {
		return p.token(ctx, url.Values{"grant_type": {"client_credentials"}, "scope": {resource + defaultScopeSuffix}})
	}
	var tr *idp.TokenResponse
	var err error
	accepted := false // the credential, whatever Entra says of the app's own resource
	if d.CredentialKind != CredentialFederated {
		_, err = probe(graphResource)
		accepted = err == nil
	}
	if !refusesCredential(err, d.CredentialKind) {
		tr, err = probe(resource)
	}
	if err == nil {
		return []doctor.Result{check.Result(doctor.Pass, "Entra accepted the tenant, the client ID and the credential", "")}, p.diagnoseToken(ctx, tr.AccessToken, d)
	}
	var ie *idp.Error
	if !errors.As(err, &ie) {
		ie = &idp.Error{Err: err} // token wraps every failure; this keeps any other one as a code-less failure
	}
	code := fmt.Sprintf("AADSTS%d", ie.Code)
	switch ie.Code {
	case codeAppNotAssigned:
		verdict := check.Result(doctor.Pass, "Entra accepted the tenant, the client ID and the credential", "")
		if !accepted {
			verdict = check.Result(doctor.Skip, "the credential was not tested ("+code+"): Entra checked assignment before the credential, and the app holds no role on itself",
				p.credentialByHand(d))
		}
		return []doctor.Result{verdict},
			[]doctor.Result{doctor.CheckEntraAccessToken.Result(doctor.Skip,
				"Entra issued no token to check ("+code+"): assignment is required on the app, and the app holds no role on itself",
				fmt.Sprintf(`check by hand: az ad app show --id %s --query "{version:api.requestedAccessTokenVersion, claims:optionalClaims.accessToken[].name}" must show version 2`, p.cfg.ClientID))}
	case codeTenantNotFound:
		return []doctor.Result{check.Result(doctor.Fail, "Entra does not know tenant "+p.cfg.Tenant+" ("+code+")",
			"set "+d.TenantSetting+" to your tenant ID: az account show --query tenantId -o tsv")}, nil
	case codeAppNotFound:
		return []doctor.Result{check.Result(doctor.Fail, "Entra has no app "+p.cfg.ClientID+" in tenant "+p.cfg.Tenant+" ("+code+")",
			"set "+d.ClientIDSetting+" to the app registration's Application (client) ID, and "+d.TenantSetting+" to the tenant it is registered in")}, nil
	case codeInvalidSecret:
		if d.CredentialKind != CredentialSecret {
			break // no secret: the fix below names the credential there is
		}
		return []doctor.Result{check.Result(doctor.Fail, "Entra rejected the client secret ("+code+")",
			"the file named by "+d.CredentialSetting+" must hold the secret's value, not its ID; create a new one: az ad app credential reset --id "+p.cfg.ClientID+" --append --display-name byward --years 1 --query password -o tsv")}, nil
	case codeExpiredSecret:
		if d.CredentialKind != CredentialSecret {
			break
		}
		return []doctor.Result{check.Result(doctor.Fail, "the client secret has expired ("+code+")",
			"create a new one: az ad app credential reset --id "+p.cfg.ClientID+" --append --display-name byward --years 1 --query password -o tsv, then restart the proxy with it")}, nil
	case codeResourceNotFound:
		return []doctor.Result{check.Result(doctor.Fail, "Entra has no resource "+resource+" in tenant "+p.cfg.Tenant+" ("+code+"): the Application ID URI is not set, or the app has no service principal",
			"set the Application ID URI to "+resource+" (docs/how-to/quickstart-entra.md step 1.2) and create the service principal: az ad sp create --id "+p.cfg.ClientID)}, nil
	}
	if d.CredentialKind == CredentialCertificate {
		switch ie.Code {
		case codeBadAssertion, codeAuthFailed, codeSubjectNameCert:
			return []doctor.Result{check.Result(doctor.Fail, "Entra does not accept the certificate ("+code+"): the app has no certificate for this key", p.uploadFix(d))}, nil
		case codeNoThumbprint:
			return []doctor.Result{check.Result(doctor.Fail, "Entra got a client assertion without a certificate thumbprint ("+code+")",
				"a byward bug: it always sends x5t#S256; please report it with the byward version")}, nil
		}
	}
	if errors.Is(ie.Err, idp.ErrCredential) { // never sent: the credential itself is unusable
		fix := "the file named by " + d.CredentialSetting + " must hold the client secret's value"
		switch d.CredentialKind {
		case CredentialFederated:
			fix = "the file named by " + d.CredentialSetting + " must exist, be readable by the proxy and hold the current token (whatever writes it, such as GitHub Actions or AKS workload identity, renews it in place)"
		case CredentialCertificate:
			fix = "the file named by " + d.CredentialSetting + " must hold the private key and its certificate (docs/how-to/entra-certificate.md)"
		}
		return []doctor.Result{check.Result(doctor.Fail, "the client-credentials probe was not sent: "+ie.Err.Error(), fix)}, nil
	}
	if ie.Code == 0 {
		msg := "the client-credentials probe failed"
		switch {
		case ie.Err != nil:
			msg += ": " + ie.Err.Error()
		case ie.Status != 0:
			msg += fmt.Sprintf(": HTTP %d %s", ie.Status, ie.ShownOAuth())
		}
		return []doctor.Result{check.Result(doctor.Fail, msg, reachFix)}, nil
	}
	fix := ie.OperatorHint
	if d.CredentialKind != CredentialSecret && (ie.Code == codeInvalidSecret || ie.Code == codeExpiredSecret) {
		fix = "" // those hints are about a secret, and there is none
	}
	switch {
	case fix != "":
	case d.CredentialKind == CredentialCertificate:
		fix = "if the app has no certificate for this key, " + p.uploadFix(d) + "; otherwise look up " + code + " in https://learn.microsoft.com/entra/identity-platform/reference-error-codes"
	case d.CredentialKind == CredentialFederated:
		// Microsoft's error reference lists no code for a federated credential that does not match,
		// so the fix says what must match.
		fix = fmt.Sprintf("the token in the file named by %s must match one of the app's federated identity credentials exactly: issuer, subject and audience (az ad app federated-credential list --id %s), and must not have expired; look up %s in https://learn.microsoft.com/entra/identity-platform/reference-error-codes",
			d.CredentialSetting, p.cfg.ClientID, code)
	default:
		fix = "look up " + code + " in Microsoft's error code reference: https://learn.microsoft.com/entra/identity-platform/reference-error-codes"
	}
	return []doctor.Result{check.Result(doctor.Fail, "the client-credentials probe failed ("+code+")", fix)}, nil
}

// refusesCredential reports whether err is Entra's refusal of a credential of kind itself. Its codes
// are those diagnoseCredential gives a fix for the credential.
func refusesCredential(err error, kind string) bool {
	var ie *idp.Error
	if !errors.As(err, &ie) {
		return false
	}
	switch ie.Code {
	case codeInvalidSecret, codeExpiredSecret:
		return kind == CredentialSecret
	case codeBadAssertion, codeAuthFailed, codeSubjectNameCert, codeNoThumbprint:
		return kind == CredentialCertificate
	}
	return false
}

// diagnoseToken checks the probe's token as the proxy checks its login tokens: signed by the
// tenant, issuer, v2, audience = the client ID; and the idtyp claim app-only callers need (ADR-0022).
func (p *Provider) diagnoseToken(ctx context.Context, raw string, d Diagnosis) []doctor.Result {
	check := doctor.CheckEntraAccessToken
	claims, err := idp.VerifySignature(ctx, raw, p.keys, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return []doctor.Result{check.Result(doctor.Fail, "the probe's token does not verify with the tenant's keys: "+err.Error(), reachFix)}
	}
	if v := idp.StringClaim(claims, "ver"); v != "2.0" {
		return []doctor.Result{check.Result(doctor.Fail, fmt.Sprintf("Entra issues version %q tokens for the app, the proxy accepts only 2.0", v), accessTokenVersionFix)}
	}
	if _, err := idp.VerifyJWT(ctx, raw, p.keys, p.rules("")); err != nil {
		// The token is v2 already, so the cause is the issuer or tenant, the audience, or the clock;
		// the error names which (#504).
		return []doctor.Result{check.Result(doctor.Fail, "the probe's token fails the proxy's checks: "+err.Error(),
			"check that this host's clock is right, and that "+d.TenantSetting+" holds the tenant ID and "+d.ClientIDSetting+" the app registration's Application (client) ID; the error says which check failed")}
	}
	out := []doctor.Result{check.Result(doctor.Pass, "v2 token for audience "+p.cfg.ClientID+", issuer "+idp.StringClaim(claims, "iss"), "")}
	if idp.StringClaim(claims, "idtyp") == "app" {
		return append(out, doctor.CheckEntraIdtypClaim.Result(doctor.Pass, "app-only tokens carry idtyp=app", ""))
	}
	status, msg := doctor.Warn, "app-only tokens carry no idtyp=app, so app-only callers (ADR-0022) would be refused"
	if len(d.AppRoles) > 0 {
		status, msg = doctor.Fail, "app-only tokens are on, but Entra's carry no idtyp=app, so every app-only caller is refused"
	}
	return append(out, doctor.CheckEntraIdtypClaim.Result(status, msg,
		"add the idtyp optional claim to access tokens on the app registration (byward init entra prints the request)"))
}

// manualChecks are the app registration properties only the Microsoft Graph API can read.
func (p *Provider) manualChecks(d Diagnosis) []doctor.Result {
	noGraph := "byward calls no Microsoft Graph API (ADR-0012 §8), so it cannot read this"
	out := []doctor.Result{doctor.CheckEntraRedirectURI.Result(doctor.Skip,
		noGraph+"; a wrong redirect URI fails the first sign-in with AADSTS50011",
		fmt.Sprintf("check by hand: az ad app show --id %s --query web.redirectUris must list %s", p.cfg.ClientID, p.cfg.RedirectURL))}
	roles := fmt.Sprintf(`check by hand: az ad app show --id %s --query "appRoles[].{value:value, members:allowedMemberTypes}"`, p.cfg.ClientID)
	if len(d.GateRoles) > 0 {
		roles += " must include " + strings.Join(d.GateRoles, ", ")
	}
	if len(d.AppRoles) > 0 {
		roles += "; app roles for app-only callers, with Application among their members: " + strings.Join(d.AppRoles, ", ")
	}
	return append(out, doctor.CheckEntraAppRoles.Result(doctor.Skip, noGraph, roles))
}

// credentialByHand is the check by hand of the app's credential, for its kind, where doctor cannot
// probe it: the az command that lists it, and what it must list.
func (p *Provider) credentialByHand(d Diagnosis) string {
	list := "az ad app credential list --id %s lists an unexpired credential"
	switch d.CredentialKind {
	case CredentialFederated:
		list = "az ad app federated-credential list --id %s lists one matching the token's issuer, subject and audience"
	case CredentialCertificate:
		list = "az ad app credential list --id %s --cert lists this certificate, unexpired"
	}
	return fmt.Sprintf("check by hand: "+list, p.cfg.ClientID)
}

// uploadFix uploads the public certificate from the file named by the certificate setting.
func (p *Provider) uploadFix(d Diagnosis) string {
	return fmt.Sprintf("upload the certificate in the file named by %s to the app: openssl x509 -in <that file> -out byward-cert.crt, then az ad app credential reset --id %s --append --display-name byward --cert @byward-cert.crt (docs/how-to/entra-certificate.md)",
		d.CredentialSetting, p.cfg.ClientID)
}
