package server

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/byward-dev/byward/internal/downstream"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/idp/oidc"
)

// wireOBO turns downstream tokens on: Entra's On-Behalf-Of for BYWARD_OBO_SCOPES (ADR-0017), or an
// oidc IdP's token exchange for BYWARD_OBO_AUDIENCE (ADR-0033). Config refuses each with any other
// IdP, so ip.entra or ip.oidc is set.
func wireOBO(w *wiring, a *auth) error {
	cfg, ip := w.cfg, w.parts.idp
	var msg, reason string
	switch {
	case !cfg.DownstreamTokens():
		return nil
	case ip.entra != nil:
		scopes := cfg.OBOScopes
		api := entraAPI(scopes)
		a.downstream = newDownstreamTokens(ip.entra.Exchange, downstream.Request{Scopes: scopes}, api, cfg.OBOHeader, entraConsentRequired,
			entraConsentURL(ip.entra, scopes), ip.name, w.broker.IdPAccessToken, w.log, w.o)
		msg, reason = "On-Behalf-Of", "downstream API "+api
	default:
		a.downstream = newDownstreamTokens(warnUnadvertised(ip.oidc, w.log), downstream.Request{Audience: cfg.OBOAudience, Scopes: cfg.OBOScopes}, cfg.OBOAudience,
			cfg.OBOHeader, oidc.RefusesAudience, nil, ip.name, w.broker.IdPAccessToken, w.log, w.o)
		msg, reason = "token exchange", "downstream API "+cfg.OBOAudience
		if len(cfg.OBOScopes) > 0 {
			reason += " with scopes " + strings.Join(cfg.OBOScopes, " ")
		}
	}
	a.downstream.bare = cfg.OBOHeaderValue == "bare"
	reason += "; access tokens are capped at the stored IdP token's expiry"
	if cfg.UpstreamCommand != nil {
		w.log.Info(msg, "reason", reason+"; each stdio process asks its token socket (BYWARD_DOWNSTREAM_TOKEN_SOCKET)")
		return nil
	}
	w.log.Info(msg, "reason", reason, "setting", "BYWARD_OBO_HEADER", "value", cfg.OBOHeader)
	return nil
}

// entraAPI is the downstream API Entra's scopes are for: the first scope without its last segment
// (config refuses scopes of more than one API).
func entraAPI(scopes []string) string { return scopes[0][:strings.LastIndex(scopes[0], "/")] }

// unadvertisedExchangeFix is the operator's fix for a discovery document without the token-exchange
// grant, at the first exchange (warnUnadvertised) and in doctor (diagnoseExchangeDiscovery).
const unadvertisedExchangeFix = "check that the IdP lets byward's client use the RFC 8693 token exchange (grant " + oidc.GrantTokenExchange +
	"); an IdP may support it unlisted, as Okta's custom authorization server does"

// warnUnadvertised is p's token exchange, which also warns once, after the first exchange that did
// not find the IdP down, when the IdP's discovery document does not list the token-exchange grant
// (ADR-0033 §4): a warning, not a refusal, since Okta's custom authorization server supports the
// grant unlisted. The check reads the discovery the exchange fetched, so it costs no request and
// holds no lock: an IdP that is down never queues one user's exchange behind another's.
func warnUnadvertised(p *oidc.Provider, log *slog.Logger) downstream.Exchange {
	var checked atomic.Bool
	return func(ctx context.Context, userKey, idpToken string, req downstream.Request) (downstream.Token, error) {
		tok, err := p.TokenExchange(ctx, userKey, idpToken, req)
		if checked.Load() || err != nil && idp.ClassOf(err) == idp.Unavailable {
			return tok, err // checked, or the IdP (its discovery perhaps) is down: try at a later exchange
		}
		if listed, aerr := p.AdvertisesTokenExchange(ctx); aerr == nil && checked.CompareAndSwap(false, true) && !listed {
			Warning{Message: "the IdP's discovery document does not list the token-exchange grant", Setting: "BYWARD_OBO_AUDIENCE", Fix: unadvertisedExchangeFix}.log(log)
		}
		return tok, err
	}
}
