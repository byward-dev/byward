package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/logging"
)

// Outbound budgets (docs/quality-lenses.md, "Default budgets").
const (
	DefaultTimeout = 5 * time.Second
	MaxBodyBytes   = 64 << 10
	DefaultRetries = 2
)

// NewHTTPClient is the outbound client for IdP calls: a 5 s timeout and no redirects, so a
// configured endpoint can never be bounced elsewhere. A transport error through a proxy setting Go
// misread says only envproxy.Cause, never the address it quotes (invariant 2).
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport:     envproxy.Redact(http.DefaultTransport.(*http.Transport).Clone()),
		Timeout:       DefaultTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Fetcher makes bounded IdP requests. GETs (discovery, JWKS) retry with jitter; POSTs to the
// token endpoint never retry, since codes are single-use.
type Fetcher struct {
	Client  *http.Client
	Retries int
	// Backoff is the base delay between GET retries; 0 retries immediately.
	Backoff time.Duration
}

// NewFetcher returns a Fetcher with the default budgets; nil client means NewHTTPClient.
func NewFetcher(c *http.Client) *Fetcher {
	if c == nil {
		c = NewHTTPClient()
	}
	return &Fetcher{Client: c, Retries: DefaultRetries, Backoff: 200 * time.Millisecond}
}

// StatusError is a GetJSON response other than 200 OK; URL is the endpoint as logs may show it
// (logging.URL).
type StatusError struct {
	URL  string
	Code int
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: status %d", e.URL, e.Code) }

// Transient reports whether the status is worth retrying: a 5xx, 408 or 429. ssrfguard.Transient
// keeps the same rule for its own StatusError.
func (e *StatusError) Transient() bool {
	return e.Code >= 500 || e.Code == http.StatusRequestTimeout || e.Code == http.StatusTooManyRequests
}

// GetJSON fetches a JSON document of at most MaxBodyBytes into dst.
func (f *Fetcher) GetJSON(ctx context.Context, endpoint string, dst any) error {
	var last error
	for attempt := 0; attempt <= f.Retries; attempt++ {
		if attempt > 0 && f.Backoff > 0 {
			d := f.Backoff*time.Duration(attempt) + rand.N(f.Backoff) //nolint:gosec // jitter, not security
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
			}
		}
		retry, err := f.getOnce(ctx, endpoint, dst)
		if err == nil {
			return nil
		}
		last = err
		if !retry {
			break
		}
	}
	return last
}

func (f *Fetcher) getOnce(ctx context.Context, endpoint string, dst any) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, logging.URLError(err)
	}
	req.Header.Set("Accept", "application/json")
	// Asks a cache on the way, such as a TLS-inspecting proxy's, to go to the IdP: an old JWKS would pass
	// for a reload and keep a withdrawn key in use. Some caches ignore it (ADR-0011, amendment of 2026-12-30).
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := f.Client.Do(req)
	if err != nil {
		return ctx.Err() == nil, logging.URLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readLimited(resp.Body)
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK {
		se := &StatusError{URL: logging.URL(endpoint), Code: resp.StatusCode}
		return se.Transient(), se
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return false, fmt.Errorf("GET %s: %w", logging.URL(endpoint), JSONError(err))
	}
	return false, nil
}

// TokenResponse is a token endpoint reply, success or error.
type TokenResponse struct {
	Status int
	Header http.Header

	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	// IssuedTokenType is RFC 8693's issued_token_type, sent only by a token exchange.
	IssuedTokenType string `json:"issued_token_type"`

	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ErrorCodes       []int  `json:"error_codes"`
	TraceID          string `json:"trace_id"`
	CorrelationID    string `json:"correlation_id"`
}

// Tokens converts a successful response, with Expiry from now.
func (r *TokenResponse) Tokens(now time.Time) Tokens {
	t := Tokens{IDToken: r.IDToken, AccessToken: r.AccessToken, RefreshToken: r.RefreshToken}
	if r.ExpiresIn > 0 {
		t.Expiry = now.Add(time.Duration(r.ExpiresIn) * time.Second)
	}
	return t
}

// PostToken sends a token request. A non-2xx response is returned with its error fields and a nil
// error; err is for transport failures and malformed replies, except a 2xx reply without tokens,
// which comes back as an already-classed *Error (Fatal) that callers must pass through unwrapped.
func (f *Fetcher) PostToken(ctx context.Context, endpoint string, form url.Values, header http.Header) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, logging.URLError(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, logging.URLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readLimited(resp.Body)
	if err != nil {
		return nil, err
	}
	tr := &TokenResponse{}
	if err := json.Unmarshal(body, tr); err != nil {
		return nil, fmt.Errorf("token endpoint returned status %d with a non-JSON body", resp.StatusCode)
	}
	tr.Status, tr.Header = resp.StatusCode, resp.Header
	if resp.StatusCode/100 == 2 && tr.Error == "" && tr.AccessToken == "" && tr.IDToken == "" {
		// A success without tokens breaks the protocol: retrying the same request will not help, and
		// the grant is not at fault, so it is Fatal (fail the request, keep the grant), never
		// Unavailable.
		return nil, &Error{Class: Fatal, Alert: AlertProtocol, Err: errors.New("token endpoint returned a success without tokens")}
	}
	return tr, nil
}

// OK reports a successful token response.
func (r *TokenResponse) OK() bool { return r.Status/100 == 2 && r.Error == "" }

func readLimited(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	if err != nil {
		return nil, logging.BodyError(err)
	}
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("response body larger than %d bytes", MaxBodyBytes)
	}
	return bytes.TrimSpace(body), nil
}

// budget is the longest a GetJSON can take with this Fetcher's timeout, retries and backoff, plus
// a margin; it bounds work that runs detached from any caller (the JWKS refetch).
func (f *Fetcher) budget() time.Duration {
	per := f.Client.Timeout
	if per <= 0 {
		per = DefaultTimeout
	}
	attempts := time.Duration(f.Retries + 1)
	backoff := f.Backoff * attempts * attempts // worst case of Backoff*attempt + jitter < Backoff
	return per*attempts + backoff + time.Second
}
