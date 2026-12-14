//go:build integration

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

// goSDKTokenRequests are the /token requests the go-sdk client makes for a static client
// registered with each method. With a secret method in byward's metadata it picks
// client_secret_post, then client_secret_basic, whatever the client registered
// (auth.selectTokenAuthMethod). With none listed, x/oauth2 tries HTTP Basic with an empty secret
// first, is refused, and sends the client ID in the form from then on. It has no private_key_jwt.
var goSDKTokenRequests = map[string][]string{
	"none":                append([]string{"authorization_code client_secret_basic"}, signInAndRefresh("none")...),
	"client_secret_basic": signInAndRefresh("client_secret_post"),
	"client_secret_post":  signInAndRefresh("client_secret_post"),
}

// goSDKSkips are the methods go-sdk lacks, with the reason.
var goSDKSkips = map[string]string{
	"private_key_jwt": "go-sdk v1.9.0 authenticates a pre-registered client with a secret or none, never private_key_jwt (oauthex.ClientCredentials)",
}

// ADR-0024 §3: the go-sdk client (github.com/modelcontextprotocol/go-sdk, pinned in go.mod)
// discovers byward from its 401, signs in as a pre-registered static client with PKCE through the
// consent page and the fake IdP, refreshes its access token, and calls the upstream's tool. A row
// per token endpoint method a static client registers: the SDK chooses its method from byward's
// metadata, as in production (#990).
func TestIntegrationGoSDKClientSignsInAndCallsATool(t *testing.T) {
	for _, method := range tokenAuthMethods {
		t.Run(method, func(t *testing.T) {
			want, ok := goSDKTokenRequests[method]
			if !ok {
				why, named := goSDKSkips[method]
				if !named {
					t.Fatalf("go-sdk has neither /token requests nor a skip reason for %s", method)
				}
				t.Skip(why)
			}
			goSDKSignsInAndCallsATool(t, staticClientFor(t, method), want)
		})
	}
}

func goSDKSignsInAndCallsATool(t *testing.T, client staticClient, tokenRequests []string) {
	env := newRealClientEnvAs(t, client)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	creds := &oauthex.ClientCredentials{ClientID: client.ID}
	if client.Secret != "" {
		creds.ClientSecretAuth = &oauthex.ClientSecretAuth{ClientSecret: client.Secret}
	}
	signIns := 0
	h, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{
		PreregisteredClient: creds,
		RedirectURL:         "http://127.0.0.1:18765/callback", // never listened on: the scripted browser hands back the redirect
		AuthorizationCodeFetcher: func(_ context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
			signIns++
			redirect, err := env.browse(args.URL)
			if err != nil {
				return nil, err
			}
			u, err := url.Parse(redirect)
			if err != nil {
				return nil, err
			}
			q := u.Query()
			if q.Get("code") == "" {
				return nil, fmt.Errorf("redirect without an authorization code: %s", redirect)
			}
			return &mcpauth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
		// The SDK's own refreshing token source, handed the token already expired: its first use
		// refreshes it, with the SDK's oauth2 configuration and its chosen method.
		NewTokenSource: func(ctx context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			expired := *tok
			expired.Expiry = time.Now().Add(-time.Minute)
			return cfg.TokenSource(ctx, &expired), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mc := mcp.NewClient(&mcp.Implementation{Name: "go-sdk-real-client", Version: "1.0.0"}, nil)
	session, err := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: env.MCPURL, OAuthHandler: h}, nil)
	if err != nil {
		t.Fatalf("connect through byward: %v", err)
	}
	defer func() { _ = session.Close() }()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: echoTool, Arguments: map[string]any{"text": realClientText}})
	if err != nil {
		t.Fatalf("call the upstream's tool: %v", err)
	}
	if res.IsError || len(res.Content) != 1 {
		b, _ := json.Marshal(res)
		t.Fatalf("tool result %s, want one text block", b)
	}
	if text, ok := res.Content[0].(*mcp.TextContent); !ok || text.Text != realClientText {
		t.Fatalf("tool result %+v, want the echoed text", res.Content[0])
	}
	if signIns != 1 {
		t.Fatalf("sign-ins: %d, want exactly 1", signIns)
	}
	env.requireOneToolCallWithOnlyTheAssertion(t)
	env.requireTokenRequests(t, tokenRequests...)
}
