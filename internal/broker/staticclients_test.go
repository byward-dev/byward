package broker

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/byward-dev/byward/internal/registration"
	"github.com/byward-dev/byward/internal/testutil/memstore"
)

// staticRegistry is a real static client registry, loaded from clients (the static clients file at
// /c.json) and files (the other paths it names, such as a secret file), for tests that need /token
// and /revoke to check a credential: the env's fake clients check none.
func staticRegistry(t *testing.T, clients string, files map[string]string) *registration.StaticRegistry {
	t.Helper()
	reg, err := registration.LoadStatic("/c.json", func(p string) ([]byte, error) {
		if p == "/c.json" {
			return []byte(clients), nil
		}
		if f, ok := files[p]; ok {
			return []byte(f), nil
		}
		return nil, fmt.Errorf("no file %s", p)
	}, registration.NewStoreJTICache(memstore.New()))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// clientAuthEndpoints are /token and /revoke, each with a request that names an unknown token.
// Both authenticate the client first (refresh.go, revoke.go), so authorized is the status once the
// client is authenticated: 400 at /token, 200 at /revoke. Copy form before adding to it.
var clientAuthEndpoints = map[string]struct {
	form       url.Values
	authorized int
}{
	"token":  {url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"unknown"}}, http.StatusBadRequest},
	"revoke": {url.Values{"token": {"unknown"}}, http.StatusOK},
}
