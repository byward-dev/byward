package token

import (
	"fmt"
	"testing"

	"github.com/byward-dev/byward/internal/resource"
)

// BenchmarkOpen is opening an access token, which every MCP request pays (ADR-0024 §10): a token
// with roles only, and one at Entra's group overage limit of 200 group IDs, the largest MaxLen
// allows for.
func BenchmarkOpen(b *testing.B) {
	groups := make([]string, 200)
	for i := range groups {
		groups[i] = fmt.Sprintf("%08x-1111-1111-1111-111111111111", i)
	}
	for _, tc := range []struct {
		name   string
		claims resource.Claims
	}{
		{"claims=roles", resource.Claims{Roles: []string{"byward.user"}, Email: "a@example.com", EmailVerified: true, Name: "User A"}},
		{"claims=200groups", resource.Claims{Roles: []string{"byward.user"}, Groups: groups, Email: "a@example.com", EmailVerified: true, Name: "User A"}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := newSealer(b)
			c := claims()
			c.Claims = tc.claims
			tok, err := s.Seal(Access, c)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if _, err := s.Open(Access, tok); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
