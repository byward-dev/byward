package broker

import (
	"slices"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/resource"
)

// assertedClaims are resource.Claims as the grant keeps them with its IdP tokens, sealed at rest, so
// that /token can seal them into the first access token; every refresh replaces them from the IdP.
// Same fields, types and order as resource.Claims, which they convert to.
type assertedClaims struct {
	Roles  []string `json:"rol,omitempty"`
	Groups []string `json:"grp,omitempty"`
	Email  string   `json:"eml,omitempty"`
	// EmailVerified: the IdP vouches for Email.
	EmailVerified bool   `json:"emv,omitempty"`
	Name          string `json:"nam,omitempty"`
}

// claimsOf picks the claims a selects from a signed-in identity (resource.Asserted.Pick). Groups
// the IdP left out (Entra overage) are not asserted at all, rather than asserted incomplete.
func claimsOf(a resource.Asserted, id idp.Identity) assertedClaims {
	c := resource.Claims{Roles: slices.Clone(id.Roles), Email: id.Email, EmailVerified: id.EmailVerified, Name: id.Name}
	if !id.GroupsUnavailable {
		c.Groups = slices.Clone(id.Groups)
	}
	return assertedClaims(a.Pick(c))
}
