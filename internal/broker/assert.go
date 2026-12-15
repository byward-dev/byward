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

// claimsOf picks what res's access tokens carry of a signed-in identity: the claims its upstreams'
// assertions opt in to (resource.Asserted.Pick), and the roles and groups its tool permissions'
// caller sets name (Resource.CallerClaims, ADR-0036 §11), in the IdP's order. Groups the IdP left out
// (Entra overage) are not carried at all, rather than carried incomplete, so a rule by group denies.
// Each upstream's minter and identity headers then keep only what that upstream opts in to.
func claimsOf(res *Resource, id idp.Identity) assertedClaims {
	c := resource.Claims{Roles: slices.Clone(id.Roles), Email: id.Email, EmailVerified: id.EmailVerified, Name: id.Name}
	if !id.GroupsUnavailable {
		c.Groups = slices.Clone(id.Groups)
	}
	p := res.Assert.Pick(c)
	if res.CallerClaims != nil {
		k := res.CallerClaims(c)
		if !res.Assert.Roles {
			p.Roles = k.Roles
		}
		if !res.Assert.Groups {
			p.Groups = k.Groups
		}
	}
	return assertedClaims(p)
}
