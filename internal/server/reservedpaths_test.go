package server

import (
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
)

// Every route byward serves itself, on either listener, is on or under one of config.ReservedPaths,
// so no resource of a resources file is mounted over it (ADR-0035 §3). The routes are every
// registration in the sources (registeredRoutes); the resource's own path, {path}, is the one route
// a resource takes.
func TestEveryRouteTheProxyServesIsAReservedPath(t *testing.T) {
	routes := registeredRoutes(t)
	for _, r := range routes {
		p := routePath(r)
		if p == "{path}" {
			continue
		}
		reserved := false
		for _, rp := range config.ReservedPaths {
			reserved = reserved || p == rp || strings.HasPrefix(p, rp+"/")
		}
		if !reserved {
			t.Errorf("byward serves %s, which is under none of config.ReservedPaths %v: add it there", r, config.ReservedPaths)
		}
	}
	if len(routes) < 10 {
		t.Fatalf("found %d routes; the scan has lost them", len(routes))
	}
}
