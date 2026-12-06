// Package otelenv lists the OpenTelemetry variables set in the process environment, which the trace
// exporter reads whatever environment byward is given: tests clear them so a developer's settings
// never reach a test.
package otelenv

import (
	"os"
	"strings"
)

// Variables returns the name of each OTEL_* variable set in the process environment.
func Variables() []string {
	var names []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "OTEL_") {
			names = append(names, k)
		}
	}
	return names
}
