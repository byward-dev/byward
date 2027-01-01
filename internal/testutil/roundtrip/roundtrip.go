// Package roundtrip makes an http.RoundTripper of a function, for a client that answers in the test.
package roundtrip

import "net/http"

// Func is a function as an http.RoundTripper.
type Func func(*http.Request) (*http.Response, error)

// RoundTrip calls f.
func (f Func) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
