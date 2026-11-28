// Package silentport gives a test a local server that accepts every connection and never answers
// on it: a PostgreSQL server or an OTLP collector that hangs, so the test sees what the code under
// test does while it waits.
package silentport

import (
	"net"
	"testing"
)

// Addr is the loopback host:port of a server that accepts, reads nothing and answers nothing, until
// the test ends.
func Addr(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String()
}
