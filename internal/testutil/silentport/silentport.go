// Package silentport gives a test a local server that accepts every connection and never answers
// on it: a PostgreSQL server or an OTLP collector that hangs, so the test sees what the code under
// test does while it waits.
package silentport

import (
	"net"
	"sync"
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
	var mu sync.Mutex
	var conns []net.Conn
	ended := false     // as fakeenvproxy's: a connection accepted as the test ends is closed at once
	t.Cleanup(func() { // the accept goroutine never touches t, which may have ended by then
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		ended = true
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if ended {
				_ = c.Close()
			} else {
				conns = append(conns, c)
			}
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}
