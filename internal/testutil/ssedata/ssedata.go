// Package ssedata reads in tests what a server-sent event stream carries: the value of each of its
// data lines.
package ssedata

import (
	"bufio"
	"io"
	"strings"
	"testing"
	"time"
)

// Read sends the value of each data line of r, in order, until r ends, and then closes the channel.
func Read(r io.Reader) <-chan string {
	data := make(chan string, 16)
	go func() {
		defer close(data)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				data <- v
			}
		}
	}()
	return data
}

// Next is the next value of data, and false once the stream has ended; it fails t, naming what,
// when none comes within within.
func Next(t testing.TB, data <-chan string, what string, within time.Duration) (string, bool) {
	t.Helper()
	select {
	case d, ok := <-data:
		return d, ok
	case <-time.After(within):
		t.Fatalf("no %s within %s", what, within)
		return "", false
	}
}

// Primed takes the priming event a stream starts with, an event with empty data, off data; it fails t when
// something else comes first, or nothing within within.
func Primed(t testing.TB, data <-chan string, within time.Duration) {
	t.Helper()
	if d, ok := Next(t, data, "priming event", within); !ok || d != "" {
		t.Fatalf("first event %q, %v; want a priming event", d, ok)
	}
}
