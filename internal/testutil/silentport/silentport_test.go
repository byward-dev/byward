package silentport

import (
	"net"
	"testing"
	"time"
)

// A connection is accepted and never answered: a read waits until its deadline.
func TestAConnectionIsAcceptedAndNeverAnswered(t *testing.T) {
	c, err := net.Dial("tcp", Addr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || err == nil {
		t.Fatalf("read %d bytes, err %v; want nothing until the deadline", n, err)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("read err %v, want a timeout", err)
	}
}
