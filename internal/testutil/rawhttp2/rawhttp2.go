// Package rawhttp2 is a hand-written HTTP/2 client: it sends what Go's own client refuses to, and
// shows each frame of the answer.
package rawhttp2

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Client is one connection's framer.
type Client struct{ *http2.Framer }

// Open sends the client preface and settings over conn.
func Open(t *testing.T, conn net.Conn, settings ...http2.Setting) Client {
	t.Helper()
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	c := Client{http2.NewFramer(conn, conn)}
	if err := c.WriteSettings(settings...); err != nil {
		t.Fatal(err)
	}
	return c
}

// Send sends r, its Host as :authority unchanged, with body as the stream id.
func (c Client) Send(t *testing.T, id uint32, r *http.Request, body string) {
	t.Helper()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	enc.SetMaxDynamicTableSize(0) // each block stands alone
	for _, f := range [][2]string{{":method", r.Method}, {":scheme", r.URL.Scheme}, {":authority", r.Host}, {":path", r.URL.Path}} {
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	for k, v := range r.Header {
		_ = enc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v[0]})
	}
	err := c.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block.Bytes(), EndStream: body == "", EndHeaders: true})
	if err == nil && body != "" {
		err = c.WriteData(id, true, []byte(body))
	}
	if err != nil {
		t.Fatal(err)
	}
}
