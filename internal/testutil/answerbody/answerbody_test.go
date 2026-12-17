package answerbody

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/recordtb"
)

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error { c.closed = true; return nil }

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// Read returns the whole body and closes it; a body that cannot be read fails the test.
func TestReadReturnsTheWholeBodyAndClosesIt(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("whole body")}
	if got := Read(t, &http.Response{Body: body}); got != "whole body" || !body.closed {
		t.Errorf("Read: %q, closed %v; want the whole body, closed", got, body.closed)
	}
	broken := &closeRecorder{Reader: failingReader{}}
	rec := recordtb.Run(t, func(tb testing.TB) { Read(tb, &http.Response{Body: broken}) })
	if !rec.Failed() || !broken.closed {
		t.Errorf("an unreadable body: failed %v, closed %v; want both", rec.Failed(), broken.closed)
	}
}
