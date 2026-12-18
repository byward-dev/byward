// Package answerbody reads in tests the whole body of an HTTP answer.
package answerbody

import (
	"io"
	"net/http"
	"testing"
)

// Read is res's whole body, which it then closes; t fails if the body cannot be read.
func Read(t testing.TB, res *http.Response) string {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
