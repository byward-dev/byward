package mcpstream

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/byward-dev/byward/internal/mcpheader"
)

// LastEventID is the header a client that reconnects gives the last event ID it saw in.
const LastEventID = "Last-Event-ID"

// eventIDPrefix marks an event ID as byward's own, so the relay can keep it from an upstream.
const eventIDPrefix = "byw_ev_"

// primedVersion is the revision whose GET streams byward primes. Its transport asks a server to start a
// POST's stream with an event ID and empty data (SHOULD), so its clients can take one on a GET's too; a
// client of an earlier one may not expect empty data, and a later one has no GET stream.
const primedVersion = "2025-11-25"

// Primable reports whether r opens a stream byward may start with a priming event: a GET of a client
// whose version header says 2025-11-25. Such a stream may end with its token. go-sdk v1.9.1 takes an
// ended GET stream for a failure unless it brought a new event ID, and closes the session at the sixth
// (modelcontextprotocol/go-sdk#1175).
func Primable(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get(mcpheader.ProtocolVersion) == primedVersion
}

// PrimingEvent is an event with a new ID and empty data, which clients take no message from. resumes is
// the upstream's own event ID the stream was resumed from, "" for none: the new ID carries it, so a
// client that has seen no later one still resumes from there (UpstreamEventID), at any replica.
func PrimingEvent(resumes string) []byte {
	id := eventIDPrefix + rand.Text()
	if resumes != "" {
		id += "." + base64.RawURLEncoding.EncodeToString([]byte(resumes))
	}
	return []byte("id: " + id + "\ndata: \n\n")
}

// UpstreamEventID is the upstream's own event ID in id, a client's Last-Event-ID: id itself unless byward
// made it, else the one it carries, "" for none. An upstream may refuse an ID it never gave (the go-sdk
// answers 400), so byward's own never reaches it. One that carries bytes no header value may is
// taken for none: byward never made it.
func UpstreamEventID(id string) string {
	own, ok := strings.CutPrefix(id, eventIDPrefix)
	if !ok {
		return id
	}
	_, carried, _ := strings.Cut(own, ".")
	up, err := base64.RawURLEncoding.DecodeString(carried)
	if err != nil || !httpguts.ValidHeaderFieldValue(string(up)) {
		return ""
	}
	return string(up)
}
