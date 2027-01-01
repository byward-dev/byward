package mcpmessage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

// Path is a path of object keys from the root of a JSON-RPC message.
type Path []string

// To is the path of keys below p.
func (p Path) To(keys ...string) Path { return append(slices.Clone(p), keys...) }

// Span is where a scalar value sits in a message: msg[Start:End].
type Span struct{ Start, End int }

// ErrAmbiguous is returned for a message whose targeted values cannot be found with certainty:
// malformed JSON, trailing data, a key repeated in an object on the way to a targeted path, or a
// targeted value that is an object or array. Such a message is refused, never guessed at: guessing
// could route one client's data to another (ADR-0003 §4; ADR-0036 §4: a value the gateway decides on is never guessed at either).
var ErrAmbiguous = errors.New("mcpmessage: ambiguous JSON-RPC message")

// Locate walks msg, which must be one JSON object, and returns where each path's value is: nil for
// a path that is not present.
func Locate(msg []byte, paths ...Path) ([]*Span, error) { return walk(msg, true, paths) }

// Unambiguous reports whether every reader of msg finds the same value at each path, or none. It is
// Locate's rule for the keys of the paths alone: another key may be repeated beside them, and a value may
// be of any kind; what it holds is not looked at, unless another path goes on through it. A gateway
// resource asks it of a client's messages, of an upstream's request during a call and of each listed
// item, before it reads the values as encoding/json does (ADR-0036 §4). The stdio bridge asks it of the
// name a request gives, for the audit.
func Unambiguous(msg []byte, paths ...Path) bool {
	_, err := walk(msg, false, paths)
	return err == nil
}

// walk is Locate; without scalars it is Unambiguous, and a targeted object or array has no span.
func walk(msg []byte, scalars bool, paths []Path) ([]*Span, error) {
	type frame struct {
		object    bool
		expectKey bool
		key       string
		path      Path // set when this object is on the way to a targeted path
		seen      map[string]bool
	}
	onWay := func(p Path) bool {
		for _, t := range paths {
			if len(p) < len(t) && slices.Equal(t[:len(p)], p) {
				return true
			}
		}
		return false
	}
	target := func(p Path) int {
		for i, t := range paths {
			if slices.Equal(t, p) {
				return i
			}
		}
		return -1
	}
	found := make([]*Span, len(paths))
	dec := json.NewDecoder(bytes.NewReader(msg))
	dec.UseNumber()
	var stack []*frame
	done := false
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || done {
			return nil, ErrAmbiguous // malformed, or data after the message
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		} else if d, ok := tok.(json.Delim); !ok || d != '{' {
			return nil, ErrAmbiguous // a message is one object
		}
		if top != nil && top.object && top.expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				done = len(stack) == 0
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].expectKey = true
				}
				continue
			}
			key, _ := tok.(string)
			if top.path != nil {
				if top.seen[key] || foldsOnto(key, top.path, paths) {
					return nil, ErrAmbiguous
				}
				at := append(slices.Clone(top.path), key)
				top.seen[key] = scalars || onWay(at) || target(at) >= 0
			}
			top.key, top.expectKey = key, false
			continue
		}
		var at Path // the path of this value, if its parent is on the way to a target
		if top != nil && top.object && top.path != nil {
			at = append(slices.Clone(top.path), top.key)
		}
		switch d, _ := tok.(json.Delim); d {
		case '{', '[':
			if scalars && at != nil && target(at) >= 0 {
				return nil, ErrAmbiguous // targeted values are scalars
			}
			f := &frame{object: d == '{', expectKey: d == '{'}
			if top == nil {
				f.path, f.seen = Path{}, map[string]bool{}
			} else if d == '{' && at != nil && onWay(at) {
				f.path, f.seen = at, map[string]bool{}
			}
			stack = append(stack, f)
			continue
		case '}', ']':
			stack = stack[:len(stack)-1]
			done = len(stack) == 0
			if len(stack) > 0 && stack[len(stack)-1].object {
				stack[len(stack)-1].expectKey = true
			}
			continue
		}
		if at != nil {
			if i := target(at); i >= 0 {
				start := prev
				for start < len(msg) && bytes.IndexByte([]byte(" \t\r\n:,"), msg[start]) >= 0 {
					start++
				}
				found[i] = &Span{Start: start, End: int(dec.InputOffset())}
			}
		}
		if top.object {
			top.expectKey = true
		}
	}
	if !done {
		return nil, ErrAmbiguous
	}
	return found, nil
}

// foldsOnto reports whether key, in an object at path, differs only in case from the next key
// of a targeted path. encoding/json matches field names case-insensitively, so such a key could be
// read as the targeted one elsewhere while Locate passes it by.
func foldsOnto(key string, at Path, paths []Path) bool {
	for _, t := range paths {
		if len(t) > len(at) && slices.Equal(t[:len(at)], at) && key != t[len(at)] && strings.EqualFold(key, t[len(at)]) {
			return true
		}
	}
	return false
}

// Edit is one replacement of a located value.
type Edit struct {
	At  *Span
	Val []byte
}

// Replace returns msg with each edit's span replaced by its value; spans must not overlap. Every
// other byte is kept, so key order, unknown keys and spacing survive.
func Replace(msg []byte, edits ...Edit) []byte { return replace(make([]byte, 0, len(msg)), msg, edits) }

// ReplaceOwned is Replace for a message no one else reads: it may write over msg, and copies it only where
// an edit is longer than what it replaces. A large message is then not held twice.
func ReplaceOwned(msg []byte, edits ...Edit) []byte {
	for _, e := range edits {
		if e.At != nil && len(e.Val) > e.At.End-e.At.Start {
			return Replace(msg, edits...)
		}
	}
	return replace(msg[:0], msg, edits) // what is written never passes what is read
}

// replace appends msg with its edits made to out.
func replace(out, msg []byte, edits []Edit) []byte {
	var es []Edit
	for _, e := range edits {
		if e.At != nil {
			es = append(es, e)
		}
	}
	sort.Slice(es, func(i, j int) bool { return es[i].At.Start < es[j].At.Start })
	last := 0
	for _, e := range es {
		out = append(out, msg[last:e.At.Start]...)
		out = append(out, e.Val...)
		last = e.At.End
	}
	return append(out, msg[last:]...)
}

// Value returns the bytes at s in msg.
func (s *Span) Value(msg []byte) []byte { return msg[s.Start:s.End] }

// ScalarID checks a located id or progress token: a JSON string or integer (MCP basic, Requests;
// progress). Anything else is refused.
func ScalarID(raw []byte) error {
	if len(raw) == 0 || !ValidID(raw) {
		return fmt.Errorf("%w: %s must be a string or an integer", ErrAmbiguous, raw)
	}
	return nil
}
