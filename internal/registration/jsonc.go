package registration

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/tailscale/hujson"
)

// StandardizeJSON returns data, a JSON config file the operator writes (the static clients file, the
// resources file), with its comments and trailing commas blanked to spaces (ADR-0036 §9): every line
// and byte offset stays where it was, so the strict reader that follows reads it unchanged and reports
// the same places. data itself is not changed.
//
// A file that does not parse is refused by line and column, the column in characters, never with
// hujson's message, which quotes what it found there (#907). hujson gives no typed error, so the place
// is read from its message's "hujson: line L, column C:" prefix, which
// TestARefusedJSONFileSaysWhereButNotWhat pins against the pinned version; a message without that
// prefix gives no place at all.
func StandardizeJSON(data []byte) ([]byte, error) {
	std, err := hujson.Standardize(slices.Clone(data)) // it blanks in place
	if err == nil {
		return std, nil
	}
	var line, byteCol int
	if _, scanErr := fmt.Sscanf(err.Error(), "hujson: line %d, column %d:", &line, &byteCol); scanErr != nil || line < 1 || byteCol < 1 {
		return nil, errors.New("does not parse")
	}
	return nil, fmt.Errorf("does not parse at line %d, column %d", line, charColumn(data, line, byteCol))
}

// charColumn is the 1-based character column of the 1-based byte column byteCol on the 1-based line
// of data. A place past the data is counted to its end.
func charColumn(data []byte, line, byteCol int) int {
	start := 0
	for range line - 1 {
		i := bytes.IndexByte(data[start:], '\n')
		if i < 0 {
			return byteCol
		}
		start += i + 1
	}
	end := min(start+byteCol-1, len(data))
	return utf8.RuneCount(data[start:end]) + 1
}
