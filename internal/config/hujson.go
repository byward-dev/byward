package config

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/tailscale/hujson"
)

// SPIKE (#907): ADR-0036 §9, comments and trailing commas in the resources file.

// standardize is data with its comments and trailing commas blanked to spaces, as hujson.Standardize
// gives it: every byte offset and line stays where it was, so today's strict reader reads it
// unchanged. A file that does not parse is refused by line and column (in characters, not bytes),
// never with hujson's message, which can quote the file.
func standardize(data []byte) ([]byte, error) {
	std, err := hujson.Standardize(slices.Clone(data)) // it blanks in place, in slices of its input
	if err == nil {
		return std, nil
	}
	var line, byteCol int
	if _, scanErr := fmt.Sscanf(err.Error(), "hujson: line %d, column %d:", &line, &byteCol); scanErr != nil || line < 1 || byteCol < 1 {
		return nil, errors.New("does not parse")
	}
	return nil, fmt.Errorf("does not parse at line %d, column %d", line, runeColumn(data, line, byteCol))
}

// runeColumn is the character column of the 1-based byteCol on 1-based line of data.
func runeColumn(data []byte, line, byteCol int) int {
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
