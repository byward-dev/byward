// This file ports part of pgx's connection-string parsing, from github.com/jackc/pgx/v5 v5.13.0
// (pgconn/parse_url.go: parseURLSettings, parseURLQueryParams, uriDecode, hexDigit; pgconn/config.go:
// parseKeywordValueSettings, unescapeKeywordValue, canonicalConnStringKey). pgx resolves the files it
// reads (sslkey, passfile, servicefile) in settings it does not export, so byward reads the same
// settings itself to name those files (#851). It keeps only what decides those settings and the
// password: the URL's host list, port and database are skipped, never decoded. The differential
// tests in dsnsettings_test.go hold the port to pgx's own behaviour, and a pgx version change fails
// TestThePortWasReadOffThePgxVersionInGoMod until the port is checked again.
//
// pgx's licence, which covers the ported code:
//
// Copyright (c) 2013-2021 Jack Christensen
//
// MIT License
//
// Permission is hereby granted, free of charge, to any person obtaining
// a copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so, subject to
// the following conditions:
//
// The above copyright notice and this permission notice shall be
// included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
// NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
// LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
// OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
// WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

package postgres

import (
	"errors"
	"strings"
)

// errDSNSyntax is every parse failure: pgx refuses the same DSN with its own message, which Open
// and CheckDSN report, so this one is never shown and never quotes the DSN.
var errDSNSyntax = errors.New("postgres store: the DSN does not parse")

// dsnSettings returns the settings the DSN itself gives, as pgx's ParseConfigWithOptions reads
// them: a URL when it starts with postgres:// or postgresql://, keyword/value pairs otherwise.
func dsnSettings(dsn string) (map[string]string, error) {
	if dsn == "" {
		return map[string]string{}, nil
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		return urlSettings(dsn)
	}
	return keywordValueSettings(dsn)
}

// urlSettings is parseURLSettings, keeping the password and the query.
func urlSettings(dsn string) (map[string]string, error) {
	settings := make(map[string]string)
	if strings.IndexByte(dsn, 0) >= 0 {
		return nil, errDSNSyntax
	}
	p, ok := strings.CutPrefix(dsn, "postgresql://")
	if !ok {
		p, _ = strings.CutPrefix(dsn, "postgres://")
	}
	// Only a '/' stops the look-ahead for the user credentials, so a '@' even inside what looks
	// like a query ends them.
	if i := strings.IndexAny(p, "@/"); i >= 0 && p[i] == '@' {
		_, password, hasPassword := strings.Cut(p[:i], ":")
		p = p[i+1:]
		if hasPassword && password != "" {
			val, err := uriDecode(password)
			if err != nil {
				return nil, err
			}
			settings["password"] = val
		}
	}
	// The netloc list: an IPv6 address in brackets, or a name up to ':', '/', '?' or ','; then an
	// optional port up to '/', '?' or ','; repeated after each ','.
	for {
		if peekByte(p) == '[' {
			end := strings.IndexByte(p, ']')
			if end < 1 {
				return nil, errDSNSyntax
			}
			p = p[end+1:]
			if c := peekByte(p); c != 0 && c != ':' && c != '/' && c != '?' && c != ',' {
				return nil, errDSNSyntax
			}
		} else {
			i := strings.IndexAny(p, ":/?,")
			if i < 0 {
				i = len(p)
			}
			p = p[i:]
		}
		if peekByte(p) == ':' {
			p = p[1:]
			i := strings.IndexAny(p, "/?,")
			if i < 0 {
				i = len(p)
			}
			p = p[i:]
		}
		if peekByte(p) != ',' {
			break
		}
		p = p[1:]
	}
	if peekByte(p) == '/' {
		i := strings.IndexByte(p, '?')
		if i < 0 {
			return settings, nil
		}
		p = p[i:]
	}
	if peekByte(p) == '?' {
		if err := urlQuerySettings(p[1:], settings); err != nil {
			return nil, err
		}
	}
	return settings, nil
}

func peekByte(s string) byte {
	if len(s) == 0 {
		return 0
	}
	return s[0]
}

// urlQuerySettings is parseURLQueryParams: '&'-separated pairs, exactly one raw '=' each, both
// halves percent-decoded, the last occurrence winning. pgx's ssl=true alias sets only sslmode,
// which no file depends on, so it is not ported.
func urlQuerySettings(params string, settings map[string]string) error {
	for params != "" {
		pair := params
		if i := strings.IndexByte(params, '&'); i >= 0 {
			pair, params = params[:i], params[i+1:]
		} else {
			params = ""
		}
		rawKey, rawValue, found := strings.Cut(pair, "=")
		if !found || strings.IndexByte(rawValue, '=') >= 0 {
			return errDSNSyntax
		}
		key, err := uriDecode(rawKey)
		if err != nil {
			return err
		}
		value, err := uriDecode(rawValue)
		if err != nil {
			return err
		}
		settings[canonicalKey(key)] = value
	}
	return nil
}

// uriDecode is pgx's uriDecode: '%' and exactly two hex digits, %00 refused, leading and trailing
// spaces skipped, an inner space refused.
func uriDecode(raw string) (string, error) {
	var b strings.Builder
	i := 0
	for i < len(raw) && raw[i] == ' ' {
		i++
	}
	for i < len(raw) && raw[i] != ' ' {
		if raw[i] != '%' {
			b.WriteByte(raw[i])
			i++
			continue
		}
		var hi, lo byte
		var ok1, ok2 bool
		if i+1 < len(raw) {
			hi, ok1 = hexDigit(raw[i+1])
		}
		if i+2 < len(raw) {
			lo, ok2 = hexDigit(raw[i+2])
		}
		if !ok1 || !ok2 || hi<<4|lo == 0 {
			return "", errDSNSyntax
		}
		b.WriteByte(hi<<4 | lo)
		i += 3
	}
	for i < len(raw) && raw[i] == ' ' {
		i++
	}
	if i < len(raw) {
		return "", errDSNSyntax
	}
	return b.String(), nil
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

// canonicalKey is canonicalConnStringKey: dbname is database.
func canonicalKey(k string) string {
	if k == "dbname" {
		return "database"
	}
	return k
}

var asciiSpace = [256]uint8{'\t': 1, '\n': 1, '\v': 1, '\f': 1, '\r': 1, ' ': 1}

const spaces = " \t\n\r\v\f"

// keywordValueSettings is parseKeywordValueSettings.
func keywordValueSettings(s string) (map[string]string, error) {
	settings := make(map[string]string)
	if strings.IndexByte(s, 0) >= 0 {
		return nil, errDSNSyntax
	}
	s = strings.TrimLeft(s, spaces)
	for len(s) > 0 {
		var val string
		eqIdx := strings.IndexRune(s, '=')
		if eqIdx < 0 {
			return nil, errDSNSyntax
		}
		key := strings.Trim(s[:eqIdx], spaces)
		if strings.ContainsAny(key, spaces) {
			return nil, errDSNSyntax
		}
		s = strings.TrimLeft(s[eqIdx+1:], spaces)
		switch {
		case len(s) == 0:
		case s[0] != '\'':
			end := 0
			for ; end < len(s); end++ {
				if asciiSpace[s[end]] == 1 {
					break
				}
				if s[end] == '\\' {
					end++
					if end == len(s) {
						break
					}
				}
			}
			val = unescapeKeywordValue(s[:end])
			s = strings.TrimLeft(s[end:], spaces)
		default:
			s = s[1:]
			end := 0
			for ; end < len(s); end++ {
				if s[end] == '\'' {
					break
				}
				if s[end] == '\\' {
					end++
					if end == len(s) {
						return nil, errDSNSyntax
					}
				}
			}
			if end == len(s) {
				return nil, errDSNSyntax
			}
			val = unescapeKeywordValue(s[:end])
			s = strings.TrimLeft(s[end+1:], spaces)
		}
		key = canonicalKey(key)
		if key == "" {
			return nil, errDSNSyntax
		}
		if key == "user" && val == "" {
			continue
		}
		settings[key] = val
	}
	return settings, nil
}

// unescapeKeywordValue drops each backslash and takes what follows literally; a backslash at the
// end escapes the end and is dropped.
func unescapeKeywordValue(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			if i == len(s) {
				break
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}
