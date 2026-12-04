package mcpheader

import (
	"errors"
	"testing"
)

func TestABase64SentinelIsDecodedABrokenOneRefusedAndAnyOtherValueTakenAsItIs(t *testing.T) {
	for name, tc := range map[string]struct {
		in, want string
		err      error
	}{
		"plain value":                   {in: "weather", want: "weather"},
		"empty value":                   {in: "", want: ""},
		"sentinel":                      {in: "=?base64?d2VhdGhlcg==?=", want: "weather"},
		"sentinel of non-ASCII":         {in: "=?base64?bcOpdMOpbw==?=", want: "météo"},
		"sentinel of nothing":           {in: "=?base64??=", want: ""},
		"sentinel prefix in upper case": {in: "=?BASE64?d2VhdGhlcg==?=", want: "=?BASE64?d2VhdGhlcg==?="},
		"sentinel without its ?=":       {in: "=?base64?d2VhdGhlcg==", err: ErrMalformed},
		"sentinel that is not Base64":   {in: "=?base64?!!?=", err: ErrMalformed},
		"sentinel in base64url":         {in: "=?base64?-_8=?=", err: ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Decode(tc.in)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("Decode(%q) = %q, %v; want %q, %v", tc.in, got, err, tc.want, tc.err)
			}
		})
	}
}

func TestEncodeIsWhatDecodeReads(t *testing.T) {
	for _, v := range []string{"", "weather", "météo", "line\nbreak", "=?base64?x?="} {
		if got, err := Decode(Encode(v)); got != v || err != nil {
			t.Errorf("Decode(Encode(%q)) = %q, %v", v, got, err)
		}
	}
	if got := Encode("weather"); got != "=?base64?d2VhdGhlcg==?=" { // the form the stdio tests send
		t.Errorf("Encode(weather) = %q", got)
	}
}
