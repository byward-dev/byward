// Package invisible says which runes a terminal or a page shows as nothing (#743): the one rule the
// log escaper, the URL rule and the consent page's client name share. It imports nothing from
// byward, so the host parser may import it (ADR-0032 §1, amended for #743).
package invisible

import "unicode"

// DefaultIgnorable reports whether r is one of the default-ignorable code points that
// strconv.IsPrint accepts, such as U+034F COMBINING GRAPHEME JOINER, U+FE0F VARIATION SELECTOR-16
// and U+3164 HANGUL FILLER: a terminal shows them as nothing, so "a\u034fb" would read as "ab"
// (#739). Unicode derives Default_Ignorable_Code_Point (DerivedCoreProperties.txt) as
// Other_Default_Ignorable_Code_Point + Cf + Variation_Selector, less White_Space and a few format
// characters. IsPrint accepts no Cf rune, so among the runes it accepts the property is these two
// tables: 267 runes in 9 ranges in Unicode 17.0.0, Go 1.27.4's (logging's
// TestEveryDefaultIgnorableRuneIsEscaped). A caller that refuses or strips invisible runes tests
// unicode.Cf too, which this leaves out.
func DefaultIgnorable(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// Blank reports whether r shows as an empty space although it is neither White_Space nor
// default-ignorable: U+2800 BRAILLE PATTERN BLANK, U+FFFC OBJECT REPLACEMENT CHARACTER and U+1D159 MUSICAL
// SYMBOL NULL NOTEHEAD (#1309). strconv.IsPrint accepts all three.
func Blank(r rune) bool { return r == '\u2800' || r == '\uFFFC' || r == '\U0001D159' }
