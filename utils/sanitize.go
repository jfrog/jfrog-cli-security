package utils

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxPrintedNameRunes bounds any sanitised scanner-derived value; longer values are cut and end with an ellipsis.
const MaxPrintedNameRunes = 200

// MaxPrintedTextRunes bounds sanitised free text such as paths and scanner output lines; far above any real path.
const MaxPrintedTextRunes = 8 * 1024

// Complete escape sequences are removed first so that their payload does not survive as plain text.
// CSI: ESC [ params intermediates final. OSC: ESC ] ... terminated by BEL or ESC \.
var escapeSequences = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

// Sanitize makes an untrusted value (for example scanner-derived) safe to print: it removes ANSI escape sequences, control characters
// (including C1, tab and newlines), format characters (zero-width and bidi controls), line and paragraph separators
// and invalid UTF-8, and cuts the result to MaxPrintedNameRunes runes plus an ellipsis. Every scanner-derived value that is printed or logged must go through it.
func Sanitize(s string) string {
	return SanitizeText(s, MaxPrintedNameRunes)
}

// SanitizeText is Sanitize with a caller-chosen rune limit, for values such as paths and scanner output lines that
// must not be cut at the name limit. A longer value is cut to maxRunes runes plus an ellipsis.
func SanitizeText(s string, maxRunes int) string {
	if s == "" {
		return s
	}
	s = escapeSequences.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if count == maxRunes {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
