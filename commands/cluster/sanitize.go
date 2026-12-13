package cluster

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxPathSegmentLength bounds the cluster name used as a path segment.
const maxPathSegmentLength = 100

// maxPrintedNameRunes bounds any sanitised scanner-derived value; longer values are cut and end with an ellipsis.
const maxPrintedNameRunes = 200

// maxPrintedTextRunes bounds sanitised free text such as paths and scanner output lines; far above any real path.
const maxPrintedTextRunes = 8 * 1024

var (
	// Complete escape sequences are removed first so that their payload does not survive as plain text.
	// CSI: ESC [ params intermediates final. OSC: ESC ] ... terminated by BEL or ESC \.
	escapeSequences = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")
	unsafePathChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// Sanitize makes a scanner-derived value safe to print: it removes ANSI escape sequences, control characters
// (including C1, tab and newlines), format characters (zero-width and bidi controls), line and paragraph separators
// and invalid UTF-8, and cuts the result to maxPrintedNameRunes runes plus an ellipsis. Every scanner-derived value that is printed or logged must go through it.
func Sanitize(s string) string {
	return SanitizeText(s, maxPrintedNameRunes)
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
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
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

// SafePathSegment turns a cluster name into one safe Artifactory path segment: only [A-Za-z0-9._-] are kept,
// every other run of characters (including separators) becomes "_", leading dots and underscores are trimmed
// so the result can never be "." or "..", and the length is bounded. An empty result becomes "cluster".
// Use it for the repo_path and file_name of an upload, never the raw or printed name.
func SafePathSegment(name string) string {
	segment := unsafePathChars.ReplaceAllString(Sanitize(name), "_")
	segment = strings.Trim(segment, "._")
	if len(segment) > maxPathSegmentLength {
		segment = strings.TrimRight(segment[:maxPathSegmentLength], "._")
	}
	if segment == "" {
		return "cluster"
	}
	return segment
}
