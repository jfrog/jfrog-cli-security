package utils

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSanitize(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"plain":       {"prod-eu_1.example.com:6443", "prod-eu_1.example.com:6443"},
		"unicode":     {"クラスタ-ü", "クラスタ-ü"},
		"newline/tab": {"a\nb\tc\r", "abc"},
		"csi":         {"a\x1b[31;1mred\x1b[0mb", "aredb"},
		"osc bel":     {"a\x1b]0;title\x07b", "ab"},
		"osc st":      {"a\x1b]8;;http://x\x1b\\b", "ab"},
		"bare esc":    {"a\x1bb", "ab"},
		"bidi":        {"a\u202eb\u2066c\u200fd", "abcd"},
		"format":      {"a\u200bb\ufeffc", "abc"},
		"c1":          {"a\u009bb", "ab"},
		"line sep":    {"a b", "ab"},
		"invalid utf": {"a\xffb", "ab"},
		"empty":       {"", ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) { assert.Equal(t, tc.want, Sanitize(tc.in)) })
	}
}

func TestSanitizeTruncatesLongNames(t *testing.T) {
	long := strings.Repeat("あ", 300)
	got := Sanitize(long)
	assert.Equal(t, MaxPrintedNameRunes+1, len([]rune(got)))
	assert.True(t, strings.HasSuffix(got, "…"))
	exact := strings.Repeat("a", MaxPrintedNameRunes)
	assert.Equal(t, exact, Sanitize(exact))
}

func TestSanitizeTextHasNoNameCapAndStripsControls(t *testing.T) {
	long := strings.Repeat("a", 300)
	assert.Equal(t, long, SanitizeText(long, 8192))
	assert.Equal(t, "a\u2026", SanitizeText("abc", 1))
	assert.Equal(t, "aredb", SanitizeText("a\x1b[31;1mred\x1b[0m\u202eb", 8192))
}
