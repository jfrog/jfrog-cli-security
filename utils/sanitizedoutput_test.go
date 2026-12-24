package utils

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSanitizedLineWriter(t *testing.T) {
	var out bytes.Buffer
	sink := NewSanitizedOutput(&out)
	stdout, stderr := sink.NewLineWriter(), sink.NewLineWriter()

	// Complete lines are emitted at once, split across writes, with terminal control sequences removed.
	_, _ = stdout.Write([]byte("par"))
	assert.Empty(t, out.String(), "a partial line waits for its end")
	_, _ = stdout.Write([]byte("tial \x1b[31mred\x1b[0m\nnext"))
	assert.Equal(t, "partial red\n", out.String())

	// A pending partial line is emitted by Flush.
	stdout.Flush()
	assert.Equal(t, "partial red\nnext\n", out.String())

	// A line longer than the limit is cut and marked; the rest of that line is dropped, the next line is intact.
	out.Reset()
	_, _ = stderr.Write([]byte(strings.Repeat("a", MaxOutputLineLength*2) + "\nafter\n"))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	assert.Len(t, lines, 2)
	assert.True(t, strings.HasSuffix(lines[0], "..."))
	assert.LessOrEqual(t, len(lines[0]), MaxOutputLineLength+len("..."))
	assert.Equal(t, "after", lines[1])
}
