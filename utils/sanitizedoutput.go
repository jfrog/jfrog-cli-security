package utils

import (
	"io"
	"strings"
	"sync"

	"github.com/jfrog/jfrog-client-go/utils/log"
)

// MaxOutputLineLength bounds one buffered output line; a longer line is cut and marked with an ellipsis.
const MaxOutputLineLength = 8 * 1024

// SanitizedOutput serialises the writes of the line writers of one child process (its stdout and stderr) to a shared output.
// With a nil out each sanitised line goes through the CLI logger at Debug level (JFROG_CLI_LOG_LEVEL respected, stderr only,
// empty lines dropped); with a writer, lines are written to it with a trailing newline.
// It is for output of a child process that may echo untrusted text (names read from a cluster, an image or a file).
type SanitizedOutput struct {
	mu  sync.Mutex
	out io.Writer
}

// NewSanitizedOutput returns the shared output. A nil out logs each line at Debug level.
func NewSanitizedOutput(out io.Writer) *SanitizedOutput { return &SanitizedOutput{out: out} }

// NewLineWriter returns a writer for one stream of the child process; flush each writer once the process is done.
func (s *SanitizedOutput) NewLineWriter() *SanitizedLineWriter { return &SanitizedLineWriter{sink: s} }

// writeLine receives one sanitised line without its trailing newline.
func (s *SanitizedOutput) writeLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.out == nil {
		if strings.TrimSpace(line) != "" {
			log.Debug(line)
		}
		return
	}
	// Output is best effort: a failing terminal must not fail the scan.
	_, _ = io.WriteString(s.out, line+"\n")
}

// SanitizedLineWriter buffers child output up to the end of a line, passes each line through SanitizeText and
// hands it to the sink. Complete lines are emitted as soon as they arrive (live streaming); a partial
// line is emitted by Flush, or cut with an ellipsis when it exceeds MaxOutputLineLength.
type SanitizedLineWriter struct {
	sink *SanitizedOutput
	mu   sync.Mutex
	buf  []byte
	// skipping is set after an over-long line was emitted: the rest of that line is dropped.
	skipping bool
}

func (w *SanitizedLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		switch {
		case b == '\n':
			if w.skipping {
				w.skipping = false
			} else {
				w.emit("")
			}
		case w.skipping:
		default:
			w.buf = append(w.buf, b)
			if len(w.buf) >= MaxOutputLineLength {
				w.emit("...")
				w.skipping = true
			}
		}
	}
	return len(p), nil
}

// Flush emits a pending partial line.
func (w *SanitizedLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit("")
	}
}

func (w *SanitizedLineWriter) emit(suffix string) {
	line := SanitizeText(string(w.buf), MaxOutputLineLength) + suffix
	w.buf = w.buf[:0]
	w.sink.writeLine(line)
}
