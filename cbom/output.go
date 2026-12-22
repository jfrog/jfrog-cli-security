package cbom

import (
	"io"
	"strings"
	"sync"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

// maxOutputLineLength bounds one buffered output line; a longer line is cut and marked with an ellipsis.
const maxOutputLineLength = 8 * 1024

// sanitizedSink serialises the writes of the stdout and stderr line writers to the shared output. With a nil out each
// sanitised line goes through the CLI logger (timestamp and level prefix, JFROG_CLI_LOG_LEVEL respected, stderr only),
// and empty lines are dropped. Scanner stderr carries the progress lines and scanner stdout is its own
// report, which duplicates the CLI summary; both are logged at Debug; with a writer, lines are written to it with a trailing newline.
type sanitizedSink struct {
	mu  sync.Mutex
	out io.Writer
}

// writeLine receives one sanitised line without its trailing newline.
func (s *sanitizedSink) writeLine(line string, progress bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.out == nil {
		if strings.TrimSpace(line) != "" {
			// Scanner progress (stderr) and its own report (stdout) are both Debug: the CLI prints one Info line and the summary.
			log.Debug(line)
		}
		return
	}
	// Output is best effort: a failing terminal must not fail the scan.
	_, _ = io.WriteString(s.out, line+"\n")
}

// sanitizingLineWriter buffers child output up to the end of a line, passes each line through utils.SanitizeText and
// hands it to the sink. Complete lines are emitted as soon as they arrive (live streaming); a partial
// line is emitted by Flush, or cut with an ellipsis when it exceeds maxOutputLineLength.
type sanitizingLineWriter struct {
	sink *sanitizedSink
	// progress marks the scanner stderr stream (Info level when logged); the stdout stream is logged at Debug.
	progress bool
	mu       sync.Mutex
	buf      []byte
	// skipping is set after an over-long line was emitted: the rest of that line is dropped.
	skipping bool
}

func (w *sanitizingLineWriter) Write(p []byte) (int, error) {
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
			if len(w.buf) >= maxOutputLineLength {
				w.emit("...")
				w.skipping = true
			}
		}
	}
	return len(p), nil
}

// Flush emits a pending partial line.
func (w *sanitizingLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit("")
	}
}

func (w *sanitizingLineWriter) emit(suffix string) {
	line := utils.SanitizeText(string(w.buf), maxOutputLineLength) + suffix
	w.buf = w.buf[:0]
	w.sink.writeLine(line, w.progress)
}
