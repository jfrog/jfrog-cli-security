package cluster

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubRunner returns exit and err; when summary is not empty it writes it as summary.json in the --output-dir the scanner was given.
type stubRunner struct {
	exit    int
	err     error
	summary string
	run     func(ctx context.Context)
	args    []string
}

func (s *stubRunner) Run(ctx context.Context, req jas.AnalyzerManagerRunRequest) (int, error) {
	s.args = req.Args
	if s.run != nil {
		s.run(ctx)
	}
	if s.summary != "" {
		for _, arg := range req.Args {
			if dir, found := strings.CutPrefix(arg, "--"+OutputDirFlag+"="); found {
				if err := os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(s.summary), 0o600); err != nil {
					return -1, err
				}
			}
		}
	}
	return s.exit, s.err
}

const (
	completeSummary   = `{"schemaVersion":1,"complete":true,"clusters":[]}`
	incompleteSummary = `{"schemaVersion":1,"complete":false,"clusters":[]}`
)

func TestScanReadsTheSummaryForTheScannerExitCodes(t *testing.T) {
	for _, code := range []int{0, 110, 111, 112, 113, 114} {
		t.Run("exit "+strconv.Itoa(code), func(t *testing.T) {
			runner := &stubRunner{exit: code, summary: completeSummary}
			summary, interrupted, err := NewScanner(runner, nil).Scan(context.Background(), Options{}, t.TempDir())
			require.NoError(t, err)
			assert.False(t, interrupted)
			assert.True(t, summary.Complete)
		})
	}
}

func TestScanAnalyzerManagerExitCodesAreErrors(t *testing.T) {
	for code, want := range map[int]string{
		31: "not entitled", 13: "does not support", 55: "operating system", 51: "failed", 52: "platform", 54: "handshake",
		7: "unexpected exit code 7", 130: "unexpected exit code 130",
	} {
		t.Run("exit "+strconv.Itoa(code), func(t *testing.T) {
			// A summary is there, but it must not be read: the scanner did not run.
			runner := &stubRunner{exit: code, summary: completeSummary}
			summary, _, err := NewScanner(runner, nil).Scan(context.Background(), Options{}, t.TempDir())
			require.Error(t, err, "31 is never success")
			assert.Contains(t, err.Error(), want)
			assert.Nil(t, summary)
		})
	}
}

func TestScanRunnerErrorIsReturned(t *testing.T) {
	_, _, err := NewScanner(&stubRunner{err: errors.New("cannot start")}, nil).Scan(context.Background(), Options{}, t.TempDir())
	assert.EqualError(t, err, "cannot start")
}

func TestScanMissingSummaryIsUnusable(t *testing.T) {
	_, interrupted, err := NewScanner(&stubRunner{exit: 0}, nil).Scan(context.Background(), Options{}, t.TempDir())
	require.Error(t, err)
	assert.False(t, interrupted)
	assert.Contains(t, err.Error(), "unusable")
}

func TestScanInterruptKeepsTheFinishedClusters(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 130 (SIGINT) reaches the CLI as the Analyzer Manager's catch-all code: after an interrupt the summary decides.
	runner := &stubRunner{exit: 51, summary: incompleteSummary, run: func(context.Context) { cancel() }}
	summary, interrupted, err := NewScanner(runner, nil).Scan(ctx, Options{}, t.TempDir())
	require.NoError(t, err)
	assert.True(t, interrupted)
	assert.False(t, summary.Complete)
}

func TestScanInterruptWithoutSummaryIsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := &stubRunner{exit: 51, run: func(context.Context) { cancel() }}
	_, interrupted, err := NewScanner(runner, nil).Scan(ctx, Options{}, t.TempDir())
	require.Error(t, err)
	assert.True(t, interrupted)
	assert.Contains(t, err.Error(), "interrupted")
}

func TestScanPassesTheOptionsAndTheOutputDir(t *testing.T) {
	runner := &stubRunner{summary: completeSummary}
	dir := t.TempDir()
	_, _, err := NewScanner(runner, nil).Scan(context.Background(), Options{AllContexts: true}, dir)
	require.NoError(t, err)
	assert.Contains(t, runner.args, "--"+OutputDirFlag+"="+dir)
	assert.Contains(t, runner.args, "--"+AllContextsFlag)
}
