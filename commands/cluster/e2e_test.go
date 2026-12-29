package cluster_test

import (
	"bytes"
	"context"
	"encoding/json"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xsc/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const stubFixturePrefix = "--stub-fixture="

// TestMain turns the test binary into an Analyzer Manager stub when started with the cluster command: it prints progress,
// copies the fixture directory into --output-dir and exits 110. Go instead of a shell script, so it runs on Windows too.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == scanner.AnalyzerManagerCommand {
		os.Exit(runStub(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runStub(args []string) int {
	var fixture, out string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, stubFixturePrefix):
			fixture = strings.TrimPrefix(a, stubFixturePrefix)
		case strings.HasPrefix(a, "--"+scanner.OutputDirFlag+"="):
			out = strings.TrimPrefix(a, "--"+scanner.OutputDirFlag+"=")
		}
	}
	_, _ = os.Stdout.WriteString("stub-progress-stdout\n")
	_, _ = os.Stderr.WriteString("stub-progress-stderr\n")
	entries, err := os.ReadDir(fixture)
	if err != nil {
		return 98
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(fixture, e.Name()))                        // #nosec G703 -- test helper, temp paths only
		if err != nil || os.WriteFile(filepath.Join(out, e.Name()), data, 0o600) != nil { // #nosec G703 -- test helper, temp paths only
			return 97
		}
	}
	return 110
}

// stubRunner runs the real jas.AnalyzerManagerRunner against the test binary acting as the Analyzer Manager.
type stubRunner struct {
	runner  *jas.AnalyzerManagerRunner
	fixture string
}

func (s stubRunner) Run(ctx context.Context, req jas.AnalyzerManagerRunRequest) (int, error) {
	req.Args = append(append([]string{}, req.Args...), stubFixturePrefix+s.fixture)
	return s.runner.Run(ctx, req)
}

func TestEndToEndWithAnalyzerManagerStub(t *testing.T) {
	t.Setenv("JFROG_CLI_HOME_DIR", t.TempDir())
	var posts atomic.Int32
	var got services.UploadScanCdxParams
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		require.NoError(t, json.Unmarshal(body, &got))
		posts.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"repository":"` + got.RepoName + `","path":"` + got.RepoPath + "/" + got.FileName + `"}`))
	}))
	defer srv.Close()

	exe, err := os.Executable()
	require.NoError(t, err)
	var progress bytes.Buffer
	outDir := t.TempDir()
	uploader := cluster.NewXrayUploader(&config.ServerDetails{Url: "https://platform.example.com/", XrayUrl: srv.URL + "/"}, "")
	cmd := cluster.NewScanCommand(&cluster.Params{Cbom: true, Format: "simple-json", OutputDir: outDir}).
		SetRunner(stubRunner{runner: &jas.AnalyzerManagerRunner{AnalyzerManagerPath: exe, Output: &progress, InterruptGracePeriod: 5 * time.Second}, fixture: filepath.Join("..", "..", "tests", "testdata", "cluster-scan", "real-shape")}).
		SetUploader(uploader).
		SetPrepare(func(context.Context) error { return nil })
	stdout := captureOutput(t, func() { require.NoError(t, cmd.RunWithContext(context.Background())) })

	assert.Equal(t, int32(1), posts.Load())
	want, err := os.ReadFile(filepath.Join("..", "..", "tests", "testdata", "cluster-scan", "real-shape", "prod-a1b2c3d4.cdx.json"))
	require.NoError(t, err)
	assert.Equal(t, string(want), got.Bom, "the uploaded bytes are the scanner's file")
	assert.Contains(t, progress.String(), "stub-progress-stdout", "scanner stdout is streamed to the progress writer, not to stdout")
	assert.Contains(t, progress.String(), "stub-progress-stderr")
	assert.NotContains(t, stdout, "stub-progress")
	dec := json.NewDecoder(strings.NewReader(stdout))
	var doc formats.SimpleJsonResults
	require.NoError(t, dec.Decode(&doc))
	assert.False(t, dec.More())
	assert.Empty(t, doc.Errors)
	require.Len(t, doc.Cbom, 1)
	assert.Equal(t, results.CbomUploadUploaded, doc.Cbom[0].Upload.Status)
	_, err = os.Stat(filepath.Join(outDir, scanner.SummaryFileName))
	assert.NoError(t, err, "the output dir is kept")
}

func TestEndToEndAnalyzerManagerNotEntitledIsHardError(t *testing.T) {
	cmd := cluster.NewScanCommand(&cluster.Params{Cbom: true, OutputDir: t.TempDir()}).
		SetRunner(exitRunner{}).
		SetUploader(failingUploader{t}).
		SetPrepare(func(context.Context) error { return nil })
	var err error
	stdout := captureOutput(t, func() { err = cmd.RunWithContext(context.Background()) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not entitled")
	assert.Empty(t, stdout)
}

// exitRunner reports Analyzer Manager exit code 31 (not entitled), which must never be success.
type exitRunner struct{}

func (exitRunner) Run(context.Context, jas.AnalyzerManagerRunRequest) (int, error) {
	return 31, nil
}

type failingUploader struct{ t *testing.T }

func (f failingUploader) Upload(context.Context, scanner.ClusterResult) cluster.UploadResult {
	f.t.Fatal("nothing may be uploaded")
	return cluster.UploadResult{}
}

// captureOutput returns what f printed to os.Stdout and to the logger's output writer, in order.
func captureOutput(t *testing.T, f func()) string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	prevStdout := os.Stdout
	os.Stdout = out
	logger, ok := log.GetLogger().(*log.JfrogLogger)
	require.True(t, ok)
	logger.SetOutputWriter(out)
	defer func() {
		os.Stdout = prevStdout
		logger.SetOutputWriter(nil)
	}()
	f()
	require.NoError(t, out.Close())
	data, err := os.ReadFile(out.Name())
	require.NoError(t, err)
	return string(data)
}
