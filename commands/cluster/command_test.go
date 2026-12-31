package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	xrayutils "github.com/jfrog/jfrog-cli-security/utils/xray"
	ioUtils "github.com/jfrog/jfrog-client-go/utils/io"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xsc/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---- test doubles ----

type xrayMock struct {
	srv      *httptest.Server
	mu       sync.Mutex
	posts    []services.UploadScanCdxParams
	projects []string
	requests int
	// respond decides the answer for the n-th request (1-based) of a POST; default 201.
	respond func(n int, p services.UploadScanCdxParams, w http.ResponseWriter) bool
}

func newXrayMock(t *testing.T) *xrayMock {
	t.Helper()
	m := &xrayMock{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p services.UploadScanCdxParams
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &p)
		m.mu.Lock()
		m.requests++
		n := m.requests
		m.posts = append(m.posts, p)
		m.projects = append(m.projects, r.URL.Query().Get("projectKey"))
		respond := m.respond
		m.mu.Unlock()
		if respond != nil && respond(n, p, w) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		assert.NoError(t, json.NewEncoder(w).Encode(services.UploadScanCdxResponse{Repository: p.RepoName, Path: p.RepoPath + "/" + p.FileName}))
	}))
	t.Cleanup(m.srv.Close)
	t.Setenv("JFROG_CLI_HOME_DIR", t.TempDir())
	return m
}

func (m *xrayMock) details() *config.ServerDetails {
	return &config.ServerDetails{Url: "https://platform.example.com/", XrayUrl: m.srv.URL + "/"}
}

func (m *xrayMock) uploader() *XrayUploader {
	u := NewXrayUploader(m.details(), "")
	u.sender.Backoff = time.Millisecond
	return u
}

func (m *xrayMock) posted() []services.UploadScanCdxParams {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]services.UploadScanCdxParams(nil), m.posts...)
}

type fakeCluster struct {
	context, name, status, reason string
	content                       string
	notMeasured                   []scanner.NotMeasuredEntry
	wrongSum                      bool
	posture                       *scanner.PostureCounts
}

func okCluster(name string) fakeCluster {
	return fakeCluster{context: "ctx-" + name, name: name, status: scanner.StatusOK, content: `{"bomFormat":"CycloneDX","specVersion":"1.7","cluster":"` + name + `"}`}
}

// writeSummary writes the CBOM files and summary.json like the scanner does.
func writeSummary(t *testing.T, dir string, complete bool, clusters ...fakeCluster) {
	t.Helper()
	var entries []map[string]any
	for i, c := range clusters {
		e := map[string]any{"context": c.context, "clusterName": c.name, "status": c.status, "reasonCode": c.reason, "notMeasured": c.notMeasured}
		if c.posture != nil {
			e["postureCounts"] = map[string]int{"quantum-safe": c.posture.QuantumSafe, "hybrid": c.posture.Hybrid, "quantum-vulnerable": c.posture.QuantumVulnerable, "unknown": c.posture.Unknown}
		}
		if c.status == scanner.StatusOK || c.status == scanner.StatusEmpty {
			file := fmt.Sprintf("cluster-%d.cdx.json", i)
			require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(c.content), 0o600))
			sum := sha256.Sum256([]byte(c.content))
			e["file"], e["sha256"] = file, hex.EncodeToString(sum[:])
			if c.wrongSum {
				e["sha256"] = strings.Repeat("0", 64)
			}
		}
		entries = append(entries, e)
	}
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "complete": complete, "clusters": entries})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, scanner.SummaryFileName), data, 0o600))
}

type fakeRunner struct {
	calls    int
	args     []string
	exitCode int
	err      error
	// run, when set, replaces the default behaviour (write the clusters, return exitCode).
	run      func(ctx context.Context, dir string) int
	clusters []fakeCluster
	t        *testing.T
}

func (f *fakeRunner) Run(ctx context.Context, req jas.AnalyzerManagerRunRequest) (int, error) {
	f.calls++
	f.args = req.Args
	dir := ""
	for _, a := range req.Args {
		if strings.HasPrefix(a, "--"+scanner.OutputDirFlag+"=") {
			dir = strings.TrimPrefix(a, "--"+scanner.OutputDirFlag+"=")
		}
	}
	if f.run != nil {
		return f.run(ctx, dir), f.err
	}
	if f.exitCode != 31 && f.err == nil {
		writeSummary(f.t, dir, true, f.clusters...)
	}
	return f.exitCode, f.err
}

// fakePrereqs replaces the network part of the command (Xray check, Analyzer Manager download).
type fakePrereqs struct {
	prepareErr error
	prepared   int
}

func (f *fakePrereqs) Prepare(context.Context) error { f.prepared++; return f.prepareErr }

type countingUploader struct {
	mu    sync.Mutex
	names []string
	fail  map[string]string
}

func (c *countingUploader) Upload(_ context.Context, cl scanner.ClusterResult) UploadResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = append(c.names, cl.ClusterName)
	if reason, ok := c.fail[cl.ClusterName]; ok {
		return UploadResult{ReasonCode: reason}
	}
	return UploadResult{Uploaded: true, Repo: ResultsRepoName, Path: "p/" + cl.ClusterName}
}

type harness struct {
	// keepFormat leaves an empty Params.Format empty (the default table) instead of choosing simple-json.
	keepFormat     bool
	t              *testing.T
	stdout, stderr *bytes.Buffer
	runner         *fakeRunner
	prereqs        *fakePrereqs
	outputDir      string
}

func captureLogs(t *testing.T) *bytes.Buffer {
	buf := &bytes.Buffer{}
	prev := log.GetLogger()
	log.SetLogger(log.NewLogger(log.DEBUG, buf))
	t.Cleanup(func() { log.SetLogger(prev) })
	return buf
}

func newHarness(t *testing.T, clusters ...fakeCluster) *harness {
	return &harness{t: t, stdout: &bytes.Buffer{}, stderr: captureLogs(t), prereqs: &fakePrereqs{}, runner: &fakeRunner{t: t, exitCode: 110, clusters: clusters}, outputDir: t.TempDir()}
}

func (h *harness) run(ctx context.Context, params *Params, up Uploader) error {
	params.Cbom = true
	// Most tests assert the JSON document; table tests set Format explicitly (see table_test.go).
	if params.Format == "" && !h.keepFormat {
		params.Format = string(format.SimpleJson)
	}
	if params.OutputDir == "" {
		params.OutputDir = h.outputDir
	}
	var runErr error
	h.stdout.Reset()
	h.stdout.WriteString(captureStdout(h.t, func() {
		runErr = NewScanCommand(params).SetScanner(scanner.NewScanner(h.runner, nil)).SetUploader(up).SetPrepare(h.prereqs.Prepare).RunWithContext(ctx)
	}))
	return runErr
}

// captureStdout returns what f printed to os.Stdout (tables) and to the logger's output writer (everything else on stdout), in order.
func captureStdout(t *testing.T, f func()) string {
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

// Report is the simple-json output as the tests read it.
type Report struct {
	Complete bool
	Clusters []ClusterReport
}

type ClusterReport struct {
	Cluster string
	Context string
	Scan    ScanReport
	Upload  UploadInfo
}

type ScanReport struct {
	Status              string
	ReasonCode          string
	Partial             bool
	NotMeasured         []cbomutils.NotMeasuredEntry
	PostureCounts       *cbomutils.PostureCounts
	ClassicalRiskCounts *cbomutils.ClassicalRiskCounts
	AssetCounts         *cbomutils.AssetCounts
}

type UploadInfo struct {
	Status     string
	ReasonCode string
	Repository string
	Path       string
	Link       string
}

const (
	UploadStatusUploaded = results.CbomUploadUploaded
	UploadStatusFailed   = results.CbomUploadFailed
	UploadStatusSkipped  = results.CbomUploadSkipped
)

func (h *harness) report(t *testing.T) *Report {
	var doc formats.SimpleJsonResults
	dec := json.NewDecoder(bytes.NewReader(h.stdout.Bytes()))
	require.NoError(t, dec.Decode(&doc), "stdout: %q", h.stdout.String())
	assert.False(t, dec.More(), "stdout must hold exactly one JSON document")
	r := &Report{Complete: len(doc.Errors) == 0}
	for _, row := range doc.Cbom {
		cl := ClusterReport{Cluster: row.Name, Context: row.Target, Scan: ScanReport{Status: row.Status, ReasonCode: row.ReasonCode, Partial: row.Partial, NotMeasured: row.NotMeasured,
			PostureCounts: row.PostureCounts, ClassicalRiskCounts: row.ClassicalRiskCounts, AssetCounts: row.AssetCounts}}
		if row.Upload != nil {
			cl.Upload = UploadInfo{Status: row.Upload.Status, ReasonCode: row.Upload.ReasonCode, Repository: row.Upload.Repository, Path: row.Upload.Path, Link: row.Upload.Link}
		}
		r.Clusters = append(r.Clusters, cl)
	}
	return r
}

// ---- tests ----

func TestRunOneClusterUploadsExactBytesAndPrintsOneJson(t *testing.T) {
	xray := newXrayMock(t)
	c := okCluster("prod")
	h := newHarness(t, c)
	require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))

	posts := xray.posted()
	require.Len(t, posts, 1)
	assert.Equal(t, ResultsRepoName, posts[0].RepoName)
	assert.Regexp(t, `^ctx-prod$`, posts[0].RepoPath)
	assert.Equal(t, "cluster-0.cdx.json", posts[0].FileName, "the artifact keeps the scanner's file name")
	assert.Equal(t, c.content, posts[0].Bom, "bytes are sent unmodified")

	r := h.report(t)
	assert.True(t, r.Complete)
	require.Len(t, r.Clusters, 1)
	assert.Equal(t, "ctx-prod", r.Clusters[0].Cluster)
	assert.Equal(t, "ctx-prod", r.Clusters[0].Context)
	assert.Equal(t, ScanReport{Status: scanner.StatusOK, NotMeasured: []scanner.NotMeasuredEntry{}}, r.Clusters[0].Scan)
	up := r.Clusters[0].Upload
	assert.Equal(t, UploadStatusUploaded, up.Status)
	assert.Equal(t, ResultsRepoName, up.Repository)
	assert.Equal(t, posts[0].RepoPath+"/"+posts[0].FileName, up.Path)
	assert.Contains(t, up.Link, "https://platform.example.com/ui/scans-list/repositories/"+ResultsRepoName+"/scan-descendants/"+posts[0].FileName)
	assert.Contains(t, up.Link, "page_type=cbom")
	// The output dir is kept, its path and the hostname note are printed on stderr, never on stdout.
	_, err := os.Stat(filepath.Join(h.outputDir, scanner.SummaryFileName))
	assert.NoError(t, err)
	assert.Contains(t, h.stderr.String(), h.outputDir)
	assert.Contains(t, h.stderr.String(), "hostnames")
	assert.NotContains(t, h.stdout.String(), "hostnames")
}

func TestRunDefaultsToCurrentContext(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	assert.NotContains(t, strings.Join(h.runner.args, " "), "--"+scanner.AllContextsFlag)
	assert.NotContains(t, strings.Join(h.runner.args, " "), "--"+scanner.ContextFlag)
}

func TestRunAllContextsUploadsEveryCluster(t *testing.T) {
	xray := newXrayMock(t)
	h := newHarness(t, okCluster("a"), okCluster("b"), okCluster("c"))
	params := &Params{AllContexts: true, Include: []string{"a", "b", "c"}, Exclude: []string{"x"}}
	require.NoError(t, h.run(context.Background(), params, xray.uploader()))
	args := strings.Join(h.runner.args, " ")
	assert.Contains(t, args, "--all-contexts")
	assert.Contains(t, args, "--include=a --include=b --include=c")
	assert.Contains(t, args, "--exclude=x")
	assert.Len(t, xray.posted(), 3)
	assert.Len(t, h.report(t).Clusters, 3)
}

func TestRerunUploadsToTheSamePathSoItOverridesThePreviousArtifact(t *testing.T) {
	xray := newXrayMock(t)
	for i := 0; i < 2; i++ {
		h := newHarness(t, okCluster("prod"))
		require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))
	}
	posts := xray.posted()
	require.Len(t, posts, 2)
	assert.Equal(t, posts[0].RepoPath, posts[1].RepoPath)
	assert.Equal(t, posts[0].FileName, posts[1].FileName)
	assert.NotContains(t, posts[0].FileName, "Z.cdx")
}

func TestRunMissingPrerequisiteScansAndUploadsNothing(t *testing.T) {
	xray := newXrayMock(t)
	h := newHarness(t, okCluster("prod"))
	h.prereqs.prepareErr = fmt.Errorf("the JFrog Platform is not entitled to scan clusters")
	err := h.run(context.Background(), &Params{}, xray.uploader())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not entitled")
	assert.Zero(t, h.runner.calls)
	assert.Empty(t, xray.posted())
	assert.Empty(t, h.stdout.String())
}

func TestRunAnalyzerManagerHardErrorIsNotSuccess(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	h.runner.exitCode = 31
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit code 31")
	assert.Empty(t, up.names)
}

func TestRunExitRule(t *testing.T) {
	unreachable := fakeCluster{context: "c", name: "dr", status: scanner.StatusUnreachable, reason: "dial-timeout"}
	failed := fakeCluster{context: "c", name: "dev", status: scanner.StatusFailed, reason: "boom"}
	partial := okCluster("prod")
	partial.notMeasured = []scanner.NotMeasuredEntry{{Area: "kubelet-config", Reason: "permission-denied"}}
	tests := []struct {
		name     string
		clusters []fakeCluster
		ignore   bool
		wantErr  bool
		uploads  int
	}{
		{"unreachable fails", []fakeCluster{okCluster("a"), unreachable}, false, true, 1},
		{"unreachable ignored", []fakeCluster{okCluster("a"), unreachable}, true, false, 1},
		{"only unreachable ignored", []fakeCluster{unreachable}, true, false, 0},
		{"failed always fails", []fakeCluster{okCluster("a"), failed}, true, true, 1},
		{"failed fails", []fakeCluster{failed}, false, true, 0},
		{"partial is success", []fakeCluster{partial}, false, false, 1},
		{"no clusters fails", nil, false, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.clusters...)
			up := &countingUploader{}
			err := h.run(context.Background(), &Params{IgnoreUnreachable: tt.ignore}, up)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Len(t, up.names, tt.uploads)
			if len(tt.clusters) > 0 {
				r := h.report(t)
				for _, c := range r.Clusters {
					if c.Scan.Status != scanner.StatusOK {
						assert.Equal(t, UploadStatusSkipped, c.Upload.Status)
						assert.Equal(t, "scan-not-ok", c.Upload.ReasonCode)
					}
				}
			}
		})
	}
}

func TestRunPartialScanReportedPartial(t *testing.T) {
	partial := okCluster("prod")
	partial.notMeasured = []scanner.NotMeasuredEntry{{Area: "kubelet-config", Reason: "permission-denied"}, {Area: "secrets", Reason: "not-found"}}
	h := newHarness(t, partial)
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	scan := h.report(t).Clusters[0].Scan
	assert.True(t, scan.Partial)
	assert.Equal(t, []scanner.NotMeasuredEntry{{Area: "kubelet-config", Reason: "permission-denied"}, {Area: "secrets", Reason: "not-found"}}, scan.NotMeasured)
}

// An area that is not-found (an optional component the cluster does not have) is listed but is not a measurement gap.
func TestRunNotFoundOnlyIsNotPartial(t *testing.T) {
	cl := okCluster("prod")
	cl.notMeasured = []scanner.NotMeasuredEntry{{Area: "istio", Reason: "not-found"}, {Area: "control-plane", Reason: "not-found"}}
	h := newHarness(t, cl)
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	scan := h.report(t).Clusters[0].Scan
	assert.False(t, scan.Partial)
	assert.Len(t, scan.NotMeasured, 2, "the not-found areas are still listed")
}

func TestRunOneFailedUploadDoesNotStopOthers(t *testing.T) {
	h := newHarness(t, okCluster("a"), okCluster("b"), okCluster("c"))
	up := &countingUploader{fail: map[string]string{"b": xrayutils.UploadReasonServerError}}
	err := h.run(context.Background(), &Params{}, up)
	require.Error(t, err)
	assert.Equal(t, []string{"a", "b", "c"}, up.names)
	r := h.report(t)
	assert.Equal(t, UploadStatusUploaded, r.Clusters[0].Upload.Status)
	assert.Equal(t, UploadStatusFailed, r.Clusters[1].Upload.Status)
	assert.Equal(t, xrayutils.UploadReasonServerError, r.Clusters[1].Upload.ReasonCode)
	assert.Equal(t, UploadStatusUploaded, r.Clusters[2].Upload.Status)
}

func TestRunInvalidOutputIsFailedAndNeverUploaded(t *testing.T) {
	bad := okCluster("bad")
	bad.wrongSum = true
	h := newHarness(t, bad, okCluster("good"))
	up := &countingUploader{}
	require.Error(t, h.run(context.Background(), &Params{}, up))
	assert.Equal(t, []string{"good"}, up.names)
	r := h.report(t)
	assert.Equal(t, scanner.StatusFailed, r.Clusters[0].Scan.Status)
	assert.Equal(t, scanner.InvalidOutputReason, r.Clusters[0].Scan.ReasonCode)
	assert.Equal(t, UploadStatusSkipped, r.Clusters[0].Upload.Status)
}

func TestRunIncompleteSummaryWithoutClustersUploadsNothing(t *testing.T) {
	h := newHarness(t)
	h.runner.run = func(_ context.Context, dir string) int {
		require.NoError(t, os.WriteFile(filepath.Join(dir, scanner.SummaryFileName), []byte(`{"schemaVersion":1,"complete":false,"clusters":[]}`), 0o600))
		return 110
	}
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "incomplete")
	assert.Empty(t, up.names)
}

func TestRunIncompleteSummaryUploadsTheFinishedClustersAndFails(t *testing.T) {
	h := newHarness(t)
	h.runner.run = func(_ context.Context, dir string) int {
		writeSummary(t, dir, false, okCluster("done"))
		return 112
	}
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "incomplete")
	assert.Equal(t, []string{"done"}, up.names)
}

func TestRunInterruptUploadsFinishedClusters(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.runner.run = func(ctx context.Context, dir string) int {
		writeSummary(t, dir, false, okCluster("done"))
		cancel()
		<-ctx.Done()
		return 112
	}
	xray := newXrayMock(t)
	err := h.run(ctx, &Params{AllContexts: true}, xray.uploader())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "interrupted")
	require.Len(t, xray.posted(), 1)
	r := h.report(t)
	assert.False(t, r.Complete)
	assert.Equal(t, UploadStatusUploaded, r.Clusters[0].Upload.Status)
}

func TestRunUploadPathIsBuiltFromTheContextNotTheClusterName(t *testing.T) {
	hostile := okCluster("evil")
	hostile.name = "../evil/name"
	h := newHarness(t, hostile)
	xray := newXrayMock(t)
	require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))
	r := h.report(t)
	assert.Equal(t, "ctx-evil", r.Clusters[0].Cluster)
	posts := xray.posted()
	require.Len(t, posts, 1)
	assert.Regexp(t, `^ctx-evil$`, posts[0].RepoPath)
}

func TestRunProgressOnStderrAndStdoutIsOneDocument(t *testing.T) {
	h := newHarness(t, okCluster("prod"), okCluster("dev"))
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	assert.Contains(t, h.stderr.String(), "Uploading the CBOM of cluster ctx-prod")
	assert.NotContains(t, h.stdout.String(), "Uploading")
	h.report(t)
}

func TestRunValidatesFirstNoPrerequisiteCheck(t *testing.T) {
	h := newHarness(t)
	err := NewScanCommand(&Params{}).SetScanner(scanner.NewScanner(h.runner, nil)).SetUploader(&countingUploader{}).SetPrepare(h.prereqs.Prepare).RunWithContext(context.Background())
	require.Error(t, err)
	assert.Zero(t, h.prereqs.prepared)
	assert.Zero(t, h.runner.calls)
}

func TestUploadReasonCodes(t *testing.T) {
	status := func(code int) func(int, services.UploadScanCdxParams, http.ResponseWriter) bool {
		return func(_ int, _ services.UploadScanCdxParams, w http.ResponseWriter) bool {
			w.WriteHeader(code)
			return true
		}
	}
	tests := []struct {
		name       string
		respond    func(int, services.UploadScanCdxParams, http.ResponseWriter) bool
		wantReason string
		// maxRequests, when set, is the upper bound of requests for the one upload.
		maxRequests int
	}{
		{"400", status(400), xrayutils.UploadReasonRejected, 1},
		{"401", status(401), xrayutils.UploadReasonPermissionDenied, 0},
		{"403", status(403), xrayutils.UploadReasonPermissionDenied, 0},
		{"404", status(404), xrayutils.UploadReasonXrayVersionUnsupported, 0},
		{"413", status(413), xrayutils.UploadReasonPayloadTooLarge, 0},
		{"429 forever", status(429), xrayutils.UploadReasonServerError, 0},
		{"500", status(500), xrayutils.UploadReasonServerError, 0},
		{"timeout", nil, xrayutils.UploadReasonNetworkError, 0},
		{"dropped connection", func(_ int, _ services.UploadScanCdxParams, w http.ResponseWriter) bool {
			hijacker, ok := w.(http.Hijacker)
			require.True(t, ok)
			conn, _, err := hijacker.Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return true
		}, xrayutils.UploadReasonNetworkError, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xray := newXrayMock(t)
			hang := make(chan struct{})
			defer close(hang)
			xray.respond = tt.respond
			if tt.name == "timeout" {
				xray.respond = func(int, services.UploadScanCdxParams, http.ResponseWriter) bool { <-hang; return true }
			}
			u := xray.uploader()
			u.sender.Timeout = 300 * time.Millisecond
			u.sender.MaxAttempts = 2
			h := newHarness(t, okCluster("a"))
			require.Error(t, h.run(context.Background(), &Params{}, u))
			r := h.report(t)
			assert.Equal(t, UploadStatusFailed, r.Clusters[0].Upload.Status)
			assert.Equal(t, tt.wantReason, r.Clusters[0].Upload.ReasonCode)
			assert.Empty(t, r.Clusters[0].Upload.Link)
			if tt.maxRequests > 0 {
				assert.Len(t, xray.posted(), tt.maxRequests, "a 400 must never be retried")
			}
		})
	}
}

func TestUpload429ThenSuccess(t *testing.T) {
	xray := newXrayMock(t)
	var served int
	xray.respond = func(_ int, _ services.UploadScanCdxParams, w http.ResponseWriter) bool {
		served++
		if served <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	}
	h := newHarness(t, okCluster("a"))
	require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))
	assert.Equal(t, UploadStatusUploaded, h.report(t).Clusters[0].Upload.Status)
}

func TestUploadNoLinkWithoutBaseUrlOrPath(t *testing.T) {
	xray := newXrayMock(t)
	sd := xray.details()
	sd.Url = ""
	u := NewXrayUploader(sd, "")
	c := okCluster("a")
	h := newHarness(t, c)
	require.NoError(t, h.run(context.Background(), &Params{}, u))
	assert.Empty(t, h.report(t).Clusters[0].Upload.Link)

	xray2 := newXrayMock(t)
	xray2.respond = func(_ int, _ services.UploadScanCdxParams, w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"repository":"r","path":""}`))
		return true
	}
	h2 := newHarness(t, c)
	require.NoError(t, h2.run(context.Background(), &Params{}, xray2.uploader()))
	assert.Empty(t, h2.report(t).Clusters[0].Upload.Link)
}

func uploadOne(t *testing.T, xray *xrayMock, cl fakeCluster) services.UploadScanCdxParams {
	h := newHarness(t, cl)
	require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))
	posts := xray.posted()
	require.NotEmpty(t, posts)
	return posts[len(posts)-1]
}

func TestUploadFolderIsBuiltFromKubeconfigContextNotClusterName(t *testing.T) {
	xray := newXrayMock(t)
	victim := okCluster("prod")
	victim.context = "prod"
	spoof := okCluster("prod")
	spoof.context = "attacker-ctx"
	victimPost := uploadOne(t, xray, victim)
	spoofPost := uploadOne(t, xray, spoof)
	assert.Regexp(t, `^prod$`, victimPost.RepoPath)
	assert.Regexp(t, `^attacker-ctx$`, spoofPost.RepoPath)
	assert.NotEqual(t, victimPost.RepoPath, spoofPost.RepoPath, "a cluster-reported name must not land in another cluster's folder")
}

func TestUploadFolderFallsBackToClusterNameWhenContextEmptyAndReportAgrees(t *testing.T) {
	xray := newXrayMock(t)
	cl := okCluster("named")
	cl.context = ""
	h := newHarness(t, cl)
	require.NoError(t, h.run(context.Background(), &Params{}, xray.uploader()))
	posts := xray.posted()
	require.Len(t, posts, 1)
	assert.Regexp(t, `^named$`, posts[0].RepoPath)
	r := h.report(t)
	assert.Equal(t, "named", r.Clusters[0].Cluster)

	// Empty ClusterName with a context: the report and the artifact use the context.
	cl2 := okCluster("x")
	cl2.name, cl2.context = "", "only-ctx"
	h2 := newHarness(t, cl2)
	require.NoError(t, h2.run(context.Background(), &Params{}, xray.uploader()))
	posts = xray.posted()
	assert.Regexp(t, `^only-ctx$`, posts[len(posts)-1].RepoPath)
	r2 := h2.report(t)
	assert.Equal(t, "only-ctx", r2.Clusters[0].Cluster)
	assert.Equal(t, "only-ctx", r2.Clusters[0].Context)
}

func TestUploadFolderIsSharedWhenSanitisedNamesCollide(t *testing.T) {
	xray := newXrayMock(t)
	a, b := okCluster("a"), okCluster("b")
	a.context, b.context = "prod/1", "prod:1"
	pa := uploadOne(t, xray, a)
	pb := uploadOne(t, xray, b)
	// The folder is only the safe context; the scanner's file name carries a hash of the full context.
	assert.Regexp(t, `^prod_1$`, pa.RepoPath)
	assert.Regexp(t, `^prod_1$`, pb.RepoPath)
}

func TestRunRefusesNonEmptyOutputDirAndNeverUploadsStaleSummary(t *testing.T) {
	h := newHarness(t)
	// A previous run (or someone else) left a complete summary and a CBOM file in the directory.
	stale := okCluster("stale")
	writeSummary(t, h.outputDir, true, stale)
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not empty")
	assert.Zero(t, h.runner.calls, "the scanner must not run")
	assert.Empty(t, up.names)
	assert.Empty(t, h.stdout.String())
}

type longPathUploader struct{ path string }

func (u longPathUploader) Upload(_ context.Context, _ scanner.ClusterResult) UploadResult {
	return UploadResult{Uploaded: true, Repo: ResultsRepoName, Path: u.path}
}

func TestReportKeepsLongPathsIntact(t *testing.T) {
	h := newHarness(t, okCluster("a"))
	long := filepath.Join(h.outputDir, strings.Repeat("d", 100), strings.Repeat("e", 100), strings.Repeat("f", 100))
	require.Greater(t, len([]rune(long)), 300)
	require.NoError(t, h.run(context.Background(), &Params{OutputDir: long}, longPathUploader{path: strings.Repeat("p", 300)}))
	r := h.report(t)
	assert.Contains(t, h.stderr.String(), long)
	assert.Equal(t, strings.Repeat("p", 300), r.Clusters[0].Upload.Path)
}

func TestResolveOutputDirRefusesGroupOrWorldWritableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	dir := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o777))
	_, err := ResolveOutputDir(&Params{OutputDir: dir})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable")
	require.NoError(t, os.Chmod(dir, 0o770))
	_, err = ResolveOutputDir(&Params{OutputDir: dir})
	require.Error(t, err)
	require.NoError(t, os.Chmod(dir, 0o700))
	_, err = ResolveOutputDir(&Params{OutputDir: dir})
	require.NoError(t, err)
}

func TestResolveOutputDirRefusesNonEmptyDirAndFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o600))
	_, err := ResolveOutputDir(&Params{OutputDir: dir})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not empty")
	_, err = ResolveOutputDir(&Params{OutputDir: filepath.Join(dir, "x")})
	require.Error(t, err)
}

func TestRunRestoresDefaultSignalBehaviourAsSoonAsFirstSignalIsSeen(t *testing.T) {
	stopped := make(chan struct{})
	prev := notifyContext
	notifyContext = func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		var once sync.Once
		return ctx, func() { once.Do(func() { close(stopped) }); cancel() }
	}
	t.Cleanup(func() { notifyContext = prev })

	h := newHarness(t)
	ctx, signalSeen := context.WithCancel(context.Background())
	h.runner.run = func(runCtx context.Context, dir string) int {
		writeSummary(t, dir, false, okCluster("done"))
		signalSeen() // the first Ctrl-C; the runner is now in its grace wait
		select {
		case <-stopped: // stop() must run while the runner is still waiting, so a second Ctrl-C force-quits
		case <-time.After(5 * time.Second):
			t.Error("the signal handler was not released while the scanner was still running")
		}
		return 112
	}
	_ = h.run(ctx, &Params{AllContexts: true}, &countingUploader{})
}

func TestRunHardFailureAfterOutputDirCreatedLogsTheDirectory(t *testing.T) {
	// Analyzer Manager hard error.
	h := newHarness(t)
	h.runner.exitCode = 31
	require.Error(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	assert.Contains(t, h.stderr.String(), h.outputDir)

	// Unusable summary.
	h2 := newHarness(t)
	h2.runner.run = func(_ context.Context, dir string) int {
		require.NoError(t, os.WriteFile(filepath.Join(dir, scanner.SummaryFileName), []byte("not json"), 0o600))
		return 110
	}
	require.Error(t, h2.run(context.Background(), &Params{}, &countingUploader{}))
	assert.Contains(t, h2.stderr.String(), h2.outputDir)
}

func TestRunEmptyClusterIsUploadedAndSucceeds(t *testing.T) {
	empty := okCluster("quiet")
	empty.status = scanner.StatusEmpty
	empty.posture = &scanner.PostureCounts{}
	h := newHarness(t, empty)
	up := &countingUploader{}
	require.NoError(t, h.run(context.Background(), &Params{}, up))
	assert.Equal(t, []string{"quiet"}, up.names)
	r := h.report(t)
	require.Len(t, r.Clusters, 1)
	assert.Equal(t, scanner.StatusEmpty, r.Clusters[0].Scan.Status)
	assert.Equal(t, UploadStatusUploaded, r.Clusters[0].Upload.Status)
	assert.Equal(t, &scanner.PostureCounts{}, r.Clusters[0].Scan.PostureCounts)
	assert.Contains(t, h.stdout.String(), `"postureCounts": {`)
	assert.Contains(t, h.stdout.String(), `"quantum-vulnerable": 0`)
}

func TestRunEmptyClusterWithBadChecksumFailsAndIsNotUploaded(t *testing.T) {
	empty := okCluster("quiet")
	empty.status, empty.wrongSum = scanner.StatusEmpty, true
	h := newHarness(t, empty)
	up := &countingUploader{}
	require.Error(t, h.run(context.Background(), &Params{}, up))
	assert.Empty(t, up.names)
	r := h.report(t)
	assert.Equal(t, scanner.StatusFailed, r.Clusters[0].Scan.Status)
	assert.Equal(t, scanner.InvalidOutputReason, r.Clusters[0].Scan.ReasonCode)
	assert.Nil(t, r.Clusters[0].Scan.PostureCounts)
}

func TestRunJsonOmitsPostureCountsWhenAbsent(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	assert.NotContains(t, h.stdout.String(), "postureCounts")
}

func TestRunJsonPostureCountsKeys(t *testing.T) {
	c := okCluster("prod")
	c.posture = &scanner.PostureCounts{QuantumSafe: 1, Hybrid: 2, QuantumVulnerable: 3, Unknown: 4}
	h := newHarness(t, c)
	require.NoError(t, h.run(context.Background(), &Params{}, &countingUploader{}))
	var doc struct {
		Cbom []map[string]any `json:"cbom"`
	}
	require.NoError(t, json.Unmarshal(h.stdout.Bytes(), &doc))
	assert.Equal(t, map[string]any{"quantum-safe": 1.0, "hybrid": 2.0, "quantum-vulnerable": 3.0, "unknown": 4.0}, doc.Cbom[0]["postureCounts"])
}

func TestUploadIsScopedToTheProject(t *testing.T) {
	for _, project := range []string{"", "proj1"} {
		m := newXrayMock(t)
		u := NewXrayUploader(m.details(), project)
		h := newHarness(t, okCluster("a"))
		require.NoError(t, h.run(context.Background(), &Params{Project: project}, u))
		m.mu.Lock()
		assert.Equal(t, []string{project}, m.projects)
		m.mu.Unlock()
	}
}

// headlineRecorder is a progress manager that only records the headline messages.
type headlineRecorder struct {
	ioUtils.ProgressMgr
	headlines []string
	quit      bool
	quitErr   error
}

func (r *headlineRecorder) Quit() error { r.quit = true; return r.quitErr }

func (r *headlineRecorder) SetHeadlineMsg(msg string) { r.headlines = append(r.headlines, msg) }

func TestRunShowsThePhasesOnTheProgressBar(t *testing.T) {
	xray := newXrayMock(t)
	h := newHarness(t, okCluster("prod"))
	recorder := &headlineRecorder{}
	captureStdout(t, func() {
		cmd := NewScanCommand(&Params{Cbom: true, Format: string(format.SimpleJson), OutputDir: h.outputDir}).
			SetScanner(scanner.NewScanner(h.runner, nil)).SetUploader(xray.uploader()).SetPrepare(h.prereqs.Prepare)
		cmd.SetProgress(recorder)
		require.NoError(t, cmd.RunWithContext(context.Background()))
	})
	assert.Equal(t, []string{"Scanning clusters", "Uploading the CBOM to the platform"}, recorder.headlines)
	assert.True(t, recorder.quit, "the bar is stopped before the results are printed")
}

func TestRunPrintsTheResultsWhenTheProgressBarFailsToStop(t *testing.T) {
	xray := newXrayMock(t)
	h := newHarness(t, okCluster("prod"))
	recorder := &headlineRecorder{quitErr: errors.New("cannot close the log file")}
	out := captureStdout(t, func() {
		cmd := NewScanCommand(&Params{Cbom: true, Format: string(format.SimpleJson), OutputDir: h.outputDir}).
			SetScanner(scanner.NewScanner(h.runner, nil)).SetUploader(xray.uploader()).SetPrepare(h.prereqs.Prepare)
		cmd.SetProgress(recorder)
		require.NoError(t, cmd.RunWithContext(context.Background()))
	})
	assert.Contains(t, out, "prod")
	assert.Len(t, xray.posted(), 1)
}

// linkUploader returns a fixed link, so tests control the link length.
type linkUploader struct{ link string }

func (u linkUploader) Upload(_ context.Context, cl scanner.ClusterResult) UploadResult {
	return UploadResult{Uploaded: true, Repo: ResultsRepoName, Path: "p/" + cl.ClusterName + ".cdx.json", Link: u.link}
}

// mixedClusters is a successful, a partial, a failed and an unreachable cluster.
func mixedClusters() []fakeCluster {
	partial := okCluster("staging")
	partial.notMeasured = manyNotMeasured()
	return []fakeCluster{
		okCluster("prod"),
		partial,
		{context: "ctx-dev", name: "dev", status: scanner.StatusFailed, reason: "scan-error"},
		{context: "ctx-dr", name: "dr", status: scanner.StatusUnreachable, reason: "dial-timeout"},
	}
}

// manyNotMeasured is a realistic partial result: several areas and probes, grouped by reason.
func manyNotMeasured() []scanner.NotMeasuredEntry {
	return []scanner.NotMeasuredEntry{
		{Area: "apiservices", Reason: "permission-denied"}, {Area: "control-plane", Reason: "not-found"},
		{Area: "kubelet-config", Reason: "permission-denied"}, {Area: "cert-manager", Reason: "permission-denied"},
		{Area: "probe:10.0.0.1:443/a.example.com:classical", Reason: "probe-failed"},
		{Area: "probe:10.0.0.2:443/b.example.com:classical", Reason: "probe-failed"},
		{Area: "crds", Reason: "permission-denied"},
		{Area: "probe:10.0.0.3:443/c.example.com:classical", Reason: "probe-failed"},
		{Area: "probe:10.0.0.4:443/d.example.com:classical", Reason: "probe-failed"},
		{Area: "probe:10.0.0.5:443/e.example.com:classical", Reason: "probe-failed"},
		{Area: "secrets", Reason: "permission-denied"}, {Area: "webhooks", Reason: "timeout"},
		{Area: "probe:10.0.0.6:443/f.example.com:classical", Reason: "timeout"},
		{Area: "ingresses", Reason: "permission-denied"}, {Area: "nodes"},
	}
}

func TestRunDefaultOutputIsATableNotJson(t *testing.T) {
	h := newHarness(t, mixedClusters()...)
	h.outputDir = t.TempDir()
	// Format is not set: the default is the table.
	h.keepFormat = true
	err := h.run(context.Background(), &Params{}, linkUploader{link: "https://platform.example.com/ui/x?page_type=cbom"})
	require.Error(t, err, "failed and unreachable clusters make the exit non-zero")

	out := h.stdout.String()
	assert.False(t, json.Valid(h.stdout.Bytes()), "the default output is not JSON")
	for _, want := range []string{"ctx-prod", "ctx-staging", "ctx-dev", "ctx-dr", "TARGET", "SCAN", "UPLOAD", "REASON", "Links:",
		"ok", "failed", "unreachable", "scan-error", "dial-timeout", "uploaded", "skipped",
		"partial", "NOT MEASURED AREAS", "https://platform.example.com/ui/x?page_type=cbom", "Total"} {
		assert.Contains(t, out, want)
	}
	for _, gone := range []string{"Not measured:", "Posture totals", "Result:", "FAILED", "Output directory", "hostnames", "Per-cluster scanner logs"} {
		assert.NotContains(t, out, gone)
	}
	for _, extendedOnly := range []string{"VULNERABLE", "HYBRID", "SAFE", "WEAK"} {
		assert.NotContains(t, out, extendedOnly, "count columns are extended-only")
	}
	assert.Contains(t, out, "CLASSICAL RISK")
	// Sorted by status (failed, unreachable, ok), then by cluster name.
	assert.Less(t, strings.Index(out, "ctx-dev"), strings.Index(out, "ctx-dr"))
	assert.Less(t, strings.Index(out, "ctx-dr"), strings.Index(out, "ctx-prod"))
	assert.Less(t, strings.Index(out, "ctx-prod"), strings.Index(out, "ctx-staging"))
	assert.NotContains(t, out, "scan-not-ok", "a skipped-because-scan-not-ok upload shows no extra reason")
	assert.NotContains(t, out, "failed (", "cells hold bare statuses; the reason is its own column")
	assert.NotContains(t, out, "Uploading", "progress stays on stderr")
	assert.Contains(t, h.stderr.String(), "hostnames")
}

func TestRunFormatJsonIsExactlyOneDocument(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: "simple-json"}, &countingUploader{}))
	h.report(t)
	assert.NotContains(t, h.stdout.String(), "Total")
	assert.Contains(t, h.stderr.String(), "hostnames")
}

func TestRunInvalidFormatIsRejectedBeforeAnyCall(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{Format: "xml"}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--format")
	assert.Contains(t, err.Error(), "table, simple-json")
	assert.Zero(t, h.prereqs.prepared)
	assert.Zero(t, h.runner.calls)
	assert.Empty(t, up.names)
	assert.Empty(t, h.stdout.String())
}

func TestSortedSummaryOrdersByStatusThenName(t *testing.T) {
	in := &scanner.Summary{Clusters: []scanner.ClusterResult{
		{ClusterName: "z-ok", Context: "c1", Status: scanner.StatusOK}, {ClusterName: "a-empty", Context: "c2", Status: scanner.StatusEmpty},
		{ClusterName: "b-unreach", Context: "c3", Status: scanner.StatusUnreachable}, {ClusterName: "a-ok", Context: "c4", Status: scanner.StatusOK},
		{ClusterName: "m-failed", Context: "c5", Status: scanner.StatusFailed}, {ClusterName: "a-unreach", Context: "c6", Status: scanner.StatusUnreachable},
	}}
	var got []string
	for _, c := range sortedSummary(in).Clusters {
		got = append(got, c.ClusterName)
	}
	assert.Equal(t, []string{"m-failed", "a-unreach", "b-unreach", "a-ok", "z-ok", "a-empty"}, got)
	assert.Equal(t, "z-ok", in.Clusters[0].ClusterName, "the input is not modified")
}

func TestSortedSummaryRanksAnInvalidOutputClusterAsFailed(t *testing.T) {
	in := &scanner.Summary{Clusters: []scanner.ClusterResult{
		{ClusterName: "a-unreach", Context: "c1", Status: scanner.StatusUnreachable},
		{ClusterName: "z-invalid", Context: "c2", Status: scanner.StatusOK, InvalidOutput: "the CBOM file is missing"},
		{ClusterName: "b-ok", Context: "c3", Status: scanner.StatusOK},
	}}
	var got []string
	for _, c := range sortedSummary(in).Clusters {
		got = append(got, c.ClusterName)
	}
	// The table shows the invalid cluster as failed, so it is listed before the unreachable one.
	assert.Equal(t, []string{"z-invalid", "a-unreach", "b-ok"}, got)
}
