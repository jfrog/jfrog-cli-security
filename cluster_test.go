package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xsc/services"

	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	securityTests "github.com/jfrog/jfrog-cli-security/tests"
	"github.com/jfrog/jfrog-cli-security/tests/utils/clusterstub"
	integration "github.com/jfrog/jfrog-cli-security/tests/utils/integration"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
)

// The cluster scan end to end, against a stub cluster: a Kubernetes API server without nodes or pods that serves a few TLS secrets and an Ingress.
// Two ways to run it:
//   - Platform (CI): "jf cluster scan --cbom" through the CLI app, with the real Analyzer Manager (JFROG_CLI_ANALYZER_MANAGER_VERSION must name a
//     version that has the cluster-cbom command) and the test platform.
//   - Local scanner: set JFROG_CLI_TEST_CLUSTER_SCANNER to a pqc-scanner binary and run only "--test.cluster". The binary runs in place of the
//     Analyzer Manager (through a shim that drops the command name), and the Xray upload goes to a stub. No platform is needed.

const clusterScanRepository = "jf-cluster-scan"

func TestClusterScanCbomWithLocalScanner(t *testing.T) {
	integration.InitClusterTest(t)
	scannerPath := os.Getenv(securityTests.ClusterScannerEnvVar)
	if scannerPath == "" {
		t.Skipf("%s is not set: no local scanner to run", securityTests.ClusterScannerEnvVar)
	}
	stubCluster := clusterstub.New(t)
	t.Setenv("KUBECONFIG", stubCluster.Kubeconfig(t))
	xray := newStubXray(t)

	run := func(t *testing.T, format string, extended bool) string {
		params := &cluster.Params{Cbom: true, NoProbe: true, Format: format, ExtendedTable: extended, OutputDir: filepath.Join(t.TempDir(), "out")}
		var scannerOutput strings.Builder
		defer func() { t.Logf("scanner output:\n%s", scannerOutput.String()) }()
		cmd := cluster.NewScanCommand(params).
			SetRunner(&jas.AnalyzerManagerRunner{AnalyzerManagerPath: scannerShim(t, scannerPath), Output: &scannerOutput, InterruptGracePeriod: 5 * time.Second}).
			SetUploader(cluster.NewXrayUploader(&config.ServerDetails{Url: "https://platform.example.com/", XrayUrl: xray.URL + "/"}, "")).
			SetPrepare(func(context.Context) error { return nil })
		return captureStdout(t, func() { require.NoError(t, cmd.RunWithContext(context.Background())) })
	}

	t.Run("simple-json", func(t *testing.T) {
		before := len(xray.posts())
		doc := decodeSimpleJson(t, run(t, "simple-json", false))
		row := assertStubClusterScanned(t, doc)
		if assert.NotNil(t, row.Upload) {
			assert.Equal(t, "uploaded", row.Upload.Status)
			assert.Equal(t, clusterScanRepository, row.Upload.Repository)
		}
		posts := xray.posts()
		require.Len(t, posts, before+1, "one CBOM is uploaded for the cluster")
		assert.Equal(t, clusterScanRepository, posts[before].RepoName)
		assert.True(t, strings.HasSuffix(posts[before].FileName, ".cdx.json"), posts[before].FileName)
		assert.Contains(t, posts[before].Bom, `"bomFormat"`, "the uploaded content is the scanner's CycloneDX document")
	})

	t.Run("table", func(t *testing.T) {
		out := run(t, "table", true)
		assert.Contains(t, out, "Cryptographic Assets (CBOM)")
		assert.Contains(t, out, clusterstub.ContextName)
		assert.Contains(t, out, "uploaded")
		assert.Contains(t, out, "POSTURE")
		assert.Contains(t, out, "RISK")
		assert.Contains(t, out, "quantum-vulnerable", "the RSA certificate is not quantum safe")
	})
}

func TestClusterScanCbomWithPlatform(t *testing.T) {
	integration.InitClusterTest(t)
	if securityTests.IsLocalClusterRun() || os.Getenv(securityTests.ClusterScannerEnvVar) != "" {
		t.Skip("running with a local scanner")
	}
	if err := jas.CheckCbomAnalyzerManagerVersion(jas.GetAnalyzerManagerVersion()); err != nil {
		t.Skipf("no Analyzer Manager with the cluster-cbom command: %s", err.Error())
	}
	stubCluster := clusterstub.New(t)
	t.Setenv("KUBECONFIG", stubCluster.Kubeconfig(t))

	output := securityTests.PlatformCli.RunCliCmdWithOutput(t, "cluster", "scan", "--cbom", "--no-probe", "--format=simple-json", "--output-dir="+filepath.Join(t.TempDir(), "out"))
	row := assertStubClusterScanned(t, decodeSimpleJson(t, output))
	assert.NotNil(t, row.Upload, "the cluster has an upload outcome")
}

// assertStubClusterScanned checks the scan of the stub cluster found assets and gave a posture and a classical risk for them.
func assertStubClusterScanned(t *testing.T, doc formats.SimpleJsonResults) formats.CbomSummaryRow {
	t.Helper()
	require.Len(t, doc.Cbom, 1, "one cluster, one CBOM entry")
	row := doc.Cbom[0]
	assert.Equal(t, "ok", row.Status, "reason: %s", row.ReasonCode)
	assert.Equal(t, clusterstub.ContextName, row.Target)
	if assert.NotNil(t, row.AssetCounts) {
		assert.Positive(t, row.AssetCounts.Total, "the TLS secrets are assets")
		assert.Positive(t, row.AssetCounts.Certificate, "the TLS secrets hold certificates")
	}
	if assert.NotNil(t, row.PostureCounts) {
		c := row.PostureCounts
		assert.Positive(t, c.QuantumSafe+c.Hybrid+c.QuantumVulnerable+c.Unknown, "every asset has a posture")
		assert.Positive(t, c.QuantumVulnerable, "RSA and ECDSA keys are quantum vulnerable")
	}
	if assert.NotNil(t, row.ClassicalRiskCounts) {
		c := row.ClassicalRiskCounts
		assert.Positive(t, c.Weak+c.Deprecated+c.Acceptable+c.Unknown, "every asset has a classical risk")
	}
	return row
}

func decodeSimpleJson(t *testing.T, out string) (doc formats.SimpleJsonResults) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	require.NoError(t, dec.Decode(&doc), "stdout: %s", out)
	assert.False(t, dec.More(), "stdout holds one JSON document")
	return doc
}

// scannerShim writes the executable the runner starts as the Analyzer Manager: it drops the command name and runs the scanner.
func scannerShim(t *testing.T, scannerPath string) string {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("the local scanner shim is a shell script")
	}
	shim := filepath.Join(t.TempDir(), "analyzerManager")
	script := "#!/bin/sh\nshift\nexec '" + strings.ReplaceAll(scannerPath, "'", `'\''`) + "' \"$@\"\n"
	require.NoError(t, os.WriteFile(shim, []byte(script), 0o700)) // #nosec G306 -- an executable test helper in a temp dir
	return shim
}

// captureStdout returns what f prints to stdout (the results of the command) and to the CLI logger's output stream.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	logger, ok := log.GetLogger().(*log.JfrogLogger)
	require.True(t, ok, "the CLI logger is the default logger")
	original := os.Stdout
	os.Stdout = file
	logger.SetOutputWriter(file)
	defer func() {
		os.Stdout = original
		logger.SetOutputWriter(nil)
	}()
	f()
	data, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	return string(data)
}

type stubXray struct {
	*httptest.Server
	mu    sync.Mutex
	saved []services.UploadScanCdxParams
}

func (x *stubXray) posts() []services.UploadScanCdxParams {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]services.UploadScanCdxParams(nil), x.saved...)
}

// newStubXray accepts the scan-cdx uploads and answers like Xray does.
func newStubXray(t *testing.T) *stubXray {
	t.Helper()
	x := &stubXray{}
	x.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var params services.UploadScanCdxParams
		if err := json.Unmarshal(body, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		x.mu.Lock()
		x.saved = append(x.saved, params)
		x.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"repository":"` + params.RepoName + `","path":"` + params.RepoPath + "/" + params.FileName + `"}`))
	}))
	t.Cleanup(x.Close)
	return x
}
