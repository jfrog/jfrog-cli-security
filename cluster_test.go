package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	securityTests "github.com/jfrog/jfrog-cli-security/tests"
	"github.com/jfrog/jfrog-cli-security/tests/utils/clusterstub"
	integration "github.com/jfrog/jfrog-cli-security/tests/utils/integration"
	"github.com/jfrog/jfrog-cli-security/utils/artifactory"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
)

// The cluster scan end to end: "jf cluster scan --cbom" through the CLI, with the real Analyzer Manager and the test platform, against a
// stub cluster (a Kubernetes API server without nodes or pods that serves a few TLS secrets and an Ingress, see tests/utils/clusterstub).
// The Analyzer Manager must have the cluster-cbom command: set JFROG_CLI_ANALYZER_MANAGER_VERSION to a version that has it.

func TestClusterScanCbom(t *testing.T) {
	initClusterScanTest(t)
	stubCluster := clusterstub.New(t)
	t.Setenv("KUBECONFIG", stubCluster.Kubeconfig(t))

	t.Run("simple-json", func(t *testing.T) {
		output := runClusterScan(t, "--format=simple-json")
		row := assertStubClusterScanned(t, decodeSimpleJson(t, output))
		if assert.NotNil(t, row.Upload, "the CBOM is uploaded") {
			assert.Equal(t, "uploaded", row.Upload.Status, "reason: %s", row.Upload.ReasonCode)
			assert.Equal(t, cluster.ResultsRepoName, row.Upload.Repository)
			assert.NotEmpty(t, row.Upload.Link)
		}
	})

	t.Run("table", func(t *testing.T) {
		output := runClusterScan(t, "--format=table", "--extended-table")
		assert.Contains(t, output, "Cryptographic Assets (CBOM)")
		assert.Contains(t, output, clusterstub.ContextName)
		assert.Contains(t, output, "uploaded")
		assert.Contains(t, output, "POSTURE")
		assert.Contains(t, output, "RISK")
		assert.Contains(t, output, "ASSETS")
	})
}

// initClusterScanTest skips the test when the suite is off or the Analyzer Manager has no cluster scan command, and makes sure
// the results repository exists: the command fails when it does not, and it does not create it.
func initClusterScanTest(t *testing.T) {
	integration.InitClusterTest(t)
	if err := jas.CheckCbomAnalyzerManagerVersion(jas.GetAnalyzerManagerVersion()); err != nil {
		t.Skipf("no Analyzer Manager with the cluster-cbom command: %s", err.Error())
	}
	exists, err := artifactory.IsRepoExists(cluster.ResultsRepoName, securityTests.RtDetails)
	require.NoError(t, err)
	if !exists {
		// The repository name is fixed by the command, so it is shared by every run of the suite and is not deleted afterwards.
		require.NoError(t, artifactory.CreateGenericLocalRepository(cluster.ResultsRepoName, securityTests.RtDetails, true, ""))
	}
}

func runClusterScan(t *testing.T, args ...string) string {
	t.Helper()
	// The scanner creates the output directory, so it must not exist yet.
	args = append([]string{"cluster", "scan", "--cbom", "--no-probe", "--output-dir=" + filepath.Join(t.TempDir(), "out")}, args...)
	return securityTests.PlatformCli.RunCliCmdWithOutput(t, args...)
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
