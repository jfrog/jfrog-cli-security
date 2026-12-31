package output

import (
	"os"
	"strings"
	"testing"

	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	"github.com/jfrog/jfrog-cli-security/cbom"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// partialNotMeasured is a realistic partial result: several areas and probes, grouped by reason.
func partialNotMeasured() []cbom.NotMeasuredEntry {
	return []cbom.NotMeasuredEntry{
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

// captureStdout returns what f printed to os.Stdout (tables) and to the logger's output writer, in order.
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

// goldenCryptoPostureResults is an uploaded (with posture), an empty, a partial (upload failed), a failed and an unreachable cluster.
func goldenCryptoPostureResults() *results.SecurityCommandResults {
	cmdResults := results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCryptoPosture: true})
	add := func(name string, cbom *results.CryptoPosture) {
		cmdResults.NewScanResults(results.ScanTarget{Name: name, Target: name}).SetCbom(&results.CbomScanResults{Posture: cbom})
	}
	add("prod-1", &results.CryptoPosture{Status: results.CbomStatusOk, PostureCounts: &cbom.PostureCounts{QuantumVulnerable: 13, Hybrid: 1},
		ClassicalRiskCounts: &cbom.ClassicalRiskCounts{Weak: 2, Deprecated: 3, Acceptable: 9}, AssetCounts: &cbom.AssetCounts{Total: 14, Algorithm: 8, Certificate: 4, Protocol: 2},
		Upload: &results.CbomUpload{Status: results.CbomUploadUploaded, Repository: "jf-cluster-scan", Path: "prod-1/prod-1.cdx.json",
			Link: "https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/prod-1.cdx.json?page_type=cbom"}})
	add("quiet", &results.CryptoPosture{Status: results.CbomStatusEmpty, NotMeasured: []cbom.NotMeasuredEntry{{Area: "secrets", Reason: "permission-denied"}}, PostureCounts: &cbom.PostureCounts{},
		Upload: &results.CbomUpload{Status: results.CbomUploadUploaded}})
	add("staging", &results.CryptoPosture{Status: results.CbomStatusOk, NotMeasured: partialNotMeasured(), PostureCounts: &cbom.PostureCounts{QuantumSafe: 4, Unknown: 2},
		Upload: &results.CbomUpload{Status: results.CbomUploadFailed, ReasonCode: "permission-denied"}})
	add("dev", &results.CryptoPosture{Status: results.CbomStatusFailed, ReasonCode: "scan-error", Upload: &results.CbomUpload{Status: results.CbomUploadSkipped, ReasonCode: "scan-not-ok"}})
	add("dr", &results.CryptoPosture{Status: results.CbomStatusUnreachable, ReasonCode: "dial-timeout", Upload: &results.CbomUpload{Status: results.CbomUploadSkipped, ReasonCode: "scan-not-ok"}})
	return cmdResults
}

// printCryptoPostureResults prints cmdResults like the command does and returns what reached stdout.
func printCryptoPostureResults(t *testing.T, cmdResults *results.SecurityCommandResults) string {
	t.Helper()
	return captureStdout(t, func() {
		require.NoError(t, NewResultsWriter(cmdResults).SetOutputFormat(format.Table).PrintScanResults())
	})
}

func TestCryptoPostureTableGoldenSample(t *testing.T) {
	assert.Equal(t, goldenCryptoPostureTable, printCryptoPostureResults(t, goldenCryptoPostureResults()))
}

// goldenCryptoPostureTable is what a user sees for the goldenCryptoPostureResults.
const goldenCryptoPostureTable = `
Cryptographic Posture
┌─────────┬─────────────┬──────────┬───────────────────┬────────┬──────────────────────┬────────────────┬─────────────────────┐
│ TARGET  │ SCAN        │ UPLOAD   │ REASON            │ ASSETS │ QUANTUM POSTURE      │ CLASSICAL RISK │ NOT MEASURED AREAS* │
├─────────┼─────────────┼──────────┼───────────────────┼────────┼──────────────────────┼────────────────┼─────────────────────┤
│ prod-1  │ ok          │ uploaded │                   │ 14     │ 🔥quantum-vulnerable │ 🔥weak         │ 0                   │
├─────────┼─────────────┼──────────┼───────────────────┼────────┼──────────────────────┼────────────────┼─────────────────────┤
│ quiet   │ empty       │ uploaded │                   │ -      │ none                 │ -              │ 1                   │
├─────────┼─────────────┼──────────┼───────────────────┼────────┼──────────────────────┼────────────────┼─────────────────────┤
│ staging │ partial     │ failed   │ permission-denied │ -      │ 😐unknown            │ -              │ 15                  │
├─────────┼─────────────┼──────────┼───────────────────┼────────┼──────────────────────┼────────────────┼─────────────────────┤
│ dev     │ failed      │ skipped  │ scan-error        │ -      │ -                    │ -              │ -                   │
├─────────┼─────────────┼──────────┼───────────────────┼────────┼──────────────────────┼────────────────┼─────────────────────┤
│ dr      │ unreachable │ skipped  │ dial-timeout      │ -      │ -                    │ -              │ -                   │
└─────────┴─────────────┴──────────┴───────────────────┴────────┴──────────────────────┴────────────────┴─────────────────────┘
* NOT MEASURED AREAS: parts of the target that could not be read or probed; --extended-table lists them.

Links:
  prod-1: https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/prod-1.cdx.json?page_type=cbom

empty: reached but no crypto assets were found; check "Not measured" (--extended-table) before reading it as nothing there
`

func TestCryptoPostureTableHintsAreConditional(t *testing.T) {
	ok := results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCryptoPosture: true})
	ok.NewScanResults(results.ScanTarget{Name: "a"}).SetCbom(&results.CbomScanResults{Posture: &results.CryptoPosture{Status: results.CbomStatusOk, Upload: &results.CbomUpload{Status: results.CbomUploadUploaded}}})
	out := printCryptoPostureResults(t, ok)
	assert.NotContains(t, out, "empty: reached")
	assert.Contains(t, out, "│ a      │ ok   │ uploaded │ -      │ -               │ -              │ 0                   │", "absent counts render as dashes")
	assert.NotContains(t, out, "REASON", "the reason column is hidden when no row has one")

	assert.Contains(t, printCryptoPostureResults(t, results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCryptoPosture: true})), "No target was scanned")

	ok.Targets[0].CbomResults.Posture.Status = results.CbomStatusEmpty
	assert.Contains(t, printCryptoPostureResults(t, ok), "empty: reached")
}

func TestCryptoPostureExtendedTableGroupsEachVerdictWithItsCounts(t *testing.T) {
	out := captureStdout(t, func() {
		require.NoError(t, NewResultsWriter(goldenCryptoPostureResults()).SetOutputFormat(format.Table).SetPrintExtendedTable(true).PrintScanResults())
	})
	header := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "TARGET") {
			header = line
			break
		}
	}
	require.NotEmpty(t, header)
	last := -1
	for _, col := range []string{"ASSETS", "ALGORITHMS", "CERTIFICATES", "PROTOCOLS", "QUANTUM POSTURE", "VULNERABLE", "HYBRID", "SAFE", "UNKNOWN",
		"CLASSICAL RISK", "WEAK", "DEPRECATED", "ACCEPTABLE", "RISK UNKNOWN", "NOT MEASURED AREAS*"} {
		idx := strings.Index(header, col)
		require.GreaterOrEqual(t, idx, 0, col)
		assert.Greater(t, idx, last, "%s comes after the previous column", col)
		last = idx
	}
}

// uploadedPosture is an ok cluster with the given upload, for the tests of the lines printed under the table.
func uploadedPosture(name string, upload *results.CbomUpload, notMeasured ...cbom.NotMeasuredEntry) *results.SecurityCommandResults {
	cmdResults := results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCryptoPosture: true})
	cmdResults.NewScanResults(results.ScanTarget{Name: name, Target: name}).SetCbom(&results.CbomScanResults{
		Posture: &results.CryptoPosture{Status: results.CbomStatusOk, NotMeasured: notMeasured, Upload: upload}})
	return cmdResults
}

func TestCryptoPostureLinksAreFullAndSeparatedByABlankLine(t *testing.T) {
	link := "https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/" + strings.Repeat("a", 500) + "?page_type=cbom"
	cmdResults := uploadedPosture("prod", &results.CbomUpload{Status: results.CbomUploadUploaded, Link: link})
	cmdResults.NewScanResults(results.ScanTarget{Name: "stage", Target: "stage"}).SetCbom(&results.CbomScanResults{
		Posture: &results.CryptoPosture{Status: results.CbomStatusOk, Upload: &results.CbomUpload{Status: results.CbomUploadUploaded, Repository: "jf-cluster-scan", Path: "stage/stage.cdx.json"}}})
	out := printCryptoPostureResults(t, cmdResults)
	table, _, found := strings.Cut(out, "Links:")
	require.True(t, found)
	assert.Contains(t, out, "\n  prod: "+link+"\n\n  stage: jf-cluster-scan/stage/stage.cdx.json\n",
		"the link is printed in full on its own line, the repository and path stand in for a missing link")
	assert.NotContains(t, table, "https://", "no link inside the table")
	assert.NotContains(t, out, "\x1b")
}

func TestCryptoPostureHasNoLinksSectionWhenNothingWasUploaded(t *testing.T) {
	out := printCryptoPostureResults(t, uploadedPosture("dev", &results.CbomUpload{Status: results.CbomUploadSkipped, ReasonCode: "scan-not-ok"}))
	assert.NotContains(t, out, "Links:")
	assert.NotContains(t, out, "Not measured:")
}

func TestCryptoPostureExtendedTableListsTheNotMeasuredAreasUnderTheTable(t *testing.T) {
	cmdResults := uploadedPosture("staging", &results.CbomUpload{Status: results.CbomUploadUploaded, Repository: "r", Path: "p"}, partialNotMeasured()...)
	out := captureStdout(t, func() {
		require.NoError(t, NewResultsWriter(cmdResults).SetOutputFormat(format.Table).SetPrintExtendedTable(true).PrintScanResults())
	})
	for _, want := range []string{"Not measured:", "staging: 15 areas not measured", "    permission-denied: apiservices, kubelet-config", "    probe-failed: 5 TLS probes"} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "{")
	assert.NotContains(t, out, "\"area\"")
	assert.Less(t, strings.Index(out, "Not measured:"), strings.Index(out, "Links:"))
	// Without the extended table the areas are not listed.
	assert.NotContains(t, printCryptoPostureResults(t, cmdResults), "Not measured:")
}
