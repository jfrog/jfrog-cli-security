package cluster

import (
	"context"
	"encoding/json"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"strings"
	"testing"

	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/results/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		"ok (partial)", "NOT MEASURED", "https://platform.example.com/ui/x?page_type=cbom", "Total"} {
		assert.Contains(t, out, want)
	}
	for _, gone := range []string{"Not measured:", "Posture totals", "Result:", "FAILED", "Output directory", "hostnames", "Per-cluster scanner logs"} {
		assert.NotContains(t, out, gone)
	}
	for _, extendedOnly := range []string{"VULNERABLE", "HYBRID", "SAFE", "WEAK"} {
		assert.NotContains(t, out, extendedOnly, "count columns are extended-only")
	}
	assert.Contains(t, out, "RISK")
	// Sorted by status (failed, unreachable, ok), then by cluster name.
	assert.Less(t, strings.Index(out, "ctx-dev"), strings.Index(out, "ctx-dr"))
	assert.Less(t, strings.Index(out, "ctx-dr"), strings.Index(out, "ctx-prod"))
	assert.Less(t, strings.Index(out, "ctx-prod"), strings.Index(out, "ctx-staging"))
	assert.NotContains(t, out, "scan-not-ok", "a skipped-because-scan-not-ok upload shows no extra reason")
	assert.NotContains(t, out, "failed (", "cells hold bare statuses; the reason is its own column")
	assert.NotContains(t, out, "Uploading", "progress stays on stderr")
	assert.Contains(t, h.stderr.String(), "hostnames")
}

func TestRunExtendedTableAddsNotMeasuredAndColumns(t *testing.T) {
	h := newHarness(t, mixedClusters()...)
	h.keepFormat = true
	require.Error(t, h.run(context.Background(), &Params{ExtendedTable: true}, linkUploader{link: "https://platform.example.com/ui/x?page_type=cbom"}))
	out := h.stdout.String()
	for _, want := range []string{"WEAK", "DEPRECATED", "ACCEPTABLE", "ALGORITHMS", "CERTIFICATES", "PROTOCOLS",
		"Not measured:", "ctx-staging: 15 areas not measured", "    permission-denied: apiservices, kubelet-config", "    probe-failed: 5 TLS probes"} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "Result:")
	assert.Contains(t, out, "VULNERABLE")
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

func TestRunTableSanitisesHostileValues(t *testing.T) {
	hostile := okCluster("evil")
	hostile.context = "ev\x1b[31mil\u202e\n\x07-ctx"
	hostile.reason = "r\x1b]0;title\x07eason"
	hostile.status = scanner.StatusFailed
	hostile.notMeasured = nil
	h := newHarness(t, hostile)
	require.Error(t, h.run(context.Background(), &Params{Format: "table"}, &countingUploader{}))
	out := h.stdout.String()
	for _, bad := range []string{"\x1b", "\u202e", "\x07"} {
		assert.NotContains(t, out, bad)
	}
	assert.Contains(t, out, "evil-ctx")
	assert.Contains(t, out, "reason")
}

func TestRunTableSanitisesNotMeasuredSection(t *testing.T) {
	c := okCluster("evil")
	c.notMeasured = []scanner.NotMeasuredEntry{{Area: "ar\x1b[31mea\x07", Reason: "re\x1b]0;t\x07ason"}}
	h := newHarness(t, c)
	require.NoError(t, h.run(context.Background(), &Params{Format: "table", ExtendedTable: true}, &countingUploader{}))
	out := h.stdout.String()
	for _, bad := range []string{"\x1b", "\x07"} {
		assert.NotContains(t, out, bad)
	}
	assert.Contains(t, out, "Not measured:\n  ctx-evil: 1 area not measured\n    reason: area\n")
}

func TestRunTableKeepsLongLinkIntactUnderLinks(t *testing.T) {
	link := "https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/" + strings.Repeat("a", 500) + "?page_type=cbom"
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: "table"}, linkUploader{link: link}))
	out := h.stdout.String()
	assert.Contains(t, out, "\n  ctx-prod: "+link+"\n", "the link is printed in full on its own line")
	assert.NotContains(t, tableOf(t, out, "Links:"), "https://", "no link inside the table")
	assert.NotContains(t, out, "LINK")
	assert.NotContains(t, out, "\x1b")
}

func TestRunTableWithoutLinkShowsRepositoryAndPath(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: "table"}, linkUploader{}))
	assert.Contains(t, h.stdout.String(), "Links:\n  ctx-prod: "+ResultsRepoName+"/p/prod.cdx.json\n")
}

func TestRunTableSeparatesLinksWithBlankLine(t *testing.T) {
	h := newHarness(t, okCluster("prod"), okCluster("stage"))
	require.NoError(t, h.run(context.Background(), &Params{Format: "table"}, linkUploader{}))
	assert.Contains(t, h.stdout.String(), "\nLinks:\n  ctx-prod: "+ResultsRepoName+"/p/prod.cdx.json\n\n  ctx-stage: "+ResultsRepoName+"/p/stage.cdx.json\n")
}

func TestRunTableOmitsLinksWhenNothingToShow(t *testing.T) {
	// A failed scan is not uploaded: no link and no repository/path.
	h := newHarness(t, fakeCluster{context: "ctx-dev", name: "dev", status: scanner.StatusFailed, reason: "scan-error"})
	require.Error(t, h.run(context.Background(), &Params{Format: "table"}, &countingUploader{}))
	assert.NotContains(t, h.stdout.String(), "Links:")
	assert.NotContains(t, h.stdout.String(), "Not measured:")
}

func TestRunTableCellsNeverContainJson(t *testing.T) {
	h := newHarness(t, mixedClusters()...)
	require.Error(t, h.run(context.Background(), &Params{Format: "table", ExtendedTable: true}, &countingUploader{}))
	out := h.stdout.String()
	assert.NotContains(t, out, "{")
	assert.NotContains(t, out, "\"area\"")
	table := tableOf(t, out, "Not measured:")
	assert.NotContains(t, table, "probe:")
	assert.Less(t, strings.Index(out, "Not measured:"), strings.Index(out, "Links:"))
}

func TestRunTableHasNoResultOrNoteLines(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: "table"}, &countingUploader{}))
	assert.NotContains(t, h.stdout.String(), "Result:")
	assert.NotContains(t, h.stdout.String(), "hostnames")
}

// goldenResults is an uploaded (with posture), an empty, a partial (upload failed), a failed and an unreachable cluster.
func goldenResults() *results.SecurityCommandResults {
	cmdResults := results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCbom: true})
	add := func(name string, cbom *results.CbomScanResults) {
		cmdResults.NewScanResults(results.ScanTarget{Name: name, Target: name}).SetCbom(cbom)
	}
	add("prod-1", &results.CbomScanResults{Status: results.CbomStatusOk, PostureCounts: &cbomutils.PostureCounts{QuantumVulnerable: 13, Hybrid: 1},
		ClassicalRiskCounts: &cbomutils.ClassicalRiskCounts{Weak: 2, Deprecated: 3, Acceptable: 9}, AssetCounts: &cbomutils.AssetCounts{Total: 14, Algorithm: 8, Certificate: 4, Protocol: 2},
		Upload: &results.CbomUpload{Status: results.CbomUploadUploaded, Repository: "jf-cluster-scan", Path: "prod-1-3fa9c1/prod-1.cdx.json",
			Link: "https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/prod-1.cdx.json?page_type=cbom"}})
	add("quiet", &results.CbomScanResults{Status: results.CbomStatusEmpty, NotMeasured: []cbomutils.NotMeasuredEntry{{Area: "secrets", Reason: "permission-denied"}}, PostureCounts: &cbomutils.PostureCounts{},
		Upload: &results.CbomUpload{Status: results.CbomUploadUploaded}})
	add("staging", &results.CbomScanResults{Status: results.CbomStatusOk, NotMeasured: manyNotMeasured(), PostureCounts: &cbomutils.PostureCounts{QuantumSafe: 4, Unknown: 2},
		Upload: &results.CbomUpload{Status: results.CbomUploadFailed, ReasonCode: "permission-denied"}})
	add("dev", &results.CbomScanResults{Status: results.CbomStatusFailed, ReasonCode: "scan-error", Upload: &results.CbomUpload{Status: results.CbomUploadSkipped, ReasonCode: ReasonScanNotOk}})
	add("dr", &results.CbomScanResults{Status: results.CbomStatusUnreachable, ReasonCode: "dial-timeout", Upload: &results.CbomUpload{Status: results.CbomUploadSkipped, ReasonCode: ReasonScanNotOk}})
	return cmdResults
}

// printResults prints cmdResults like the command does and returns what reached stdout.
func printResults(t *testing.T, cmdResults *results.SecurityCommandResults, f format.OutputFormat, extended bool, notes ...string) string {
	t.Helper()
	return captureStdout(t, func() {
		require.NoError(t, output.NewResultsWriter(cmdResults).SetOutputFormat(f).SetPrintExtendedTable(extended).SetTableNotes(notes).PrintScanResults())
	})
}

func TestTableGoldenSample(t *testing.T) {
	assert.Equal(t, goldenTable, printResults(t, goldenResults(), format.Table, false))
}

// goldenTable is what a user sees for the goldenResults.
const goldenTable = `
Cryptographic Assets (CBOM)
┌─────────┬──────────────┬──────────┬───────────────────┬────────┬────────────────────┬──────┬──────────────┐
│ TARGET  │ SCAN         │ UPLOAD   │ REASON            │ ASSETS │ POSTURE            │ RISK │ NOT MEASURED │
├─────────┼──────────────┼──────────┼───────────────────┼────────┼────────────────────┼──────┼──────────────┤
│ prod-1  │ ok           │ uploaded │                   │ 14     │ quantum-vulnerable │ weak │ 0            │
├─────────┼──────────────┼──────────┼───────────────────┼────────┼────────────────────┼──────┼──────────────┤
│ quiet   │ empty        │ uploaded │                   │ -      │ none               │ -    │ 1            │
├─────────┼──────────────┼──────────┼───────────────────┼────────┼────────────────────┼──────┼──────────────┤
│ staging │ ok (partial) │ failed   │ permission-denied │ -      │ unknown            │ -    │ 15           │
├─────────┼──────────────┼──────────┼───────────────────┼────────┼────────────────────┼──────┼──────────────┤
│ dev     │ failed       │ skipped  │ scan-error        │ -      │ -                  │ -    │ -            │
├─────────┼──────────────┼──────────┼───────────────────┼────────┼────────────────────┼──────┼──────────────┤
│ dr      │ unreachable  │ skipped  │ dial-timeout      │ -      │ -                  │ -    │ -            │
└─────────┴──────────────┴──────────┴───────────────────┴────────┴────────────────────┴──────┴──────────────┘

Links:
  prod-1: https://platform.example.com/ui/scans-list/repositories/jf-cluster-scan/scan-descendants/prod-1.cdx.json?page_type=cbom

empty: reached but no crypto assets were found; check "Not measured" (--extended-table) before reading it as nothing there
`

func TestTableHintsAreConditional(t *testing.T) {
	ok := results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCbom: true})
	ok.NewScanResults(results.ScanTarget{Name: "a"}).SetCbom(&results.CbomScanResults{Status: results.CbomStatusOk, Upload: &results.CbomUpload{Status: results.CbomUploadUploaded}})
	out := printResults(t, ok, format.Table, false)
	assert.NotContains(t, out, "empty: reached")
	assert.Contains(t, out, "│ a      │ ok   │ uploaded │ -      │ -       │ -    │ 0            │", "absent counts render as dashes")
	assert.NotContains(t, out, "REASON", "the reason column is hidden when no row has one")

	assert.Contains(t, printResults(t, results.NewCommandResults(utils.Cluster).SetResultsContext(results.ResultContext{IncludeCbom: true}), format.Table, false), "No target was scanned")

	ok.Targets[0].CbomResults.Status = results.CbomStatusEmpty
	assert.Contains(t, printResults(t, ok, format.Table, false), "empty: reached")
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

// tableOf returns the part of out before marker.
func tableOf(t *testing.T, out, marker string) string {
	t.Helper()
	before, _, found := strings.Cut(out, marker)
	require.True(t, found, "%q not in output", marker)
	return before
}
