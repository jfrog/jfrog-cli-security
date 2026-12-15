package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// linkUploader returns a fixed link, so tests control the link length.
type linkUploader struct{ link string }

func (u linkUploader) Upload(_ context.Context, cl ClusterResult) UploadResult {
	return UploadResult{Uploaded: true, Repo: ResultsRepoName, Path: "p/" + cl.ClusterName + ".cdx.json", Link: u.link}
}

// mixedClusters is a successful, a partial, a failed and an unreachable cluster.
func mixedClusters() []fakeCluster {
	partial := okCluster("staging")
	partial.notMeasured = manyNotMeasured()
	return []fakeCluster{
		okCluster("prod"),
		partial,
		{context: "ctx-dev", name: "dev", status: StatusFailed, reason: "scan-error"},
		{context: "ctx-dr", name: "dr", status: StatusUnreachable, reason: "dial-timeout"},
	}
}

// manyNotMeasured is a realistic partial result: several areas and probes, grouped by reason.
func manyNotMeasured() []NotMeasuredEntry {
	return []NotMeasuredEntry{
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
	params := &Params{Cbom: true, OutputDir: h.outputDir}
	err := NewScanCommand(params).SetRunner(h.runner).SetUploader(linkUploader{link: "https://platform.example.com/ui/x?page_type=cbom"}).
		SetPrepare(h.prereqs.Prepare).SetStdout(h.stdout).Run(context.Background())
	require.Error(t, err, "failed and unreachable clusters make the exit non-zero")

	out := h.stdout.String()
	assert.False(t, json.Valid(h.stdout.Bytes()), "the default output is not JSON")
	for _, want := range []string{"ctx-prod", "ctx-staging", "ctx-dev", "ctx-dr", "CLUSTER", "SCAN", "UPLOAD", "REASON", "Links:",
		"ok", "failed", "unreachable", "scan-error", "dial-timeout", "uploaded", "skipped",
		"ok (partial)", "Not measured:", "ctx-staging: 15 areas not measured", "    permission-denied: apiservices, kubelet-config",
		"    probe-failed: 5 TLS probes", "https://platform.example.com/ui/x?page_type=cbom",
		"Total", "FAILED", h.outputDir, "hostnames"} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "scan-not-ok", "a skipped-because-scan-not-ok upload shows no extra reason")
	assert.NotContains(t, out, "failed (", "cells hold bare statuses; the reason is its own column")
	assert.NotContains(t, out, "Uploading", "progress stays on stderr")
	assert.NotContains(t, h.stderr.String(), "hostnames", "in table mode the note is part of the stdout footer")
}

func TestRunFormatJsonIsExactlyOneDocument(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatJSON}, &countingUploader{}))
	r := h.report(t)
	assert.Equal(t, 1, r.SchemaVersion)
	assert.Equal(t, h.outputDir, r.OutputDir)
	assert.NotContains(t, h.stdout.String(), "Total")
	assert.Contains(t, h.stderr.String(), "hostnames")
}

func TestRunInvalidFormatIsRejectedBeforeAnyCall(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	up := &countingUploader{}
	err := h.run(context.Background(), &Params{Format: "xml"}, up)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--format")
	assert.Contains(t, err.Error(), "table, json")
	assert.Zero(t, h.prereqs.prepared)
	assert.Zero(t, h.runner.calls)
	assert.Empty(t, up.names)
	assert.Empty(t, h.stdout.String())
}

func TestRunTableSanitisesHostileValues(t *testing.T) {
	hostile := okCluster("evil")
	hostile.context = "ev\x1b[31mil‮\n\x07-ctx"
	hostile.reason = "r\x1b]0;title\x07eason"
	hostile.status = StatusFailed
	hostile.notMeasured = nil
	h := newHarness(t, hostile)
	require.Error(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	out := h.stdout.String()
	for _, bad := range []string{"\x1b", "‮", "\x07"} {
		assert.NotContains(t, out, bad)
	}
	assert.Contains(t, out, "evil-ctx")
	assert.Contains(t, out, "reason")
}

func TestRunTableSanitisesNotMeasuredSection(t *testing.T) {
	c := okCluster("evil")
	c.notMeasured = []NotMeasuredEntry{{Area: "ar\x1b[31mea\x07", Reason: "re\x1b]0;t\x07ason"}}
	h := newHarness(t, c)
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	out := h.stdout.String()
	for _, bad := range []string{"\x1b", "\x07"} {
		assert.NotContains(t, out, bad)
	}
	assert.Contains(t, out, "Not measured:\n  ctx-evil: 1 area not measured\n    reason: area\n")
}

func TestRunTableKeepsLongLinkIntactUnderLinks(t *testing.T) {
	link := "https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/" + strings.Repeat("a", 500) + "?page_type=cbom"
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, linkUploader{link: link}))
	out := h.stdout.String()
	assert.Contains(t, out, "\n  ctx-prod: "+link+"\n", "the link is printed in full on its own line")
	assert.NotContains(t, out[:strings.Index(out, "Links:")], "https://", "no link inside the table")
	assert.NotContains(t, out, "LINK")
	assert.NotContains(t, out, "\x1b")
}

func TestRunTableWithoutLinkShowsRepositoryAndPath(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, linkUploader{}))
	assert.Contains(t, h.stdout.String(), "Links:\n  ctx-prod: "+ResultsRepoName+"/p/prod.cdx.json\n")
}

func TestRunTableSeparatesLinksWithBlankLine(t *testing.T) {
	h := newHarness(t, okCluster("prod"), okCluster("stage"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, linkUploader{}))
	assert.Contains(t, h.stdout.String(), "\nLinks:\n  ctx-prod: "+ResultsRepoName+"/p/prod.cdx.json\n\n  ctx-stage: "+ResultsRepoName+"/p/stage.cdx.json\n\nTotal:")
}

func TestRunTableOmitsLinksWhenNothingToShow(t *testing.T) {
	// A failed scan is not uploaded: no link and no repository/path.
	h := newHarness(t, fakeCluster{context: "ctx-dev", name: "dev", status: StatusFailed, reason: "scan-error"})
	require.Error(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	assert.NotContains(t, h.stdout.String(), "Links:")
	assert.NotContains(t, h.stdout.String(), "Not measured:")
}

func TestRunTableCellsNeverContainJson(t *testing.T) {
	h := newHarness(t, mixedClusters()...)
	require.Error(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	out := h.stdout.String()
	assert.NotContains(t, out, "{")
	assert.NotContains(t, out, "\"area\"")
	table := out[:strings.Index(out, "Not measured:")]
	assert.NotContains(t, table, "probe:")
	assert.Less(t, strings.Index(out, "Not measured:"), strings.Index(out, "Links:"))
}

func TestRunTableSuccessFooter(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	assert.Contains(t, h.stdout.String(), "Result: success")
}

func goldenReport() (*Report, []string) {
	return &Report{SchemaVersion: 1, Complete: true, OutputDir: "/tmp/jfrog.cli.temp.123", Clusters: []ClusterReport{
			{Cluster: "prod-1", Context: "prod-1", Scan: ScanReport{Status: StatusOK, ReasonCode: "-", NotMeasured: []NotMeasuredEntry{}, PostureCounts: &PostureCounts{QuantumVulnerable: 13, Hybrid: 1}},
				Upload: UploadInfo{Status: UploadStatusUploaded, ReasonCode: "-", Repository: "cli-scan-results", Path: "jf-cluster-scan/prod-1-3fa9c1/prod-1-3fa9c1-20260101T101500Z.cdx.json",
					Link: "https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/prod-1-3fa9c1-20260101T101500Z.cdx.json?page_type=cbom"}},
			{Cluster: "quiet", Context: "quiet", Scan: ScanReport{Status: StatusEmpty, ReasonCode: "-", Partial: true, NotMeasured: []NotMeasuredEntry{{Area: "secrets", Reason: "permission-denied"}}, PostureCounts: &PostureCounts{}},
				Upload: UploadInfo{Status: UploadStatusUploaded, ReasonCode: "-"}},
			{Cluster: "staging", Context: "staging", Scan: ScanReport{Status: StatusOK, ReasonCode: "-", Partial: true, NotMeasured: manyNotMeasured(), PostureCounts: &PostureCounts{QuantumSafe: 4, Unknown: 2}},
				Upload: UploadInfo{Status: UploadStatusFailed, ReasonCode: "permission-denied"}},
			{Cluster: "dev", Context: "dev", Scan: ScanReport{Status: StatusFailed, ReasonCode: "scan-error", NotMeasured: []NotMeasuredEntry{}},
				Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}},
			{Cluster: "dr", Context: "dr", Scan: ScanReport{Status: StatusUnreachable, ReasonCode: "dial-timeout", NotMeasured: []NotMeasuredEntry{}},
				Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}},
		}},
		[]string{"staging: upload failed (permission-denied)", "dev: scan failed", "dr: cluster unreachable"}
}

func TestTableGoldenSample(t *testing.T) {
	report, failures := goldenReport()
	var buf bytes.Buffer
	require.NoError(t, writeTableReport(&buf, report, failures))
	assert.Equal(t, goldenTable, buf.String())
}

// goldenTable is what a user sees for a mix of an uploaded (with posture), an empty, a partial (upload failed), a failed and an unreachable cluster.
const goldenTable = `┌─────────┬──────────────┬──────────┬───────────────────┬────────────────────┬────────────┬────────┬──────┬─────────┐
│ CLUSTER │ SCAN         │ UPLOAD   │ REASON            │ POSTURE            │ VULNERABLE │ HYBRID │ SAFE │ UNKNOWN │
├─────────┼──────────────┼──────────┼───────────────────┼────────────────────┼────────────┼────────┼──────┼─────────┤
│ prod-1  │ ok           │ uploaded │ -                 │ quantum-vulnerable │ 13         │ 1      │ 0    │ 0       │
├─────────┼──────────────┼──────────┼───────────────────┼────────────────────┼────────────┼────────┼──────┼─────────┤
│ quiet   │ empty        │ uploaded │ -                 │ none               │ 0          │ 0      │ 0    │ 0       │
├─────────┼──────────────┼──────────┼───────────────────┼────────────────────┼────────────┼────────┼──────┼─────────┤
│ staging │ ok (partial) │ failed   │ permission-denied │ unknown            │ 0          │ 0      │ 4    │ 2       │
├─────────┼──────────────┼──────────┼───────────────────┼────────────────────┼────────────┼────────┼──────┼─────────┤
│ dev     │ failed       │ skipped  │ scan-error        │ -                  │ -          │ -      │ -    │ -       │
├─────────┼──────────────┼──────────┼───────────────────┼────────────────────┼────────────┼────────┼──────┼─────────┤
│ dr      │ unreachable  │ skipped  │ dial-timeout      │ -                  │ -          │ -      │ -    │ -       │
└─────────┴──────────────┴──────────┴───────────────────┴────────────────────┴────────────┴────────┴──────┴─────────┘

Not measured:
  quiet: 1 area not measured
    permission-denied: secrets
  staging: 15 areas not measured
    permission-denied: apiservices, kubelet-config, cert-manager, crds, secrets, ingresses
    not-found: control-plane
    probe-failed: 5 TLS probes
    timeout: webhooks, 1 TLS probe
    unspecified: nodes

Links:
  prod-1: https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/prod-1-3fa9c1-20260101T101500Z.cdx.json?page_type=cbom

Total: 5 cluster(s): 3 scanned (1 partial), 1 scan failed, 1 unreachable; 2 uploaded, 1 upload failed.
Posture totals: 13 quantum-vulnerable, 1 hybrid, 4 quantum-safe, 2 unknown
empty: reached but no crypto assets were found; check "Not measured" before reading it as nothing there
Result: FAILED (non-zero exit code): staging: upload failed (permission-denied); dev: scan failed; dr: cluster unreachable
Output directory: /tmp/jfrog.cli.temp.123
Per-cluster scanner logs (*.log) are in the output directory.
The files in the output directory contain cluster hostnames and addresses; handle them accordingly.
`

func TestPostureCell(t *testing.T) {
	tests := []struct {
		name   string
		counts *PostureCounts
		want   string
	}{
		{"absent", nil, "-"},
		{"all zero", &PostureCounts{}, "none"},
		{"vulnerable wins", &PostureCounts{QuantumSafe: 5, Hybrid: 2, QuantumVulnerable: 1, Unknown: 9}, "quantum-vulnerable"},
		{"unknown beats hybrid and safe", &PostureCounts{QuantumSafe: 5, Hybrid: 2, Unknown: 1}, "unknown"},
		{"hybrid beats safe", &PostureCounts{QuantumSafe: 5, Hybrid: 1}, "hybrid"},
		{"safe", &PostureCounts{QuantumSafe: 1}, "quantum-safe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, postureCell(tt.counts)) })
	}
}

func TestTableFooterHintsAndTotalsAreConditional(t *testing.T) {
	ok := ClusterReport{Cluster: "a", Scan: ScanReport{Status: StatusOK, ReasonCode: "-", NotMeasured: []NotMeasuredEntry{}}, Upload: UploadInfo{Status: UploadStatusUploaded, ReasonCode: "-"}}
	var buf bytes.Buffer
	require.NoError(t, writeTableReport(&buf, &Report{Complete: true, Clusters: []ClusterReport{ok}}, nil))
	out := buf.String()
	assert.NotContains(t, out, "Posture totals:", "no counts, no totals line")
	assert.NotContains(t, out, "empty: reached")
	assert.Contains(t, out, "Per-cluster scanner logs (*.log) are in the output directory.")
	assert.Contains(t, out, "│ a       │ ok   │ uploaded │ -      │ -       │ -          │ -      │ -    │ -       │", "absent counts render as dashes")
	buf.Reset()
	require.NoError(t, writeTableReport(&buf, &Report{Complete: true}, nil))
	assert.NotContains(t, buf.String(), "Posture totals:")

	withCounts := ok
	withCounts.Scan.PostureCounts = &PostureCounts{QuantumSafe: 1, Hybrid: 2, QuantumVulnerable: 3, Unknown: 4}
	buf.Reset()
	require.NoError(t, writeTableReport(&buf, &Report{Complete: true, Clusters: []ClusterReport{ok, withCounts, withCounts}}, nil))
	assert.Contains(t, buf.String(), "Posture totals: 6 quantum-vulnerable, 4 hybrid, 2 quantum-safe, 8 unknown\n")
}

func TestScanReportJsonNotMeasuredIsAnArrayOfObjects(t *testing.T) {
	data, err := json.Marshal(ScanReport{Status: StatusOK, ReasonCode: "-", Partial: true, NotMeasured: []NotMeasuredEntry{{Area: "crds", Reason: "permission-denied"}}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"status":"ok","reasonCode":"-","partial":true,"notMeasured":[{"area":"crds","reason":"permission-denied"}]}`, string(data))
}
