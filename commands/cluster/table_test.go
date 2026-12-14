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
	partial.notMeasured = []string{"kubelet-config", "secrets"}
	return []fakeCluster{
		okCluster("prod"),
		partial,
		{context: "ctx-dev", name: "dev", status: StatusFailed, reason: "scan-error"},
		{context: "ctx-dr", name: "dr", status: StatusUnreachable, reason: "dial-timeout"},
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
	for _, want := range []string{"ctx-prod", "ctx-staging", "ctx-dev", "ctx-dr", "CLUSTER", "SCAN", "UPLOAD", "LINK",
		"ok", "failed", "unreachable", "scan-error", "dial-timeout", "uploaded", "skipped", "scan-not-ok",
		"partial", "kubelet-config", "secrets", "https://platform.example.com/ui/x?page_type=cbom",
		"Total", "FAILED", h.outputDir, "hostnames"} {
		assert.Contains(t, out, want)
	}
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

func TestRunTableKeepsLongLinkIntact(t *testing.T) {
	link := "https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/" + strings.Repeat("a", 500) + "?page_type=cbom"
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, linkUploader{link: link}))
	assert.Contains(t, h.stdout.String(), link, "the link is printed in full on one line")
}

func TestRunTableWithoutLinkShowsRepositoryAndPath(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, linkUploader{}))
	assert.Contains(t, h.stdout.String(), ResultsRepoName+"/p/prod.cdx.json")
}

func TestRunTableSuccessFooter(t *testing.T) {
	h := newHarness(t, okCluster("prod"))
	require.NoError(t, h.run(context.Background(), &Params{Format: FormatTable}, &countingUploader{}))
	assert.Contains(t, h.stdout.String(), "Result: success")
}

func TestTableGoldenSample(t *testing.T) {
	report := &Report{SchemaVersion: 1, Complete: true, OutputDir: "/tmp/jfrog.cli.temp.123", Clusters: []ClusterReport{
		{Cluster: "prod-1", Context: "prod-1", Scan: ScanReport{Status: StatusOK, ReasonCode: "-", NotMeasured: []string{}},
			Upload: UploadInfo{Status: UploadStatusUploaded, ReasonCode: "-", Repository: "cli-scan-results", Path: "jf-cluster-scan/prod-1-3fa9c1/prod-1-3fa9c1-20260101T101500Z.cdx.json",
				Link: "https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/prod-1-3fa9c1-20260101T101500Z.cdx.json?page_type=cbom"}},
		{Cluster: "staging", Context: "staging", Scan: ScanReport{Status: StatusOK, ReasonCode: "-", Partial: true, NotMeasured: []string{"kubelet-config", "secrets"}},
			Upload: UploadInfo{Status: UploadStatusFailed, ReasonCode: "permission-denied"}},
		{Cluster: "dev", Context: "dev", Scan: ScanReport{Status: StatusFailed, ReasonCode: "scan-error", NotMeasured: []string{}},
			Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}},
		{Cluster: "dr", Context: "dr", Scan: ScanReport{Status: StatusUnreachable, ReasonCode: "dial-timeout", NotMeasured: []string{}},
			Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}},
	}}
	var buf bytes.Buffer
	require.NoError(t, writeTableReport(&buf, report, []string{"staging: upload failed (permission-denied)", "dev: scan failed", "dr: cluster unreachable"}))
	assert.Equal(t, goldenTable, buf.String())
}

// goldenTable is what a user sees for a mix of an uploaded, a partial (upload failed), a failed and an unreachable cluster.
const goldenTable = `┌─────────┬───────────────────────────────────────────────────┬────────────────────────────┬──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│ CLUSTER │ SCAN                                              │ UPLOAD                     │ LINK                                                                                                                                             │
├─────────┼───────────────────────────────────────────────────┼────────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ prod-1  │ ok                                                │ uploaded                   │ https://platform.example.com/ui/scans-list/repositories/cli-scan-results/scan-descendants/prod-1-3fa9c1-20260101T101500Z.cdx.json?page_type=cbom │
├─────────┼───────────────────────────────────────────────────┼────────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ staging │ ok, partial: not measured kubelet-config, secrets │ failed (permission-denied) │ -                                                                                                                                                │
├─────────┼───────────────────────────────────────────────────┼────────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ dev     │ failed (scan-error)                               │ skipped (scan-not-ok)      │ -                                                                                                                                                │
├─────────┼───────────────────────────────────────────────────┼────────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ dr      │ unreachable (dial-timeout)                        │ skipped (scan-not-ok)      │ -                                                                                                                                                │
└─────────┴───────────────────────────────────────────────────┴────────────────────────────┴──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘

Total: 4 cluster(s): 2 scanned (1 partial), 1 scan failed, 1 unreachable; 1 uploaded, 1 upload failed.
Result: FAILED (non-zero exit code): staging: upload failed (permission-denied); dev: scan failed; dr: cluster unreachable
Output directory: /tmp/jfrog.cli.temp.123
The files in the output directory contain cluster hostnames and addresses; handle them accordingly.
`
