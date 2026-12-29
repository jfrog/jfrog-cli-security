package formats

import (
	"testing"

	"github.com/gookit/color"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
	"github.com/stretchr/testify/assert"
)

func TestConvertToCbomSummaryTableRow(t *testing.T) {
	rows := ConvertToCbomSummaryTableRow([]CbomSummaryRow{
		{Name: "prod", Status: "ok", Partial: true, NotMeasured: []cbomutils.NotMeasuredEntry{{Area: "crds"}},
			PostureCounts: &cbomutils.PostureCounts{QuantumVulnerable: 3, Hybrid: 1}, AssetCounts: &cbomutils.AssetCounts{Total: 4, Algorithm: 3, Certificate: 1},
			Upload: &CbomUploadRow{Status: "failed", ReasonCode: "permission-denied"}},
		{Name: "dev", Status: "failed", ReasonCode: "scan-error", Upload: &CbomUploadRow{Status: "skipped", ReasonCode: "scan-not-ok"}},
		{Name: "quiet", Status: "empty", Upload: &CbomUploadRow{Status: "uploaded"}},
	})
	assert.Equal(t, "ok (partial)", rows[0].Scan)
	assert.Equal(t, "permission-denied", rows[0].Reason, "a failed upload's reason is shown when the scan had none")
	assert.Equal(t, "failed", rows[0].Upload)
	assert.Equal(t, []string{"4", "3", "1", "1"}, []string{rows[0].Assets, rows[0].Algorithms, rows[0].Certificates, rows[0].NotMeasured})
	assert.Equal(t, "🔥quantum-vulnerable (3)", rows[0].Posture, "the verdict has the emoji of the matching severity and the number of assets in its bucket")
	assert.Equal(t, "0", rows[0].Protocols)
	assert.Equal(t, "-", rows[2].Assets, "counts the scanner did not give are dashes")
	assert.Equal(t, "scan-error", rows[1].Reason, "the scan reason wins; a skipped upload adds none")
	assert.Equal(t, "-", rows[1].NotMeasured, "a target that was not scanned has no not-measured count")
	assert.Equal(t, "empty", rows[2].Scan)
	assert.Empty(t, rows[2].Reason)
}

func TestCbomTableCellsAreColored(t *testing.T) {
	previous := color.TermColorLevel()
	color.ForceSetColorLevel(color.Level16)
	t.Cleanup(func() { color.ForceSetColorLevel(previous) })
	red, yellow, green, gray := "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[90m"
	rows := ConvertToCbomSummaryTableRow([]CbomSummaryRow{
		{Name: "a", Status: "ok", NotMeasured: []cbomutils.NotMeasuredEntry{{Area: "crds"}},
			PostureCounts:       &cbomutils.PostureCounts{QuantumVulnerable: 1},
			ClassicalRiskCounts: &cbomutils.ClassicalRiskCounts{Weak: 1, Deprecated: 2},
			Upload:              &CbomUploadRow{Status: "uploaded"}},
		{Name: "b", Status: "unreachable", ReasonCode: "dial-timeout", Upload: &CbomUploadRow{Status: "skipped"}},
		{Name: "c", Status: "empty", PostureCounts: &cbomutils.PostureCounts{QuantumSafe: 1}, ClassicalRiskCounts: &cbomutils.ClassicalRiskCounts{Acceptable: 1}},
	})
	assert.Contains(t, rows[0].Scan, green)
	assert.Contains(t, rows[0].Upload, green)
	assert.Contains(t, rows[0].Posture, red)
	assert.Contains(t, rows[0].Posture, "🔥")
	assert.Contains(t, rows[0].Risk, red)
	assert.Contains(t, rows[0].NotMeasured, yellow, "a not-measured count above zero is yellow")
	assert.Contains(t, rows[0].Vulnerable, red)
	assert.Contains(t, rows[0].Weak, red)
	assert.Contains(t, rows[0].Deprecated, yellow)
	assert.NotContains(t, rows[0].Hybrid, "\x1b", "zero and uncolored counts stay plain")
	assert.Contains(t, rows[1].Scan, red, "unreachable is red like failed")
	assert.Contains(t, rows[1].Reason, red)
	assert.Contains(t, rows[1].Upload, gray)
	assert.Contains(t, rows[2].Scan, gray)
	assert.Contains(t, rows[2].Posture, green)
	assert.Contains(t, rows[2].Posture, "✅")
	assert.Contains(t, rows[2].Risk, green)
	assert.NotContains(t, rows[1].Posture, "\x1b", "no verdict, no color")
}
