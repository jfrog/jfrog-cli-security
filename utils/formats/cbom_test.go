package formats

import (
	"testing"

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
	assert.Equal(t, "quantum-vulnerable", rows[0].Posture)
	assert.Equal(t, "0", rows[0].Protocols)
	assert.Equal(t, "-", rows[2].Assets, "counts the scanner did not give are dashes")
	assert.Equal(t, "scan-error", rows[1].Reason, "the scan reason wins; a skipped upload adds none")
	assert.Equal(t, "-", rows[1].NotMeasured, "a target that was not scanned has no not-measured count")
	assert.Equal(t, "empty", rows[2].Scan)
	assert.Empty(t, rows[2].Reason)
}
