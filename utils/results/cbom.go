package results

import (
	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
)

// Scan status of a target's CBOM.
const (
	// CbomStatusOk: the target was scanned and the CBOM holds assets.
	CbomStatusOk = "ok"
	// CbomStatusEmpty: the target was scanned and no crypto assets were found.
	CbomStatusEmpty = "empty"
	// CbomStatusUnreachable: the target could not be reached.
	CbomStatusUnreachable = "unreachable"
	// CbomStatusFailed: the scan of the target failed.
	CbomStatusFailed = "failed"
)

// Upload status of a target's CBOM.
const (
	CbomUploadUploaded = "uploaded"
	CbomUploadFailed   = "failed"
	CbomUploadSkipped  = "skipped"
)

// CbomScanResults is the CBOM (cryptographic bill of materials) information of one scan target (a cluster, an image...).
type CbomScanResults struct {
	// Posture is the crypto posture summary of the CBOM: what ParseCryptoPosture reads. Nil when there is none.
	Posture *CryptoPosture `json:"posture,omitempty"`
	// Bom is the CBOM itself: what ParseCbom will read for its assets. Nil when the command does not load it
	// (the cluster scan uploads the scanner's file as is).
	Bom *cyclonedx.BOM `json:"bom,omitempty"`
}

// CryptoPosture is the crypto posture of the CBOM of one scan target: the scan status, the counts and the upload outcome.
// The counts are what the scanner reported or what the CLI computed from the BOM; they are nil when there is no CBOM.
type CryptoPosture struct {
	// Status is one of the CbomStatus values.
	Status string `json:"status"`
	// ReasonCode explains a status other than ok.
	ReasonCode          string                         `json:"reason_code,omitempty"`
	NotMeasured         []cbomutils.NotMeasuredEntry   `json:"not_measured,omitempty"`
	PostureCounts       *cbomutils.PostureCounts       `json:"posture_counts,omitempty"`
	ClassicalRiskCounts *cbomutils.ClassicalRiskCounts `json:"classical_risk_counts,omitempty"`
	AssetCounts         *cbomutils.AssetCounts         `json:"asset_counts,omitempty"`
	// Upload is the outcome of uploading the CBOM; nil when the command does not upload it.
	Upload *CbomUpload `json:"upload,omitempty"`
}

// HasCbom reports whether the target was scanned (ok or empty), so counts and not-measured areas are meaningful.
func (p *CryptoPosture) HasCbom() bool {
	return p != nil && (p.Status == CbomStatusOk || p.Status == CbomStatusEmpty)
}

// CbomUpload is the outcome of uploading one CBOM.
type CbomUpload struct {
	// Status is one of the CbomUpload values.
	Status string `json:"status"`
	// ReasonCode explains a failed or skipped upload.
	ReasonCode string `json:"reason_code,omitempty"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	// Link is the Platform UI link of the stored CBOM.
	Link string `json:"link,omitempty"`
}

// SetCbom sets the CBOM results of the target.
func (sr *TargetResults) SetCbom(cbom *CbomScanResults) *TargetResults {
	sr.CbomResults = cbom
	return sr
}
