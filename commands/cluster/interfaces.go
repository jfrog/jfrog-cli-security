package cluster

// This file is the contract between the cluster scan tasks:
//   - T2 implements the Analyzer Manager passthrough runner (package cbom).
//   - T3 implements SummaryReader (summary.json reader, file validation and sanitiser).
//   - T4 implements Uploader and the orchestration that uses all three.
// Keep these signatures stable; change them only together with the tasks that implement them.

import "context"

// Status values of a cluster in the scanner summary. Unknown values must be treated as an error by the reader.
const (
	StatusOK          = "ok"
	StatusUnreachable = "unreachable"
	StatusFailed      = "failed"
)

// ClusterResult is one entry of the scanner summary.json. Every string is already sanitised for printing,
// except File and SHA256 which are only meaningful through Path.
type ClusterResult struct {
	Context     string
	ClusterName string
	// Status is one of StatusOK, StatusUnreachable, StatusFailed.
	Status string
	// ReasonCode is the scanner reason code; unknown codes are kept as is.
	ReasonCode string
	// File is the CBOM file name as reported by the scanner (bare *.cdx.json).
	File   string
	SHA256 string
	// Path is the validated absolute path of the CBOM file. Set only for StatusOK entries whose file passed validation
	// (bare *.cdx.json, regular file, not a symlink, under the output dir, size cap, SHA-256 match). Empty otherwise.
	Path string
	// InvalidOutput is non-empty when an ok entry failed file validation; the cluster must be reported as failed
	// with reason "invalid-output" and never uploaded.
	InvalidOutput string
	NotMeasured   []NotMeasuredEntry
}

// NotMeasuredEntry is one area the scanner could not measure and why. Both strings are already sanitised.
// Reason is empty when the scanner gave none.
type NotMeasuredEntry struct {
	Area   string `json:"area"`
	Reason string `json:"reason"`
}

// Summary is the part of the scanner summary.json the CLI uses.
type Summary struct {
	SchemaVersion int
	// Complete is false when the scanner stopped before finishing all clusters.
	Complete bool
	Clusters []ClusterResult
}

// SummaryReader reads and validates <outputDir>/summary.json. An unusable summary (missing, unparsable,
// unknown schema major version or status) is an error.
type SummaryReader interface {
	Read(outputDir string) (*Summary, error)
}

// UploadResult is the outcome of uploading one CBOM.
type UploadResult struct {
	Uploaded bool
	// ReasonCode is set when Uploaded is false: rejected, permission-denied, xray-version-unsupported,
	// payload-too-large, rate-limited, server-error or network-error.
	ReasonCode string
	// Repo and Path are the stored artifact location from the Xray response.
	Repo string
	Path string
	// Link is the Platform UI link; empty when it cannot be built.
	Link string
}

// Uploader uploads the unmodified bytes of one validated CBOM file through Xsc().UploadScanCdx.
// It never returns an error for an upload failure: that is reported in UploadResult.
type Uploader interface {
	Upload(ctx context.Context, cluster ClusterResult) UploadResult
}

// IncompleteSummaryReader is optionally implemented by a SummaryReader. ReadIncomplete accepts a summary written
// by a scanner that was interrupted (complete=false), so finished clusters can still be uploaded.
type IncompleteSummaryReader interface {
	ReadIncomplete(outputDir string) (*Summary, error)
}
