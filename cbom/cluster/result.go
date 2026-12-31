// Package cluster is the adapter of the Analyzer Manager cluster scanner (the cluster-cbom command): its options and
// command line, and the reader that validates what the scanner wrote (summary.json and the CBOM files).
package cluster

import (
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
)

// Status values of a cluster in the scanner summary. Unknown values must be treated as an error by the reader.
const (
	StatusOK = "ok"
	// StatusEmpty: the cluster was reached and scanned and a valid CBOM was written, but it holds no crypto asset.
	// It rolls up like StatusOK (file validated, uploaded, not a failure).
	StatusEmpty       = "empty"
	StatusUnreachable = "unreachable"
	StatusFailed      = "failed"
)

// HasCbom reports whether a cluster with this status wrote a CBOM file (ok or empty).
func HasCbom(status string) bool { return status == StatusOK || status == StatusEmpty }

// The CBOM counts and the not-measured entry are shared with other commands (package cbomutils). The aliases keep the names
// and the JSON shape of this command's summary and report unchanged.
type (
	PostureCounts       = cbomutils.PostureCounts
	ClassicalRiskCounts = cbomutils.ClassicalRiskCounts
	AssetCounts         = cbomutils.AssetCounts
	NotMeasuredEntry    = cbomutils.NotMeasuredEntry
)

// ClusterResult is one entry of the scanner summary.json. The strings are the scanner's own: it cleans the names and
// uses closed codes. File and SHA256 are only meaningful through Path.
type ClusterResult struct {
	Context     string `json:"context"`
	ClusterName string `json:"clusterName"`
	// Status is one of StatusOK, StatusEmpty, StatusUnreachable, StatusFailed.
	Status string `json:"status"`
	// ReasonCode is the scanner reason code; unknown codes are kept as is.
	ReasonCode string `json:"reasonCode"`
	// File is the CBOM file name as reported by the scanner (bare *.cdx.json).
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	// Path is the validated absolute path of the CBOM file. Set only for StatusOK and StatusEmpty entries whose file passed validation
	// (bare *.cdx.json, regular file, not a symlink, under the output dir, size cap, SHA-256 match). Empty otherwise.
	Path string `json:"-"`
	// InvalidOutput is non-empty when an ok entry failed file validation; the cluster must be reported as failed
	// with reason "invalid-output" and never uploaded.
	InvalidOutput string             `json:"-"`
	NotMeasured   []NotMeasuredEntry `json:"notMeasured"`
	// PostureCounts is nil when the scanner gave none or the status is not ok/empty.
	PostureCounts *PostureCounts `json:"postureCounts"`
	// ClassicalRiskCounts and AssetCounts follow the same rule as PostureCounts (nil when absent).
	ClassicalRiskCounts *ClassicalRiskCounts `json:"classicalRiskCounts"`
	AssetCounts         *AssetCounts         `json:"assetCounts"`
}

// Summary is the part of the scanner summary.json the CLI uses: it is decoded from the file as is, and the fields that carry
// no JSON name (Path, InvalidOutput) are set by ReadSummary. A field of the wrong type makes the summary unusable.
type Summary struct {
	SchemaVersion int `json:"schemaVersion"`
	// Complete is false when the scanner stopped before finishing all clusters.
	Complete bool            `json:"complete"`
	Clusters []ClusterResult `json:"clusters"`
}

// ClusterIdentity is the name of a cluster in the report and in the artifact path: the kubeconfig context (user-controlled),
// falling back to the cluster-reported name only when the context is empty. The cluster-reported name is untrusted.
func ClusterIdentity(c ClusterResult) string {
	if c.Context != "" {
		return c.Context
	}
	return c.ClusterName
}
