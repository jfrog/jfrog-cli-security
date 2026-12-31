package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jfrog/jfrog-cli-security/utils"
)

const (
	// SummaryFileName is the scanner summary inside the output dir.
	SummaryFileName = "summary.json"
	// SupportedSchemaMajor is the only summary.json schema major version this reader understands.
	SupportedSchemaMajor = 1
	cbomFileSuffix       = ".cdx.json"
	// InvalidOutputReason is the reason code reported for an ok or empty cluster whose file failed validation.
	InvalidOutputReason = "invalid-output"
)

// maxCbomFileSize caps a CBOM file read into memory. A variable so tests can lower it.
var maxCbomFileSize int64 = 100 << 20

// ReadSummary reads and validates <outputDir>/summary.json. An unusable summary (missing, unparsable, unknown schema version
// or status) is an error. An incomplete summary (complete=false: the scan was interrupted) is returned with Summary.Complete false,
// so the clusters that finished can still be used.
func ReadSummary(outputDir string) (*Summary, error) {
	absDir, err := filepath.Abs(outputDir)
	if err != nil {
		return nil, fmt.Errorf("resolving output directory: %w", err)
	}
	data, err := utils.ReadRegularFile(filepath.Join(absDir, SummaryFileName), 16<<20)
	if err != nil {
		return nil, fmt.Errorf("reading scanner summary: %w", err)
	}
	var summary Summary
	if err = json.Unmarshal(data, &summary); err != nil {
		return nil, fmt.Errorf("parsing scanner summary: %w", err)
	}
	if summary.SchemaVersion != SupportedSchemaMajor {
		return nil, fmt.Errorf("unsupported scanner summary schema version %d (supported: %d)", summary.SchemaVersion, SupportedSchemaMajor)
	}
	for i := range summary.Clusters {
		cl := &summary.Clusters[i]
		switch cl.Status {
		case StatusOK, StatusEmpty, StatusUnreachable, StatusFailed:
		default:
			return nil, fmt.Errorf("unknown cluster status %q in the scanner summary", cl.Status)
		}
		if !HasCbom(cl.Status) {
			// The counts of a cluster without a CBOM are not reported.
			cl.PostureCounts, cl.ClassicalRiskCounts, cl.AssetCounts = nil, nil, nil
			continue
		}
		if hasNegativeCount(cl) {
			// A negative count is not a measurement: the cluster's output is invalid and no count is reported.
			cl.PostureCounts, cl.ClassicalRiskCounts, cl.AssetCounts = nil, nil, nil
			cl.InvalidOutput = "the scanner reported a negative count"
			continue
		}
		if path, reason := validateCbomFile(absDir, cl.File, cl.SHA256); reason != "" {
			cl.InvalidOutput = reason
		} else {
			cl.Path = path
		}
	}
	return &summary, nil
}

// hasNegativeCount reports whether any of the cluster's counts is below zero.
func hasNegativeCount(rc *ClusterResult) bool {
	var values []int
	if pc := rc.PostureCounts; pc != nil {
		values = append(values, pc.QuantumSafe, pc.Hybrid, pc.QuantumVulnerable, pc.Unknown)
	}
	if rr := rc.ClassicalRiskCounts; rr != nil {
		values = append(values, rr.Weak, rr.Deprecated, rr.Acceptable, rr.Unknown)
	}
	if ac := rc.AssetCounts; ac != nil {
		values = append(values, ac.Total, ac.Algorithm, ac.Certificate, ac.Protocol)
	}
	for _, v := range values {
		if v < 0 {
			return true
		}
	}
	return false
}

// validateCbomFile checks an ok entry's file and returns its absolute path, or a printable reason it is invalid.
func validateCbomFile(absDir, file, wantSHA string) (path, invalidReason string) {
	if file == "" || file == "." || file == ".." || strings.ContainsAny(file, "/\\:\x00") || strings.Contains(file, "..") ||
		filepath.Base(file) != file || !strings.HasSuffix(file, cbomFileSuffix) {
		return "", "the CBOM file name is not a bare *.cdx.json name"
	}
	path = filepath.Join(absDir, file)
	info, err := os.Lstat(path)
	if err != nil {
		return "", "the CBOM file is missing"
	}
	if !info.Mode().IsRegular() {
		return "", "the CBOM file is not a regular file (symlinks are not allowed)"
	}
	if info.Size() > maxCbomFileSize {
		return "", fmt.Sprintf("the CBOM file size exceeds the %d byte limit", maxCbomFileSize)
	}
	if err = verifyFile(path, wantSHA); err != nil {
		return "", err.Error()
	}
	return path, ""
}

// verifyFile reads path (size capped) and checks that its SHA-256 equals want.
func verifyFile(path, want string) error {
	_, err := readVerified(path, want)
	return err
}

// readVerified returns the bytes of path after checking their SHA-256 equals want.
func readVerified(path, want string) ([]byte, error) {
	data, err := utils.ReadRegularFile(path, maxCbomFileSize)
	if err != nil {
		return nil, fmt.Errorf("the CBOM file cannot be read")
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(want)) {
		return nil, fmt.Errorf("the CBOM file checksum does not match the scanner summary")
	}
	return data, nil
}

// ReadCbomFile returns the bytes of a validated CBOM file for upload. It re-checks the SHA-256 on the bytes it
// returns, so the uploaded bytes are exactly the bytes the scanner reported. Only ClusterResults with Path set
// (status ok or empty and validated) can be read.
func ReadCbomFile(c ClusterResult) ([]byte, error) {
	if c.Path == "" || c.InvalidOutput != "" {
		return nil, fmt.Errorf("the cluster has no validated CBOM file")
	}
	return readVerified(c.Path, c.SHA256)
}
