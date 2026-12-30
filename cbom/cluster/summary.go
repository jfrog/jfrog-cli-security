package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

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

// rawSummary decodes only the fields the CLI needs; everything else is ignored. A field of the wrong type makes the summary unusable.
type rawSummary struct {
	SchemaVersion int          `json:"schemaVersion"`
	Complete      bool         `json:"complete"`
	Clusters      []rawCluster `json:"clusters"`
}

type rawCluster struct {
	Context             string               `json:"context"`
	ClusterName         string               `json:"clusterName"`
	Status              string               `json:"status"`
	ReasonCode          string               `json:"reasonCode"`
	File                string               `json:"file"`
	SHA256              string               `json:"sha256"`
	NotMeasured         []NotMeasuredEntry   `json:"notMeasured"`
	PostureCounts       *PostureCounts       `json:"postureCounts"`
	ClassicalRiskCounts *ClassicalRiskCounts `json:"classicalRiskCounts"`
	AssetCounts         *AssetCounts         `json:"assetCounts"`
}

type summaryReader struct{}

// NewSummaryReader returns the SummaryReader for the scanner summary.json.
func NewSummaryReader() SummaryReader { return summaryReader{} }

func (summaryReader) Read(outputDir string) (*Summary, error) {
	return readSummary(outputDir, false)
}

// ReadIncomplete is like Read but accepts complete=false (an interrupted scan). Summary.Complete stays false.
func (summaryReader) ReadIncomplete(outputDir string) (*Summary, error) {
	return readSummary(outputDir, true)
}

func readSummary(outputDir string, allowIncomplete bool) (*Summary, error) {
	absDir, err := filepath.Abs(outputDir)
	if err != nil {
		return nil, fmt.Errorf("resolving output directory: %w", err)
	}
	data, err := readRegularFile(filepath.Join(absDir, SummaryFileName), 16<<20)
	if err != nil {
		return nil, fmt.Errorf("reading scanner summary: %w", err)
	}
	var raw rawSummary
	if err = json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing scanner summary: %w", err)
	}
	if raw.SchemaVersion != SupportedSchemaMajor {
		return nil, fmt.Errorf("unsupported scanner summary schema version %d (supported: %d)", raw.SchemaVersion, SupportedSchemaMajor)
	}
	if !raw.Complete && !allowIncomplete {
		return nil, fmt.Errorf("the scanner summary is incomplete: the scan stopped before all clusters were processed")
	}
	summary := &Summary{SchemaVersion: raw.SchemaVersion, Complete: raw.Complete}
	for _, rc := range raw.Clusters {
		switch rc.Status {
		case StatusOK, StatusEmpty, StatusUnreachable, StatusFailed:
		default:
			return nil, fmt.Errorf("unknown cluster status %q in the scanner summary", utils.Sanitize(rc.Status))
		}
		result := ClusterResult{
			Context:     utils.Sanitize(rc.Context),
			ClusterName: utils.Sanitize(rc.ClusterName),
			Status:      rc.Status,
			ReasonCode:  utils.Sanitize(rc.ReasonCode),
			File:        rc.File,
			SHA256:      rc.SHA256,
			NotMeasured: sanitizeNotMeasured(rc.NotMeasured),
		}
		if HasCbom(rc.Status) {
			if hasNegativeCount(rc) {
				// A negative count is not a measurement: the cluster's output is invalid and no count is reported.
				result.InvalidOutput = "the scanner reported a negative count"
			} else {
				result.PostureCounts = rc.PostureCounts
				result.ClassicalRiskCounts = rc.ClassicalRiskCounts
				result.AssetCounts = rc.AssetCounts
				if path, reason := validateCbomFile(absDir, rc.File, rc.SHA256); reason != "" {
					result.InvalidOutput = reason
				} else {
					result.Path = path
				}
			}
		}
		summary.Clusters = append(summary.Clusters, result)
	}
	return summary, nil
}

// hasNegativeCount reports whether any of the cluster's counts is below zero.
func hasNegativeCount(rc rawCluster) bool {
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

func sanitizeNotMeasured(entries []NotMeasuredEntry) []NotMeasuredEntry {
	for i := range entries {
		entries[i] = NotMeasuredEntry{Area: utils.Sanitize(entries[i].Area), Reason: utils.Sanitize(entries[i].Reason)}
	}
	return entries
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
	data, err := readRegularFile(path, maxCbomFileSize)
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

// readRegularFile reads a regular, non-symlink file of at most limit bytes. Lstat rejects symlinks and FIFOs before
// the open (so the open cannot block on a FIFO), then the opened handle is verified to be the regular file Lstat saw
// (os.SameFile), so a swap of the path between the check and the open cannot redirect the read.
func readRegularFile(path string, limit int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := openWithoutBlocking(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds the size limit", filepath.Base(path))
	}
	return data, nil
}

// openWithoutBlocking opens path for reading. O_NONBLOCK makes the open of a FIFO that was swapped in after the Lstat
// return at once instead of waiting for a writer, so the checks that follow can reject it. It has no effect on a regular file.
func openWithoutBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
