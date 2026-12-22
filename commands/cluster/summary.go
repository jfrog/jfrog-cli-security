package cluster

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jfrog/jfrog-cli-security/utils"
)

const (
	// SummaryFileName is the scanner summary inside the output dir.
	SummaryFileName = "summary.json"
	// SupportedSchemaMajor is the only summary.json schema major version this reader understands.
	SupportedSchemaMajor = 1
	cbomFileSuffix       = ".cdx.json"
	// InvalidOutputReason is the reason code T4 reports for an ok or empty cluster whose file failed validation.
	InvalidOutputReason = "invalid-output"
)

// maxCbomFileSize caps a CBOM file read into memory. A variable so tests can lower it.
var maxCbomFileSize int64 = 100 << 20

// rawSummary decodes only the fields the CLI needs; everything else is ignored (non-strict).
// The scanner's summary.schema.json was not available, so the shape follows the implementation plan.
type rawSummary struct {
	SchemaVersion json.RawMessage `json:"schemaVersion"`
	Complete      bool            `json:"complete"`
	Clusters      []rawCluster    `json:"clusters"`
}

// rawCluster fields are decoded tolerantly: their real types are unconfirmed, so a wrong-typed value must never make
// the whole summary unusable. See rawString and notMeasuredEntries.
type rawCluster struct {
	Context     json.RawMessage `json:"context"`
	ClusterName json.RawMessage `json:"clusterName"`
	Status      json.RawMessage `json:"status"`
	ReasonCode  json.RawMessage `json:"reasonCode"`
	File        json.RawMessage `json:"file"`
	SHA256      json.RawMessage `json:"sha256"`
	NotMeasured json.RawMessage `json:"notMeasured"`
	// PostureCounts is decoded by postureCounts: any wrong shape means absent.
	PostureCounts       json.RawMessage `json:"postureCounts"`
	ClassicalRiskCounts json.RawMessage `json:"classicalRiskCounts"`
	AssetCounts         json.RawMessage `json:"assetCounts"`
}

// intCounts decodes an object whose given keys are all present non-negative integers (extra keys are ignored);
// anything else yields nil.
func intCounts(raw json.RawMessage, keys ...string) []int {
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	values := make([]int, len(keys))
	for i, key := range keys {
		field, ok := fields[key]
		if !ok || json.Unmarshal(field, &values[i]) != nil || values[i] < 0 {
			return nil
		}
	}
	return values
}

func classicalRiskCounts(raw json.RawMessage) *ClassicalRiskCounts {
	if v := intCounts(raw, "weak", "deprecated", "acceptable", "unknown"); v != nil {
		return &ClassicalRiskCounts{Weak: v[0], Deprecated: v[1], Acceptable: v[2], Unknown: v[3]}
	}
	return nil
}

func assetCounts(raw json.RawMessage) *AssetCounts {
	if v := intCounts(raw, "total", "algorithm", "certificate", "protocol"); v != nil {
		return &AssetCounts{Total: v[0], Algorithm: v[1], Certificate: v[2], Protocol: v[3]}
	}
	return nil
}

// postureCounts decodes a postureCounts value: an object whose four keys are all present non-negative integers.
// Unknown extra keys are ignored; anything else (wrong type, missing key, negative or fractional number) yields nil.
func postureCounts(raw json.RawMessage) *PostureCounts {
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	var values [4]int
	for i, key := range []string{"quantum-safe", "hybrid", "quantum-vulnerable", "unknown"} {
		field, ok := fields[key]
		if !ok || json.Unmarshal(field, &values[i]) != nil || values[i] < 0 {
			return nil
		}
	}
	return &PostureCounts{QuantumSafe: values[0], Hybrid: values[1], QuantumVulnerable: values[2], Unknown: values[3]}
}

// rawString returns the JSON string value, or "" when the value is absent or not a string.
func rawString(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// notMeasuredEntries decodes a notMeasured value. An object with string "area" and "reason" maps to them, a plain
// string becomes the area, anything else becomes the area as compact JSON text; all are sanitised. A value that is
// not an array yields nil.
func notMeasuredEntries(raw json.RawMessage) []NotMeasuredEntry {
	var items []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out []NotMeasuredEntry
	for _, item := range items {
		out = append(out, notMeasuredEntry(item))
	}
	return out
}

func notMeasuredEntry(item json.RawMessage) NotMeasuredEntry {
	var obj struct {
		Area   string `json:"area"`
		Reason string `json:"reason"`
	}
	if len(item) > 0 && item[0] == '{' && json.Unmarshal(item, &obj) == nil && obj.Area != "" {
		return NotMeasuredEntry{Area: utils.Sanitize(obj.Area), Reason: utils.Sanitize(obj.Reason)}
	}
	text := rawString(item)
	if text == "" && !isJSONString(item) {
		var buf bytes.Buffer
		if json.Compact(&buf, item) == nil {
			text = buf.String()
		} else {
			text = string(item)
		}
	}
	return NotMeasuredEntry{Area: utils.Sanitize(text)}
}

func isJSONString(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '"'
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
	major, err := parseSchemaMajor(raw.SchemaVersion)
	if err != nil {
		return nil, err
	}
	if major != SupportedSchemaMajor {
		return nil, fmt.Errorf("unsupported scanner summary schema version %d (supported: %d)", major, SupportedSchemaMajor)
	}
	if !raw.Complete && !allowIncomplete {
		return nil, fmt.Errorf("the scanner summary is incomplete: the scan stopped before all clusters were processed")
	}
	summary := &Summary{SchemaVersion: major, Complete: raw.Complete}
	for _, rc := range raw.Clusters {
		status, file, sha := rawString(rc.Status), rawString(rc.File), rawString(rc.SHA256)
		switch status {
		case StatusOK, StatusEmpty, StatusUnreachable, StatusFailed:
		default:
			return nil, fmt.Errorf("unknown cluster status %q in the scanner summary", utils.Sanitize(status))
		}
		result := ClusterResult{
			Context:     utils.Sanitize(rawString(rc.Context)),
			ClusterName: utils.Sanitize(rawString(rc.ClusterName)),
			Status:      status,
			ReasonCode:  utils.Sanitize(rawString(rc.ReasonCode)),
			File:        file,
			SHA256:      sha,
			NotMeasured: notMeasuredEntries(rc.NotMeasured),
		}
		if hasCbom(status) {
			result.PostureCounts = postureCounts(rc.PostureCounts)
			result.ClassicalRiskCounts = classicalRiskCounts(rc.ClassicalRiskCounts)
			result.AssetCounts = assetCounts(rc.AssetCounts)
			if path, reason := validateCbomFile(absDir, file, sha); reason != "" {
				result.InvalidOutput = reason
			} else {
				result.Path = path
			}
		}
		summary.Clusters = append(summary.Clusters, result)
	}
	return summary, nil
}

// parseSchemaMajor accepts a number (1) or a version string ("1.2") and returns the major part.
func parseSchemaMajor(raw json.RawMessage) (int, error) {
	text := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if text == "" || text == "null" {
		return 0, fmt.Errorf("the scanner summary has no schemaVersion")
	}
	majorText, _, _ := strings.Cut(text, ".")
	major, err := strconv.Atoi(majorText)
	if err != nil || major < 0 {
		return 0, fmt.Errorf("invalid scanner summary schemaVersion %q", utils.Sanitize(text))
	}
	return major, nil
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
	f, err := os.Open(path)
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
