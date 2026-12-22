package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalCbom = `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}`

// scanFixtures are the scanner outputs the reader tests use. %SHA% is the checksum of minimalCbom, which is the content of every listed file.
// The real-shape fixture is stored in tests/testdata/cluster-scan.
var scanFixtures = map[string]struct {
	summary string
	files   []string
}{
	"ok": {summary: `{"schemaVersion":1,"complete":true,"scannerVersion":"0.0.1","clusters":[{"context":"ctx-prod","clusterName":"prod","status":"ok","file":"prod-a1b2c3d4.cdx.json","sha256":"%SHA%","notMeasured":[],"extra":{"a":1}}]}`, files: []string{"prod-a1b2c3d4.cdx.json"}},
	"partial": {summary: `{"schemaVersion":1,"complete":true,"clusters":[
{"context":"ctx-prod","clusterName":"prod","status":"ok","file":"prod-a1b2c3d4.cdx.json","sha256":"%SHA%","notMeasured":["kubelet-config","secrets"]},
{"context":"ctx-dr","clusterName":"dr","status":"unreachable","reasonCode":"dial-timeout"},
{"context":"ctx-dev","clusterName":"dev","status":"failed","reasonCode":"some-future-code"}]}`, files: []string{"prod-a1b2c3d4.cdx.json"}},
	"unreachable":          {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"dr","status":"unreachable","reasonCode":"dial-timeout"}]}`, files: []string{}},
	"failed":               {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"dev","status":"failed","reasonCode":"forbidden"}]}`, files: []string{}},
	"incomplete":           {summary: `{"schemaVersion":1,"complete":false,"clusters":[]}`, files: []string{}},
	"unknown-schema-major": {summary: `{"schemaVersion":2,"complete":true,"clusters":[]}`, files: []string{"prod-a1b2c3d4.cdx.json"}},
	"unknown-status":       {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"x","status":"exploded"}]}`, files: []string{}},
	"hostile-file": {summary: `{"schemaVersion":1,"complete":true,"clusters":[
{"context":"c","clusterName":"a","status":"ok","file":"../x.cdx.json","sha256":"%SHA%"},
{"context":"c","clusterName":"b","status":"ok","file":"sub/x.cdx.json","sha256":"%SHA%"},
{"context":"c","clusterName":"c","status":"ok","file":"x.json","sha256":"%SHA%"},
{"context":"c","clusterName":"d","status":"ok","file":"missing.cdx.json","sha256":"%SHA%"},
{"context":"c","clusterName":"e","status":"ok","file":"","sha256":"%SHA%"}]}`, files: []string{}},
	"wrong-checksum": {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"prod","status":"ok","file":"prod-a1b2c3d4.cdx.json","sha256":"d9298a10d1b0735837dc4bd85dac641b0f3cef27a47e5d53a54f2f3f5b2fcffa"}]}`, files: []string{"prod-a1b2c3d4.cdx.json"}},
	"hostile-names":  {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"ctx\u001b[31mred\u202eevil\u0007","clusterName":"../evil\u202e\u0000/name\u200b","status":"ok","reasonCode":"bad\u001b]0;title\u0007code","file":"evil-a1b2c3d4.cdx.json","sha256":"%SHA%","notMeasured":["a\u0001b\u2066c"]}]}`, files: []string{"evil-a1b2c3d4.cdx.json"}},
	"empty":          {summary: `{"schemaVersion":1,"complete":true,"clusters":[{"context":"ctx-empty","clusterName":"empty","status":"empty","file":"empty-a1b2c3d4.cdx.json","sha256":"%SHA%","notMeasured":[{"area":"secrets","reason":"permission-denied"}],"postureCounts":{"quantum-safe":0,"hybrid":0,"quantum-vulnerable":0,"unknown":0}}]}`, files: []string{"empty-a1b2c3d4.cdx.json"}},
	"posture": {summary: `{"schemaVersion":1,"complete":true,"clusters":[
{"context":"ctx-a","clusterName":"a","status":"ok","file":"a-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":{"quantum-safe":2,"hybrid":1,"quantum-vulnerable":13,"unknown":0,"future-key":7}},
{"context":"ctx-b","clusterName":"b","status":"empty","file":"b-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":{"quantum-safe":0,"hybrid":0,"quantum-vulnerable":0,"unknown":0}},
{"context":"ctx-c","clusterName":"c","status":"ok","file":"c-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":{"quantum-safe":"3","hybrid":1,"quantum-vulnerable":0,"unknown":0}},
{"context":"ctx-d","clusterName":"d","status":"ok","file":"d-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":{"quantum-safe":3,"hybrid":1,"quantum-vulnerable":0}},
{"context":"ctx-e","clusterName":"e","status":"ok","file":"e-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":[1,2,3,4]},
{"context":"ctx-f","clusterName":"f","status":"ok","file":"e-a1b2c3d4.cdx.json","sha256":"%SHA%","postureCounts":{"quantum-safe":-1,"hybrid":1.5,"quantum-vulnerable":0,"unknown":0}},
{"context":"ctx-dr","clusterName":"dr","status":"unreachable","reasonCode":"dial-timeout","postureCounts":{"quantum-safe":1,"hybrid":1,"quantum-vulnerable":1,"unknown":1}},
{"context":"ctx-dev","clusterName":"dev","status":"failed","reasonCode":"scan-error","postureCounts":{"quantum-safe":1,"hybrid":1,"quantum-vulnerable":1,"unknown":1}}]}`, files: []string{"a-a1b2c3d4.cdx.json", "b-a1b2c3d4.cdx.json", "c-a1b2c3d4.cdx.json", "d-a1b2c3d4.cdx.json", "e-a1b2c3d4.cdx.json"}},
}

// fixtureDir returns a directory that holds the named scanner output.
func fixtureDir(t *testing.T, name string) string {
	t.Helper()
	fixture, ok := scanFixtures[name]
	if !ok {
		return filepath.Join("..", "..", "tests", "testdata", "cluster-scan", name)
	}
	sum := sha256.Sum256([]byte(minimalCbom))
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(strings.ReplaceAll(fixture.summary, "%SHA%", hex.EncodeToString(sum[:]))), 0o600))
	for _, file := range fixture.files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(minimalCbom), 0o600))
	}
	return dir
}

func readFixture(t *testing.T, name string) *Summary {
	t.Helper()
	summary, err := NewSummaryReader().Read(fixtureDir(t, name))
	require.NoError(t, err)
	require.NotNil(t, summary)
	return summary
}

func TestReadOk(t *testing.T) {
	dir := fixtureDir(t, "ok")
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.Equal(t, 1, summary.SchemaVersion)
	assert.True(t, summary.Complete)
	require.Len(t, summary.Clusters, 1)
	c := summary.Clusters[0]
	assert.Equal(t, "prod", c.ClusterName)
	assert.Equal(t, "ctx-prod", c.Context)
	assert.Equal(t, StatusOK, c.Status)
	assert.Empty(t, c.InvalidOutput)
	abs, err := filepath.Abs(filepath.Join(dir, "prod-a1b2c3d4.cdx.json"))
	require.NoError(t, err)
	assert.Equal(t, abs, c.Path)
	data, err := ReadCbomFile(c)
	require.NoError(t, err)
	assert.Contains(t, string(data), "CycloneDX")
}

func TestReadPartialAndUnknownReasonCodes(t *testing.T) {
	summary := readFixture(t, "partial")
	require.Len(t, summary.Clusters, 3)
	assert.Equal(t, []NotMeasuredEntry{{Area: "kubelet-config"}, {Area: "secrets"}}, summary.Clusters[0].NotMeasured)
	assert.Equal(t, StatusUnreachable, summary.Clusters[1].Status)
	assert.Equal(t, "dial-timeout", summary.Clusters[1].ReasonCode)
	assert.Empty(t, summary.Clusters[1].Path)
	assert.Equal(t, StatusFailed, summary.Clusters[2].Status)
	assert.Equal(t, "some-future-code", summary.Clusters[2].ReasonCode)
}

func TestReadUnreachableAndFailed(t *testing.T) {
	assert.Equal(t, StatusUnreachable, readFixture(t, "unreachable").Clusters[0].Status)
	assert.Equal(t, StatusFailed, readFixture(t, "failed").Clusters[0].Status)
}

func TestReadUnusableSummary(t *testing.T) {
	for _, name := range []string{"incomplete", "unknown-schema-major", "unknown-status"} {
		t.Run(name, func(t *testing.T) {
			summary, err := NewSummaryReader().Read(fixtureDir(t, name))
			assert.Error(t, err)
			assert.Nil(t, summary)
		})
	}
	t.Run("missing", func(t *testing.T) {
		_, err := NewSummaryReader().Read(t.TempDir())
		assert.Error(t, err)
	})
	t.Run("malformed", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte("{not json"), 0o600))
		_, err := NewSummaryReader().Read(dir)
		assert.Error(t, err)
	})
	t.Run("missing schemaVersion", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(`{"complete":true,"clusters":[]}`), 0o600))
		_, err := NewSummaryReader().Read(dir)
		assert.Error(t, err)
	})
}

func TestReadMinorSchemaVersionAccepted(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(`{"schemaVersion":"1.3","complete":true,"clusters":[]}`), 0o600))
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.Equal(t, 1, summary.SchemaVersion)
}

func TestReadHostileFileNames(t *testing.T) {
	summary := readFixture(t, "hostile-file")
	require.Len(t, summary.Clusters, 5)
	for _, c := range summary.Clusters {
		assert.Empty(t, c.Path, c.ClusterName)
		assert.NotEmpty(t, c.InvalidOutput, c.ClusterName)
	}
}

func TestReadWrongChecksum(t *testing.T) {
	c := readFixture(t, "wrong-checksum").Clusters[0]
	assert.Empty(t, c.Path)
	assert.Contains(t, c.InvalidOutput, "checksum")
}

func TestReadSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.cdx.json")
	content := []byte(`{"bomFormat":"CycloneDX"}`)
	require.NoError(t, os.WriteFile(target, content, 0o600))
	if err := os.Symlink(target, filepath.Join(dir, "link.cdx.json")); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	sum := sha256.Sum256(content)
	body := `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"x","status":"ok","file":"link.cdx.json","sha256":"` + hex.EncodeToString(sum[:]) + `"}]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(body), 0o600))
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.Empty(t, summary.Clusters[0].Path)
	assert.Contains(t, summary.Clusters[0].InvalidOutput, "regular")
}

func TestReadDirectoryAsFileRejected(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "d.cdx.json"), 0o700))
	body := `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"x","status":"ok","file":"d.cdx.json","sha256":"00"}]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(body), 0o600))
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.Empty(t, summary.Clusters[0].Path)
	assert.NotEmpty(t, summary.Clusters[0].InvalidOutput)
}

func TestReadOversizeFileRejected(t *testing.T) {
	old := maxCbomFileSize
	maxCbomFileSize = 10
	defer func() { maxCbomFileSize = old }()
	c := readFixture(t, "ok").Clusters[0]
	assert.Empty(t, c.Path)
	assert.Contains(t, c.InvalidOutput, "size")
}

func TestReadHostileNamesSanitised(t *testing.T) {
	c := readFixture(t, "hostile-names").Clusters[0]
	assert.Equal(t, "ctxredevil", c.Context)
	assert.Equal(t, "../evil/name", c.ClusterName)
	assert.Equal(t, "badcode", c.ReasonCode)
	assert.Equal(t, []NotMeasuredEntry{{Area: "abc"}}, c.NotMeasured)
	// The file itself is valid, so it is still uploadable, under a safe path segment.
	assert.NotEmpty(t, c.Path)
}

func TestReadCbomFileDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	content := []byte(`{"a":1}`)
	path := filepath.Join(dir, "x.cdx.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	sum := sha256.Sum256(content)
	c := ClusterResult{Status: StatusOK, Path: path, SHA256: hex.EncodeToString(sum[:])}
	data, err := ReadCbomFile(c)
	require.NoError(t, err)
	assert.Equal(t, content, data)
	require.NoError(t, os.WriteFile(path, []byte(`{"a":2}`), 0o600))
	_, err = ReadCbomFile(c)
	assert.Error(t, err)
	_, err = ReadCbomFile(ClusterResult{Status: StatusOK})
	assert.Error(t, err)
}

func writeRawSummary(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(body), 0o600))
	return dir
}

func TestReadNotMeasuredTolerant(t *testing.T) {
	tests := map[string]struct {
		field string
		want  []NotMeasuredEntry
	}{
		"strings":          {`["a","b"]`, []NotMeasuredEntry{{Area: "a"}, {Area: "b"}}},
		"objects":          {`[{"area":"x","reason":"y"}]`, []NotMeasuredEntry{{Area: "x", Reason: "y"}}},
		"object extra":     {`[{"area":"x","reason":"y","more":1}]`, []NotMeasuredEntry{{Area: "x", Reason: "y"}}},
		"area only":        {`[{"area":"x"}]`, []NotMeasuredEntry{{Area: "x"}}},
		"unknown object":   {`[{"check":"x","reason":"y"}]`, []NotMeasuredEntry{{Area: `{"check":"x","reason":"y"}`}}},
		"wrong typed":      {`[{"area":5,"reason":"y"}]`, []NotMeasuredEntry{{Area: `{"area":5,"reason":"y"}`}}},
		"mixed":            {`["a",{"k":1},3,null]`, []NotMeasuredEntry{{Area: "a"}, {Area: `{"k":1}`}, {Area: "3"}, {Area: "null"}}},
		"escape in it":     {`["a\u001b[31mb"]`, []NotMeasuredEntry{{Area: "ab"}}},
		"escape in object": {`[{"area":"a\u001b[31mb","reason":"r\u0007s"}]`, []NotMeasuredEntry{{Area: "ab", Reason: "rs"}}},
		"not an array":     {`"oops"`, nil},
		"object":           {`{"a":1}`, nil},
		"number":           {`7`, nil},
		"null":             {`null`, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := writeRawSummary(t, `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"n","status":"unreachable","notMeasured":`+tc.field+`}]}`)
			summary, err := NewSummaryReader().Read(dir)
			require.NoError(t, err)
			require.Len(t, summary.Clusters, 1)
			assert.Equal(t, tc.want, summary.Clusters[0].NotMeasured)
		})
	}
}

// TestReadRealShape reads a summary shaped like the real scanner's: object notMeasured entries, clusterUID,
// contractVersion and toolVersion. Hostnames are synthetic.
func TestReadRealShape(t *testing.T) {
	summary := readFixture(t, "real-shape")
	require.Len(t, summary.Clusters, 1)
	c := summary.Clusters[0]
	assert.Equal(t, StatusOK, c.Status)
	assert.Empty(t, c.InvalidOutput)
	require.Len(t, c.NotMeasured, 8)
	assert.Equal(t, NotMeasuredEntry{Area: "apiservices", Reason: "permission-denied"}, c.NotMeasured[0])
	assert.Equal(t, NotMeasuredEntry{Area: "control-plane", Reason: "not-found"}, c.NotMeasured[1])
	assert.Equal(t, NotMeasuredEntry{Area: "probe:10.0.0.1:443/some.host.example.com:classical", Reason: "probe-failed"}, c.NotMeasured[3])
}

func TestReadWrongTypedNonEssentialFields(t *testing.T) {
	dir := writeRawSummary(t, `{"schemaVersion":1,"complete":true,"clusters":[{"context":5,"clusterName":{"a":1},"status":"failed","reasonCode":["x"]}]}`)
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	c := summary.Clusters[0]
	assert.Equal(t, StatusFailed, c.Status)
	assert.Empty(t, c.Context)
	assert.Empty(t, c.ClusterName)
	assert.Empty(t, c.ReasonCode)
}

func TestReadWrongTypedEssentialFields(t *testing.T) {
	// status of the wrong type is an unknown status: the summary is refused.
	dir := writeRawSummary(t, `{"schemaVersion":1,"complete":true,"clusters":[{"status":3}]}`)
	_, err := NewSummaryReader().Read(dir)
	assert.Error(t, err)
	// file / sha256 of the wrong type on an ok cluster makes only that cluster invalid.
	dir = writeRawSummary(t, `{"schemaVersion":1,"complete":true,"clusters":[{"status":"ok","file":7,"sha256":[]}]}`)
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.Empty(t, summary.Clusters[0].Path)
	assert.NotEmpty(t, summary.Clusters[0].InvalidOutput)
}

// makeFifo creates a named pipe with mkfifo; the test is skipped where that is not available (Windows).
func makeFifo(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fifo not supported on windows")
	}
	if out, err := exec.Command("mkfifo", path).CombinedOutput(); err != nil {
		t.Skipf("mkfifo not available: %v %s", err, out)
	}
}

func TestReadRegularFileRejectsFifo(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "f.cdx.json")
	makeFifo(t, fifo)
	done := make(chan error, 1)
	go func() { _, err := readRegularFile(fifo, 1024); done <- err }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("readRegularFile blocked on a FIFO")
	}
}

// A symlink at the path (for example swapped in by the scanner output dir owner) is never read: Lstat rejects it, and
// the post-open SameFile check covers a swap between the Lstat and the open.
func TestReadRegularFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	_, err := readRegularFile(link, 1024)
	assert.Error(t, err)
}

func TestReadEmptyIsValidatedLikeOk(t *testing.T) {
	summary := readFixture(t, "empty")
	require.Len(t, summary.Clusters, 1)
	c := summary.Clusters[0]
	assert.Equal(t, StatusEmpty, c.Status)
	assert.Empty(t, c.InvalidOutput)
	assert.NotEmpty(t, c.Path)
	data, err := ReadCbomFile(c)
	require.NoError(t, err)
	assert.Contains(t, string(data), "CycloneDX")
	assert.Equal(t, []NotMeasuredEntry{{Area: "secrets", Reason: "permission-denied"}}, c.NotMeasured)
	assert.Equal(t, &PostureCounts{}, c.PostureCounts)
}

func TestReadEmptyWithBadChecksumIsInvalidOutput(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "e-a1b2c3d4.cdx.json"), []byte("{}"), 0o600))
	raw := `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"e","status":"empty","file":"e-a1b2c3d4.cdx.json","sha256":"` + strings.Repeat("0", 64) + `"}]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, SummaryFileName), []byte(raw), 0o600))
	summary, err := NewSummaryReader().Read(dir)
	require.NoError(t, err)
	assert.NotEmpty(t, summary.Clusters[0].InvalidOutput)
	assert.Empty(t, summary.Clusters[0].Path)
}

func TestReadPostureCounts(t *testing.T) {
	summary := readFixture(t, "posture")
	require.Len(t, summary.Clusters, 8)
	cl := summary.Clusters
	assert.Equal(t, &PostureCounts{QuantumSafe: 2, Hybrid: 1, QuantumVulnerable: 13, Unknown: 0}, cl[0].PostureCounts, "unknown extra keys are ignored")
	assert.Equal(t, &PostureCounts{}, cl[1].PostureCounts, "an empty CBOM has all zeros")
	for i, why := range map[int]string{2: "wrong-typed value", 3: "missing key", 4: "not an object", 5: "negative or fractional"} {
		assert.Nil(t, cl[i].PostureCounts, why)
		assert.Equal(t, StatusOK, cl[i].Status, "%s: the summary and the cluster stay usable", why)
	}
	assert.Empty(t, cl[2].InvalidOutput)
	assert.Nil(t, cl[6].PostureCounts, "counts on an unreachable cluster are dropped")
	assert.Nil(t, cl[7].PostureCounts, "counts on a failed cluster are dropped")
}

func TestReadUnknownFutureStatusStillFails(t *testing.T) {
	dir := writeRawSummary(t, `{"schemaVersion":1,"complete":true,"clusters":[{"context":"c","clusterName":"x","status":"emptyish"}]}`)
	_, err := NewSummaryReader().Read(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown cluster status")
}

func TestClassicalRiskAndAssetCountsAreDecodedTolerantly(t *testing.T) {
	good := json.RawMessage(`{"weak":1,"deprecated":2,"acceptable":3,"unknown":4,"extra":9}`)
	assert.Equal(t, &ClassicalRiskCounts{Weak: 1, Deprecated: 2, Acceptable: 3, Unknown: 4}, classicalRiskCounts(good))
	assert.Equal(t, &AssetCounts{Total: 5, Algorithm: 2, Certificate: 2, Protocol: 1}, assetCounts(json.RawMessage(`{"total":5,"algorithm":2,"certificate":2,"protocol":1}`)))
	for _, bad := range []string{``, `null`, `[]`, `{"weak":1}`, `{"weak":-1,"deprecated":0,"acceptable":0,"unknown":0}`, `{"weak":"x","deprecated":0,"acceptable":0,"unknown":0}`} {
		assert.Nil(t, classicalRiskCounts(json.RawMessage(bad)), bad)
		assert.Nil(t, assetCounts(json.RawMessage(bad)), bad)
	}
}
