package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fixtureDir(name string) string { return filepath.Join("testdata", name) }

func readFixture(t *testing.T, name string) *Summary {
	t.Helper()
	summary, err := NewSummaryReader().Read(fixtureDir(name))
	require.NoError(t, err)
	require.NotNil(t, summary)
	return summary
}

func TestReadOk(t *testing.T) {
	summary := readFixture(t, "ok")
	assert.Equal(t, 1, summary.SchemaVersion)
	assert.True(t, summary.Complete)
	require.Len(t, summary.Clusters, 1)
	c := summary.Clusters[0]
	assert.Equal(t, "prod", c.ClusterName)
	assert.Equal(t, "ctx-prod", c.Context)
	assert.Equal(t, StatusOK, c.Status)
	assert.Empty(t, c.InvalidOutput)
	abs, err := filepath.Abs(filepath.Join(fixtureDir("ok"), "prod-a1b2c3d4.cdx.json"))
	require.NoError(t, err)
	assert.Equal(t, abs, c.Path)
	data, err := ReadCbomFile(c)
	require.NoError(t, err)
	assert.Contains(t, string(data), "CycloneDX")
}

func TestReadPartialAndUnknownReasonCodes(t *testing.T) {
	summary := readFixture(t, "partial")
	require.Len(t, summary.Clusters, 3)
	assert.Equal(t, []string{"kubelet-config", "secrets"}, summary.Clusters[0].NotMeasured)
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
			summary, err := NewSummaryReader().Read(fixtureDir(name))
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
	assert.Equal(t, []string{"abc"}, c.NotMeasured)
	// The file itself is valid, so it is still uploadable, under a safe path segment.
	assert.NotEmpty(t, c.Path)
	assert.Equal(t, "evil_name", SafePathSegment(c.ClusterName))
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

func TestSanitize(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"plain":       {"prod-eu_1.example.com:6443", "prod-eu_1.example.com:6443"},
		"unicode":     {"クラスタ-ü", "クラスタ-ü"},
		"newline/tab": {"a\nb\tc\r", "abc"},
		"csi":         {"a\x1b[31;1mred\x1b[0mb", "aredb"},
		"osc bel":     {"a\x1b]0;title\x07b", "ab"},
		"osc st":      {"a\x1b]8;;http://x\x1b\\b", "ab"},
		"bare esc":    {"a\x1bb", "ab"},
		"bidi":        {"a‮b⁦c‏d", "abcd"},
		"format":      {"a\u200bb\ufeffc", "abc"},
		"c1":          {"a\u009bb", "ab"},
		"line sep":    {"a b", "ab"},
		"invalid utf": {"a\xffb", "ab"},
		"empty":       {"", ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) { assert.Equal(t, tc.want, Sanitize(tc.in)) })
	}
}

func TestSafePathSegment(t *testing.T) {
	tests := map[string]string{
		"prod":              "prod",
		"arn:aws:eks:r/foo": "arn_aws_eks_r_foo",
		"../etc/passwd":     "etc_passwd",
		"..":                "cluster",
		".":                 "cluster",
		"":                  "cluster",
		"a b":               "a_b",
		"///":               "cluster",
		".hidden":           "hidden",
		"クラスタ":              "cluster",
	}
	for in, want := range tests {
		assert.Equal(t, want, SafePathSegment(in), in)
	}
	long := SafePathSegment(strings.Repeat("a", 500))
	assert.LessOrEqual(t, len(long), 100)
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
		want  []string
	}{
		"strings":      {`["a","b"]`, []string{"a", "b"}},
		"objects":      {`[{"check":"x","reason":"y"}]`, []string{`{"check":"x","reason":"y"}`}},
		"mixed":        {`["a",{"k":1},3,null]`, []string{"a", `{"k":1}`, "3", "null"}},
		"escape in it": {`["a\u001b[31mb"]`, []string{"ab"}},
		"not an array": {`"oops"`, nil},
		"object":       {`{"a":1}`, nil},
		"number":       {`7`, nil},
		"null":         {`null`, nil},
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

func TestReadRegularFileRejectsFifo(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "f.cdx.json")
	if err := makeFifo(fifo); err != nil {
		t.Skipf("fifo not supported: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := readRegularFile(fifo, 1024); done <- err }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("readRegularFile blocked on a FIFO")
	}
}

func TestOpenRegularNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("no O_NOFOLLOW on windows")
	}
	// Simulates a swap after the Lstat: opening the symlink itself must fail.
	f, err := openNoFollow(link)
	if f != nil {
		_ = f.Close()
	}
	assert.Error(t, err)
}

func TestSanitizeTruncatesLongNames(t *testing.T) {
	long := strings.Repeat("あ", 300)
	got := Sanitize(long)
	assert.Equal(t, maxPrintedNameRunes+1, len([]rune(got)))
	assert.True(t, strings.HasSuffix(got, "…"))
	exact := strings.Repeat("a", maxPrintedNameRunes)
	assert.Equal(t, exact, Sanitize(exact))
}

func TestSanitizeTextHasNoNameCapAndStripsControls(t *testing.T) {
	long := strings.Repeat("a", 300)
	assert.Equal(t, long, SanitizeText(long, 8192))
	assert.Equal(t, "a\u2026", SanitizeText("abc", 1))
	assert.Equal(t, "aredb", SanitizeText("a\x1b[31;1mred\x1b[0m\u202eb", 8192))
}
