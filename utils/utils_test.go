package utils

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
)

func TestUniqueIntersection(t *testing.T) {
	testCases := []struct {
		name     string
		slice1   []string
		slice2   []string
		expected []string
	}{
		{
			name:     "Empty",
			slice1:   []string{},
			slice2:   []string{},
			expected: []string{},
		},
		{
			name:     "One element",
			slice1:   []string{"element1"},
			slice2:   []string{"element1"},
			expected: []string{"element1"},
		},
		{
			name:     "Two elements",
			slice1:   []string{"element1", "element2"},
			slice2:   []string{"element2", "element3"},
			expected: []string{"element2"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ElementsMatch(t, tc.expected, UniqueIntersection(tc.slice1, tc.slice2...))
		})
	}
}

func TestUniqueUnion(t *testing.T) {
	testCases := []struct {
		name     string
		slice    []string
		elements []string
		expected []string
	}{
		{
			name:     "Empty",
			slice:    []string{},
			elements: []string{},
			expected: []string{},
		},
		{
			name:     "One element",
			slice:    []string{"element1"},
			elements: []string{"element1"},
			expected: []string{"element1"},
		},
		{
			name:     "Two elements",
			slice:    []string{"element1", "element2"},
			elements: []string{"element2", "element3"},
			expected: []string{"element1", "element2", "element3"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ElementsMatch(t, tc.expected, UniqueUnion(tc.slice, tc.elements...))
		})
	}
}

func TestToCommandEnvVars(t *testing.T) {
	testCases := []struct {
		name       string
		envVarsMap map[string]string
		expected   []string
	}{
		{
			name:       "Empty",
			envVarsMap: map[string]string{},
			expected:   []string{},
		},
		{
			name:       "One key-value pair",
			envVarsMap: map[string]string{"key1": "value1"},
			expected:   []string{"key1=value1"},
		},
		{
			name:       "Two key-value pairs",
			envVarsMap: map[string]string{"key1": "value1", "key2": "value2"},
			expected:   []string{"key1=value1", "key2=value2"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ElementsMatch(t, tc.expected, EnvironmentVariables(tc.envVarsMap).ToCommandEnvVars())
		})
	}
}

func TestToEnvVarsMap(t *testing.T) {
	testCases := []struct {
		name     string
		envVars  []string
		expected map[string]string
	}{
		{
			name:     "Empty",
			envVars:  []string{},
			expected: map[string]string{},
		},
		{
			name:     "One key-value pair",
			envVars:  []string{"key1=value1"},
			expected: map[string]string{"key1": "value1"},
		},
		{
			name:     "Two key-value pairs",
			envVars:  []string{"key1=value1", "key2=value2"},
			expected: map[string]string{"key1": "value1", "key2": "value2"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ToEnvVarsMap(tc.envVars))
		})
	}
}

func TestMergeMaps(t *testing.T) {
	testCases := []struct {
		name     string
		maps     []map[string]string
		expected map[string]string
	}{
		{
			name:     "Empty",
			maps:     []map[string]string{},
			expected: map[string]string{},
		},
		{
			name:     "One map",
			maps:     []map[string]string{{"key1": "value1"}},
			expected: map[string]string{"key1": "value1"},
		},
		{
			name:     "Two maps",
			maps:     []map[string]string{{"key1": "value1"}, {"key2": "value2"}},
			expected: map[string]string{"key1": "value1", "key2": "value2"},
		},
		{
			name:     "Two maps with same key",
			maps:     []map[string]string{{"key1": "value1"}, {"key1": "value2"}},
			expected: map[string]string{"key1": "value2"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, MergeMaps(tc.maps...))
		})
	}
}

func TestElementsEqual(t *testing.T) {
	testCases := []struct {
		name     string
		slice1   []string
		slice2   []string
		expected bool
	}{
		{
			name:     "Both empty",
			slice1:   []string{},
			slice2:   []string{},
			expected: true,
		},
		{
			name:     "Equal single element",
			slice1:   []string{"a"},
			slice2:   []string{"a"},
			expected: true,
		},
		{
			name:     "Same elements different order",
			slice1:   []string{"a", "b", "c"},
			slice2:   []string{"c", "a", "b"},
			expected: true,
		},
		{
			name:     "Different lengths",
			slice1:   []string{"a", "b"},
			slice2:   []string{"a"},
			expected: false,
		},
		{
			name:     "Same length different elements",
			slice1:   []string{"a", "b"},
			slice2:   []string{"a", "c"},
			expected: false,
		},
		{
			name:     "Duplicate mismatch",
			slice1:   []string{"a", "a", "b"},
			slice2:   []string{"a", "b", "b"},
			expected: false,
		},
		{
			name:     "Equal with duplicates",
			slice1:   []string{"a", "a", "b"},
			slice2:   []string{"a", "b", "a"},
			expected: true,
		},
		{
			name:     "Different with duplicates",
			slice1:   []string{"a", "b", "c"},
			slice2:   []string{"a", "b", "b"},
			expected: false,
		},
		{
			name:     "Different with duplicates in different order",
			slice1:   []string{"a", "b", "b"},
			slice2:   []string{"a", "c", "b"},
			expected: false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, ElementsEqual(tc.slice1, tc.slice2))
		})
	}
}

const (
	encryptedArchiveName    = "resource.zip"
	encryptedArchivePath    = "resources/" + encryptedArchiveName
	encryptedArchiveContent = "resource executable"
	resourcesRemoteRepo     = "resources-remote"
)

func TestRemoteResourceDownloadEncrypted(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 16)
	encryptedArchive := encryptAesCtr(t, key, createZip(t, "resource", encryptedArchiveContent))
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encryptedArchiveSha256 := sha256.Sum256(encryptedArchive)
		w.Header().Set("X-Checksum-Sha256", hex.EncodeToString(encryptedArchiveSha256[:]))
		if r.Method == http.MethodGet {
			_, err := w.Write(encryptedArchive)
			assert.NoError(t, err)
		}
	}))
	defer mockServer.Close()

	testCases := []struct {
		name          string
		decryptionKey []byte
		expectError   bool
	}{
		{name: "Correct key", decryptionKey: key},
		{name: "Wrong key", decryptionKey: bytes.Repeat([]byte{9}, 16), expectError: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			targetDir := t.TempDir()
			resource, err := GetRemoteResource("Resource", encryptedArchivePath, resourcesRemoteRepo, &config.ServerDetails{ArtifactoryUrl: mockServer.URL + "/artifactory/"})
			require.NoError(t, err)

			err = resource.Download(targetDir, encryptedArchiveName, true, 0, testCase.decryptionKey)

			assert.Equal(t, testCase.expectError, err != nil)
			cached, cacheErr := resource.IsCached(targetDir)
			require.NoError(t, cacheErr)
			assert.Equal(t, !testCase.expectError, cached)
			extracted, readErr := os.ReadFile(filepath.Join(targetDir, "resource"))
			if testCase.expectError {
				assert.True(t, os.IsNotExist(readErr))
				return
			}
			require.NoError(t, readErr)
			assert.Equal(t, encryptedArchiveContent, string(extracted))
		})
	}
}

func TestGetRemoteResourceFallsBackToPathWithoutArtifactory(t *testing.T) {
	const (
		repoPrefix         = "/artifactory/" + resourcesRemoteRepo + "/"
		withArtifactory    = repoPrefix + "artifactory/" + encryptedArchivePath
		withoutArtifactory = repoPrefix + encryptedArchivePath
	)
	testCases := []struct {
		name             string
		statusByPath     map[string]int
		expectedPath     string
		expectedRequests []string
		expectedErrUrls  []string
		expectedErrCodes []string
	}{
		{
			name:             "Found under artifactory",
			statusByPath:     map[string]int{withArtifactory: http.StatusOK},
			expectedPath:     path.Join(resourcesRemoteRepo, "artifactory", encryptedArchivePath),
			expectedRequests: []string{withArtifactory},
		},
		{
			name:             "Not found under artifactory, found in root",
			statusByPath:     map[string]int{withoutArtifactory: http.StatusOK},
			expectedPath:     path.Join(resourcesRemoteRepo, encryptedArchivePath),
			expectedRequests: []string{withArtifactory, withoutArtifactory},
		},
		{
			name:             "Not found in both",
			statusByPath:     map[string]int{},
			expectedRequests: []string{withArtifactory, withoutArtifactory},
			expectedErrUrls:  []string{withArtifactory, withoutArtifactory},
			expectedErrCodes: []string{"404", "404"},
		},
		{
			name:             "Forbidden under artifactory, found in root",
			statusByPath:     map[string]int{withArtifactory: http.StatusForbidden, withoutArtifactory: http.StatusOK},
			expectedPath:     path.Join(resourcesRemoteRepo, encryptedArchivePath),
			expectedRequests: []string{withArtifactory, withoutArtifactory},
		},
		{
			name:             "Unauthorized under artifactory is not retried",
			statusByPath:     map[string]int{withArtifactory: http.StatusUnauthorized, withoutArtifactory: http.StatusOK},
			expectedRequests: []string{withArtifactory},
			expectedErrUrls:  []string{withArtifactory},
			expectedErrCodes: []string{"401"},
		},
		{
			name:             "Both errors are reported when the fallback fails differently",
			statusByPath:     map[string]int{withoutArtifactory: http.StatusForbidden},
			expectedRequests: []string{withArtifactory, withoutArtifactory},
			expectedErrUrls:  []string{withArtifactory, withoutArtifactory},
			expectedErrCodes: []string{"404", "403"},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var mutex sync.Mutex
			var requests []string
			mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mutex.Lock()
				requests = append(requests, r.URL.Path)
				mutex.Unlock()
				status, exists := testCase.statusByPath[r.URL.Path]
				if !exists {
					status = http.StatusNotFound
				}
				w.Header().Set("X-Checksum-Sha256", "checksum")
				w.WriteHeader(status)
			}))
			defer mockServer.Close()

			resource, err := GetRemoteResource("Resource", encryptedArchivePath, resourcesRemoteRepo, &config.ServerDetails{ArtifactoryUrl: mockServer.URL + "/artifactory/"})

			assert.Equal(t, testCase.expectedRequests, requests)
			if len(testCase.expectedErrCodes) > 0 {
				require.Error(t, err)
				for _, expectedCode := range testCase.expectedErrCodes {
					assert.Contains(t, err.Error(), expectedCode)
				}
				for _, expectedUrl := range testCase.expectedErrUrls {
					assert.Contains(t, err.Error(), mockServer.URL+expectedUrl)
				}
				assert.Equal(t, len(testCase.expectedErrUrls), strings.Count(err.Error(), mockServer.URL))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, testCase.expectedPath, resource.path)
		})
	}
}

func createZip(t *testing.T, fileName, content string) []byte {
	var buffer bytes.Buffer
	zipWriter := zip.NewWriter(&buffer)
	fileWriter, err := zipWriter.Create(fileName)
	require.NoError(t, err)
	_, err = fileWriter.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, zipWriter.Close())
	return buffer.Bytes()
}

func encryptAesCtr(t *testing.T, key, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	iv := make([]byte, aes.BlockSize)
	_, err = rand.Read(iv)
	require.NoError(t, err)
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCTR(block, iv).XORKeyStream(ciphertext, plaintext)
	return slices.Concat(iv, ciphertext)
}

func TestIsCachedWithoutVerification(t *testing.T) {
	executablePath := filepath.Join(t.TempDir(), "analyzerManager")
	require.NoError(t, os.WriteFile(executablePath, []byte("binary"), 0600))
	missingExecutablePath := filepath.Join(t.TempDir(), "analyzerManager")
	testCases := []struct {
		name           string
		envValue       string
		envSet         bool
		executablePath string
		expected       bool
	}{
		{name: "env unset", executablePath: executablePath, expected: false},
		{name: "env empty", envSet: true, envValue: "", executablePath: executablePath, expected: false},
		{name: "env set to false", envSet: true, envValue: "false", executablePath: executablePath, expected: false},
		{name: "env invalid value", envSet: true, envValue: "yes", executablePath: executablePath, expected: false},
		{name: "env set to true, cached", envSet: true, envValue: "true", executablePath: executablePath, expected: true},
		{name: "env set to 1, cached", envSet: true, envValue: "1", executablePath: executablePath, expected: true},
		{name: "env set, executable missing", envSet: true, envValue: "true", executablePath: missingExecutablePath, expected: false},
		{name: "env set, no executable path", envSet: true, envValue: "true", executablePath: "", expected: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(jfrogCliSkipDependenciesChecksumVerificationEnvVariable, tc.envValue)
			if !tc.envSet {
				require.NoError(t, os.Unsetenv(jfrogCliSkipDependenciesChecksumVerificationEnvVariable))
			}
			assert.Equal(t, tc.expected, IsCachedWithoutVerification("test", "1.0.0", tc.executablePath))
		})
	}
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
	fifo := filepath.Join(dir, "f")
	makeFifo(t, fifo)
	done := make(chan error, 1)
	go func() { _, err := ReadRegularFile(fifo, 1024); done <- err }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ReadRegularFile blocked on a FIFO")
	}
}

// A symlink at the path is never read: Lstat rejects it.
func TestReadRegularFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	_, err := ReadRegularFile(link, 1024)
	assert.Error(t, err)
}

var strict = OutputDirOptions{MustBeEmpty: true, MustBePrivate: true}

func TestResolveOutputDir(t *testing.T) {
	// Default: a temp dir is created and kept.
	dir, err := ResolveOutputDir("", OutputDirOptions{})
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(dir)) }()
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	// User dir is used as is, and created when missing.
	userDir := filepath.Join(t.TempDir(), "results")
	dir2, err := ResolveOutputDir(userDir, OutputDirOptions{})
	require.NoError(t, err)
	assert.Equal(t, userDir, dir2)
	assert.DirExists(t, userDir)
}

func TestResolveOutputDirRefusesGroupOrWorldWritableDirWhenPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	dir := filepath.Join(t.TempDir(), "out")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o777))
	_, err := ResolveOutputDir(dir, strict)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable")
	require.NoError(t, os.Chmod(dir, 0o770))
	_, err = ResolveOutputDir(dir, strict)
	require.Error(t, err)
	require.NoError(t, os.Chmod(dir, 0o700))
	_, err = ResolveOutputDir(dir, strict)
	require.NoError(t, err)
}

func TestResolveOutputDirRefusesNonEmptyDirAndFileWhenEmptyIsRequired(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o600))
	_, err := ResolveOutputDir(dir, strict)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not empty")
	_, err = ResolveOutputDir(filepath.Join(dir, "x"), strict)
	require.Error(t, err)
}

// Without the rules, a group writable or non-empty directory is accepted: other commands write into an existing directory.
func TestResolveOutputDirWithoutRulesAcceptsAnyExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o600))
	got, err := ResolveOutputDir(dir, OutputDirOptions{})
	require.NoError(t, err)
	assert.Equal(t, dir, got)
}
