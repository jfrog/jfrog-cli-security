package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1" // #nosec G505 -- npm's real dist.shasum field is sha1-specific; test fixture, not production crypto
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-security/commands/curation"
	securityTests "github.com/jfrog/jfrog-cli-security/tests"
	securityTestUtils "github.com/jfrog/jfrog-cli-security/tests/utils"
	"github.com/jfrog/jfrog-cli-security/tests/utils/integration"

	commonCommands "github.com/jfrog/jfrog-cli-core/v2/common/commands"
	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	"github.com/jfrog/jfrog-cli-core/v2/common/project"
	commonTests "github.com/jfrog/jfrog-cli-core/v2/common/tests"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	coreTests "github.com/jfrog/jfrog-cli-core/v2/utils/tests"
)

func TestCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "npm"))
	defer cleanUp()

	expectedRequest := map[string]bool{
		"/api/npm/npms/json/-/json-9.0.6.tgz": false,
		"/api/npm/npms/xml/-/xml-1.0.1.tgz":   false,
	}
	requestToFail := map[string]bool{
		"/api/npm/npms/xml/-/xml-1.0.1.tgz": false,
	}
	serverMock, config := curationServer(t, expectedRequest, requestToFail)

	cleanUpJfrogHome, err := coreTests.SetJfrogHome()
	assert.NoError(t, err)
	defer cleanUpJfrogHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false)
	assert.NoError(t, configCmd.Run())

	defer serverMock.Close()
	// Create build config
	assert.NoError(t, commonCommands.CreateBuildConfigWithOptions(false, project.Npm,
		commonCommands.WithResolverServerId(config.ServerId),
		commonCommands.WithResolverRepo("npms"),
		commonCommands.WithDeployerServerId(config.ServerId),
		commonCommands.WithDeployerRepo("npm-local"),
	))

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", filepath.Join(tempDirPath, "npm"))
	output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)
	expectedResp := getCurationExpectedResponse(config)
	var got []curation.PackageStatus
	bracketIndex := strings.Index(output, "[")
	require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
	err = json.Unmarshal([]byte(output[bracketIndex:]), &got)
	assert.NoError(t, err)
	assert.Equal(t, expectedResp, got)
	for k, v := range expectedRequest {
		assert.Truef(t, v, "didn't receive expected GET request for package url %s", k)
	}
}

// TestYarnCurationAudit exercises 'jf curation-audit' end-to-end for Yarn Berry projects
// (V3 and V4), driving the real resolution-only plugin path: with no lockfile present,
// 'jf ca' runs 'yarn jfrog-yarn-resolve-lockfile' to build a complete yarn.lock from the
// mock registry's npm packuments WITHOUT downloading tarballs, then the curation
// HEAD-walker probes the same /api/npm/<repo>/<pkg>/-/<pkg>-<ver>.tgz URLs as npm and
// reports the blocked package with PkgType "yarn" (curation rejects Yarn V1).
//
// V3 and V4 resolve the registry identically: natively from .yarnrc.yml
// (npmRegistryServer) — no 'jf yarn-config' required for either version.
func TestYarnCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	testCases := []struct {
		name    string
		project string
		// configureRegistry wires the resolution registry the way each yarn version reads it.
		configureRegistry func(t *testing.T, tempDirPath string, config *config.ServerDetails)
	}{
		{
			name:    "Yarn V3 (registry from .yarnrc.yml)",
			project: "yarn-v3",
			configureRegistry: func(t *testing.T, tempDirPath string, config *config.ServerDetails) {
				appendToFile(t, filepath.Join(tempDirPath, ".yarnrc.yml"), fmt.Sprintf(
					"\nnpmRegistryServer: \"%sapi/npm/npms/\"\nunsafeHttpWhitelist:\n  - \"127.0.0.1\"\n  - \"localhost\"\n",
					config.ArtifactoryUrl))
			},
		},
		{
			name:    "Yarn V4 (registry from .yarnrc.yml)",
			project: "yarn-v4",
			configureRegistry: func(t *testing.T, tempDirPath string, config *config.ServerDetails) {
				appendToFile(t, filepath.Join(tempDirPath, ".yarnrc.yml"), fmt.Sprintf("\nnpmRegistryServer: \"%sapi/npm/npms/\"\n", config.ArtifactoryUrl))
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "yarn", tc.project))
			defer cleanUp()
			// Drop any committed lockfile so 'jf ca' must run the resolution-only plugin
			// (building yarn.lock from the mock packuments rather than reading a fresh lock).
			if err := os.Remove(filepath.Join(tempDirPath, "yarn.lock")); err != nil && !os.IsNotExist(err) {
				require.NoError(t, err)
			}

			expectedRequest := map[string]bool{
				"/api/npm/npms/json/-/json-9.0.6.tgz": false,
				"/api/npm/npms/xml/-/xml-1.0.1.tgz":   false,
			}
			requestToFail := map[string]bool{
				"/api/npm/npms/xml/-/xml-1.0.1.tgz": false,
			}
			serverMock, config := yarnCurationServer(t, expectedRequest, requestToFail)
			defer serverMock.Close()

			cleanUpJfrogHome, err := coreTests.SetJfrogHome()
			assert.NoError(t, err)
			defer cleanUpJfrogHome()

			config.User = "admin"
			config.Password = "password"
			config.ServerId = "test"
			configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false)
			assert.NoError(t, configCmd.Run())

			tc.configureRegistry(t, tempDirPath, config)

			localXrayCli := securityTests.PlatformCli.WithoutCredentials()
			workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
			output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)
			expectedResp := getYarnCurationExpectedResponse(config)
			var got []curation.PackageStatus
			bracketIndex := strings.Index(output, "[")
			require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
			err = json.Unmarshal([]byte(output[bracketIndex:]), &got)
			assert.NoError(t, err)
			assert.Equal(t, expectedResp, got)
			for k, v := range expectedRequest {
				assert.Truef(t, v, "didn't receive expected probe for package url %s", k)
			}
		})
	}
}

// TestYarnV2CurationAudit: V2 has no lockfile-only mode, so a blocked package aborts the
// install before yarn.lock is written, and enforcement falls to the direct-dep probe fallback
// instead of the post-resolution HEAD-walker.
func TestYarnV2CurationAudit(t *testing.T) {
	integration.InitCurationTest(t)

	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "yarn", "yarn-v2"))
	defer cleanUp()

	serverMock, config := yarnV2CurationServer(t, "xml", "1.0.1", "json", "9.0.6")
	defer serverMock.Close()

	cleanUpJfrogHome, err := coreTests.SetJfrogHome()
	assert.NoError(t, err)
	defer cleanUpJfrogHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false)
	assert.NoError(t, configCmd.Run())

	// V2 resolves the registry natively from .yarnrc.yml, like V3/V4 — no 'jf yarn-config' required.
	// Yarn Berry only accepts a plain-http registry when its host is whitelisted.
	appendToFile(t, filepath.Join(tempDirPath, ".yarnrc.yml"), fmt.Sprintf(
		"\nnpmRegistryServer: \"%sapi/npm/npms/\"\nunsafeHttpWhitelist:\n  - \"127.0.0.1\"\n  - \"localhost\"\n",
		config.ArtifactoryUrl))

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
	output, cliErr := localXrayCli.RunCliCmdWithOutputs(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)

	require.Error(t, cliErr,
		"V2 has no lockfile-only mode; a blocked direct dependency must abort the install and "+
			"surface as a command error, not a clean JSON report like V3/V4 produce")
	assert.Contains(t, cliErr.Error(), "V2 has no lockfile-only install mode",
		"expected the V2-specific branch of curationNoLockfileError")
	assert.NotContains(t, cliErr.Error(), "did not surface the blocked package",
		"xml is a direct dependency and should be found by the probe — the transitive-fallback "+
			"branch firing instead would mean the probe missed a package it should have caught")
	assert.Contains(t, output, "xml",
		"the blocked direct dependency should be named in the printed JSON table")

	_, statErr := os.Stat(filepath.Join(tempDirPath, "yarn.lock"))
	assert.True(t, os.IsNotExist(statErr), "yarn.lock must not be written when a direct dependency is blocked under V2")
}

// buildFakeNpmTarball builds a minimal npm tarball with a real checksum, since V2's real
// install (unlike V3/V4's resolve-only plugin) actually downloads and verifies it.
func buildFakeNpmTarball(t *testing.T, name, version string) (data []byte, shasum string) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	files := map[string]string{
		"package/package.json": fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js"}`, name, version),
		"package/index.js":     "module.exports = {};\n",
	}
	for fname, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: fname, Mode: 0o644, Size: int64(len(content))}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	data = buf.Bytes()
	sum := sha1.Sum(data) // #nosec G401 -- matches npm's dist.shasum format so yarn's real download/verify path succeeds
	return data, hex.EncodeToString(sum[:])
}

// yarnV2CurationServer serves a real tarball for cleanPkg (V2 actually fetches it) and a 403 for blockedPkg.
func yarnV2CurationServer(t *testing.T, blockedPkg, blockedVersion, cleanPkg, cleanVersion string) (*httptest.Server, *config.ServerDetails) {
	cleanTarball, cleanShasum := buildFakeNpmTarball(t, cleanPkg, cleanVersion)
	cleanTarballPath := fmt.Sprintf("/%s/-/%s-%s.tgz", cleanPkg, cleanPkg, cleanVersion)
	blockedTarballPath := fmt.Sprintf("/%s/-/%s-%s.tgz", blockedPkg, blockedPkg, blockedVersion)
	var registryBase string
	serverMock, serverConfig, _ := commonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			if strings.HasSuffix(r.URL.Path, blockedTarballPath) {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		case http.MethodGet:
			switch {
			case r.RequestURI == "/api/system/version":
				_, err := w.Write([]byte(`{"version": "7.82.0"}`))
				require.NoError(t, err)
				return
			case r.RequestURI == "/api/v1/system/version":
				_, err := w.Write([]byte(`{"xray_version": "3.92.0"}`))
				require.NoError(t, err)
				return
			case r.RequestURI == "/api/npm/auth":
				_, err := w.Write([]byte("_auth = YWRtaW46cGFzc3dvcmQ=\nalways-auth = true\n"))
				require.NoError(t, err)
				return
			case r.RequestURI == "/api/repositories/npms":
				_, err := w.Write([]byte(`{"key":"npms","rclass":"remote","packageType":"npm"}`))
				require.NoError(t, err)
				return
			case strings.HasSuffix(r.URL.Path, blockedTarballPath):
				w.WriteHeader(http.StatusForbidden)
				_, err := w.Write([]byte(curationBlockedTarballResponse))
				require.NoError(t, err)
				return
			case strings.HasSuffix(r.URL.Path, cleanTarballPath):
				w.Header().Set("Content-Type", "application/octet-stream")
				_, err := w.Write(cleanTarball)
				require.NoError(t, err)
				return
			case strings.HasSuffix(r.URL.Path, "/"+cleanPkg):
				_, err := fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":%q},"versions":{%q:{"name":%q,"version":%q,"dist":{"shasum":%q,"tarball":"%s%s/-/%s-%s.tgz"}}}}`,
					cleanPkg, cleanVersion, cleanVersion, cleanPkg, cleanVersion, cleanShasum, registryBase, cleanPkg, cleanPkg, cleanVersion)
				require.NoError(t, err)
				return
			case strings.HasSuffix(r.URL.Path, "/"+blockedPkg):
				_, err := fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":%q},"versions":{%q:{"name":%q,"version":%q,"dist":{"shasum":"97e0d0e9603c6ffd00fbf5419b3f48a6f4e0c7d9","tarball":"%s%s/-/%s-%s.tgz"}}}}`,
					blockedPkg, blockedVersion, blockedVersion, blockedPkg, blockedVersion, registryBase, blockedPkg, blockedPkg, blockedVersion)
				require.NoError(t, err)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
	registryBase = serverConfig.ArtifactoryUrl + "api/npm/npms/"
	return serverMock, serverConfig
}

// appendToFile appends content to the file at path, creating it if it does not exist.
func appendToFile(t *testing.T, path, content string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	_, err = f.WriteString(content)
	require.NoError(t, err)
}

func getYarnCurationExpectedResponse(config *config.ServerDetails) []curation.PackageStatus {
	return []curation.PackageStatus{
		{
			Action:            "blocked",
			PackageName:       "xml",
			PackageVersion:    "1.0.1",
			BlockedPackageUrl: config.ArtifactoryUrl + "api/npm/npms/xml/-/xml-1.0.1.tgz",
			BlockingReason:    curation.BlockingReasonPolicy,
			ParentName:        "xml",
			ParentVersion:     "1.0.1",
			DepRelation:       "direct",
			PkgType:           "yarn",
			Policy: []curation.Policy{
				{Policy: "pol1", Condition: "cond1", Explanation: "explanation", Recommendation: "recommendation"},
				{Policy: "pol2", Condition: "cond2", Explanation: "explanation2", Recommendation: "recommendation2"},
			},
		},
	}
}

// curationBlockedTarballResponse is the Artifactory curation 403 body returned for a
// blocked tarball GET; the policy/condition tuples are parsed into PackageStatus.Policy.
const curationBlockedTarballResponse = "{\n    \"errors\": [\n        {\n            \"status\": 403,\n            " +
	"\"message\": \"Package download was blocked by JFrog Packages " +
	"Curation service due to the following policies violated {pol1, cond1, explanation, recommendation}, {pol2, cond2, explanation2, recommendation2}\"\n        }\n    ]\n}"

// yarnCurationServer mocks an Artifactory npm registry for the yarn curation tests. It
// serves npm packuments so 'yarn jfrog-yarn-resolve-lockfile' can resolve the graph from
// metadata without downloading tarballs, the version endpoints jf ca queries, and the
// curation HEAD/GET tarball probes (returning a policy-violation 403 for blocked tarballs).
func yarnCurationServer(t *testing.T, expectedRequest, requestToFail map[string]bool) (*httptest.Server, *config.ServerDetails) {
	mapLock := sync.Mutex{}
	// registryBase is the mock's own npm registry URL; it is set right after the
	// server is created (before any request is served) and used to build the
	// packument tarball URLs. Deriving it from the server URL rather than the
	// request's Host header avoids reflecting untrusted input into the response.
	var registryBase string
	serverMock, serverConfig, _ := commonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			mapLock.Lock()
			if _, exist := expectedRequest[r.RequestURI]; exist {
				expectedRequest[r.RequestURI] = true
			}
			mapLock.Unlock()
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
			}
		case http.MethodGet:
			switch r.RequestURI {
			case "/api/system/version":
				_, err := w.Write([]byte(`{"version": "7.82.0"}`))
				require.NoError(t, err)
				return
			case "/api/v1/system/version":
				_, err := w.Write([]byte(`{"xray_version": "3.92.0"}`))
				require.NoError(t, err)
				return
			case "/api/npm/auth":
				// Hit by GetYarnAuthDetails when curation falls back to 'jf c' server
				// credentials (no token in .yarnrc.yml) to inject auth into the yarn subprocess.
				_, err := w.Write([]byte("_auth = YWRtaW46cGFzc3dvcmQ=\nalways-auth = true\n"))
				require.NoError(t, err)
				return
			case "/api/repositories/npms":
				// Hit by GetYarnAuthDetails's repo-exists check, same fallback-auth path as above.
				_, err := w.Write([]byte(`{"key":"npms","rclass":"remote","packageType":"npm"}`))
				require.NoError(t, err)
				return
			}
			// Blocked tarball GET (issued by the HEAD-walker after the 403 HEAD): return
			// the curation policy message so the package is reported as blocked-by-policy.
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
				_, err := w.Write([]byte(curationBlockedTarballResponse))
				require.NoError(t, err)
				return
			}
			// npm packument lookup (resolve-only plugin); tarball GETs contain "/-/".
			if body := yarnPackument(r.URL.Path, registryBase); body != "" {
				_, err := w.Write([]byte(body))
				require.NoError(t, err)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
	registryBase = serverConfig.ArtifactoryUrl + "api/npm/npms/"
	return serverMock, serverConfig
}

// yarnPackument returns the npm packument JSON for the xml/json fixtures, or "" when the
// path is not a known packument lookup. The tarball URL uses base (the mock server's own
// registry URL) so it points at the running mock without reflecting request input.
func yarnPackument(reqPath, base string) string {
	if strings.Contains(reqPath, "/-/") {
		return ""
	}
	switch {
	case strings.HasSuffix(reqPath, "/api/npm/npms/xml"):
		return fmt.Sprintf(`{"name":"xml","dist-tags":{"latest":"1.0.1"},"versions":{"1.0.1":{"name":"xml","version":"1.0.1","dist":{"shasum":"97e0d0e9603c6ffd00fbf5419b3f48a6f4e0c7d9","tarball":"%sxml/-/xml-1.0.1.tgz"}}}}`, base)
	case strings.HasSuffix(reqPath, "/api/npm/npms/json"):
		return fmt.Sprintf(`{"name":"json","dist-tags":{"latest":"9.0.6"},"versions":{"9.0.6":{"name":"json","version":"9.0.6","bin":{"json":"./lib/json.js"},"dist":{"shasum":"0f53b0b2f48d1c7e54f3c00c4f5b3c8f0e6d4d0a","tarball":"%sjson/-/json-9.0.6.tgz"}}}}`, base)
	}
	return ""
}

func getCurationExpectedResponse(config *config.ServerDetails) []curation.PackageStatus {
	expectedResp := []curation.PackageStatus{
		{
			Action:            "blocked",
			PackageName:       "xml",
			PackageVersion:    "1.0.1",
			BlockedPackageUrl: config.ArtifactoryUrl + "api/npm/npms/xml/-/xml-1.0.1.tgz",
			BlockingReason:    curation.BlockingReasonPolicy,
			ParentName:        "xml",
			ParentVersion:     "1.0.1",
			DepRelation:       "direct",
			PkgType:           "npm",
			Policy: []curation.Policy{
				{
					Policy:         "pol1",
					Condition:      "cond1",
					Explanation:    "explanation",
					Recommendation: "recommendation",
				},
				{
					Policy:         "pol2",
					Condition:      "cond2",
					Explanation:    "explanation2",
					Recommendation: "recommendation2",
				},
			},
		},
	}
	return expectedResp
}

func TestDockerCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	if securityTests.ContainerRegistry == nil || *securityTests.ContainerRegistry == "" || runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t.Skip("Skipping Docker curation test - container registry not configured")
	}
	cleanUp := integration.UseTestHomeWithDefaultXrayConfig(t)
	defer cleanUp()

	testImage := fmt.Sprintf("%s/%s/%s", *securityTests.ContainerRegistry, "docker-curation", "bitnami/kubectl")

	output := securityTests.PlatformCli.WithoutCredentials().RunCliCmdWithOutput(t, "curation-audit",
		"--image="+testImage,
		"--format="+string(format.Json))
	bracketIndex := strings.Index(output, "[")
	require.GreaterOrEqual(t, bracketIndex, 0, "Expected JSON array in output, got: %s", output)

	var results []curation.PackageStatus
	err := json.Unmarshal([]byte(output[bracketIndex:]), &results)
	require.NoError(t, err)

	require.NotEmpty(t, results, "Expected at least one blocked package")
	assert.Equal(t, "blocked", results[0].Action)
	assert.Equal(t, "bitnami/kubectl", results[0].PackageName)
	assert.Equal(t, curation.BlockingReasonPolicy, results[0].BlockingReason)
	require.NotEmpty(t, results[0].Policy, "Expected at least one policy violation")
	assert.Equal(t, "Image is not Docker Hub official", results[0].Policy[0].Condition)
}

func TestPoetryCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	const repo = "pypi-curation"
	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "python", "poetry", "poetry-curation-project"))
	defer cleanUp()

	blockedURL := "/api/pypi/" + repo + "/packages/aa/urllib3-1.26.20-py2.py3-none-any.whl"
	expectedRequest := map[string]bool{blockedURL: false}
	requestToFail := map[string]bool{blockedURL: false}
	// The href carries a #sha256 fragment (PEP 503) plus data-core-metadata (PEP 658/714),
	// so a real 'poetry lock' trusts the declared hash and fetches only the metadata sidecar
	// to resolve dependency info — it never downloads the (nonexistent, curation-blocked)
	// wheel itself. Verification of the hash only happens at install time, which
	// curation-audit never reaches.
	serverMock, config := curationServer(t, expectedRequest, requestToFail, map[string]string{
		"urllib3": `<a href="../../packages/aa/urllib3-1.26.20-py2.py3-none-any.whl#sha256=` +
			strings.Repeat("0", 64) + `" data-core-metadata="true">urllib3-1.26.20-py2.py3-none-any.whl</a>`,
	})
	defer serverMock.Close()

	cleanUpHome := integration.UseTestHomeWithDefaultXrayConfig(t)
	defer cleanUpHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	config.XrayUrl = config.Url
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false).SetMakeDefault(true)
	assert.NoError(t, configCmd.Run())

	appendToFile(t, filepath.Join(tempDirPath, "pyproject.toml"),
		fmt.Sprintf("\n[[tool.poetry.source]]\nname = \"pypi-curation\"\nurl = \"%sapi/pypi/%s/simple\"\n", config.ArtifactoryUrl, repo))

	// The user's Poetry cache must be left exactly as it was: nothing is added, changed or removed.
	userPoetryCache := t.TempDir()
	writeFileForTest(t, filepath.Join(userPoetryCache, "cache", "repositories", "pypi-curation", "release-info"), "user data")
	t.Setenv("POETRY_CACHE_DIR", userPoetryCache)
	userCacheBefore := snapshotTree(t, userPoetryCache)

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
	output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)
	assert.Equal(t, userCacheBefore, snapshotTree(t, userPoetryCache), "jf ca must not touch the user's Poetry cache")

	expectedResp := getPoetryCurationExpectedResponse(config, repo)
	var got []curation.PackageStatus
	bracketIndex := strings.Index(output, "[")
	require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
	err := json.Unmarshal([]byte(output[bracketIndex:]), &got)
	assert.NoError(t, err)
	assert.Equal(t, expectedResp, got)
	for k, v := range expectedRequest {
		assert.Truef(t, v, "didn't receive expected HEAD request for package url %s", k)
	}
}

// snapshotTree returns every folder and file under dir with its content, to compare a folder before and after a run.
func snapshotTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		require.NoError(t, err)
		if entry.IsDir() {
			snapshot[path+"/"] = ""
			return nil
		}
		content, readErr := os.ReadFile(path) // #nosec G122 -- test helper walking a t.TempDir() it created, no attacker-controlled paths
		require.NoError(t, readErr)
		snapshot[path] = string(content)
		return nil
	}))
	return snapshot
}

func writeFileForTest(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func getPoetryCurationExpectedResponse(config *config.ServerDetails, repo string) []curation.PackageStatus {
	return []curation.PackageStatus{
		{
			Action:            "blocked",
			PackageName:       "urllib3",
			PackageVersion:    "1.26.20",
			BlockedPackageUrl: config.ArtifactoryUrl + "api/pypi/" + repo + "/packages/aa/urllib3-1.26.20-py2.py3-none-any.whl",
			BlockingReason:    curation.BlockingReasonPolicy,
			ParentName:        "urllib3",
			ParentVersion:     "1.26.20",
			DepRelation:       "direct",
			PkgType:           "poetry",
			Policy: []curation.Policy{
				{Policy: "pol1", Condition: "cond1", Explanation: "explanation", Recommendation: "recommendation"},
				{Policy: "pol2", Condition: "cond2", Explanation: "explanation2", Recommendation: "recommendation2"},
			},
		},
	}
}

// TestUvCurationAudit exercises 'jf curation-audit' end-to-end for uv. With no uv.lock
// present, 'jf ca' runs 'uv lock' against the mock's curation pass-through endpoint,
// resolving pexpect + ptyprocess from synthetic PEP 503/658 responses (see
// uvCurationServer). The curation HEAD-walker then probes the plain download URL
// recorded in the generated uv.lock and reports the blocked package as PkgType "uv".
func TestUvCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	const repo = "pypi-curation"
	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "python", "uv", "uv-curation-project"))
	defer cleanUp()

	blockedURL := "/api/pypi/" + repo + "/packages/pexpect-4.8.0-py2.py3-none-any.whl"
	expectedRequest := map[string]bool{blockedURL: false}
	requestToFail := map[string]bool{blockedURL: false}
	serverMock, config := uvCurationServer(t, expectedRequest, requestToFail)
	defer serverMock.Close()

	cleanUpHome := integration.UseTestHomeWithDefaultXrayConfig(t)
	defer cleanUpHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	config.XrayUrl = config.Url
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false).SetMakeDefault(true)
	assert.NoError(t, configCmd.Run())

	appendToFile(t, filepath.Join(tempDirPath, "pyproject.toml"),
		fmt.Sprintf("\n[[tool.uv.index]]\nurl = \"%sapi/pypi/%s/simple\"\n", config.ArtifactoryUrl, repo))

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
	output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)

	expectedResp := getUvCurationExpectedResponse(config, repo)
	var got []curation.PackageStatus
	bracketIndex := strings.Index(output, "[")
	require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
	err := json.Unmarshal([]byte(output[bracketIndex:]), &got)
	assert.NoError(t, err)
	assert.Equal(t, expectedResp, got)
	for k, v := range expectedRequest {
		assert.Truef(t, v, "didn't receive expected HEAD request for package url %s", k)
	}
}

func getUvCurationExpectedResponse(config *config.ServerDetails, repo string) []curation.PackageStatus {
	return []curation.PackageStatus{
		{
			Action:            "blocked",
			PackageName:       "pexpect",
			PackageVersion:    "4.8.0",
			BlockedPackageUrl: config.ArtifactoryUrl + "api/pypi/" + repo + "/packages/pexpect-4.8.0-py2.py3-none-any.whl",
			BlockingReason:    curation.BlockingReasonPolicy,
			ParentName:        "pexpect",
			ParentVersion:     "4.8.0",
			DepRelation:       "direct",
			PkgType:           "uv",
			Policy: []curation.Policy{
				{Policy: "pol1", Condition: "cond1", Explanation: "explanation", Recommendation: "recommendation"},
				{Policy: "pol2", Condition: "cond2", Explanation: "explanation2", Recommendation: "recommendation2"},
			},
		},
	}
}

// uvSimplePackage holds the fixed pexpect/ptyprocess synthetic PyPI package data that
// the uv curation test resolves against.
type uvSimplePackage struct {
	name, version, sha256, requiresDist string
}

var uvSimplePackages = map[string]uvSimplePackage{
	"pexpect":    {name: "pexpect", version: "4.8.0", sha256: "0b48a55dcb3c05f3329815901ea4fc1537514d6ba867a152b581d69ae3710937", requiresDist: "Requires-Dist: ptyprocess (>=0.5)\n"},
	"ptyprocess": {name: "ptyprocess", version: "0.7.0", sha256: "4b41f3967fce3af57cc7e94b888626c18bf37a083e3651ca8feeb66d492fef35"},
}

func (p uvSimplePackage) wheelName() string {
	return fmt.Sprintf("%s-%s-py2.py3-none-any.whl", p.name, p.version)
}

// simpleIndexHtml is a minimal PEP 503 simple-index page for p, advertising PEP 658
// so 'uv lock' fetches the metadata sidecar below instead of the wheel itself.
func (p uvSimplePackage) simpleIndexHtml() string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html><head><title>Simple index</title><meta name="api-version" value="2" /></head>
<body><a href="../../packages/%s#sha256=%s" data-core-metadata="true">%s</a></body></html>`,
		p.wheelName(), p.sha256, p.wheelName())
}

// coreMetadata is p's PEP 658 sidecar: just enough METADATA (Name/Version/Requires-Dist)
// for uv to resolve the dependency graph.
func (p uvSimplePackage) coreMetadata() string {
	return fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\n%s", p.name, p.version, p.requiresDist)
}

// uvCurationServer mocks Artifactory's PyPI curation pass-through for a real 'uv lock'
// subprocess to resolve against, serving synthetic PEP 503/658 responses.
func uvCurationServer(t *testing.T, expectedRequest, requestToFail map[string]bool) (*httptest.Server, *config.ServerDetails) {
	mapLock := sync.Mutex{}
	serverMock, serverConfig, _ := commonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			mapLock.Lock()
			if _, exist := expectedRequest[r.RequestURI]; exist {
				expectedRequest[r.RequestURI] = true
			}
			mapLock.Unlock()
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
			}
		case http.MethodGet:
			switch r.RequestURI {
			case "/api/system/version":
				_, err := w.Write([]byte(`{"version": "7.82.0"}`))
				require.NoError(t, err)
				return
			case "/api/v1/system/version":
				_, err := w.Write([]byte(`{"xray_version": "3.92.0"}`))
				require.NoError(t, err)
				return
			}
			if strings.Contains(r.RequestURI, "api/curation/audit") {
				for _, pkg := range uvSimplePackages {
					if strings.HasSuffix(r.RequestURI, "/simple/"+pkg.name+"/") {
						_, err := w.Write([]byte(pkg.simpleIndexHtml()))
						require.NoError(t, err)
						return
					}
					if strings.HasSuffix(r.RequestURI, "/"+pkg.wheelName()+".metadata") {
						_, err := w.Write([]byte(pkg.coreMetadata()))
						require.NoError(t, err)
						return
					}
				}
			}
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
				_, err := w.Write([]byte(curationBlockedTarballResponse))
				require.NoError(t, err)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return serverMock, serverConfig
}

// TestPipenvCurationAudit drives a real 'pipenv install -d'. The mock's empty simple
// index makes pip's resolver report the pin as not found, exercising the CVS-fallback
// path (metadata API + HEAD/GET probe) rather than a direct install-time 403.
func TestPipenvCurationAudit(t *testing.T) {
	integration.InitCurationTest(t)
	const repo = "pypi-curation"
	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "python", "pipenv", "pipenv-curation-project"))
	defer cleanUp()

	// Isolate from the test machine's real pip.conf so resolution falls through to Pipfile.
	t.Setenv("PIP_CONFIG_FILE", filepath.Join(t.TempDir(), "nonexistent-pip.conf"))

	blockedURL := "/api/pypi/" + repo + "/packages/aa/urllib3-1.26.20-py2.py3-none-any.whl"
	expectedRequest := map[string]bool{blockedURL: false}
	requestToFail := map[string]bool{blockedURL: false}
	serverMock, config := pipenvCurationServer(t, repo, expectedRequest, requestToFail)
	defer serverMock.Close()

	cleanUpHome := integration.UseTestHomeWithDefaultXrayConfig(t)
	defer cleanUpHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	config.XrayUrl = config.Url
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false).SetMakeDefault(true)
	assert.NoError(t, configCmd.Run())

	// Native detection: Pipenv reads the repo straight from Pipfile [[source]].
	rewritePipfileSourceURL(t, filepath.Join(tempDirPath, "Pipfile"), config.ArtifactoryUrl+"api/pypi/"+repo+"/simple")

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
	output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)

	expectedResp := getPipenvCurationExpectedResponse(config, repo)
	var got []curation.PackageStatus
	bracketIndex := strings.Index(output, "[")
	require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
	err := json.Unmarshal([]byte(output[bracketIndex:]), &got)
	assert.NoError(t, err)
	assert.Equal(t, expectedResp, got)
	for k, v := range expectedRequest {
		assert.Truef(t, v, "didn't receive expected HEAD request for package url %s", k)
	}
}

// TestPipenvCurationAuditDryRun runs 'jf ca' with the real pipenv against a mock server.
// The project has no Pipfile.lock, and one of its packages is blocked.
func TestPipenvCurationAuditDryRun(t *testing.T) {
	integration.InitCurationTest(t)
	const repo = "pypi-curation"
	tempDirPath, cleanUp := securityTestUtils.CreateTestProjectEnvAndChdir(t, filepath.Join(filepath.FromSlash(securityTests.GetTestResourcesPath()), "projects", "package-managers", "python", "pipenv", "pipenv-curation-dry-run-project"))
	defer cleanUp()

	t.Setenv("PIP_CONFIG_FILE", filepath.Join(t.TempDir(), "nonexistent-pip.conf"))

	blockedURL := "/api/pypi/" + repo + "/packages/pexpect-4.8.0-py2.py3-none-any.whl"
	expectedRequest := map[string]bool{blockedURL: false}
	requestToFail := map[string]bool{blockedURL: false}
	serverMock, config := uvCurationServer(t, expectedRequest, requestToFail)
	defer serverMock.Close()
	// uvCurationServer has only the curation path, so serve the regular index here too.
	uvHandler := serverMock.Config.Handler
	serverMock.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.RequestURI, "/api/pypi/"+repo+"/simple/") {
			r.RequestURI = "/api/curation/audit" + r.RequestURI
		}
		uvHandler.ServeHTTP(w, r)
	})

	cleanUpHome := integration.UseTestHomeWithDefaultXrayConfig(t)
	defer cleanUpHome()

	config.User = "admin"
	config.Password = "password"
	config.ServerId = "test"
	config.XrayUrl = config.Url
	configCmd := commonCommands.NewConfigCommand(commonCommands.AddOrEdit, config.ServerId).SetDetails(config).SetUseBasicAuthOnly(true).SetInteractive(false).SetMakeDefault(true)
	assert.NoError(t, configCmd.Run())

	rewritePipfileSourceURL(t, filepath.Join(tempDirPath, "Pipfile"), config.ArtifactoryUrl+"api/pypi/"+repo+"/simple")

	localXrayCli := securityTests.PlatformCli.WithoutCredentials()
	workingDirsFlag := fmt.Sprintf("--working-dirs=%s", tempDirPath)
	output := localXrayCli.RunCliCmdWithOutput(t, "curation-audit", "--format="+string(format.Json), workingDirsFlag)

	expectedResp := getUvCurationExpectedResponse(config, repo)
	expectedResp[0].PkgType = "pipenv"
	var got []curation.PackageStatus
	bracketIndex := strings.Index(output, "[")
	require.Less(t, 0, bracketIndex, "Unexpected Curation output with missing '['")
	err := json.Unmarshal([]byte(output[bracketIndex:]), &got)
	assert.NoError(t, err)
	assert.Equal(t, expectedResp, got)
	for k, v := range expectedRequest {
		assert.Truef(t, v, "didn't receive expected HEAD request for package url %s", k)
	}
	assert.NoFileExists(t, filepath.Join(tempDirPath, "Pipfile.lock"), "the lock is made in jf's temp copy, not in the project")
}

// rewritePipfileSourceURL points the fixture's placeholder [[source]] url at the mock.
func rewritePipfileSourceURL(t *testing.T, pipfilePath, newURL string) {
	const placeholder = "http://replace-with-mock-server.invalid/api/pypi/pypi-curation/simple"
	content, err := os.ReadFile(pipfilePath) // #nosec G304 -- test fixture path built from t.TempDir()
	require.NoError(t, err)
	updated := strings.Replace(string(content), placeholder, newURL, 1)
	require.NotEqual(t, string(content), updated, "placeholder source URL not found in fixture Pipfile")
	require.NoError(t, os.WriteFile(pipfilePath, []byte(updated), 0600)) // #nosec G703 -- test fixture path built from t.TempDir()
}

func getPipenvCurationExpectedResponse(config *config.ServerDetails, repo string) []curation.PackageStatus {
	return []curation.PackageStatus{
		{
			Action:            "blocked",
			PackageName:       "urllib3",
			PackageVersion:    "1.26.20",
			BlockedPackageUrl: config.ArtifactoryUrl + "api/pypi/" + repo + "/packages/aa/urllib3-1.26.20-py2.py3-none-any.whl",
			BlockingReason:    curation.BlockingReasonPolicy,
			ParentName:        "urllib3",
			ParentVersion:     "1.26.20",
			DepRelation:       "direct",
			PkgType:           "pipenv",
			Policy: []curation.Policy{
				{Policy: "pol1", Condition: "cond1", Explanation: "explanation", Recommendation: "recommendation"},
				{Policy: "pol2", Condition: "cond2", Explanation: "explanation2", Recommendation: "recommendation2"},
			},
		},
	}
}

// pipenvCurationServer serves version checks, an empty simple index (forces the
// CVS-fallback path), the metadata API it uses, and HEAD/GET blocked-download probes.
func pipenvCurationServer(t *testing.T, repo string, expectedRequest, requestToFail map[string]bool) (*httptest.Server, *config.ServerDetails) {
	mapLock := sync.Mutex{}
	metadataPath := "/api/pypi/" + repo + "/pypi/urllib3/1.26.20/json"
	serverMock, serverConfig, _ := commonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			mapLock.Lock()
			if _, exist := expectedRequest[r.RequestURI]; exist {
				expectedRequest[r.RequestURI] = true
			}
			mapLock.Unlock()
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
			}
		case http.MethodGet:
			switch {
			case r.RequestURI == "/api/system/version":
				_, err := w.Write([]byte(`{"version": "7.82.0"}`))
				require.NoError(t, err)
			case r.RequestURI == "/api/v1/system/version":
				_, err := w.Write([]byte(`{"xray_version": "3.92.0"}`))
				require.NoError(t, err)
			case r.RequestURI == metadataPath:
				_, err := w.Write([]byte(`{"urls": [{"packagetype": "bdist_wheel", ` +
					`"url": "https://files.pythonhosted.org/packages/aa/urllib3-1.26.20-py2.py3-none-any.whl"}]}`))
				require.NoError(t, err)
			case strings.Contains(r.URL.Path, "/simple/"):
				// Empty index: pip's resolver reports urllib3==1.26.20 as not found.
				_, err := w.Write([]byte(`<html><body></body></html>`))
				require.NoError(t, err)
			default:
				if _, exist := requestToFail[r.RequestURI]; exist {
					w.WriteHeader(http.StatusForbidden)
					_, err := w.Write([]byte(curationBlockedTarballResponse))
					require.NoError(t, err)
				}
			}
		}
	})
	return serverMock, serverConfig
}

func curationServer(t *testing.T, expectedRequest map[string]bool, requestToFail map[string]bool, simpleIndex ...map[string]string) (*httptest.Server, *config.ServerDetails) {
	mapLockReadWrite := sync.Mutex{}
	var index map[string]string
	if len(simpleIndex) > 0 {
		index = simpleIndex[0]
	}
	serverMock, config, _ := commonTests.CreateRtRestsMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			mapLockReadWrite.Lock()
			if _, exist := expectedRequest[r.RequestURI]; exist {
				expectedRequest[r.RequestURI] = true
			}
			mapLockReadWrite.Unlock()
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		if r.Method == http.MethodGet {
			if r.RequestURI == "/api/system/version" {
				_, err := w.Write([]byte(`{"version": "7.82.0"}`))
				require.NoError(t, err)
				return
			}
			if r.RequestURI == "/api/v1/system/version" {
				_, err := w.Write([]byte(`{"xray_version": "3.92.0"}`))
				require.NoError(t, err)
				return
			}
			for name, href := range index {
				if strings.HasSuffix(r.URL.Path, "/simple/"+name+"/") {
					_, err := w.Write([]byte("<html><body>" + href + "</body></html>"))
					require.NoError(t, err)
					return
				}
			}
			// PEP 658/714 metadata sidecar: the href above advertises data-core-metadata,
			// so a real 'poetry lock' fetches only this file to resolve dependency info —
			// it never downloads the (curation-blocked, nonexistent) wheel itself.
			if strings.HasSuffix(r.URL.Path, ".whl.metadata") {
				wheelName := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".whl.metadata")
				parts := strings.SplitN(wheelName, "-", 3)
				if len(parts) >= 2 {
					// parts come from a URL this same test process constructs (via appendToFile
					// above) against its own loopback-only mock server, not untrusted input.
					_, err := fmt.Fprintf(w, "Metadata-Version: 2.1\nName: %s\nVersion: %s\n", parts[0], parts[1]) // #nosec G705
					require.NoError(t, err)
					return
				}
			}
			if _, exist := requestToFail[r.RequestURI]; exist {
				w.WriteHeader(http.StatusForbidden)
				_, err := w.Write([]byte("{\n    \"errors\": [\n        {\n            \"status\": 403,\n            " +
					"\"message\": \"Package download was blocked by JFrog Packages " +
					"Curation service due to the following policies violated {pol1, cond1, explanation, recommendation}, {pol2, cond2, explanation2, recommendation2}\"\n        }\n    ]\n}"))
				require.NoError(t, err)
			}
		}
	})
	return serverMock, config
}
