package npm

import (
	"crypto/sha1" // #nosec G505 -- test helper mirroring the production identifier.
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	bibuildutils "github.com/jfrog/build-info-go/build/utils"
	buildinfo "github.com/jfrog/build-info-go/entities"
	biutils "github.com/jfrog/build-info-go/utils"
	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/tests"
	"github.com/jfrog/jfrog-cli-security/sca/bom/buildinfo/technologies"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With no credentials, curation sets npm_config_registry to the repo and restores its previous value afterwards.
func TestConfigNpmResolutionServerAnonymousCuration(t *testing.T) {
	testCases := []struct {
		name     string
		previous *string
	}{
		{name: "no previous registry"},
		{name: "previous registry restored", previous: func() *string { s := "https://registry.example.com/"; return &s }()},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.previous != nil {
				t.Setenv(npmConfigRegistryEnv, *tc.previous)
			} else {
				t.Setenv(npmConfigRegistryEnv, "")
				require.NoError(t, os.Unsetenv(npmConfigRegistryEnv))
			}
			params := &technologies.BuildInfoBomGeneratorParams{
				IsCurationCmd:          true,
				DependenciesRepository: "npm-repo",
				ServerDetails:          &config.ServerDetails{Url: "https://myartifactory.com/", ArtifactoryUrl: "https://myartifactory.com/artifactory/"},
			}

			restore, err := configNpmResolutionServerIfNeeded(params)
			require.NoError(t, err)
			require.NotNil(t, restore)
			assert.Equal(t, "https://myartifactory.com/artifactory/api/npm/npm-repo", os.Getenv(npmConfigRegistryEnv))

			require.NoError(t, restore())
			value, exists := os.LookupEnv(npmConfigRegistryEnv)
			if tc.previous != nil {
				assert.Equal(t, *tc.previous, value)
			} else {
				assert.False(t, exists, "npm_config_registry must be unset after restore")
			}
		})
	}
}

// With a scoped registry already configured (e.g. from a project .npmrc), the anonymous curation
// path must override it too -- otherwise packages under that scope silently bypass curation entirely.
func TestConfigNpmResolutionServerAnonymousCurationOverridesScopedRegistry(t *testing.T) {
	npmExecPath, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm not installed")
	}
	projectDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, "package.json"), []byte(`{"name":"x","version":"1.0.0"}`), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(projectDir, ".npmrc"), []byte("@myscope:registry=https://scoped.example.com/\n"), 0600))
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(projectDir))
	defer func() { require.NoError(t, os.Chdir(wd)) }()

	params := &technologies.BuildInfoBomGeneratorParams{
		IsCurationCmd:          true,
		DependenciesRepository: "npm-repo",
		ServerDetails:          &config.ServerDetails{Url: "https://myartifactory.com/", ArtifactoryUrl: "https://myartifactory.com/artifactory/"},
	}
	restore, err := configNpmResolutionServerIfNeeded(params)
	require.NoError(t, err)
	require.NotNil(t, restore)
	defer func() { require.NoError(t, restore()) }()

	out, err := exec.Command(npmExecPath, "config", "get", "@myscope:registry").Output()
	require.NoError(t, err)
	assert.Equal(t, "https://myartifactory.com/artifactory/api/npm/npm-repo", strings.TrimSpace(string(out)),
		"scoped packages must resolve from the curation repo, not bypass it")
}

func TestIsAnonymousServer(t *testing.T) {
	assert.True(t, isAnonymousServer(&config.ServerDetails{ArtifactoryUrl: "https://myartifactory.com/artifactory/"}))
	assert.False(t, isAnonymousServer(&config.ServerDetails{User: "admin", Password: "pw"}))
	assert.False(t, isAnonymousServer(&config.ServerDetails{AccessToken: "token"}))
	assert.False(t, isAnonymousServer(&config.ServerDetails{User: "admin"}))
	assert.False(t, isAnonymousServer(nil))
}

func TestParseNpmDependenciesList(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("other", "npm"))
	defer cleanUp()
	dependenciesJson, err := os.ReadFile("dependencies.json")
	assert.NoError(t, err)
	var dependencies []buildinfo.Dependency
	err = json.Unmarshal(dependenciesJson, &dependencies)
	assert.NoError(t, err)
	packageInfo := &bibuildutils.PackageInfo{Name: "npmexmaple", Version: "0.1.0"}
	looseEnvifyJsTokens := []*xrayUtils.GraphNode{{Id: "npm://loose-envify:1.4.0", Nodes: []*xrayUtils.GraphNode{{Id: "npm://js-tokens:4.0.0"}}}}
	expectedTree := &xrayUtils.GraphNode{
		Id: "npm://npmexmaple:0.1.0",
		Nodes: []*xrayUtils.GraphNode{
			{Id: "npm://next-auth:4.22.1",
				Nodes: []*xrayUtils.GraphNode{
					{Id: "npm://react-dom:18.2.0", Nodes: []*xrayUtils.GraphNode{
						{Id: "npm://react:18.2.0", Nodes: looseEnvifyJsTokens},
						{Id: "npm://loose-envify:1.4.0", Nodes: []*xrayUtils.GraphNode{{Id: "npm://js-tokens:4.0.0"}}},
						{Id: "npm://scheduler:0.23.0", Nodes: looseEnvifyJsTokens},
					}},
					{Id: "npm://jose:4.14.4", Nodes: []*xrayUtils.GraphNode{}},
					{Id: "npm://react:18.2.0", Nodes: looseEnvifyJsTokens},
					{Id: "npm://uuid:8.3.2", Nodes: []*xrayUtils.GraphNode{}},
					{Id: "npm://openid-client:5.4.2", Nodes: []*xrayUtils.GraphNode{
						{Id: "npm://jose:4.14.4"},
						{Id: "npm://lru-cache:6.0.0", Nodes: []*xrayUtils.GraphNode{{Id: "npm://yallist:4.0.0"}}},
						{Id: "npm://oidc-token-hash:5.0.3", Nodes: []*xrayUtils.GraphNode{}},
						{Id: "npm://object-hash:2.2.0", Nodes: []*xrayUtils.GraphNode{}},
					}},
					{Id: "npm://next:12.0.10", Nodes: []*xrayUtils.GraphNode{
						{Id: "npm://react-dom:18.2.0", Nodes: []*xrayUtils.GraphNode{
							{Id: "npm://react:18.2.0", Nodes: looseEnvifyJsTokens},
							{Id: "npm://loose-envify:1.4.0", Nodes: []*xrayUtils.GraphNode{{Id: "npm://js-tokens:4.0.0"}}},
							{Id: "npm://scheduler:0.23.0", Nodes: looseEnvifyJsTokens}}},
						{Id: "npm://styled-jsx:5.0.0"},
						{Id: "npm://@next/swc-darwin-arm64:12.0.10"},
						{Id: "npm://react:18.2.0", Nodes: looseEnvifyJsTokens},
						{Id: "npm://@next/env:12.0.10"},
						{Id: "npm://caniuse-lite:1.0.30001486"},
						{Id: "npm://postcss:8.4.5", Nodes: []*xrayUtils.GraphNode{
							{Id: "npm://picocolors:1.0.0"},
							{Id: "npm://source-map-js:1.0.2"},
							{Id: "npm://nanoid:3.3.6"},
						}},
						{Id: "npm://use-subscription:1.5.1", Nodes: []*xrayUtils.GraphNode{
							{Id: "npm://object-assign:4.1.1"},
						}},
					}},
					{Id: "npm://@panva/hkdf:1.1.1"},
					{Id: "npm://preact-render-to-string:5.2.6", Nodes: []*xrayUtils.GraphNode{
						{Id: "npm://pretty-format:3.8.0"},
						{Id: "npm://preact:10.13.2"},
					}},
					{Id: "npm://preact:10.13.2"},
					{Id: "npm://@babel/runtime:7.21.5", Nodes: []*xrayUtils.GraphNode{
						{Id: "npm://regenerator-runtime:0.13.11"},
					}},
					{Id: "npm://cookie:0.5.0"},
					{Id: "npm://oauth:0.9.15"},
				}},
			{Id: "npm://next:12.0.10", Nodes: []*xrayUtils.GraphNode{
				{Id: "npm://react-dom:18.2.0", Nodes: []*xrayUtils.GraphNode{
					{Id: "npm://react:18.2.0"},
					{Id: "npm://scheduler:0.23.0"}}},
				{Id: "npm://styled-jsx:5.0.0"},
				{Id: "npm://@next/swc-darwin-arm64:12.0.10"},
				{Id: "npm://react:18.2.0"},
				{Id: "npm://@next/env:12.0.10"},
				{Id: "npm://caniuse-lite:1.0.30001486"},
				{Id: "npm://postcss:8.4.5", Nodes: []*xrayUtils.GraphNode{
					{Id: "npm://picocolors:1.0.0"},
					{Id: "npm://source-map-js:1.0.2"},
					{Id: "npm://nanoid:3.3.6"},
				}},
				{Id: "npm://use-subscription:1.5.1", Nodes: []*xrayUtils.GraphNode{
					{Id: "npm://object-assign:4.1.1"},
				}},
			}},
		},
	}

	xrayDependenciesTree, uniqueDeps := parseNpmDependenciesList(dependencies, packageInfo)
	equals := tests.CompareTree(expectedTree, xrayDependenciesTree)
	if !equals {
		t.Error("expected:", expectedTree.Nodes, "got:", xrayDependenciesTree.Nodes)
	}
	expectedUniqueDeps := []string{xrayDependenciesTree.Id}
	for _, dep := range dependencies {
		expectedUniqueDeps = append(expectedUniqueDeps, techutils.Npm.GetXrayPackageTypeId()+dep.Id)
	}
	assert.ElementsMatch(t, uniqueDeps, expectedUniqueDeps, "First is actual, Second is Expected")

}

func TestIgnoreScripts(t *testing.T) {
	// Create and change directory to test workspace
	_, cleanUp := technologies.CreateTestWorkspace(t, filepath.Join("projects", "package-managers", "npm", "npm-scripts"))
	defer cleanUp()

	// The package.json file contain a postinstall script running an "exit 1" command.
	// Without the "--ignore-scripts" flag, the test will fail.
	_, _, err := BuildDependencyTree(technologies.BuildInfoBomGeneratorParams{})
	assert.NoError(t, err)
}

// This test checks that the tree construction is skipped when the project is not installed and the user prohibited installation
func TestSkipBuildDepTreeWhenInstallForbidden(t *testing.T) {
	testCases := []struct {
		name                        string
		testDir                     string
		installCommand              string
		shouldBeInstalled           bool
		successfulTreeBuiltExpected bool
	}{
		{
			name:                        "not installed | install required - install command",
			testDir:                     filepath.Join("projects", "package-managers", "npm", "npm-no-lock"),
			installCommand:              "npm install",
			shouldBeInstalled:           false,
			successfulTreeBuiltExpected: true,
		},
		{
			name:                        "not installed | install required - install forbidden",
			testDir:                     filepath.Join("projects", "package-managers", "npm", "npm-no-lock"),
			shouldBeInstalled:           false,
			successfulTreeBuiltExpected: false,
		},
		{
			name:                        "installed | install not required",
			testDir:                     filepath.Join("projects", "package-managers", "npm", "npm-project"),
			shouldBeInstalled:           true,
			successfulTreeBuiltExpected: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			dirPath, cleanUp := technologies.CreateTestWorkspace(t, test.testDir)
			defer cleanUp()

			exists, err := fileutils.IsFileExists(filepath.Join(dirPath, "package-lock.json"), false)
			assert.NoError(t, err)

			if !test.shouldBeInstalled && exists {
				err = os.Remove(filepath.Join(dirPath, "package-lock.json"))
				assert.NoError(t, err)
			}

			params := technologies.BuildInfoBomGeneratorParams{SkipAutoInstall: true}
			if test.installCommand != "" {
				splitInstallCommand := strings.Split(test.installCommand, " ")
				params.InstallCommandName = splitInstallCommand[0]
				params.InstallCommandArgs = splitInstallCommand[1:]
			}
			dependencyTrees, uniqueDeps, err := BuildDependencyTree(params)
			if !test.successfulTreeBuiltExpected {
				assert.Nil(t, dependencyTrees)
				assert.Nil(t, uniqueDeps)
				assert.Error(t, err)
				assert.IsType(t, &biutils.ErrProjectNotInstalled{}, err)
			} else {
				assert.NotNil(t, dependencyTrees)
				assert.NotNil(t, uniqueDeps)
				assert.NoError(t, err)
			}
		})
	}
}

func TestBuildNpmAuthTokenKey(t *testing.T) {
	testCases := []struct {
		name        string
		registryUrl string
		expectedKey string
		expectErr   bool
		errContains string
	}{
		{
			name:        "https artifactory registry with trailing slash",
			registryUrl: "https://myrt.jfrog.io/artifactory/api/npm/my-repo/",
			expectedKey: "//myrt.jfrog.io/artifactory/api/npm/my-repo/:_authToken",
		},
		{
			name:        "http artifactory registry without trailing slash",
			registryUrl: "http://myrt.jfrog.io/artifactory/api/npm/my-repo",
			expectedKey: "//myrt.jfrog.io/artifactory/api/npm/my-repo:_authToken",
		},
		{
			name:        "reverse-proxy registry without /artifactory context root",
			registryUrl: "https://npm.company.com/api/npm/my-repo/",
			expectedKey: "//npm.company.com/api/npm/my-repo/:_authToken",
		},
		{
			name:        "registry with port",
			registryUrl: "https://myrt.jfrog.io:8443/artifactory/api/npm/my-repo/",
			expectedKey: "//myrt.jfrog.io:8443/artifactory/api/npm/my-repo/:_authToken",
		},
		{
			name:        "missing scheme separator",
			registryUrl: "myrt.jfrog.io/artifactory/api/npm/my-repo/",
			expectErr:   true,
			errContains: "expected a scheme-prefixed URL",
		},
		{
			name:        "scheme separator only — no host",
			registryUrl: "https://",
			expectErr:   true,
			errContains: "missing host",
		},
		{
			name:        "empty registry",
			registryUrl: "",
			expectErr:   true,
			errContains: "expected a scheme-prefixed URL",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			authKey, err := BuildNpmAuthTokenKey(tc.registryUrl)
			if tc.expectErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.errContains)
				assert.Empty(t, authKey)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedKey, authKey)
		})
	}
}

// NpmForceLogsMax, when set, must be appended last so an earlier user-supplied flag can't
// shadow it — but it must never be forced just because IsCurationCmd is true, since that
// would override (and prune) a user's own already-nonzero logs-max retention setting.
func TestCreateTreeDepsParam_ForceLogsMaxOnlyWhenExplicitlySet(t *testing.T) {
	tests := []struct {
		name         string
		params       *technologies.BuildInfoBomGeneratorParams
		wantLogsMax  string
		wantArgsTail []string
	}{
		{
			name:        "forced with no other install args",
			params:      &technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true, NpmForceLogsMax: "1"},
			wantLogsMax: "1",
		},
		{
			name: "forced with pre-existing install args",
			params: &technologies.BuildInfoBomGeneratorParams{
				IsCurationCmd:      true,
				NpmForceLogsMax:    "1",
				InstallCommandArgs: []string{"--registry", "https://example.com"},
			},
			wantLogsMax:  "1",
			wantArgsTail: []string{"--registry", "https://example.com"},
		},
		{
			name:        "curation without NpmForceLogsMax does not force logs-max",
			params:      &technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true},
			wantLogsMax: "",
		},
		{
			name:        "non-curation does not force logs-max",
			params:      &technologies.BuildInfoBomGeneratorParams{IsCurationCmd: false},
			wantLogsMax: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := createTreeDepsParam(tt.params)
			if tt.wantLogsMax != "" {
				require.GreaterOrEqual(t, len(got.InstallCommandArgs), 2)
				last := got.InstallCommandArgs[len(got.InstallCommandArgs)-2:]
				assert.Equal(t, []string{"--logs-max", tt.wantLogsMax}, last)
				for i, arg := range tt.wantArgsTail {
					assert.Equal(t, arg, got.InstallCommandArgs[i])
				}
			} else {
				assert.NotContains(t, got.InstallCommandArgs, "--logs-max")
			}
		})
	}
}

func TestNpmConfigGetArgsDisableWorkspaces(t *testing.T) {
	assert.Equal(t, []string{"config", "get", "registry", disableWorkspacesFlag}, npmConfigGetArgs("registry", true))
	assert.Equal(t, []string{"config", "get", "registry"}, npmConfigGetArgs("registry", false))
}

func TestNpmConfigGetRegistryFromWorkspacePackage(t *testing.T) {
	npmVersion, npmExecPath, err := bibuildutils.GetNpmVersionAndExecPath(&biutils.NullLog{})
	if err != nil {
		t.Skipf("npm executable is unavailable: %v", err)
	}
	if !npmVersion.AtLeast("7.0.0") {
		t.Skipf("npm workspaces require npm 7 or newer, got %s", npmVersion.GetVersion())
	}

	rootDir := t.TempDir()
	workspaceDir := filepath.Join(rootDir, "containers", "backend")
	assert.NoError(t, os.MkdirAll(workspaceDir, 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(rootDir, "package.json"), []byte(`{"private":true,"workspaces":["containers/backend"]}`), 0o644))
	assert.NoError(t, os.WriteFile(filepath.Join(workspaceDir, "package.json"), []byte(`{"name":"backend","version":"1.0.0"}`), 0o644))
	// This should work because we are in a workspace package and workspaces are disabled
	registryData, _, err := bibuildutils.RunNpmCmd(npmExecPath, workspaceDir, npmConfigGetArgs("registry", true), &biutils.NullLog{})
	assert.NoError(t, err)
	assert.NotEmpty(t, strings.TrimSpace(string(registryData)))
	// npm 9+ rejects `npm config get` inside workspace packages unless workspaces are disabled.
	// npm 7-8 only emit a warning and still succeed (CI uses Node 16 / npm 8).
	if npmVersion.AtLeast("9.0.0") {
		_, _, err = bibuildutils.RunNpmCmd(npmExecPath, workspaceDir, npmConfigGetArgs("registry", false), &biutils.NullLog{})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "does not support workspaces")
	}
}

func TestParseArtifactoryNpmRegistryUrl(t *testing.T) {
	testCases := []struct {
		name          string
		registryUrl   string
		expectedRtUrl string
		expectedRepo  string
		expectErr     bool
		errContains   string
	}{
		{
			name:          "standard artifactory registry with trailing slash",
			registryUrl:   "https://myrt.jfrog.io/artifactory/api/npm/my-repo/",
			expectedRtUrl: "https://myrt.jfrog.io/artifactory/",
			expectedRepo:  "my-repo",
		},
		{
			name:          "standard artifactory registry without trailing slash",
			registryUrl:   "https://myrt.jfrog.io/artifactory/api/npm/my-repo",
			expectedRtUrl: "https://myrt.jfrog.io/artifactory/",
			expectedRepo:  "my-repo",
		},
		{
			name:          "reverse-proxy registry without /artifactory context root",
			registryUrl:   "https://npm.company.com/api/npm/my-repo/",
			expectedRtUrl: "https://npm.company.com/",
			expectedRepo:  "my-repo",
		},
		{
			name:          "registry with sub-path after repo (e.g. scoped lookup) ignores extra segments",
			registryUrl:   "https://myrt.jfrog.io/artifactory/api/npm/my-repo/-/foo",
			expectedRtUrl: "https://myrt.jfrog.io/artifactory/",
			expectedRepo:  "my-repo",
		},
		{
			name:        "non-artifactory npm registry",
			registryUrl: "https://registry.npmjs.org/",
			expectErr:   true,
			errContains: "does not appear to be an Artifactory npm registry",
		},
		{
			name:        "artifactory api/npm path with empty repository",
			registryUrl: "https://myrt.jfrog.io/artifactory/api/npm/",
			expectErr:   true,
			errContains: "could not extract repository name",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rtUrl, repo, err := ParseArtifactoryNpmRegistryUrl(tc.registryUrl)
			if tc.expectErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.errContains)
				assert.Empty(t, rtUrl)
				assert.Empty(t, repo)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedRtUrl, rtUrl)
			assert.Equal(t, tc.expectedRepo, repo)
		})
	}
}

// Tests below cover curationprobe.go, moved here from yarn_test.go when the probe was shared with pnpm.

func TestNormalizeNpmVersion(t *testing.T) {
	cases := []struct {
		in       string
		wantVer  string
		wantOK   bool
		describe string
	}{
		{"1.0.0", "1.0.0", true, "exact pinned version"},
		{"  1.2.3  ", "1.2.3", true, "trims whitespace"},
		{"^1.2.3", "1.2.3", true, "strips caret"},
		{"~4.5.6", "4.5.6", true, "strips tilde"},
		{">=2.0.0", "2.0.0", true, "strips >="},
		{"<=2.0.0", "2.0.0", true, "strips <="},
		{">3.0.0", "3.0.0", true, "strips >"},
		{"<3.0.0", "3.0.0", true, "strips <"},
		{"=4.0.0", "4.0.0", true, "strips ="},
		{"^^1.0.0", "1.0.0", true, "strips multiple leading operators"},
		{"4.0.0-beta.1", "4.0.0-beta.1", true, "preserves prerelease"},
		{"", "", false, "empty"},
		{"   ", "", false, "whitespace only"},
		{"latest", "", false, "dist-tag rejected"},
		{"next", "", false, "dist-tag rejected"},
		{"1.x", "", false, "wildcard rejected"},
		{"*", "", false, "star rejected"},
		{">=1.0.0 <2.0.0", "", false, "compound range rejected"},
		{"1.0.0 || 2.0.0", "", false, "OR-range rejected"},
		{"file:./local-pkg", "", false, "file: spec rejected"},
		{"link:../sibling", "", false, "link: spec rejected"},
		{"workspace:^1.0.0", "", false, "workspace: spec rejected"},
		{"git+https://github.com/foo/bar.git", "", false, "git+ spec rejected"},
		{"https://example.com/pkg.tgz", "", false, "https url rejected"},
		{"npm:other-pkg@1.0.0", "", false, "npm: alias rejected"},
		{"patch:left-pad@1.3.0#./left-pad.patch", "", false, "patch: spec rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.describe, func(t *testing.T) {
			got, ok := normalizeNpmVersion(tc.in)
			assert.Equal(t, tc.wantOK, ok, "ok mismatch for input %q", tc.in)
			if tc.wantOK {
				assert.Equal(t, tc.wantVer, got, "version mismatch for input %q", tc.in)
			}
		})
	}
}

// Pins the three-way classification (fixed/range/non-registry) that reconcileDeclaredDirectDepsAgainstTree branches on.
func TestClassifyNpmVersionSpec(t *testing.T) {
	cases := []struct {
		spec        string
		wantVer     string
		wantProbe   bool
		wantIsRange bool
	}{
		{"3.0.1", "3.0.1", true, false},
		{"^3.0.1", "3.0.1", true, false},
		{"~1.2.3", "1.2.3", true, false},
		{"=1.0.0", "1.0.0", true, false},
		{">=2.0.0", "2.0.0", true, false},
		{"1.2.3-beta.1", "1.2.3-beta.1", true, false},
		{"1.x", "", false, true},
		{"1.0.x", "", false, true},
		{"*", "", false, true},
		{"latest", "", false, true},
		{"next", "", false, true},
		{"1.0.0 || 2.0.0", "", false, true},
		{"file:./local-pkg", "", false, false},
		{"link:../sibling", "", false, false},
		{"workspace:*", "", false, false},
		{"workspace:^", "", false, false},
		{"patch:react@npm%3A18.0.0", "", false, false},
		{"git+https://github.com/foo/bar.git", "", false, false},
		{"https://example.com/pkg.tgz", "", false, false},
		{"npm:other-name@1.0.0", "", false, false},
		{"", "", false, false},
		{"   ", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.spec, func(t *testing.T) {
			ver, probe, isRange := ClassifyNpmVersionSpec(tc.spec)
			assert.Equal(t, tc.wantVer, ver, "version after stripping operators")
			assert.Equal(t, tc.wantProbe, probe, "probeable flag")
			assert.Equal(t, tc.wantIsRange, isRange, "range/tag flag")
		})
	}
}

func TestBuildNpmTarballURL(t *testing.T) {
	cases := []struct {
		name, version, want string
	}{
		{"lodash", "4.17.21", "https://arti.example.com/api/npm/tst-yarn-repo/lodash/-/lodash-4.17.21.tgz"},
		{"@scope/pkg", "1.0.0", "https://arti.example.com/api/npm/tst-yarn-repo/@scope/pkg/-/pkg-1.0.0.tgz"},
		{"@jfrog/dummy", "0.0.1-beta", "https://arti.example.com/api/npm/tst-yarn-repo/@jfrog/dummy/-/dummy-0.0.1-beta.tgz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, buildNpmTarballURL("https://arti.example.com", "tst-yarn-repo", tc.name, tc.version))
		})
	}
}

func TestParseProbe403Body(t *testing.T) {
	tests := []struct {
		name         string
		body         []byte
		wantReason   string
		wantPolicies []ProbedPolicy
	}{
		{
			name:       "empty body falls back to unknown_403",
			wantReason: probeReasonUnknown,
		},
		{
			name:       "non-json body falls back to unknown_403",
			body:       []byte("<html>503 bad gateway</html>"),
			wantReason: probeReasonUnknown,
		},
		{
			name:       "non-curation 403 falls back to unknown_403",
			body:       []byte(`{"errors":[{"status":403,"message":"some other reason"}]}`),
			wantReason: probeReasonUnknown,
		},
		{
			name:       "not-being-found marks as not_found",
			body:       []byte(`{"errors":[{"status":403,"message":"Package mal-pkg:1.0.0 download was blocked by JFrog Packages Curation service due to it not being found in the index"}]}`),
			wantReason: probeReasonNotFound,
		},
		{
			name:       "group-less response with both pending substrings prefers on-demand",
			body:       []byte(`{"errors":[{"status":403,"message":"Package mal-pkg:1.0.0 download was blocked by JFrog Packages Curation service due to it not being found in the index while the Curation on-demand scan is in progress"}]}`),
			wantReason: probeReasonOnDemand,
		},
		{
			name:       "new-server pending-catalog block parses as a policy block",
			body:       []byte(`{"errors":[{"status":403,"message":"package @milkio/stargate-worker:1.3.65 download was blocked by jfrog packages curation service due to the following policies violated {pending catalog test 159776,Malicious package,The JFrog Catalog has no data for this package yet so the policy cannot be evaluated against it. This policy is set to block while a package is pending Catalog analysis.,Request a waiver for this package or wait for the JFrog Catalog to analyze it.}. For details and alternatives, visit: http://localhost:8083/ui/catalog/packages/details/npm/@milkio%2Fstargate-worker?ecosystem=generic&showVersions=true [waivers allowed]"}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:         "pending catalog test 159776",
				Condition:      "Malicious package",
				Explanation:    "The JFrog Catalog has no data for this package yet so the policy cannot be evaluated against it. This policy is set to block while a package is pending Catalog analysis.",
				Recommendation: "Request a waiver for this package or wait for the JFrog Catalog to analyze it.",
			}},
		},
		{
			name:       "policy group wins over a not-being-found substring",
			body:       []byte(`{"errors":[{"status":403,"message":"package mal-pkg:1.0.0 download was blocked by jfrog packages curation service due to it not being found in the index and the following policies violated {mal-policy, Malicious package}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:    "mal-policy",
				Condition: "Malicious package",
			}},
		},
		{
			name:       "policy group wins over an on-demand substring",
			body:       []byte(`{"errors":[{"status":403,"message":"package mal-pkg:1.0.0 download was blocked by jfrog packages curation service while the Curation on-demand scan is in progress and the following policies violated {mal-policy, Malicious package}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:    "mal-policy",
				Condition: "Malicious package",
			}},
		},
		{
			name:       "policy quartet is parsed",
			body:       []byte(`{"errors":[{"status":403,"message":"Package mal-pkg:1.0.0 download was blocked by JFrog Packages Curation service due to the following policies violated {mal-policy, Malicious package, Package version is malicious, Remove the malicious package and replace with an alternate}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:         "mal-policy",
				Condition:      "Malicious package",
				Explanation:    "Package version is malicious",
				Recommendation: "Remove the malicious package and replace with an alternate",
			}},
		},
		{
			name:       "partial policy info parses what it can",
			body:       []byte(`{"errors":[{"status":403,"message":"Package foo:1.0.0 download was blocked by JFrog Packages Curation service due to the following policies violated {short-policy, short-condition}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:    "short-policy",
				Condition: "short-condition",
			}},
		},
		{
			name:       "multiple policy quartets are all captured",
			body:       []byte(`{"errors":[{"status":403,"message":"Package lodash:4.17.23 download was blocked by JFrog Packages Curation service due to the following policies violated {mal-policy, Malicious package, Package version is malicious, Remove the malicious package},{cvss-policy, CVE with CVSS score of 9 or above, Package version contains the following vulnerability(s), Upgrade to the following version(s): 4.18.0}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{
				{
					Policy:         "mal-policy",
					Condition:      "Malicious package",
					Explanation:    "Package version is malicious",
					Recommendation: "Remove the malicious package",
				},
				{
					Policy:         "cvss-policy",
					Condition:      "CVE with CVSS score of 9 or above",
					Explanation:    "Package version contains the following vulnerability(s)",
					Recommendation: "Upgrade to the following version(s):\n4.18.0",
				},
			},
		},
		{
			name:       "legible-detail normalisation matches curation success-path layout",
			body:       []byte(`{"errors":[{"status":403,"message":"Package lodash:4.17.23 download was blocked by JFrog Packages Curation service due to the following policies violated {cvss-policy, CVSS score above 9, Vulnerability: CVE-2026-4800 | CVE-2026-9999, Upgrade to: 4.18.0 | 5.0.0}."}]}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:         "cvss-policy",
				Condition:      "CVSS score above 9",
				Explanation:    "Vulnerability:\nCVE-2026-4800\nCVE-2026-9999",
				Recommendation: "Upgrade to:\n4.18.0\n5.0.0",
			}},
		},
		{
			name: "real-world Express EOL body parses to full quartet",
			body: []byte(`{
  "errors" : [ {
    "status" : 403,
    "message" : "package Express:3.0.1 download was blocked by jfrog packages curation service due to the following policies violated {End of Life,Blocking Express as it is EOL,This package version is part of a pre-defined banned list. The following versions are banned:<br/> - 3.0.1,Replace the package with an alternative one or try to find a version of the current one that is not on the banned list.}. For details and alternatives, visit: https://example.jfrogdev.org/ui/catalog/packages/details/npm/Express/3.0.1?showVersions=true"
  } ]
}`),
			wantReason: probeReasonBlockedPolicy,
			wantPolicies: []ProbedPolicy{{
				Policy:         "End of Life",
				Condition:      "Blocking Express as it is EOL",
				Explanation:    "This package version is part of a pre-defined banned list. The following versions are banned:<br/> - 3.0.1",
				Recommendation: "Replace the package with an alternative one or try to find a version of the current one that is not on the banned list.",
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dep := BlockedDirectDep{}
			ParseProbe403Body(tt.body, &dep)
			assert.Equal(t, tt.wantReason, dep.Reason)
			assert.Equal(t, tt.wantPolicies, dep.Policies)
		})
	}
}

func TestBuildBlockedDirectDepsTableRows(t *testing.T) {
	t.Run("empty input yields no rows", func(t *testing.T) {
		assert.Nil(t, buildBlockedDirectDepsTableRows(nil, techutils.Yarn))
		assert.Nil(t, buildBlockedDirectDepsTableRows([]BlockedDirectDep{}, techutils.Yarn))
	})
	t.Run("single dep with one policy renders one row mirroring curation columns", func(t *testing.T) {
		rows := buildBlockedDirectDepsTableRows([]BlockedDirectDep{{
			Name: "jfrog-curation-malicious-dummy", DeclaredVersion: "^1.0.0", ProbedVersion: "1.0.0",
			Reason: "blocked_policy",
			Policies: []ProbedPolicy{{Policy: "mal-policy", Condition: "Malicious package",
				Explanation: "Package version is malicious", Recommendation: "Remove the malicious package"}},
		}}, techutils.Yarn)
		if assert.Len(t, rows, 1) {
			r := rows[0]
			assert.Equal(t, "1 ", r.ID)
			assert.Equal(t, "jfrog-curation-malicious-dummy ", r.ParentName)
			assert.Equal(t, "1.0.0 ", r.ParentVersion)
			assert.Equal(t, "jfrog-curation-malicious-dummy ", r.PackageName)
			assert.Equal(t, "1.0.0 ", r.PackageVersion)
			assert.Equal(t, string(techutils.Yarn)+" ", r.PkgType)
			assert.Equal(t, "mal-policy", r.Policy)
			assert.Equal(t, "Malicious package", r.Condition)
			assert.Equal(t, "Package version is malicious", r.Explanation)
			assert.Equal(t, "Remove the malicious package", r.Recommendation)
		}
	})
	t.Run("dep with multiple policies renders one row per policy with shared package columns", func(t *testing.T) {
		rows := buildBlockedDirectDepsTableRows([]BlockedDirectDep{{
			Name: "lodash", DeclaredVersion: "^4.17.21", ProbedVersion: "4.17.21",
			Reason: "blocked_policy",
			Policies: []ProbedPolicy{
				{Policy: "mal-policy", Condition: "Malicious package"},
				{Policy: "cvss-policy", Condition: "CVE with CVSS score of 9 or above"},
			},
		}}, techutils.Yarn)
		if assert.Len(t, rows, 2) {
			assert.Equal(t, rows[0].ParentName, rows[1].ParentName, "both rows must share the package columns so auto-merge can collapse them")
			assert.Equal(t, rows[0].ID, rows[1].ID)
			assert.Equal(t, "mal-policy", rows[0].Policy)
			assert.Equal(t, "cvss-policy", rows[1].Policy)
		}
	})
	t.Run("alternating space separator prevents accidental merge across packages", func(t *testing.T) {
		rows := buildBlockedDirectDepsTableRows([]BlockedDirectDep{
			{Name: "a", ProbedVersion: "1.0.0", Reason: "blocked_policy", Policies: []ProbedPolicy{{Policy: "p1", Condition: "c1"}}},
			{Name: "b", ProbedVersion: "2.0.0", Reason: "blocked_policy", Policies: []ProbedPolicy{{Policy: "p2", Condition: "c2"}}},
		}, techutils.Yarn)
		if assert.Len(t, rows, 2) {
			// Index 0 (uniqLineSep=" ") and index 1 (uniqLineSep="") must produce IDs that differ
			// even with the same row count, so adjacent packages do not auto-merge by accident.
			assert.Equal(t, "1 ", rows[0].ID)
			assert.Equal(t, "2", rows[1].ID)
		}
	})
	t.Run("group-less reasons produce explanation-only rows", func(t *testing.T) {
		rows := buildBlockedDirectDepsTableRows([]BlockedDirectDep{
			{Name: "missing-pkg", ProbedVersion: "1.0.0", Reason: probeReasonNotFound},
			{Name: "scanning-pkg", ProbedVersion: "2.0.0", Reason: probeReasonOnDemand},
			{Name: "weird-pkg", ProbedVersion: "3.0.0", Reason: probeReasonUnknown},
		}, techutils.Yarn)
		if assert.Len(t, rows, 3) {
			assert.Equal(t, probeBlockingReasonNotFound, rows[0].Explanation)
			assert.Equal(t, probeBlockingReasonOnDemand, rows[1].Explanation)
			assert.Equal(t, probeBlockingReasonUnknown, rows[2].Explanation)
			assert.Empty(t, rows[0].Policy)
			assert.Empty(t, rows[1].Policy)
			assert.Empty(t, rows[2].Policy)
		}
	})
	t.Run("direct-row: name and version match in both Direct and Blocked columns", func(t *testing.T) {
		rows := buildBlockedDirectDepsTableRows([]BlockedDirectDep{{
			Name: "lodash", DeclaredVersion: "^4.17.21", ProbedVersion: "4.17.21",
			Reason:   "blocked_policy",
			Policies: []ProbedPolicy{{Policy: "cvss-policy", Condition: "CVE with CVSS score of 9 or above"}},
		}}, techutils.Yarn)
		if assert.Len(t, rows, 1) {
			assert.Equal(t, "lodash ", rows[0].ParentName)
			assert.Equal(t, rows[0].ParentName, rows[0].PackageName)
			assert.Equal(t, rows[0].ParentVersion, rows[0].PackageVersion)
		}
	})
}

func TestConvertBlockedDepsToJSONRendersGroupLessReasons(t *testing.T) {
	tests := []struct {
		name       string
		reason     string
		wantReason string
	}{
		{
			name:       "not found",
			reason:     probeReasonNotFound,
			wantReason: probeBlockingReasonNotFound,
		},
		{
			name:       "on-demand",
			reason:     probeReasonOnDemand,
			wantReason: probeBlockingReasonOnDemand,
		},
		{
			name:       "unknown",
			reason:     probeReasonUnknown,
			wantReason: probeBlockingReasonUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows := convertBlockedDepsToJSON([]BlockedDirectDep{{
				Name:          "example",
				ProbedVersion: "1.0.0",
				Reason:        tt.reason,
			}}, techutils.Yarn)

			require.Len(t, rows, 1)
			assert.Equal(t, tt.wantReason, rows[0].BlockingReason)
		})
	}
}

func TestMergeDirectDeps(t *testing.T) {
	pi := &bibuildutils.PackageInfo{
		Dependencies:         map[string]string{"lodash": "^4.17.21", "shared": "1.0.0"},
		DevDependencies:      map[string]string{"jest": "29.0.0", "shared": "2.0.0"},
		OptionalDependencies: map[string]string{"fsevents": "2.3.0"},
		PeerDependencies:     map[string]string{"react": "18.0.0", "lodash": "9.9.9"},
	}
	merged := MergeDirectDeps(pi)
	assert.Equal(t, "^4.17.21", merged["lodash"], "deps wins over peerDeps")
	assert.Equal(t, "1.0.0", merged["shared"], "deps wins over devDeps")
	assert.Equal(t, "29.0.0", merged["jest"])
	assert.Equal(t, "2.3.0", merged["fsevents"])
	assert.Equal(t, "18.0.0", merged["react"])
}

// Import cycle prevents referencing PackageStatus/Policy directly, so their JSON tags are pinned by value here.
func TestBlockedDepJSONRowTagsMatchPackageStatus(t *testing.T) {
	expectedRowTags := map[string]string{
		"Action":         "action",
		"ParentName":     "direct_dependency_package_name",
		"ParentVersion":  "direct_dependency_package_version",
		"PackageName":    "blocked_package_name",
		"PackageVersion": "blocked_package_version",
		"BlockingReason": "blocking_reason",
		"DepRelation":    "dependency_relation",
		"PkgType":        "type",
		"WaiverAllowed":  "waiver_allowed",
		"Policy":         "policies,omitempty",
	}
	expectedPolicyTags := map[string]string{
		"Policy":         "policy",
		"Condition":      "condition",
		"Explanation":    "explanation",
		"Recommendation": "recommendation",
	}

	rowType := reflect.TypeOf(BlockedDepJSONRow{})
	assert.Len(t, expectedRowTags, rowType.NumField(),
		"BlockedDepJSONRow field count changed — update expectedRowTags and sync with commands/curation.PackageStatus")
	for i := range rowType.NumField() {
		field := rowType.Field(i)
		expected, ok := expectedRowTags[field.Name]
		assert.True(t, ok, "unexpected field %s in BlockedDepJSONRow — update expectedRowTags and sync with PackageStatus", field.Name)
		if ok {
			assert.Equal(t, expected, field.Tag.Get("json"),
				"BlockedDepJSONRow.%s json tag mismatch — keep in sync with commands/curation.PackageStatus", field.Name)
		}
	}

	policyType := reflect.TypeOf(BlockedDepPolicyJSON{})
	assert.Len(t, expectedPolicyTags, policyType.NumField(),
		"BlockedDepPolicyJSON field count changed — update expectedPolicyTags and sync with commands/curation.Policy")
	for i := range policyType.NumField() {
		field := policyType.Field(i)
		expected, ok := expectedPolicyTags[field.Name]
		assert.True(t, ok, "unexpected field %s in BlockedDepPolicyJSON — update expectedPolicyTags and sync with Policy", field.Name)
		if ok {
			assert.Equal(t, expected, field.Tag.Get("json"),
				"BlockedDepPolicyJSON.%s json tag mismatch — keep in sync with commands/curation.Policy", field.Name)
		}
	}
}

func TestIsNpmAuthEnvName(t *testing.T) {
	for name, expected := range map[string]bool{
		"npm_config_//host.example/artifactory/api/npm/repo/:_authToken": true,
		"npm_config_//host.example/artifactory/api/npm/repo/:_auth":      true,
		"npm_config__auth":                             true,
		"npm_config_registry":                          false,
		"npm_config_//host.example/:username":          false,
		"JFROG_CLI_CURATION_NPM_AUTH_0011223344556677": false,
		"HOME": false,
	} {
		assert.Equal(t, expected, isNpmAuthEnvName(name), name)
	}
}

// authEnvNameInNpmrc returns the env var a "<key>=${VAR}" line of the .npmrc points to.
func authEnvNameInNpmrc(t *testing.T, npmrc, key string) string {
	for _, line := range strings.Split(npmrc, "\n") {
		if value, found := strings.CutPrefix(line, key+"="); found {
			require.True(t, strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}"), "expected an env reference, got %q", value)
			return strings.TrimSuffix(strings.TrimPrefix(value, "${"), "}")
		}
	}
	require.Failf(t, "key not found", "no %q line in %q", key, npmrc)
	return ""
}

// The credentials npm was handed under its predictable env var name move to a random one that only the generated
// .npmrc references; the predictable name is gone, nothing secret hits the disk, and restore unsets the random var.
func TestRebindNpmAuthEnvMovesTokenToRandomEnvVar(t *testing.T) {
	const secret = "s3cr3t-token-value"
	const scopedKey = "//host.example/artifactory/api/npm/repo/:_authToken"
	predictable := npmConfigEnvPrefix + scopedKey
	dir := t.TempDir()
	t.Chdir(dir)
	npmrcPath := filepath.Join(dir, ".npmrc")
	require.NoError(t, os.WriteFile(npmrcPath, []byte("registry = https://host.example/artifactory/api/npm/repo/\n"), 0600))
	t.Setenv(predictable, "")
	require.NoError(t, os.Unsetenv(predictable))

	before := npmAuthEnvSnapshot()
	t.Setenv(predictable, secret) // what npm.SetArtifactoryAsResolutionServer does
	restore, err := rebindNpmAuthEnv(before)
	require.NoError(t, err)
	require.NotNil(t, restore)

	_, exists := os.LookupEnv(predictable)
	assert.False(t, exists, "the predictable env var name must not carry the token")
	content, err := os.ReadFile(npmrcPath)
	require.NoError(t, err)
	assert.NotContains(t, string(content), secret)
	assert.Contains(t, string(content), "registry = https://host.example/artifactory/api/npm/repo/")
	authEnv := authEnvNameInNpmrc(t, string(content), scopedKey)
	assert.True(t, strings.HasPrefix(authEnv, npmAuthEnvPrefix))
	assert.Equal(t, secret, os.Getenv(authEnv))

	require.NoError(t, restore())
	_, exists = os.LookupEnv(authEnv)
	assert.False(t, exists, "the random env var must be unset after the run")
}

func TestRebindNpmAuthEnvUsesAFreshNameEachRun(t *testing.T) {
	const scopedKey = "//host.example/artifactory/api/npm/repo/:_authToken"
	predictable := npmConfigEnvPrefix + scopedKey
	names := map[string]bool{}
	for i := 0; i < 5; i++ {
		dir := t.TempDir()
		t.Chdir(dir)
		before := npmAuthEnvSnapshot()
		t.Setenv(predictable, "token")
		restore, err := rebindNpmAuthEnv(before)
		require.NoError(t, err)
		content, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
		require.NoError(t, err)
		names[authEnvNameInNpmrc(t, string(content), scopedKey)] = true
		require.NoError(t, restore())
	}
	assert.Len(t, names, 5)
}

// Older npm versions get the un-scoped "_auth" key.
func TestRebindNpmAuthEnvLegacyAuth(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(npmConfigEnvPrefix+npmLegacyAuthKey, "")
	require.NoError(t, os.Unsetenv(npmConfigEnvPrefix+npmLegacyAuthKey))
	before := npmAuthEnvSnapshot()
	t.Setenv(npmConfigEnvPrefix+npmLegacyAuthKey, "legacy-secret")
	restore, err := rebindNpmAuthEnv(before)
	require.NoError(t, err)
	content, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	require.NoError(t, err)
	assert.NotContains(t, string(content), "legacy-secret")
	authEnv := authEnvNameInNpmrc(t, string(content), npmLegacyAuthKey)
	assert.Equal(t, "legacy-secret", os.Getenv(authEnv))
	_, exists := os.LookupEnv(npmConfigEnvPrefix + npmLegacyAuthKey)
	assert.False(t, exists)
	require.NoError(t, restore())
}

// A credential env var the user already had is left as it was; one that was overwritten gets its old value back.
func TestRebindNpmAuthEnvKeepsUserEnv(t *testing.T) {
	const keep = "//keep.example/:_authToken"
	const overwritten = "//over.example/:_authToken"
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(npmConfigEnvPrefix+keep, "users-own")
	t.Setenv(npmConfigEnvPrefix+overwritten, "users-old")
	before := npmAuthEnvSnapshot()
	t.Setenv(npmConfigEnvPrefix+overwritten, "ours")
	restore, err := rebindNpmAuthEnv(before)
	require.NoError(t, err)
	assert.Equal(t, "users-own", os.Getenv(npmConfigEnvPrefix+keep))
	assert.Equal(t, "users-old", os.Getenv(npmConfigEnvPrefix+overwritten))
	content, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	require.NoError(t, err)
	assert.NotContains(t, string(content), keep)
	assert.Equal(t, "ours", os.Getenv(authEnvNameInNpmrc(t, string(content), overwritten)))
	require.NoError(t, restore())
}

// Without credentials (nothing set by npm) the .npmrc is not touched.
func TestRebindNpmAuthEnvNoCredentials(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	restore, err := rebindNpmAuthEnv(npmAuthEnvSnapshot())
	require.NoError(t, err)
	_, statErr := os.Stat(filepath.Join(dir, ".npmrc"))
	assert.True(t, os.IsNotExist(statErr))
	require.NoError(t, restore())
}

// If the library fails after exporting the credential (e.g. the .npmrc can't be written), nothing is left under the
// predictable name, so the next project of a multi-dir run doesn't inherit it.
func TestSetCurationNpmResolutionServerFailureLeavesNoCredentialEnv(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory that can't be written to")
	}
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	t.Chdir(dir)
	const keep = "//keep.example/:_authToken"
	t.Setenv(npmConfigEnvPrefix+keep, "users-own")
	server := fakeArtifactoryServerDetails(t)
	restore, err := setCurationNpmResolutionServer(server, "npm-repo")
	require.Error(t, err)
	assert.Nil(t, restore)
	assert.Equal(t, map[string]npmEnvValue{npmConfigEnvPrefix + keep: {value: "users-own", exists: true}}, npmAuthEnvSnapshot())
}

// A minimal Artifactory that answers every request, so the resolver setup only fails where a test makes it fail.
func fakeArtifactoryServerDetails(t *testing.T) *config.ServerDetails {
	artifactory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"key":"npm-repo","packageType":"npm","rclass":"remote"}`))
	}))
	t.Cleanup(artifactory.Close)
	return &config.ServerDetails{Url: artifactory.URL + "/", ArtifactoryUrl: artifactory.URL + "/artifactory/", AccessToken: testNpmToken}
}

const testNpmToken = "s3cr3t-curation-token"

// End to end through configNpmResolutionServerIfNeeded: for a curation run, the token ends up only in a random env var
// that the generated .npmrc references, never under a predictable npm_config_* name or on disk; restore cleans it all.
func TestConfigNpmResolutionServerCurationHidesTokenFromPredictableEnv(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	original := "registry=https://registry.example/\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".npmrc"), []byte(original), 0600))
	params := &technologies.BuildInfoBomGeneratorParams{
		ServerDetails:          fakeArtifactoryServerDetails(t),
		DependenciesRepository: "npm-repo",
		IsCurationCmd:          true,
	}
	restore, err := configNpmResolutionServerIfNeeded(params)
	require.NoError(t, err)
	require.NotNil(t, restore)
	restored := false
	defer func() {
		if !restored {
			_ = restore()
		}
	}()

	assert.Empty(t, npmAuthEnvSnapshot())
	var randomEnvs []string
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, npmAuthEnvPrefix) {
			randomEnvs = append(randomEnvs, name)
			assert.Equal(t, testNpmToken, value)
		}
	}
	require.Len(t, randomEnvs, 1)

	content, err := os.ReadFile(filepath.Join(dir, ".npmrc"))
	require.NoError(t, err)
	assert.Contains(t, string(content), "=${"+randomEnvs[0]+"}\n")
	assert.NotContains(t, string(content), testNpmToken)

	require.NoError(t, restore())
	restored = true
	assert.Empty(t, os.Getenv(randomEnvs[0]))
	assert.Empty(t, npmAuthEnvSnapshot())
	content, err = os.ReadFile(filepath.Join(dir, ".npmrc"))
	require.NoError(t, err)
	assert.Equal(t, original, string(content))
}

func TestReplaceProdFlag(t *testing.T) {
	tests := []struct {
		name       string
		npmVersion string
		args       []string
		want       []string
	}{
		{"npm 12 prodOnly", "12.2.2", []string{"--prod", "--ignore-scripts"}, []string{"--production", "--ignore-scripts"}},
		{"npm 7 prodOnly", "7.0.0", []string{"--prod"}, []string{"--production"}},
		{"npm 12 prerelease prodOnly", "12.0.0-pre.0", []string{"--prod"}, []string{"--production"}},
		{"npm 6 keeps --prod", "6.14.18", []string{"--prod"}, []string{"--prod"}},
		// --dev is left as-is here. On npm 7 and later it aliases --include=dev, so
		// --dep-type devOnly still returns production dependencies; see #949.
		{"devOnly unchanged", "12.2.2", []string{"--dev"}, []string{"--dev"}},
		{"no scope", "12.2.2", []string{"--ignore-scripts"}, []string{"--ignore-scripts"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := slices.Clone(tt.args)
			assert.Equal(t, tt.want, replaceProdFlag(args, version.NewVersion(tt.npmVersion)))
			assert.Equal(t, tt.args, args, "input slice must not be modified")
		})
	}
	assert.Equal(t, []string{"--prod"}, replaceProdFlag([]string{"--prod"}, nil))
}

func TestBuildTreeDepsParamDepType(t *testing.T) {
	tests := []struct {
		name       string
		depType    string
		npmVersion string
		want       []string
	}{
		{"prodOnly on npm 12", "prodOnly", "12.2.2", []string{"--production", IgnoreScriptsFlag}},
		{"prodOnly on npm 7", "prodOnly", "7.0.0", []string{"--production", IgnoreScriptsFlag}},
		{"prodOnly on npm 6", "prodOnly", "6.14.18", []string{"--prod", IgnoreScriptsFlag}},
		{"devOnly on npm 12", "devOnly", "12.2.2", []string{"--dev", IgnoreScriptsFlag}},
		{"all on npm 12", "", "12.2.2", []string{IgnoreScriptsFlag}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := (&technologies.BuildInfoBomGeneratorParams{}).SetNpmScope(tt.depType)
			got := buildTreeDepsParam(params, version.NewVersion(tt.npmVersion))
			assert.Equal(t, tt.want, got.Args)
		})
	}
}

// Checks which dependencies prodOnly selects, not just the flag spelling: dev dependencies are
// left out, and an omit setting in the project's .npmrc still applies.
func TestBuildDependencyTreeProdOnly(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm not installed")
	}
	npmVersion, _, err := bibuildutils.GetNpmVersionAndExecPath(&biutils.NullLog{})
	require.NoError(t, err)
	for _, omitOptional := range []bool{false, true} {
		t.Run(fmt.Sprintf("omitOptional=%t", omitOptional), func(t *testing.T) {
			// 'npm ls' reads the omit setting only since npm 8.7.0.
			if omitOptional && !npmVersion.AtLeast("8.7.0") {
				t.Skip("npm ls ignores the omit setting before npm 8.7.0")
			}
			root := t.TempDir()
			app := filepath.Join(root, "app")
			writeTestFile(t, filepath.Join(app, "package.json"), `{"name": "app", "version": "1.0.0", "dependencies": {"prod-lib": "file:../prod-lib"}, "devDependencies": {"dev-lib": "file:../dev-lib"}, "optionalDependencies": {"optional-lib": "file:../optional-lib"}}`)
			for _, lib := range []string{"prod-lib", "dev-lib", "optional-lib"} {
				writeTestFile(t, filepath.Join(root, lib, "package.json"), fmt.Sprintf(`{"name": "%s", "version": "1.0.0"}`, lib))
			}
			if omitOptional {
				writeTestFile(t, filepath.Join(app, ".npmrc"), "omit=optional\n")
			}
			t.Chdir(app)

			params := (&technologies.BuildInfoBomGeneratorParams{}).SetNpmScope("prodOnly")
			_, uniqueDeps, err := BuildDependencyTree(*params)
			require.NoError(t, err)
			assert.Contains(t, uniqueDeps, "npm://prod-lib:1.0.0")
			assert.NotContains(t, uniqueDeps, "npm://dev-lib:1.0.0")
			if omitOptional {
				assert.NotContains(t, uniqueDeps, "npm://optional-lib:1.0.0")
			} else {
				assert.Contains(t, uniqueDeps, "npm://optional-lib:1.0.0")
			}
		})
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestIsLocalSpec(t *testing.T) {
	tests := []struct {
		spec string
		want bool
	}{
		{"file:../client/ts-client", true},
		{"FILE:../client", true},
		{"file:pkg.tgz", true},
		{"link:../shared", true},
		{"workspace:*", true},
		{"workspace:^1.0.0", true},
		{"../shared", true},
		{"./shared", true},
		{"/abs/shared", true},
		{"~/shared", true},
		{"^1.2.3", false},
		{"1.2.3", false},
		{"latest", false},
		{"npm:other@1.0.0", false},
		{"git+https://github.com/org/repo.git", false},
		{"https://example.com/pkg.tgz", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			assert.Equal(t, tt.want, isLocalSpec(tt.spec))
		})
	}
}

func TestCollectLocalDependenciesFileSpec(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{
		"name": "app",
		"version": "1.0.0",
		"dependencies": {
			"@acme-internal/fetch-client": "file:../client/ts-client",
			"underscore": "^1.13.6"
		}
	}`)
	writeTestFile(t, filepath.Join(root, "client", "ts-client", "package.json"), `{"name": "@acme-internal/fetch-client", "version": "0.3.1"}`)

	local := collectLocalDependencies(filepath.Join(root, "app"))
	assert.True(t, local.contains("@acme-internal/fetch-client", "0.3.1"))
	// Only the local version is skipped, so a published package that shares the name is still audited.
	assert.False(t, local.contains("@acme-internal/fetch-client", "9.9.9"))
	assert.False(t, local.contains("underscore", "1.13.6"))
}

// A local package whose version can't be read is never matched by name alone, so a published package with the same name is still audited.
func TestCollectLocalDependenciesUnreadableTargetDoesNotMatchRegistryPackage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "app",
		"version": "1.0.0",
		"dependencies": {"foo": "file:vendor/foo.tgz", "ws-dep": "workspace:*"}
	}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/foo": {"version": "1.0.0", "resolved": "file:vendor/foo.tgz"},
			"node_modules/dep/node_modules/foo": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz"}
		}
	}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("foo", "1.0.0"), "the tarball's version comes from the lockfile")
	assert.False(t, local.contains("foo", "2.0.0"))
	assert.False(t, local.contains("ws-dep", "3.0.0"))
}

// A folder alias (npm can name a linked package after its folder) must not hide a registry package with the same name and version.
func TestCollectLocalDependenciesKeepsRegistryPackageWithFolderAliasName(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{
		"name": "app",
		"version": "1.0.0",
		"dependencies": {"@org/internal": "file:../moment", "moment": "2.29.1"}
	}`)
	writeTestFile(t, filepath.Join(root, "moment", "package.json"), `{"name": "@org/internal", "version": "2.29.1"}`)
	writeTestFile(t, filepath.Join(root, "app", "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/@org/internal": {"resolved": "../moment", "link": true},
			"node_modules/moment": {"version": "2.29.1", "resolved": "https://registry.npmjs.org/moment/-/moment-2.29.1.tgz"},
			"../moment": {"name": "@org/internal", "version": "2.29.1"}
		}
	}`)

	local := collectLocalDependencies(filepath.Join(root, "app"))
	assert.True(t, local.contains("@org/internal", "2.29.1"))
	assert.False(t, local.contains("moment", "2.29.1"), "the registry package must still be audited")
}

func TestCollectLocalDependenciesWorkspaces(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "mono",
		"version": "1.0.0",
		"workspaces": ["packages/*"],
		"dependencies": {"left-pad": "^1.3.0"}
	}`)
	writeTestFile(t, filepath.Join(root, "packages", "a", "package.json"), `{"name": "@mono/a", "version": "1.1.0"}`)
	writeTestFile(t, filepath.Join(root, "packages", "b", "package.json"), `{"name": "@mono/b", "version": "1.2.0"}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "mono", "version": "1.0.0", "workspaces": ["packages/*"]},
			"node_modules/@mono/a": {"resolved": "packages/a", "link": true},
			"node_modules/@mono/b": {"resolved": "packages/b", "link": true},
			"node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
			"packages/a": {"name": "@mono/a", "version": "1.1.0"},
			"packages/b": {"name": "@mono/b", "version": "1.2.0"}
		}
	}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("@mono/a", "1.1.0"))
	assert.True(t, local.contains("@mono/b", "1.2.0"))
	// When the lockfile records no name, npm names a workspace member after its folder in the tree.
	assert.True(t, local.contains("a", "1.1.0"))
	assert.True(t, local.contains("b", "1.2.0"))
	assert.False(t, local.contains("left-pad", "1.3.0"))
}

func TestCollectLocalDependenciesFromLockfile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "version": "1.0.0", "dependencies": {"a": "^1.0.0"}}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"name": "app", "lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/linked": {"resolved": "../linked-src", "link": true},
			"../linked-src": {"name": "linked", "version": "2.4.0"},
			"node_modules/tarball": {"version": "5.0.0", "resolved": "file:vendor/tarball-5.0.0.tgz"},
			"node_modules/@scope/nested-local": {"version": "1.0.1", "resolved": "file:../nested"},
			"node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}
		}
	}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("linked", "2.4.0"))
	assert.True(t, local.contains("tarball", "5.0.0"))
	assert.True(t, local.contains("@scope/nested-local", "1.0.1"))
	assert.False(t, local.contains("a", "1.0.0"))
}

func TestCollectLocalDependenciesFailsOpen(t *testing.T) {
	t.Run("no package.json", func(t *testing.T) {
		assert.Empty(t, collectLocalDependencies(t.TempDir()))
	})
	t.Run("malformed package.json", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, "package.json"), `{not json`)
		assert.Empty(t, collectLocalDependencies(root))
	})
	t.Run("malformed lockfile keeps package.json findings", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"x": "file:x"}}`)
		writeTestFile(t, filepath.Join(root, "x", "package.json"), `{"name": "x", "version": "1.0.0"}`)
		writeTestFile(t, filepath.Join(root, "package-lock.json"), `{not json`)
		assert.True(t, collectLocalDependencies(root).contains("x", "1.0.0"))
	})
}

func TestMarkLocalDependencies(t *testing.T) {
	publishedChild := &xrayUtils.GraphNode{Id: "npm://published-child:1.0.0"}
	localPkg := &xrayUtils.GraphNode{Id: "npm://@org/local-pkg:0.3.1", Nodes: []*xrayUtils.GraphNode{publishedChild}}
	published := &xrayUtils.GraphNode{Id: "npm://published:2.0.0"}
	root := &xrayUtils.GraphNode{Id: "npm://app:1.0.0", Nodes: []*xrayUtils.GraphNode{localPkg, published}}
	uniqueDeps := []string{"npm://app:1.0.0", "npm://@org/local-pkg:0.3.1", "npm://published-child:1.0.0", "npm://published:2.0.0"}

	local := localDependencies{}
	local.add("@org/local-pkg", "0.3.1")

	got := markLocalDependencies(root, uniqueDeps, local)

	assert.Equal(t, "npm://@org/local-pkg:0.3.1"+LocalDependencyMarker, localPkg.Id)
	assert.Equal(t, "npm://published-child:1.0.0", publishedChild.Id)
	assert.Equal(t, "npm://published:2.0.0", published.Id)
	assert.Equal(t, "npm://app:1.0.0", root.Id)
	assert.Equal(t, []string{"npm://app:1.0.0", "npm://@org/local-pkg:0.3.1" + LocalDependencyMarker, "npm://published-child:1.0.0", "npm://published:2.0.0"}, got)
}

func TestMarkLocalDependenciesNeverMarksRoot(t *testing.T) {
	root := &xrayUtils.GraphNode{Id: "npm://app:1.0.0"}
	local := localDependencies{}
	local.add("app", "")
	got := markLocalDependencies(root, []string{"npm://app:1.0.0"}, local)
	assert.Equal(t, "npm://app:1.0.0", root.Id)
	assert.Equal(t, []string{"npm://app:1.0.0"}, got)
}

func TestMarkLocalDependenciesHandlesCycles(t *testing.T) {
	a := &xrayUtils.GraphNode{Id: "npm://a:1.0.0"}
	b := &xrayUtils.GraphNode{Id: "npm://b:1.0.0", Nodes: []*xrayUtils.GraphNode{a}}
	a.Nodes = []*xrayUtils.GraphNode{b}
	root := &xrayUtils.GraphNode{Id: "npm://app:1.0.0", Nodes: []*xrayUtils.GraphNode{a}}
	local := localDependencies{}
	local.add("b", "1.0.0")
	markLocalDependencies(root, nil, local)
	assert.Equal(t, "npm://b:1.0.0"+LocalDependencyMarker, b.Id)
}

func TestSplitNpmNodeId(t *testing.T) {
	name, version, ok := splitNpmNodeId("npm://@scope/pkg:1.2.3")
	assert.True(t, ok)
	assert.Equal(t, "@scope/pkg", name)
	assert.Equal(t, "1.2.3", version)

	_, _, ok = splitNpmNodeId("npm://noversion")
	assert.False(t, ok)
}

// 'npm ls' can name a linked package after its folder instead of the "name" in its package.json (when the lockfile records no name), so a local
// dependency declared as "@acme-internal/fetch-client" can show up in the tree as "ts-client".
func TestMarkLocalDependenciesMatchesFolderNameOfLinkedPackage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{
		"name": "app", "version": "1.0.0",
		"dependencies": {"@acme-internal/fetch-client": "file:../client/ts-client", "moment": "2.29.1"}
	}`)
	writeTestFile(t, filepath.Join(root, "client", "ts-client", "package.json"), `{"name": "@acme-internal/fetch-client", "version": "0.3.1"}`)
	// The lockfile's target entry is empty when it was written before the folder existed.
	writeTestFile(t, filepath.Join(root, "app", "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"../client/ts-client": {},
			"node_modules/@acme-internal/fetch-client": {"resolved": "../client/ts-client", "link": true}
		}
	}`)

	moment := &xrayUtils.GraphNode{Id: "npm://moment:2.29.1"}
	linked := &xrayUtils.GraphNode{Id: "npm://ts-client:0.3.1"}
	tree := &xrayUtils.GraphNode{Id: "npm://app:1.0.0", Nodes: []*xrayUtils.GraphNode{linked, moment}}

	markLocalDependencies(tree, nil, collectLocalDependencies(filepath.Join(root, "app")))

	assert.Equal(t, "npm://ts-client:0.3.1"+LocalDependencyMarker, linked.Id)
	assert.Equal(t, "npm://moment:2.29.1", moment.Id)
}

func TestLocalDependenciesFolderNameNeedsKnownVersion(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"missing-dep": "file:../nowhere/ts-client"}}`)

	local := collectLocalDependencies(root)
	assert.False(t, local.contains("missing-dep", "1.0.0"))
	assert.False(t, local.contains("ts-client", "1.0.0"))
}

func TestLocalDependenciesFolderNameWithScope(t *testing.T) {
	local := localDependencies{}
	local.addDirName(filepath.Join("some", "@scope", "pkg"), "1.2.3")
	assert.True(t, local.contains("@scope/pkg", "1.2.3"))
	assert.False(t, local.contains("@scope/pkg", "9.9.9"))
	assert.False(t, local.contains("pkg", "1.2.3"))
}

// When the folder of a local dependency doesn't exist, build-info-go names the node "<folder>:<sha1 of npm's resolved locator>".
func TestLocalDependenciesMissingFolderMatchesHashedVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX absolute paths")
	}
	local := localDependencies{}
	local.addUnresolved(
		"/home/user/app/node_modules/@acme-internal/fetch-client",
		"/home/user/client/ts-client")
	assert.True(t, local.contains("ts-client", "f962c82e100e5467ef8dff7f32c52239a521e830"))
	// A package that merely shares the folder name is still audited.
	assert.False(t, local.contains("ts-client", "0.3.1"))
	assert.False(t, local.contains("ts-client", "1.0.0"))
}

func TestCollectLocalDependenciesMissingFolder(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{
		"name": "app", "version": "1.0.0",
		"dependencies": {"@acme-internal/fetch-client": "file:../client/ts-client"}
	}`)

	local := collectLocalDependencies(filepath.Join(root, "app"))

	assert.True(t, local.contains("ts-client", "f962c82e100e5467ef8dff7f32c52239a521e830"))
	assert.False(t, local.contains("ts-client", "1.0.0"))
}

func TestCollectLocalDependenciesMissingFolderUnscopedAndLockfile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{"name": "app", "dependencies": {"plain-dep": "link:../shared/plain"}}`)
	writeTestFile(t, filepath.Join(root, "app", "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {"node_modules/lock-only": {"resolved": "../other/lock-dir", "link": true}}
	}`)

	local := collectLocalDependencies(filepath.Join(root, "app"))

	hashOf := func(rel string) string {
		sum := sha1.Sum([]byte("file:" + rel)) // #nosec G401 -- test helper mirroring the production identifier.
		return hex.EncodeToString(sum[:])
	}
	assert.True(t, local.contains("plain", hashOf("../../shared/plain")))
	assert.True(t, local.contains("lock-dir", hashOf("../../other/lock-dir")))
}

// A direct 'file:'/'link:' dependency is detected from package.json alone, with or without a lockfile and whether or not its folder exists.
func TestCollectLocalDependenciesDoesNotNeedLockfile(t *testing.T) {
	for _, tc := range []struct {
		name           string
		createFolder   bool
		createLockfile bool
		nodeId         string
	}{
		{"no lockfile, folder present", true, false, "npm://ts-client:0.3.1"},
		{"lockfile, folder present", true, true, "npm://ts-client:0.3.1"},
		{"no lockfile, folder missing", false, false, "npm://ts-client:f962c82e100e5467ef8dff7f32c52239a521e830"},
		{"lockfile, folder missing", false, true, "npm://ts-client:f962c82e100e5467ef8dff7f32c52239a521e830"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "app", "package.json"), `{
				"name": "app", "version": "1.0.0",
				"dependencies": {"@acme-internal/fetch-client": "file:../client/ts-client"}
			}`)
			if tc.createFolder {
				writeTestFile(t, filepath.Join(root, "client", "ts-client", "package.json"), `{"name": "@acme-internal/fetch-client", "version": "0.3.1"}`)
			}
			if tc.createLockfile {
				writeTestFile(t, filepath.Join(root, "app", "package-lock.json"), `{
					"lockfileVersion": 3,
					"packages": {
						"": {"name": "app", "version": "1.0.0"},
						"node_modules/@acme-internal/fetch-client": {"resolved": "../client/ts-client", "link": true}
					}
				}`)
			}
			node := &xrayUtils.GraphNode{Id: tc.nodeId}
			tree := &xrayUtils.GraphNode{Id: "npm://app:1.0.0", Nodes: []*xrayUtils.GraphNode{node}}

			markLocalDependencies(tree, nil, collectLocalDependencies(filepath.Join(root, "app")))

			assert.Equal(t, tc.nodeId+LocalDependencyMarker, node.Id)
		})
	}
}

func TestLocalSpecDirExpandsHomeDirectory(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "private-home"), localSpecDir("/project", "file:~/private-home"))
	assert.Equal(t, filepath.Join(home, "private-home"), localSpecDir("/project", "~/private-home"))
}

// Without a lockfile, a tarball's version is read from the package npm installed from it.
func TestCollectLocalDependenciesTarballWithoutLockfileUsesInstalledVersion(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"private-local": "file:vendor/private-local.tgz"}}`)
	writeTestFile(t, filepath.Join(root, "node_modules", "private-local", "package.json"), `{"name": "private-local", "version": "1.0.0"}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("private-local", "1.0.0"))
	assert.False(t, local.contains("private-local", "2.0.0"), "a registry version of the same name is still audited")
}

// optionalDependencies overrides dependencies in npm, so a registry spec there must not be treated as local.
// (devDependencies in turn overrides both, see TestCollectLocalDependenciesDevDependencyOverridesRegistryDependency.)
func TestCollectLocalDependenciesOptionalDependencyOverridesLocalSpec(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "app",
		"dependencies": {"foo": "file:missing.tgz"},
		"optionalDependencies": {"foo": "1.0.0"}
	}`)
	writeTestFile(t, filepath.Join(root, "node_modules", "foo", "package.json"), `{"name": "foo", "version": "1.0.0"}`)

	assert.False(t, collectLocalDependencies(root).contains("foo", "1.0.0"))
}

// npm installs the registry spec when a name is declared both as local and as registry, whichever section the local one is in.
func TestCollectLocalDependenciesPeerSpecDoesNotOverrideRegistryDependency(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "app",
		"dependencies": {"semver": "5.7.1"},
		"devDependencies": {"dev-lib": "1.0.0"},
		"peerDependencies": {"semver": "file:missing.tgz", "dev-lib": "file:missing-dev.tgz"}
	}`)
	writeTestFile(t, filepath.Join(root, "node_modules", "semver", "package.json"), `{"name": "semver", "version": "5.7.1"}`)
	writeTestFile(t, filepath.Join(root, "node_modules", "dev-lib", "package.json"), `{"name": "dev-lib", "version": "1.0.0"}`)

	local := collectLocalDependencies(root)
	assert.False(t, local.contains("semver", "5.7.1"))
	assert.False(t, local.contains("dev-lib", "1.0.0"))
}

// devDependencies has the highest precedence in npm (over dependencies and optionalDependencies), so a local dev spec wins.
func TestCollectLocalDependenciesDevDependencyOverridesRegistryDependency(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "app",
		"dependencies": {"semver": "5.7.1"},
		"optionalDependencies": {"opt-lib": "1.0.0"},
		"devDependencies": {"semver": "file:./local-semver", "opt-lib": "file:./local-opt"}
	}`)
	writeTestFile(t, filepath.Join(root, "local-semver", "package.json"), `{"name": "semver", "version": "9.9.9"}`)
	writeTestFile(t, filepath.Join(root, "local-opt", "package.json"), `{"name": "opt-lib", "version": "2.0.0"}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("semver", "9.9.9"))
	assert.False(t, local.contains("semver", "5.7.1"), "the registry spec is overridden by the dev one")
	assert.True(t, local.contains("opt-lib", "2.0.0"))
}

// A registry devDependencies spec overrides a local dependencies spec: npm installs the registry package.
func TestCollectLocalDependenciesRegistryDevDependencyOverridesLocalDependency(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{
		"name": "app",
		"dependencies": {"foo": "file:missing.tgz"},
		"devDependencies": {"foo": "1.0.0"}
	}`)
	writeTestFile(t, filepath.Join(root, "node_modules", "foo", "package.json"), `{"name": "foo", "version": "1.0.0"}`)

	assert.False(t, collectLocalDependencies(root).contains("foo", "1.0.0"))
}

// npm ls names a local package after the name in its own package.json, which can differ from the dependency key and the folder.
func TestCollectLocalDependenciesPackageJsonNameDiffersFromKeyAndFolder(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"alias-lib": "file:./fx/real"}}`)
	writeTestFile(t, filepath.Join(root, "fx", "real", "package.json"), `{"name": "real-lib", "version": "4.0.0"}`)

	local := collectLocalDependencies(root)
	assert.True(t, local.contains("real-lib", "4.0.0"))
	assert.False(t, local.contains("real-lib", "5.0.0"), "another version of that name is still audited")
}

// Local markers are for curation only: any other command (e.g. 'jf audit') must keep the plain node ids.
func TestBuildDependencyTreeMarksLocalDependenciesOnlyForCuration(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm not installed")
	}
	for _, isCuration := range []bool{true, false} {
		t.Run(fmt.Sprintf("curation=%t", isCuration), func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "app", "package.json"), `{"name": "app", "version": "1.0.0", "dependencies": {"local-lib": "file:../local-lib"}}`)
			writeTestFile(t, filepath.Join(root, "local-lib", "package.json"), `{"name": "local-lib", "version": "2.0.0"}`)
			t.Chdir(filepath.Join(root, "app"))

			params := technologies.BuildInfoBomGeneratorParams{IsCurationCmd: isCuration, InstallCommandName: "npm", InstallCommandArgs: []string{"install", "--ignore-scripts"}}
			trees, uniqueDeps, err := BuildDependencyTree(params)
			require.NoError(t, err)
			require.Len(t, trees, 1)

			localId := "npm://local-lib:2.0.0"
			if isCuration {
				localId += LocalDependencyMarker
			}
			assert.Contains(t, uniqueDeps, localId)
			assert.Equal(t, isCuration, strings.HasSuffix(trees[0].Nodes[0].Id, LocalDependencyMarker))
		})
	}
}

// With npm's omit-lockfile-registry-resolved the lockfile has no 'resolved' for registry packages: a local folder named like one of
// them must still not hide the real package from curation.
func TestCollectLocalDependenciesLockfileWithoutResolvedKeepsRegistryPackage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"moment": "file:./vendor/moment"}}`)
	writeTestFile(t, filepath.Join(root, "vendor", "moment", "package.json"), `{"name": "moment", "version": "2.29.1"}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app"},
			"node_modules/moment": {"version": "2.29.1"}
		}
	}`)

	assert.False(t, collectLocalDependencies(root).contains("moment", "2.29.1"))
}

func TestCollectLocalDependenciesLegacyLockfileKeepsRegistryPackage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "app", "dependencies": {"my-lodash": "file:vendor/lodash", "other-lib": "1.0.0"}}`)
	writeTestFile(t, filepath.Join(root, "vendor", "lodash", "package.json"), `{"name": "lodash", "version": "4.17.20"}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"lockfileVersion": 1,
		"dependencies": {
			"my-lodash": {"version": "file:vendor/lodash"},
			"other-lib": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/other-lib/-/other-lib-1.0.0.tgz",
				"requires": {"lodash": "4.17.20"},
				"dependencies": {
					"lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
				}
			}
		}
	}`)

	local := collectLocalDependencies(root)
	assert.False(t, local.contains("lodash", "4.17.20"))
	assert.True(t, local.contains("my-lodash", "4.17.20"))
}

// A local package without a "version" gets a hash as its version, and npm reports it under its package.json name when that differs from the folder name.
func TestBuildDependencyTreeMarksLocalDependencyWithoutVersionUnderPackageName(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm not installed")
	}
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "app", "package.json"), `{"name": "app", "version": "1.0.0", "dependencies": {"my-alias": "file:../local-lib"}}`)
	writeTestFile(t, filepath.Join(root, "local-lib", "package.json"), `{"name": "@acme/real-name"}`)
	t.Chdir(filepath.Join(root, "app"))

	params := technologies.BuildInfoBomGeneratorParams{IsCurationCmd: true, InstallCommandName: "npm", InstallCommandArgs: []string{"install", "--ignore-scripts"}}
	_, uniqueDeps, err := BuildDependencyTree(params)
	require.NoError(t, err)
	for _, id := range uniqueDeps {
		if strings.HasPrefix(id, "npm://@acme/real-name:") || strings.HasPrefix(id, "npm://my-alias:") || strings.HasPrefix(id, "npm://local-lib:") {
			assert.True(t, strings.HasSuffix(id, LocalDependencyMarker), id)
		}
	}
}

// Running inside a workspace member: npm keeps the lockfile at the workspace root, so the member and its siblings are found there.
func TestCollectLocalDependenciesFromWorkspaceRootLockfile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "mono", "workspaces": ["packages/*"]}`)
	writeTestFile(t, filepath.Join(root, "packages", "a", "package.json"), `{"name": "@mono/a", "version": "1.0.0", "dependencies": {"@mono/b": "1.0.0"}}`)
	writeTestFile(t, filepath.Join(root, "packages", "b", "package.json"), `{"name": "@mono/b", "version": "1.0.0"}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "mono", "workspaces": ["packages/*"]},
			"node_modules/@mono/a": {"resolved": "packages/a", "link": true},
			"node_modules/@mono/b": {"resolved": "packages/b", "link": true},
			"packages/a": {"name": "@mono/a", "version": "1.0.0"},
			"packages/b": {"name": "@mono/b", "version": "1.0.0"}
		}
	}`)

	local := collectLocalDependencies(filepath.Join(root, "packages", "a"))
	assert.True(t, local.contains("@mono/a", "1.0.0"))
	assert.True(t, local.contains("@mono/b", "1.0.0"))
}

func TestFindLockfileDir(t *testing.T) {
	root := t.TempDir()
	member := filepath.Join(root, "packages", "a")
	writeTestFile(t, filepath.Join(member, "package.json"), `{"name": "a"}`)
	// A lockfile above a package that isn't a workspace root is not ours.
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "not-a-workspace-root"}`)
	writeTestFile(t, filepath.Join(root, "package-lock.json"), `{}`)
	assert.Equal(t, member, findLockfileDir(member))
	// The member's own lockfile wins.
	writeTestFile(t, filepath.Join(member, "package-lock.json"), `{}`)
	assert.Equal(t, member, findLockfileDir(member))
	// A workspace root above the member.
	require.NoError(t, os.Remove(filepath.Join(member, "package-lock.json")))
	writeTestFile(t, filepath.Join(root, "package.json"), `{"name": "mono", "workspaces": {"packages": ["packages/*"]}}`)
	assert.Equal(t, root, findLockfileDir(member))
}
